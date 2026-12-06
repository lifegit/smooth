package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"time"
)

const (
	identity      = "mini-connector"
	peerDirName   = ".smooth"
	hostDirName   = ".host"
	clientDirName = ".client"
)

func defaultSmoothDir() string {
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		if runtime.GOOS == "darwin" {
			return installedPeerCredentials(home)
		}
		return filepath.Join(home, "smooth", peerDirName)
	}
	return peerDirName
}

func makeIdentity(role string, serial int64, usages ...x509.ExtKeyUsage) ([]byte, []byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	cert := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: role},
		DNSNames:     []string{identity},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().AddDate(3, 0, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  usages,
	}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	if err != nil {
		return nil, nil, err
	}
	secret, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: secret}), nil
}

func peerFingerprints(dir string) ([]string, error) {
	raw, err := os.ReadFile(filepath.Join(dir, "peer.pem"))
	if err != nil {
		return nil, err
	}
	var fps []string
	seen := make(map[string]bool)
	rest := raw
	for len(rest) > 0 {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" || len(block.Bytes) == 0 {
			continue
		}
		fp := certFingerprintDER(block.Bytes)
		if fp != "" && !seen[fp] {
			seen[fp] = true
			fps = append(fps, fp)
		}
	}
	if len(fps) == 0 {
		return nil, errors.New("no valid certificates in peer.pem")
	}
	return fps, nil
}

func tlsConfig(dir string, host bool) (*tls.Config, error) {
	cert, err := tls.LoadX509KeyPair(filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem"))
	if err != nil {
		return nil, err
	}
	peerPath := filepath.Join(dir, "peer.pem")
	peer, err := os.ReadFile(peerPath)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(peer) {
		return nil, fmt.Errorf("invalid peer.pem")
	}
	config := &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS13,
		NextProtos:   []string{smoothProtocol},
	}
	if host {
		config.ClientAuth = tls.RequireAndVerifyClientCert
		config.ClientCAs = pool
		// Hot-reload peer.pem on new handshakes so `smooth pair` works without restarting `smooth host`.
		var mu sync.Mutex
		var lastMod time.Time
		var lastSize int64
		if info, err := os.Stat(peerPath); err == nil {
			lastMod, lastSize = info.ModTime(), info.Size()
		}
		cached := config.Clone()
		config.GetConfigForClient = func(*tls.ClientHelloInfo) (*tls.Config, error) {
			mu.Lock()
			defer mu.Unlock()
			info, err := os.Stat(peerPath)
			if err != nil {
				return cached, nil
			}
			if info.ModTime().Equal(lastMod) && info.Size() == lastSize {
				return cached, nil
			}
			raw, err := os.ReadFile(peerPath)
			if err != nil {
				return cached, nil
			}
			nextPool := x509.NewCertPool()
			if !nextPool.AppendCertsFromPEM(raw) {
				return cached, nil
			}
			next := config.Clone()
			next.GetConfigForClient = nil
			next.ClientCAs = nextPool
			cached = next
			lastMod, lastSize = info.ModTime(), info.Size()
			return cached, nil
		}
	} else {
		config.RootCAs = pool
		config.ServerName = identity
	}
	return config, nil
}

// pinPeerFingerprint clones a client TLS config and enforces that the peer
// presents the exact certificate matching expectedFP, preventing cross-peer
// misrouting when multiple peers are trusted in peer.pem.
func pinPeerFingerprint(base *tls.Config, expectedFP string) *tls.Config {
	cfg := base.Clone()
	if expectedFP == "" {
		return cfg
	}
	cfg.VerifyPeerCertificate = func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
		if len(rawCerts) == 0 || certFingerprintDER(rawCerts[0]) != expectedFP {
			return fmt.Errorf("peer certificate fingerprint mismatch (expected %s)", expectedFP)
		}
		return nil
	}
	return cfg
}

// ensureIdentity loads an existing cert.pem/key.pem pair in dir, or generates
// a new bidirectional peer identity (ServerAuth + ClientAuth) locally so
// private keys never need to be copied across machines and either side can
// act as host or client after a single pairing.
func ensureIdentity(dir, role string, usages ...x509.ExtKeyUsage) ([]byte, error) {
	if len(usages) == 0 {
		usages = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	certPath := filepath.Join(dir, "cert.pem")
	keyPath := filepath.Join(dir, "key.pem")
	if certPEM, err := os.ReadFile(certPath); err == nil {
		if _, err := tls.LoadX509KeyPair(certPath, keyPath); err == nil {
			return certPEM, nil
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	var serialBytes [8]byte
	if _, err := rand.Read(serialBytes[:]); err != nil {
		return nil, err
	}
	serial := int64(binaryUint64(serialBytes[:]) & 0x7fffffffffffffff)
	if serial == 0 {
		serial = 1
	}
	certPEM, keyPEM, err := makeIdentity(role, serial, usages...)
	if err != nil {
		return nil, err
	}
	if err := writePrivateFile(dir, certPath, certPEM); err != nil {
		return nil, err
	}
	if err := writePrivateFile(dir, keyPath, keyPEM); err != nil {
		return nil, err
	}
	return certPEM, nil
}

func binaryUint64(b []byte) uint64 {
	var v uint64
	for _, c := range b {
		v = (v << 8) | uint64(c)
	}
	return v
}

// appendTrustedCert adds certPEM into dir/peer.pem without duplicating an
// already trusted certificate, enabling one Host to pair with multiple Clients.
func appendTrustedCert(dir string, certPEM []byte) error {
	block, _ := pem.Decode(certPEM)
	if block == nil || block.Type != "CERTIFICATE" {
		return errors.New("invalid certificate PEM")
	}
	if _, err := x509.ParseCertificate(block.Bytes); err != nil {
		return fmt.Errorf("parse certificate: %w", err)
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	peerPath := filepath.Join(dir, "peer.pem")
	existing, err := os.ReadFile(peerPath)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	rest := existing
	for len(rest) > 0 {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			break
		}
		if b.Type == "CERTIFICATE" && bytes.Equal(b.Bytes, block.Bytes) {
			return nil
		}
	}
	canonical := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: block.Bytes})
	var combined bytes.Buffer
	if len(existing) > 0 {
		combined.Write(bytes.TrimRight(existing, "\n"))
		combined.WriteByte('\n')
	}
	combined.Write(canonical)
	return writePrivateFile(dir, peerPath, combined.Bytes())
}

func certFingerprintDER(der []byte) string {
	if len(der) == 0 {
		return ""
	}
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:8])
}

// hostFingerprint returns a short stable identifier (16 hex chars) derived from
// the Host's certificate DER bytes. Both Host (cert.pem) and Client (peer.pem)
// compute the exact same value for a paired credential set.
func hostFingerprint(dir string, host bool) (string, error) {
	name := "peer.pem"
	if host {
		name = "cert.pem"
	}
	raw, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		return "", err
	}
	block, _ := pem.Decode(raw)
	if block == nil || len(block.Bytes) == 0 {
		return "", fmt.Errorf("invalid %s", name)
	}
	return certFingerprintDER(block.Bytes), nil
}
