package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"time"
)

const (
	identity      = "mini-connector"
	hostDirName   = ".host"
	clientDirName = ".client"
)

func makeIdentity(role string, serial int64, usage x509.ExtKeyUsage) ([]byte, []byte, error) {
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
		ExtKeyUsage:  []x509.ExtKeyUsage{usage},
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

func initCredentials(dir string) (err error) {
	hostCert, hostKey, err := makeIdentity("host", 1, x509.ExtKeyUsageServerAuth)
	if err != nil {
		return err
	}
	clientCert, clientKey, err := makeIdentity("client", 2, x509.ExtKeyUsageClientAuth)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	var created []string
	defer func() {
		if err != nil {
			for _, folder := range created {
				os.RemoveAll(folder)
			}
		}
	}()
	for _, pair := range []struct {
		name            string
		cert, key, peer []byte
	}{{hostDirName, hostCert, hostKey, clientCert}, {clientDirName, clientCert, clientKey, hostCert}} {
		folder := filepath.Join(dir, pair.name)
		if err := os.Mkdir(folder, 0700); err != nil {
			return err
		}
		created = append(created, folder)
		for name, data := range map[string][]byte{"cert.pem": pair.cert, "key.pem": pair.key, "peer.pem": pair.peer} {
			if err := os.WriteFile(filepath.Join(folder, name), data, 0600); err != nil {
				return err
			}
		}
	}
	return nil
}

func tlsConfig(dir string, host bool) (*tls.Config, error) {
	cert, err := tls.LoadX509KeyPair(filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem"))
	if err != nil {
		return nil, err
	}
	peer, err := os.ReadFile(filepath.Join(dir, "peer.pem"))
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
		NextProtos:   []string{routeHintsProtocol, openVPNProtocol, linkStatusProtocol},
	}
	if host {
		config.ClientAuth = tls.RequireAndVerifyClientCert
		config.ClientCAs = pool
	} else {
		config.RootCAs = pool
		config.ServerName = identity
	}
	return config, nil
}
