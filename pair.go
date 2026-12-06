package main

import (
	"context"
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	pairDefaultPort   = "42183"
	pairDiscoveryPort = 42184
	pairDefaultWindow = 2 * time.Minute
	pairMaxAttempts   = 3
	pairMaxMessage    = 32 * 1024
	peerHostFile      = "peer-host.txt"
)

type pairClientHello struct {
	Pub       []byte   `json:"pub"`
	Nonce     []byte   `json:"nonce"`
	CertPEM   []byte   `json:"certPem"`
	Tailscale []string `json:"tailscale,omitempty"`
	OpenVPN   string   `json:"openvpn,omitempty"`
	LocalHost string   `json:"localHost,omitempty"`
}

type pairHostHello struct {
	Pub       []byte   `json:"pub"`
	Nonce     []byte   `json:"nonce"`
	CertPEM   []byte   `json:"certPem"`
	HostMAC   []byte   `json:"hostMac"`
	Tailscale []string `json:"tailscale,omitempty"`
	OpenVPN   string   `json:"openvpn,omitempty"`
	LocalHost string   `json:"localHost,omitempty"`
}

type pairClientConfirm struct {
	ClientMAC []byte `json:"clientMac"`
}

type pairHostResult struct {
	OK    bool   `json:"ok"`
	Error string `json:"error,omitempty"`
}

func generatePairCode() (string, error) {
	n, err := rand.Int(rand.Reader, big.NewInt(1000000))
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%06d", n.Int64()), nil
}

func normalizePairCode(raw string) (string, error) {
	var b strings.Builder
	for _, r := range raw {
		if r == '-' || r == ' ' {
			continue
		}
		if r < '0' || r > '9' {
			return "", errors.New("pairing code must contain 6 digits")
		}
		b.WriteRune(r)
	}
	code := b.String()
	if len(code) != 6 {
		return "", errors.New("pairing code must contain 6 digits")
	}
	return code, nil
}

func formatPairCode(code string) string {
	if len(code) == 6 {
		return code[:3] + "-" + code[3:]
	}
	return code
}

func pairTag(code string) string {
	sum := sha256.Sum256([]byte("smooth-pair-tag:" + code))
	return hex.EncodeToString(sum[:6])
}

func pairBonjourInstance(code string) string {
	return "smooth-pair-" + pairTag(code)
}

func parseCertDER(certPEM []byte) ([]byte, error) {
	block, _ := pem.Decode(certPEM)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, errors.New("invalid certificate PEM")
	}
	if _, err := x509.ParseCertificate(block.Bytes); err != nil {
		return nil, fmt.Errorf("invalid x509 certificate: %w", err)
	}
	return block.Bytes, nil
}

func derivePairAuthKey(shared []byte, code string, clientNonce, hostNonce, clientDER, hostDER []byte) []byte {
	h := sha256.New()
	h.Write([]byte("smooth-pair/1"))
	h.Write(shared)
	h.Write([]byte(code))
	h.Write(clientNonce)
	h.Write(hostNonce)
	h.Write(clientDER)
	h.Write(hostDER)
	return h.Sum(nil)
}

func computeHostPairMAC(authKey []byte, tailscale []string, openvpn string) []byte {
	mac := hmac.New(sha256.New, authKey)
	mac.Write([]byte("host"))
	tsJSON, _ := json.Marshal(tailscale)
	mac.Write(tsJSON)
	mac.Write([]byte{0})
	mac.Write([]byte(openvpn))
	return mac.Sum(nil)
}

func computeClientPairMAC(authKey []byte, tailscale []string, openvpn string) []byte {
	mac := hmac.New(sha256.New, authKey)
	mac.Write([]byte("client"))
	tsJSON, _ := json.Marshal(tailscale)
	mac.Write(tsJSON)
	mac.Write([]byte{0})
	mac.Write([]byte(openvpn))
	return mac.Sum(nil)
}

func writePairJSON(w io.Writer, v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if len(data) > pairMaxMessage {
		return errors.New("pairing message too large")
	}
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(data)))
	if err := writeAll(w, hdr[:]); err != nil {
		return err
	}
	return writeAll(w, data)
}

func readPairJSON(r io.Reader, dst any) error {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return err
	}
	size := binary.BigEndian.Uint32(hdr[:])
	if size == 0 || size > pairMaxMessage {
		return errors.New("invalid pairing message size")
	}
	buf := make([]byte, size)
	if _, err := io.ReadFull(r, buf); err != nil {
		return err
	}
	return json.Unmarshal(buf, dst)
}

func runPair(ctx context.Context, args []string) error {
	flags := flag.NewFlagSet("pair", flag.ContinueOnError)
	flags.Usage = func() {
		fmt.Fprintln(flags.Output(), "Usage:")
		fmt.Fprintln(flags.Output(), "  smooth pair [-dir PATH] [-port 42183] [-timeout 2m]         (show a 6-digit pairing code)")
		fmt.Fprintln(flags.Output(), "  smooth pair [-dir PATH] [-host IP[:PORT]] <6-digit-code>    (pair with the peer)")
		flags.PrintDefaults()
	}
	dir := flags.String("dir", resolvePairDir("", ""), "credential directory")
	port := flags.String("port", pairDefaultPort, "temporary pairing TCP port")
	hostAddr := flags.String("host", "", "optional Host IP or host:port for remote pairing (skips local discovery)")
	timeout := flags.Duration("timeout", pairDefaultWindow, "how long to wait for pairing")
	if err := flags.Parse(args); err != nil {
		return err
	}
	portNum, err := strconv.Atoi(*port)
	if err != nil || portNum < 1 || portNum > 65535 {
		return errors.New("-port must be between 1 and 65535")
	}

	switch flags.NArg() {
	case 0:
		targetDir := *dir
		if targetDir == "" {
			targetDir = resolvePairDir(hostDirName, "host")
		}
		return runPairHost(ctx, targetDir, portNum, *timeout)
	case 1:
		code, err := normalizePairCode(flags.Arg(0))
		if err != nil {
			return err
		}
		targetDir := *dir
		if targetDir == "" {
			targetDir = resolvePairDir(clientDirName, "client")
		}
		return runPairClient(ctx, targetDir, code, *hostAddr, *port, *timeout)
	default:
		return errors.New("expected 0 arguments (Host) or 1 argument <6-digit-code> (Client)")
	}
}

func resolvePairDir(_, _ string) string {
	return defaultSmoothDir()
}

func runPairHost(parent context.Context, hostDir string, port int, window time.Duration) error {
	hostCertPEM, err := ensureIdentity(hostDir, "peer")
	if err != nil {
		return fmt.Errorf("prepare host identity: %w", err)
	}
	code, err := generatePairCode()
	if err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(parent, window)
	defer cancel()

	listener, err := net.Listen("tcp", ":"+strconv.Itoa(port))
	if err != nil {
		return err
	}
	defer listener.Close()
	stopListener := context.AfterFunc(ctx, func() { listener.Close() })
	defer stopListener()

	actualPort := listener.Addr().(*net.TCPAddr).Port
	stopBonjour := startBonjourAdvertiserNamed(ctx, pairBonjourInstance(code), actualPort)
	defer stopBonjour()

	if udpConn, err := net.ListenPacket("udp4", ":"+strconv.Itoa(pairDiscoveryPort)); err == nil {
		defer udpConn.Close()
		stopUDP := context.AfterFunc(ctx, func() { udpConn.Close() })
		defer stopUDP()
		go respondPairDiscovery(udpConn, pairTag(code), actualPort)
	}

	tsAddrs := localTailscaleAddresses()
	ovpnAddrs := runningOpenVPNAddresses(ctx)

	fmt.Printf("Pairing code: %s (valid for %s)\n", formatPairCode(code), window.Round(time.Second))
	fmt.Printf("Run on your Client: smooth pair %s\n", code)
	fmt.Printf("Host credential directory: %s\n", hostDir)

	var failures atomic.Int32
	var paired atomic.Bool
	var wg sync.WaitGroup
	defer wg.Wait()

	for {
		conn, err := listener.Accept()
		if err != nil {
			if paired.Load() {
				return nil
			}
			if ctx.Err() != nil {
				if failures.Load() >= pairMaxAttempts {
					return errors.New("pairing aborted after too many invalid attempts")
				}
				return errors.New("pairing timed out")
			}
			return err
		}
		wg.Add(1)
		go func(c net.Conn) {
			defer wg.Done()
			defer c.Close()
			if err := handlePairHostConn(c, hostDir, hostCertPEM, code, tsAddrs, ovpnAddrs); err != nil {
				log.Printf("pair rejected from %s: %v", c.RemoteAddr(), err)
				if failures.Add(1) >= pairMaxAttempts {
					cancel()
				}
				return
			}
			paired.Store(true)
			fmt.Printf("Paired successfully with %s. Saved client certificate to %s\n", c.RemoteAddr(), filepath.Join(hostDir, "peer.pem"))
			cancel()
		}(conn)
	}
}

func handlePairHostConn(conn net.Conn, hostDir string, hostCertPEM []byte, code string, tsAddrs []string, ovpnAddrs string) error {
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	hostDER, err := parseCertDER(hostCertPEM)
	if err != nil {
		return err
	}

	var hello pairClientHello
	if err := readPairJSON(conn, &hello); err != nil {
		return err
	}
	if len(hello.Nonce) != 16 {
		return errors.New("invalid client nonce")
	}
	clientDER, err := parseCertDER(hello.CertPEM)
	if err != nil {
		return err
	}
	clientPub, err := ecdh.X25519().NewPublicKey(hello.Pub)
	if err != nil {
		return errors.New("invalid client ephemeral key")
	}

	hostPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	shared, err := hostPriv.ECDH(clientPub)
	if err != nil {
		return err
	}
	var hostNonce [16]byte
	if _, err := rand.Read(hostNonce[:]); err != nil {
		return err
	}

	authKey := derivePairAuthKey(shared, code, hello.Nonce, hostNonce[:], clientDER, hostDER)
	hostMAC := computeHostPairMAC(authKey, tsAddrs, ovpnAddrs)
	if err := writePairJSON(conn, pairHostHello{
		Pub:       hostPriv.PublicKey().Bytes(),
		Nonce:     hostNonce[:],
		CertPEM:   hostCertPEM,
		HostMAC:   hostMAC,
		Tailscale: tsAddrs,
		OpenVPN:   ovpnAddrs,
		LocalHost: localMDNSHostname(),
	}); err != nil {
		return err
	}

	var confirm pairClientConfirm
	if err := readPairJSON(conn, &confirm); err != nil {
		return err
	}
	expectedClientMAC := computeClientPairMAC(authKey, hello.Tailscale, hello.OpenVPN)
	if !hmac.Equal(confirm.ClientMAC, expectedClientMAC) {
		_ = writePairJSON(conn, pairHostResult{OK: false, Error: "pairing code mismatch"})
		return errors.New("pairing code mismatch")
	}
	if err := appendTrustedCert(hostDir, hello.CertPEM); err != nil {
		_ = writePairJSON(conn, pairHostResult{OK: false, Error: err.Error()})
		return err
	}
	savePeerMetadata(hostDir, certFingerprintDER(clientDER), hello.LocalHost, hello.Tailscale, hello.OpenVPN)
	return writePairJSON(conn, pairHostResult{OK: true})
}

func normalizeLocalAlias(raw string) string {
	name := strings.TrimSpace(raw)
	name = strings.TrimSuffix(name, ".")
	if name == "" {
		return ""
	}
	if !strings.Contains(name, ".") {
		name += ".local"
	}
	return name
}

func localMDNSHostname() string {
	if runtime.GOOS == "darwin" {
		if out, err := exec.Command("/usr/sbin/scutil", "--get", "LocalHostName").Output(); err == nil {
			if name := normalizeLocalAlias(string(out)); name != "" {
				return name
			}
		}
	}
	if host, err := os.Hostname(); err == nil {
		if strings.HasSuffix(strings.ToLower(strings.TrimSuffix(host, ".")), ".local") {
			return normalizeLocalAlias(host)
		}
		if runtime.GOOS == "darwin" {
			return normalizeLocalAlias(host)
		}
	}
	return ""
}

func savePeerMetadata(dir, fingerprint, host string, tailscale []string, openvpn string) {
	if dir == "" || fingerprint == "" {
		return
	}
	_ = updatePeerRecord(dir, fingerprint, func(rec *peerRecord) {
		if h := normalizeLocalAlias(host); h != "" {
			rec.Hostname = h
		}
		if len(tailscale) > 0 {
			rec.Tailscale = tailscale
		}
		if openvpn != "" {
			rec.OpenVPN = openvpn
		}
	})
}

func savePeerHost(dir, fingerprint, host string) {
	host = normalizeLocalAlias(host)
	if dir == "" || fingerprint == "" || host == "" {
		return
	}
	_ = updatePeerRecord(dir, fingerprint, func(rec *peerRecord) {
		rec.Hostname = host
	})
}

func pairedPeerHost(dir, fingerprint string) string {
	if dir == "" {
		return ""
	}
	if fingerprint == "" {
		fingerprint = resolvePrimaryPeerFP(dir)
	}
	if fingerprint == "" {
		return ""
	}
	migrateLegacyPeerFiles(dir, fingerprint)
	rec, ok := getPeerRecord(dir, fingerprint)
	if !ok {
		return ""
	}
	return normalizeLocalAlias(rec.Hostname)
}

func runPairClient(parent context.Context, clientDir, code, hostAddr, defaultPort string, timeout time.Duration) error {
	clientCertPEM, err := ensureIdentity(clientDir, "peer")
	if err != nil {
		return fmt.Errorf("prepare peer identity: %w", err)
	}

	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()

	tsAddrs := localTailscaleAddresses()
	ovpnAddrs := runningOpenVPNAddresses(ctx)

	var candidates []path
	if hostAddr != "" {
		endpoint := hostAddr
		if _, _, err := net.SplitHostPort(endpoint); err != nil {
			endpoint = net.JoinHostPort(endpoint, defaultPort)
		}
		candidates = []path{{kind: "manual", address: endpoint}}
	} else {
		candidates, err = discoverPairHost(ctx, code, defaultPort)
		if err != nil {
			return err
		}
	}

	var lastErr error
	for _, candidate := range candidates {
		conn, err := dialPairTarget(ctx, candidate)
		if err != nil {
			lastErr = err
			continue
		}
		err = performPairClientHandshake(conn, clientDir, clientCertPEM, code, tsAddrs, ovpnAddrs)
		conn.Close()
		if err != nil {
			return err
		}
		fmt.Printf("Paired successfully with %s. Saved bidirectional peer credentials to %s\n", candidate.address, clientDir)
		return nil
	}
	if lastErr != nil {
		return fmt.Errorf("could not connect to peer for pairing: %w", lastErr)
	}
	return errors.New("no pairing peer found")
}

func dialPairTarget(ctx context.Context, candidate path) (net.Conn, error) {
	dial := net.Dialer{Timeout: 3 * time.Second}
	network := "tcp"
	address := candidate.address
	if host, port, err := net.SplitHostPort(address); err == nil {
		if addr, err := netip.ParseAddr(host); err == nil && addr.Is6() {
			network = "tcp6"
			if addr.IsLinkLocalUnicast() && addr.Zone() == "" && candidate.link.name != "" {
				address = net.JoinHostPort(addr.WithZone(candidate.link.name).String(), port)
			}
			if candidate.link.index != 0 {
				dial.Control = socketControl(candidate.link.index, true, false)
			}
		} else if candidate.link.ip != nil {
			network = "tcp4"
			dial.LocalAddr = &net.TCPAddr{IP: candidate.link.ip}
			dial.Control = socketControl(candidate.link.index, false, false)
		}
	}
	return dial.DialContext(ctx, network, address)
}

func performPairClientHandshake(conn net.Conn, clientDir string, clientCertPEM []byte, code string, tsAddrs []string, ovpnAddrs string) error {
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	clientDER, err := parseCertDER(clientCertPEM)
	if err != nil {
		return err
	}
	clientPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	var clientNonce [16]byte
	if _, err := rand.Read(clientNonce[:]); err != nil {
		return err
	}
	if err := writePairJSON(conn, pairClientHello{
		Pub:       clientPriv.PublicKey().Bytes(),
		Nonce:     clientNonce[:],
		CertPEM:   clientCertPEM,
		Tailscale: tsAddrs,
		OpenVPN:   ovpnAddrs,
		LocalHost: localMDNSHostname(),
	}); err != nil {
		return err
	}

	var hostHello pairHostHello
	if err := readPairJSON(conn, &hostHello); err != nil {
		return err
	}
	if len(hostHello.Nonce) != 16 {
		return errors.New("invalid host nonce")
	}
	hostDER, err := parseCertDER(hostHello.CertPEM)
	if err != nil {
		return err
	}
	hostPub, err := ecdh.X25519().NewPublicKey(hostHello.Pub)
	if err != nil {
		return errors.New("invalid host ephemeral key")
	}
	shared, err := clientPriv.ECDH(hostPub)
	if err != nil {
		return err
	}

	authKey := derivePairAuthKey(shared, code, clientNonce[:], hostHello.Nonce, clientDER, hostDER)
	expectedHostMAC := computeHostPairMAC(authKey, hostHello.Tailscale, hostHello.OpenVPN)
	if !hmac.Equal(hostHello.HostMAC, expectedHostMAC) {
		return errors.New("pairing code mismatch")
	}

	if err := writePairJSON(conn, pairClientConfirm{
		ClientMAC: computeClientPairMAC(authKey, tsAddrs, ovpnAddrs),
	}); err != nil {
		return err
	}

	var result pairHostResult
	if err := readPairJSON(conn, &result); err != nil {
		return err
	}
	if !result.OK {
		if result.Error != "" {
			return errors.New(result.Error)
		}
		return errors.New("host rejected pairing")
	}

	if err := appendTrustedCert(clientDir, hostHello.CertPEM); err != nil {
		return err
	}
	savePeerMetadata(clientDir, certFingerprintDER(hostDER), hostHello.LocalHost, hostHello.Tailscale, hostHello.OpenVPN)
	return nil
}

// --- Pairing discovery (Bonjour + UDP broadcast) ---

func respondPairDiscovery(conn net.PacketConn, tag string, tcpPort int) {
	var buf [256]byte
	for {
		n, from, err := conn.ReadFrom(buf[:])
		if err != nil {
			return
		}
		fields := strings.Fields(string(buf[:n]))
		if len(fields) != 3 || fields[0] != "smooth-pair/1" || len(fields[1]) != 32 || fields[2] != tag {
			continue
		}
		peer := from.(*net.UDPAddr)
		for _, link := range links() {
			if !link.subnet.Contains(peer.IP) || link.ip.Equal(peer.IP) {
				continue
			}
			reply, err := link.udp(false)
			if err == nil {
				_, _ = reply.WriteTo([]byte(fmt.Sprintf("%s %d %s", fields[1], tcpPort, tag)), peer)
				reply.Close()
			}
		}
	}
}

func discoverPairHost(ctx context.Context, code, fallbackPort string) ([]path, error) {
	tag := pairTag(code)
	found := make(chan []path, 2)

	// 1) Bonjour discovery (including AWDL P2P) on macOS.
	cache := newDiscoveryCache()
	stopBonjour, bonjourOK := startBonjourBrowserNamed(ctx, pairBonjourInstance(code), cache, true, false)
	defer stopBonjour()
	if bonjourOK {
		go func() {
			for {
				var results []path
				for _, kind := range []string{"thunderbolt", "lan", "awdl"} {
					results = append(results, cache.paths(kind, fallbackPort)...)
				}
				if len(results) > 0 {
					select {
					case found <- results:
					default:
					}
					return
				}
				changed := cache.changed()
				select {
				case <-ctx.Done():
					return
				case <-changed:
				}
			}
		}()
	}

	// 2) UDP broadcast discovery (Thunderbolt + LAN, works on macOS and Android).
	go func() {
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		for {
			if paths := discoverPairUDP(tag); len(paths) > 0 {
				select {
				case found <- paths:
				default:
				}
				return
			}
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
		}
	}()

	select {
	case paths := <-found:
		return paths, nil
	case <-ctx.Done():
		return nil, errors.New("could not find pairing Host on local network (use -host IP for remote pairing)")
	}
}

func discoverPairUDP(tag string) []path {
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil
	}
	token := hex.EncodeToString(nonce[:])
	payload := []byte("smooth-pair/1 " + token + " " + tag)

	ifaces := links()
	results := make(chan []path, len(ifaces))
	for _, link := range ifaces {
		go func(link localLink) {
			conn, err := link.udp(true)
			if err != nil {
				results <- nil
				return
			}
			defer conn.Close()
			conn.SetDeadline(time.Now().Add(400 * time.Millisecond))
			target := &net.UDPAddr{IP: link.broadcast(), Port: pairDiscoveryPort}
			if _, err := conn.WriteTo(payload, target); err != nil {
				results <- nil
				return
			}
			var buf [256]byte
			for {
				n, from, err := conn.ReadFrom(buf[:])
				if err != nil {
					results <- nil
					return
				}
				fields := strings.Fields(string(buf[:n]))
				if len(fields) != 3 || fields[0] != token || fields[2] != tag {
					continue
				}
				portNum, err := strconv.Atoi(fields[1])
				if err != nil || portNum < 1 || portNum > 65535 {
					continue
				}
				peer := from.(*net.UDPAddr).IP
				if !link.subnet.Contains(peer) {
					continue
				}
				results <- []path{{
					kind:    link.kind,
					address: net.JoinHostPort(peer.String(), strconv.Itoa(portNum)),
					link:    link,
				}}
				return
			}
		}(link)
	}
	var all []path
	for range ifaces {
		all = append(all, (<-results)...)
	}
	return all
}
