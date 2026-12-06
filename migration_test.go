package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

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
	for _, pair := range []struct {
		name            string
		cert, key, peer []byte
	}{{hostDirName, hostCert, hostKey, clientCert}, {clientDirName, clientCert, clientKey, hostCert}} {
		folder := filepath.Join(dir, pair.name)
		if err := os.Mkdir(folder, 0700); err != nil {
			return err
		}
		for name, data := range map[string][]byte{"cert.pem": pair.cert, "key.pem": pair.key, "peer.pem": pair.peer} {
			if err := os.WriteFile(filepath.Join(folder, name), data, 0600); err != nil {
				return err
			}
		}
	}
	return nil
}

type testLink struct {
	net.Conn
	drop *atomic.Int32
}

func (c testLink) Write(p []byte) (int, error) {
	if c.drop.Load() > 0 {
		return len(p), nil
	}
	return c.Conn.Write(p)
}

func (c testLink) Read(p []byte) (int, error) {
	for {
		n, err := c.Conn.Read(p)
		if err != nil || c.drop.Load() < 2 {
			return n, err
		}
	}
}

func tcpListener(t *testing.T, address string) net.Listener {
	t.Helper()
	listener, err := net.Listen("tcp4", address)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	return listener
}

func testGateway(t *testing.T, address string, config *tls.Config, sessions *hostSessions, drop *atomic.Int32) net.Listener {
	t.Helper()
	l := tcpListener(t, address)
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			go serveHost(testLink{conn, drop}, config, sessions)
		}
	}()
	return l
}

func waitForGateway(t *testing.T, sessions *hostSessions, want string) {
	t.Helper()
	deadline := time.Now().Add(12 * time.Second)
	for time.Now().Before(deadline) {
		sessions.mu.Lock()
		for _, current := range sessions.byID {
			current.mu.Lock()
			active := current.link
			current.mu.Unlock()
			if active != nil && active.LocalAddr().String() == want {
				sessions.mu.Unlock()
				return
			}
		}
		sessions.mu.Unlock()
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("session did not reach gateway %s", want)
}

func dialTestTCP(t *testing.T, address string) *net.TCPConn {
	t.Helper()
	conn, err := net.DialTimeout("tcp4", address, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	conn.SetDeadline(time.Now().Add(35 * time.Second))
	return conn.(*net.TCPConn)
}

func acceptTestTCP(t *testing.T, listener net.Listener) *net.TCPConn {
	t.Helper()
	listener.(*net.TCPListener).SetDeadline(time.Now().Add(5 * time.Second))
	conn, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	conn.SetDeadline(time.Now().Add(35 * time.Second))
	return conn.(*net.TCPConn)
}

func TestSessionSurvivesUpgradeAndBlackhole(t *testing.T) {
	credentials := filepath.Join(t.TempDir(), "credentials")
	if err := initCredentials(credentials); err != nil {
		t.Fatal(err)
	}
	hostTLS, err := tlsConfig(filepath.Join(credentials, hostDirName), true)
	if err != nil {
		t.Fatal(err)
	}
	clientTLS, err := tlsConfig(filepath.Join(credentials, clientDirName), false)
	if err != nil {
		t.Fatal(err)
	}
	backend := tcpListener(t, "127.0.0.1:0")
	backendPort := uint16(backend.Addr().(*net.TCPAddr).Port)

	sessions := &hostSessions{
		byID: make(map[sessionID]*hostSession), statusDir: t.TempDir(), hints: routeHints{openVPN: &linkAddresses{}, bridge: &linkAddresses{}},
	}
	lower := testGateway(t, "127.0.0.1:0", hostTLS, sessions, new(atomic.Int32))
	reserved := tcpListener(t, "127.0.0.1:0")
	higherAddress := reserved.Addr().String()
	higherIP, higherPort, err := net.SplitHostPort(higherAddress)
	if err != nil {
		t.Fatal(err)
	}
	reserved.Close()

	local := tcpListener(t, "127.0.0.1:0")
	client := dialTestTCP(t, local.Addr().String())
	app := acceptTestTCP(t, local)
	routes := routeConfig{
		tls:       clientTLS,
		port:      higherPort,
		remote:    []path{{kind: "tailscale", address: lower.Addr().String()}},
		hints:     routeHints{openVPN: &linkAddresses{}, bridge: &linkAddresses{}},
		network:   &networkChanges{},
		priority:  []string{"openvpn", "tailscale"},
		statusDir: sessions.statusDir,
	}
	done := make(chan error, 1)
	go func() { done <- routes.serve(context.Background(), socketApplication(app), backendPort) }()
	serviceConn := acceptTestTCP(t, backend)
	waitForGateway(t, sessions, lower.Addr().String())
	waitForStatus(t, routes.statusDir, clientRole, "connected", "tailscale")
	waitForStatus(t, sessions.statusDir, hostRole, "connected", "tailscale")
	checkTransfer(t, client, serviceConn, []byte("on fallback"))

	bridgeChanged := routes.hints.bridge.changed()
	sessions.hints.bridge.store("10.253.254.1")
	select {
	case <-bridgeChanged:
	case <-time.After(2 * time.Second):
		t.Fatal("did not receive the Host bridge address over the active TLS link")
	}
	if got := routes.hints.bridge.load(); got != "10.253.254.1" {
		t.Fatalf("advertised Host bridge address = %q", got)
	}

	drop := new(atomic.Int32)
	higher := testGateway(t, higherAddress, hostTLS, sessions, drop)
	sessions.hints.openVPN.store(higherIP)
	waitForGateway(t, sessions, higherAddress)
	waitForStatus(t, routes.statusDir, clientRole, "connected", "openvpn")
	waitForStatus(t, sessions.statusDir, hostRole, "connected", "openvpn")
	checkTransfer(t, serviceConn, client, []byte("after upgrade"))

	// Deliver data on the established link but lose the reverse-path ACK.
	// Retransmitting this data must not deliver it to the application twice.
	drop.Store(1)
	checkTransfer(t, client, serviceConn, []byte("delivered before acknowledgement"))

	// Keep the socket open to exercise heartbeat detection instead of TCP EOF.
	drop.Store(2)
	higher.Close()
	lowerAddress := lower.Addr().String()
	lower.Close()
	toHost := bytes.Repeat([]byte("ssh-and-rustdesk-data\n"), 150000)
	toClient := bytes.Repeat([]byte("reverse-traffic\n"), 150000)
	forward, reverse := make(chan error, 1), make(chan error, 1)
	go func() { forward <- writeAll(client, toHost) }()
	go func() { reverse <- writeAll(serviceConn, toClient) }()
	waitForStatus(t, routes.statusDir, clientRole, "reconnecting", "")
	waitForStatus(t, sessions.statusDir, hostRole, "reconnecting", "")
	testGateway(t, lowerAddress, hostTLS, sessions, new(atomic.Int32))
	waitForGateway(t, sessions, lowerAddress)
	waitForStatus(t, routes.statusDir, clientRole, "connected", "tailscale")
	waitForStatus(t, sessions.statusDir, hostRole, "connected", "tailscale")
	readExact(t, serviceConn, toHost)
	readExact(t, client, toClient)
	for _, result := range []<-chan error{forward, reverse} {
		if err := <-result; err != nil {
			t.Fatal(err)
		}
	}
	// The OpenVPN address is already known. A local network notification
	// should trigger a fresh probe before the periodic fallback.
	testGateway(t, higherAddress, hostTLS, sessions, new(atomic.Int32))
	routes.network.notify()
	waitForGateway(t, sessions, higherAddress)
	waitForStatus(t, routes.statusDir, clientRole, "connected", "openvpn")
	checkTransfer(t, client, serviceConn, []byte("after a network change"))

	if err := client.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if err := serviceConn.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	for _, endpoint := range []*net.TCPConn{client, serviceConn} {
		if _, err := endpoint.Read(make([]byte, 1)); err != io.EOF {
			t.Fatalf("wanted EOF after final data, got %v", err)
		}
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("session did not finish after both application sockets closed")
	}
	deadline := time.Now().Add(3 * time.Second)
	for {
		var output bytes.Buffer
		if err := printSessionStatus(&output, routes.statusDir); err != nil {
			t.Fatal(err)
		}
		if output.String() == "Sessions: 0 (host: 0, client: 0)\n" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("state after disconnect: %q", output.String())
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func checkTransfer(t *testing.T, from, to net.Conn, payload []byte) {
	t.Helper()
	if err := writeAll(from, payload); err != nil {
		t.Fatal(err)
	}
	readExact(t, to, payload)
}

func readExact(t *testing.T, conn net.Conn, want []byte) {
	t.Helper()
	actual := make([]byte, len(want))
	if _, err := io.ReadFull(conn, actual); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(actual, want) {
		t.Fatal("stream changed after link migration")
	}
}
