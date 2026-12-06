package main

import (
	"crypto/tls"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestPairEndToEndBidirectionalAndHotReload(t *testing.T) {
	base := t.TempDir()
	peerA := filepath.Join(base, "peerA")
	peerB := filepath.Join(base, "peerB")
	peerC := filepath.Join(base, "peerC")

	certA, err := ensureIdentity(peerA, "peer")
	if err != nil {
		t.Fatal(err)
	}

	pairOnce := func(otherDir, code, clientCode string, otherTS []string, otherOVPN string) error {
		certOther, err := ensureIdentity(otherDir, "peer")
		if err != nil {
			return err
		}
		a, b := net.Pipe()
		defer a.Close()
		defer b.Close()
		hostErr := make(chan error, 1)
		go func() {
			hostErr <- handlePairHostConn(a, peerA, certA, code, []string{"100.64.0.10", "mini.tail.ts.net."}, "10.8.0.2")
		}()
		clientErr := performPairClientHandshake(b, otherDir, certOther, clientCode, otherTS, otherOVPN)
		b.Close()
		hErr := <-hostErr
		if clientErr != nil {
			return clientErr
		}
		return hErr
	}

	// 1. Wrong code must fail and must not write peer.pem on either side.
	if err := pairOnce(peerB, "123456", "654321", nil, ""); err == nil {
		t.Fatal("expected pairing with wrong code to fail")
	}
	if _, err := os.Stat(filepath.Join(peerA, "peer.pem")); !os.IsNotExist(err) {
		t.Fatalf("peerA peer.pem should not exist after failed pairing, got %v", err)
	}
	if _, err := os.Stat(filepath.Join(peerB, "peer.pem")); !os.IsNotExist(err) {
		t.Fatalf("peerB peer.pem should not exist after failed pairing, got %v", err)
	}

	// 2. Pair Peer A <-> Peer B once; verify bidirectional Tailscale/OpenVPN sync.
	if err := pairOnce(peerB, "482915", "482915", []string{"100.64.0.20"}, "10.8.0.9"); err != nil {
		t.Fatalf("pair A<->B: %v", err)
	}
	if got := pairedTailscaleAddresses(peerB, ""); len(got) != 2 || got[0] != "100.64.0.10" {
		t.Fatalf("unexpected peerB tailscale addresses: %+v", got)
	}
	if got := pairedOpenVPN(peerB, ""); got != "10.8.0.2" {
		t.Fatalf("unexpected peerB openvpn address: %q", got)
	}
	if got := pairedTailscaleAddresses(peerA, ""); len(got) != 1 || got[0] != "100.64.0.20" {
		t.Fatalf("unexpected peerA tailscale addresses: %+v", got)
	}
	if got := pairedOpenVPN(peerA, ""); got != "10.8.0.9" {
		t.Fatalf("unexpected peerA openvpn address: %q", got)
	}

	// 3. Verify bidirectional mTLS using the single paired credential set:
	//    both B -> A (A as host) and A -> B (B as host) must succeed!
	verifyMTLS := func(serverTLS *tls.Config, clientDir string) {
		t.Helper()
		clientTLS, err := tlsConfig(clientDir, false)
		if err != nil {
			t.Fatal(err)
		}
		a, b := net.Pipe()
		defer a.Close()
		defer b.Close()
		serverErr := make(chan error, 1)
		go func() {
			s := tls.Server(a, serverTLS)
			s.SetDeadline(time.Now().Add(3 * time.Second))
			serverErr <- s.Handshake()
		}()
		c := tls.Client(b, clientTLS)
		c.SetDeadline(time.Now().Add(3 * time.Second))
		if err := c.Handshake(); err != nil {
			t.Fatalf("client mTLS handshake failed: %v", err)
		}
		if err := <-serverErr; err != nil {
			t.Fatalf("server mTLS handshake failed: %v", err)
		}
	}

	hostATLS, err := tlsConfig(peerA, true)
	if err != nil {
		t.Fatal(err)
	}
	hostBTLS, err := tlsConfig(peerB, true)
	if err != nil {
		t.Fatal(err)
	}
	verifyMTLS(hostATLS, peerB) // B -> A
	verifyMTLS(hostBTLS, peerA) // A -> B (reverse direction with the same credentials!)

	// 4. Pair Peer C without restarting Host A; both B and C must authenticate to A.
	time.Sleep(15 * time.Millisecond)
	if err := pairOnce(peerC, "901234", "901234", nil, ""); err != nil {
		t.Fatalf("pair A<->C: %v", err)
	}
	verifyMTLS(hostATLS, peerC)
	verifyMTLS(hostATLS, peerB)
}
