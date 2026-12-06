package main

import (
	"bytes"
	"context"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestDynamicPortProtocolAndLoopGuard(t *testing.T) {
	sessions := &hostSessions{byID: make(map[sessionID]*hostSession), gatewayPort: 42181}
	if _, status := sessions.findOrCreate(attachRequest{id: sessionID{1}, targetPort: 42181, generation: 1}); status != sessionRejected {
		t.Fatalf("expected gateway self-loop port 42181 to be rejected, got status=%d", status)
	}
	if _, status := sessions.findOrCreate(attachRequest{id: sessionID{2}, targetPort: 0, generation: 1}); status != sessionRejected {
		t.Fatalf("expected port 0 to be rejected, got status=%d", status)
	}
}

func TestDynamicPortSessionEndToEnd(t *testing.T) {
	// Start an arbitrary local echo backend on an ephemeral port.
	backend, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	backendPort := uint16(backend.Addr().(*net.TCPAddr).Port)
	go func() {
		conn, err := backend.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = io.Copy(conn, conn)
	}()

	dir := t.TempDir()
	if err := initCredentials(dir); err != nil {
		t.Fatal(err)
	}
	hostTLS, err := tlsConfig(dir+"/"+hostDirName, true)
	if err != nil {
		t.Fatal(err)
	}
	clientTLS, err := tlsConfig(dir+"/"+clientDirName, false)
	if err != nil {
		t.Fatal(err)
	}

	gw, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer gw.Close()
	gwPort := uint16(gw.Addr().(*net.TCPAddr).Port)

	sessions := &hostSessions{byID: make(map[sessionID]*hostSession), gatewayPort: gwPort}
	defer sessions.close()
	go func() {
		for {
			c, err := gw.Accept()
			if err != nil {
				return
			}
			go serveHost(c, hostTLS, sessions)
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	clientPipe, appSide := net.Pipe()
	defer appSide.Close()
	app := application{
		Reader:     clientPipe,
		Writer:     clientPipe,
		closeWrite: func() error { return nil },
		close:      clientPipe.Close,
	}

	routes := routeConfig{
		tls:      clientTLS,
		port:     strconv.Itoa(int(gwPort)),
		remote:   []path{{kind: "tailscale", address: gw.Addr().String()}},
		priority: []string{"tailscale"},
	}

	done := make(chan error, 1)
	go func() {
		done <- routes.serve(ctx, app, backendPort)
	}()

	msg := []byte("hello dynamic port")
	if _, err := appSide.Write(msg); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(appSide, buf); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(buf, msg) {
		t.Fatalf("echo mismatch: got %q want %q", buf, msg)
	}
	cancel()
	<-done
}

func TestNormalizeLocalAliasAndStatus(t *testing.T) {
	if got := normalizeLocalAlias("my-macbook"); got != "my-macbook.local" {
		t.Fatalf("got %q", got)
	}
	if got := normalizeLocalAlias("my-macbook.local."); got != "my-macbook.local" {
		t.Fatalf("got %q", got)
	}

	dir := t.TempDir()
	st := startAliasStatus(dir, "my-macbook.local", "127.0.0.2", "transparent all TCP ports")
	defer st.close()

	var out bytes.Buffer
	if err := printSessionStatus(&out, dir); err != nil {
		t.Fatal(err)
	}
	text := out.String()
	if !strings.Contains(text, "Host: my-macbook.local -> 127.0.0.2 (transparent all TCP ports)") {
		t.Fatalf("unexpected status output:\n%s", text)
	}
}

func TestPeersJSONMultiFingerprintAndMigration(t *testing.T) {
	dir := t.TempDir()
	fp1 := "aaaa1111bbbb2222"
	fp2 := "cccc3333dddd4444"

	// Simulate legacy files for fp1.
	_ = os.WriteFile(filepath.Join(dir, tailscaleFile), []byte(`["100.64.0.1"]`), 0600)
	_ = os.WriteFile(filepath.Join(dir, openVPNFile), []byte("10.8.0.2"), 0600)
	_ = os.WriteFile(filepath.Join(dir, peerHostFile), []byte("mbp-old.local\n"), 0600)
	_ = os.WriteFile(filepath.Join(dir, "last-route-"+fp1+".json"), []byte(`{"kind":"thunderbolt","address":"10.253.254.2:42181","interface":"bridge0"}`), 0600)

	migrateLegacyPeerFiles(dir, fp1)

	// Legacy files should be removed and merged into peers.json.
	for _, legacy := range []string{tailscaleFile, openVPNFile, peerHostFile, "last-route-" + fp1 + ".json"} {
		if _, err := os.Stat(filepath.Join(dir, legacy)); !os.IsNotExist(err) {
			t.Fatalf("expected legacy file %s to be removed", legacy)
		}
	}

	rec1, ok := getPeerRecord(dir, fp1)
	if !ok || rec1.Hostname != "mbp-old.local" || rec1.OpenVPN != "10.8.0.2" || len(rec1.Tailscale) != 1 || rec1.Tailscale[0] != "100.64.0.1" || rec1.LastRoute == nil || rec1.LastRoute.Kind != "thunderbolt" {
		t.Fatalf("unexpected migrated record for fp1: ok=%v rec=%+v", ok, rec1)
	}

	// Add a second peer without clobbering fp1.
	savePeerMetadata(dir, fp2, "studio.local", []string{"100.64.0.2"}, "10.8.0.3")
	savePeerHost(dir, fp1, "mbp-new.local")

	if got := pairedPeerHost(dir, fp1); got != "mbp-new.local" {
		t.Fatalf("fp1 hostname = %q, want mbp-new.local", got)
	}
	if got := pairedPeerHost(dir, fp2); got != "studio.local" {
		t.Fatalf("fp2 hostname = %q, want studio.local", got)
	}

	// Verify deterministic multi-peer loopback allocation.
	lbs := ensurePeerLoopbacks(dir, []string{fp1, fp2})
	if lbs[fp1] != "127.0.0.2" || lbs[fp2] != "127.0.0.3" {
		t.Fatalf("unexpected loopbacks: %+v", lbs)
	}
	// Re-running keeps the same assignments.
	lbs2 := ensurePeerLoopbacks(dir, []string{fp2, fp1})
	if lbs2[fp1] != "127.0.0.2" || lbs2[fp2] != "127.0.0.3" {
		t.Fatalf("loopbacks changed on reload: %+v", lbs2)
	}
}

func TestPinPeerFingerprintRejectsMismatch(t *testing.T) {
	dir := t.TempDir()
	if err := initCredentials(dir); err != nil {
		t.Fatal(err)
	}
	clientTLS, err := tlsConfig(filepath.Join(dir, clientDirName), false)
	if err != nil {
		t.Fatal(err)
	}
	fp, err := hostFingerprint(filepath.Join(dir, hostDirName), true)
	if err != nil {
		t.Fatal(err)
	}
	rawPEM, err := os.ReadFile(filepath.Join(dir, hostDirName, "cert.pem"))
	if err != nil {
		t.Fatal(err)
	}
	der, err := parseCertDER(rawPEM)
	if err != nil {
		t.Fatal(err)
	}

	pinnedOK := pinPeerFingerprint(clientTLS, fp)
	if err := pinnedOK.VerifyPeerCertificate([][]byte{der}, nil); err != nil {
		t.Fatalf("expected matching fingerprint to pass, got %v", err)
	}
	pinnedBad := pinPeerFingerprint(clientTLS, "0000000000000000")
	if err := pinnedBad.VerifyPeerCertificate([][]byte{der}, nil); err == nil {
		t.Fatal("expected mismatched fingerprint to be rejected")
	}
}

func TestLogLevelParsing(t *testing.T) {
	for _, valid := range []string{"debug", "info", "warn", "warning", "error", ""} {
		if _, err := parseLogLevel(valid); err != nil {
			t.Fatalf("parseLogLevel(%q) unexpected error: %v", valid, err)
		}
	}
	if _, err := parseLogLevel("invalid"); err == nil {
		t.Fatal("expected invalid log level to fail")
	}
}
