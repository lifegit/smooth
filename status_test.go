package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func waitForStatus(t *testing.T, dir, role, state, link string) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		entries, _ := os.ReadDir(dir)
		for _, entry := range entries {
			row, ok := readSessionSnapshot(filepath.Join(dir, entry.Name()), time.Now())
			if ok && row.Role == role && row.State == state && row.Link == link {
				return
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("%s session did not report state %s on link %q", role, state, link)
}

func TestStatusCountsLiveSessions(t *testing.T) {
	dir := t.TempDir()
	ssh := startSessionStatus(dir, sessionID{1}, clientRole, "ssh")
	defer ssh.close()
	ssh.update("connected", path{kind: "lan", address: "127.0.0.1:42181"})

	rd := startSessionStatus(dir, sessionID{1}, hostRole, "rustdesk")
	defer rd.close()
	rd.update("reconnecting", path{})

	stale, err := os.ReadFile(ssh.file)
	if err != nil {
		t.Fatal(err)
	}
	stalePath := filepath.Join(dir, "stale.json")
	if err := os.WriteFile(stalePath, stale, 0600); err != nil {
		t.Fatal(err)
	}
	expired := time.Now().Add(-2 * statusLifetime)
	if err := os.Chtimes(stalePath, expired, expired); err != nil {
		t.Fatal(err)
	}

	var output bytes.Buffer
	if err := printSessionStatus(&output, dir); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Sessions: 2 (host: 1, client: 1)", "ssh", "rustdesk", "connected", "lan", "127.0.0.1:42181", "reconnecting"} {
		if !strings.Contains(output.String(), want) {
			t.Errorf("missing %q in output:\n%s", want, output.String())
		}
	}
}
