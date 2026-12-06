//go:build darwin

package main

import (
	"bytes"
	"context"
	"net"
	"os/exec"
	"testing"
	"time"
	"unsafe"
)

func TestPFAnchorRulesSyntax(t *testing.T) {
	for _, ips := range [][]string{
		{transparentLoopbackIP},
		{transparentLoopbackIP, "127.0.0.3", "127.0.0.4"},
	} {
		cmd := exec.Command("/sbin/pfctl", "-nvf", "-")
		cmd.Stdin = bytes.NewBufferString(pfAnchorRulesMulti(transparentLoopbackIP, ips, transparentListenPortNum))
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("pfctl syntax check failed for %v: %v\n%s", ips, err, out)
		}
	}
}

func TestPfiocNatlookSize(t *testing.T) {
	if got := unsafe.Sizeof(pfiocNatlook{}); got != 84 {
		t.Fatalf("pfiocNatlook size = %d, want 84", got)
	}
}

func TestLocalAliasRegistration(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	host := "smooth-unit-test-alias.local"
	stop, ok := startLocalAlias(ctx, host, "127.0.0.2")
	if !ok {
		t.Fatal("startLocalAlias returned ok=false")
	}
	defer stop()

	// Give mDNSResponder a brief moment to index the LocalOnly record.
	var ips []net.IP
	var err error
	for i := 0; i < 20; i++ {
		ips, err = net.LookupIP(host)
		if err == nil && len(ips) > 0 {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if err != nil {
		t.Fatalf("LookupIP(%s) failed: %v", host, err)
	}
	found := false
	for _, ip := range ips {
		if ip.String() == "127.0.0.2" {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("LookupIP(%s) = %v, expected 127.0.0.2", host, ips)
	}
}
