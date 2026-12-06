package main

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func TestHostFingerprintMatchesBetweenHostAndClient(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "creds")
	if err := initCredentials(dir); err != nil {
		t.Fatal(err)
	}
	hostFP, err := hostFingerprint(filepath.Join(dir, hostDirName), true)
	if err != nil {
		t.Fatal(err)
	}
	clientFP, err := hostFingerprint(filepath.Join(dir, clientDirName), false)
	if err != nil {
		t.Fatal(err)
	}
	if len(hostFP) != 16 || hostFP != clientFP {
		t.Fatalf("fingerprints mismatch: host=%q client=%q", hostFP, clientFP)
	}
}

func TestDiscoveryCacheAndIPv6Zone(t *testing.T) {
	cache := newDiscoveryCache()
	ch := cache.changed()

	addr6 := netip.MustParseAddr("fe80::1234:5678")
	cache.upsert(discoveredEndpoint{
		kind:    "awdl",
		ifIndex: 18,
		ifName:  "awdl0",
		addr:    addr6,
		port:    42181,
	})
	select {
	case <-ch:
	default:
		t.Fatal("expected change notification on upsert")
	}

	got := cache.paths("awdl", "42181")
	if len(got) != 1 || got[0].address != "[fe80::1234:5678%awdl0]:42181" || got[0].link.index != 18 {
		t.Fatalf("unexpected awdl paths: %+v", got)
	}

	cache.removeInterface(18)
	if got := cache.paths("awdl", "42181"); len(got) != 0 {
		t.Fatalf("expected empty paths after removeInterface, got %+v", got)
	}
}

func TestNeedsPeriodicProbe(t *testing.T) {
	cache := newDiscoveryCache()
	cache.bonjour = true

	withBonjour := routeConfig{
		priority:  []string{"thunderbolt", "lan", "awdl", "openvpn", "tailscale"},
		discovery: cache,
	}
	// On lan (rank 1): higher is [thunderbolt], covered by Bonjour -> no periodic timer.
	if withBonjour.needsPeriodicProbe(1) {
		t.Fatal("should not need periodic probe when only thunderbolt is higher and Bonjour is active")
	}
	// On openvpn (rank 3): higher is [thunderbolt, lan, awdl], all event-driven -> no periodic timer.
	if withBonjour.needsPeriodicProbe(3) {
		t.Fatal("should not need periodic probe when only thunderbolt/lan/awdl are higher and Bonjour is active")
	}
	// On tailscale (rank 4): higher includes openvpn -> needs periodic timer.
	if !withBonjour.needsPeriodicProbe(4) {
		t.Fatal("should need periodic probe when openvpn is higher")
	}

	withoutBonjour := routeConfig{
		priority: []string{"thunderbolt", "lan", "tailscale"},
	}
	// On tailscale (rank 2) without Bonjour -> needs periodic timer for thunderbolt/lan.
	if !withoutBonjour.needsPeriodicProbe(2) {
		t.Fatal("should need periodic probe when Bonjour is inactive")
	}
}

func TestSaveAndLoadLastRoute(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "Smooth")
	fp := "0123456789abcdef"
	chosen := path{
		kind:    "tailscale",
		address: "100.64.0.1:42181",
		link:    localLink{name: "utun3"},
	}
	saveLastRoute(dir, fp, chosen)

	file := filepath.Join(dir, peersFile)
	info, err := os.Stat(file)
	if err != nil {
		t.Fatal(err)
	}
	if mode := info.Mode().Perm(); mode != 0600 {
		t.Fatalf("expected 0600 permissions, got %o", mode)
	}

	rec, ok := loadLastRoute(dir, fp)
	if !ok || rec.Kind != "tailscale" || rec.Address != "100.64.0.1:42181" {
		t.Fatalf("unexpected saved route: ok=%v rec=%+v", ok, rec)
	}
	p, ok := savedRouteToPath(rec, "tailscale")
	if !ok || p.address != "100.64.0.1:42181" {
		t.Fatalf("savedRouteToPath failed: ok=%v path=%+v", ok, p)
	}
}

func TestBonjourSelfDiscoveryOnDarwin(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("darwin-only Bonjour test")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	fp := "deadbeefcafebabe"
	stopAdv := startBonjourAdvertiser(ctx, fp, 42199)
	defer stopAdv()

	cache := newDiscoveryCache()
	cache.start(ctx, fp, true)
	defer cache.stop()
	if !cache.bonjourActive() {
		t.Skip("Bonjour unavailable in this build/environment")
	}

	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		for _, kind := range []string{"thunderbolt", "lan"} {
			if paths := cache.paths(kind, "42199"); len(paths) > 0 {
				t.Logf("Bonjour discovered %s: %+v", kind, paths)
				return
			}
		}
		changed := cache.changed()
		select {
		case <-changed:
		case <-time.After(100 * time.Millisecond):
		}
	}
	t.Fatal("Bonjour did not discover locally advertised _smooth._tcp service within 4s")
}
