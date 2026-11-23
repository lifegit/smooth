package main

import (
	"net"
	"testing"
)

func TestAdvertisedBridgePathsRequireMatchingThunderboltSubnet(t *testing.T) {
	bridge := testLocalLink(t, 4, "10.253.254.2/30", "thunderbolt")
	lan := testLocalLink(t, 8, "10.20.30.2/24", "lan")
	paths := advertisedBridgePaths([]localLink{bridge, lan},
		"10.253.254.1,10.253.254.2,10.20.30.10,100.64.1.2,::1", "42181")
	if len(paths) != 1 || paths[0].kind != "thunderbolt" ||
		paths[0].address != "10.253.254.1:42181" || paths[0].link.index != bridge.index {
		t.Fatalf("unexpected advertised paths: %+v", paths)
	}
}

func testLocalLink(t *testing.T, index int, address, kind string) localLink {
	t.Helper()
	ip, subnet, err := net.ParseCIDR(address)
	if err != nil {
		t.Fatal(err)
	}
	return localLink{index: index, ip: ip, subnet: subnet, kind: kind}
}
