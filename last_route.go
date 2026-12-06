package main

import (
	"net"
	"net/netip"
	"time"
)

type savedRoute struct {
	Kind      string    `json:"kind"`
	Address   string    `json:"address"`
	Interface string    `json:"interface,omitempty"`
	UpdatedAt time.Time `json:"updatedAt"`
}

func saveLastRoute(dir, fingerprint string, chosen path) {
	if dir == "" || chosen.kind == "" || chosen.address == "" {
		return
	}
	if fingerprint == "" {
		fingerprint = resolvePrimaryPeerFP(dir)
	}
	if fingerprint == "" {
		fingerprint = "default"
	}
	record := savedRoute{
		Kind:      chosen.kind,
		Address:   chosen.address,
		Interface: chosen.link.name,
		UpdatedAt: time.Now().UTC(),
	}
	_ = updatePeerRecord(dir, fingerprint, func(rec *peerRecord) {
		rec.LastRoute = &record
	})
}

func loadLastRoute(dir, fingerprint string) (savedRoute, bool) {
	if dir == "" {
		return savedRoute{}, false
	}
	if fingerprint == "" {
		fingerprint = resolvePrimaryPeerFP(dir)
	}
	if fingerprint == "" {
		fingerprint = "default"
	}
	migrateLegacyPeerFiles(dir, fingerprint)
	rec, ok := getPeerRecord(dir, fingerprint)
	if !ok || rec.LastRoute == nil || rec.LastRoute.Kind == "" || rec.LastRoute.Address == "" {
		return savedRoute{}, false
	}
	return *rec.LastRoute, true
}

func savedRouteToPath(record savedRoute, kind string) (path, bool) {
	if record.Kind != kind || record.Address == "" {
		return path{}, false
	}
	host, _, err := net.SplitHostPort(record.Address)
	if err != nil {
		return path{}, false
	}
	if kind == "openvpn" || kind == "tailscale" {
		return path{kind: kind, address: record.Address}, true
	}

	addr, err := netip.ParseAddr(host)
	if err != nil {
		return path{}, false
	}
	if addr.Is6() {
		zone := addr.Zone()
		if zone == "" {
			zone = record.Interface
		}
		if zone == "" {
			return path{}, false
		}
		iface, err := net.InterfaceByName(zone)
		if err != nil || iface.Flags&net.FlagUp == 0 {
			return path{}, false
		}
		if classifyInterface(iface.Name) != kind {
			return path{}, false
		}
		return path{
			kind:    kind,
			address: record.Address,
			link:    localLink{index: iface.Index, name: iface.Name, kind: kind},
		}, true
	}

	ip4 := net.IP(addr.AsSlice())
	for _, link := range links() {
		if link.kind == kind && link.subnet != nil && link.subnet.Contains(ip4) && !link.ip.Equal(ip4) {
			return path{kind: kind, address: record.Address, link: link}, true
		}
	}
	return path{}, false
}
