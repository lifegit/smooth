package main

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
)

const bonjourServiceType = "_smooth._tcp"

func bonjourInstanceName(fingerprint string) string {
	return "smooth-" + fingerprint
}

// classifyInterface maps an OS network interface name to a Smooth link kind,
// or "" if the interface should not be used for local/P2P discovery.
func classifyInterface(name string) string {
	if name == "" {
		return ""
	}
	if name == thunderboltInterfaceName() {
		return "thunderbolt"
	}
	if strings.HasPrefix(name, "awdl") {
		return "awdl"
	}
	for _, excluded := range []string{"lo", "llw", "utun", "gif", "stf", "anpi", "ap", "nan", "bridge", "tun", "tap"} {
		if strings.HasPrefix(name, excluded) {
			return ""
		}
	}
	return "lan"
}

type discoveredEndpoint struct {
	kind    string
	ifIndex int
	ifName  string
	addr    netip.Addr
	port    uint16
}

type endpointKey struct {
	ifIndex int
	addr    string
	port    uint16
}

// discoveryCache holds process-wide endpoints discovered via Bonjour (and/or
// future push sources) so all sessions share them without redundant broadcasts.
type discoveryCache struct {
	mu          sync.Mutex
	endpoints   map[endpointKey]discoveredEndpoint
	peerHost    string
	events      networkChanges
	bonjour     bool
	setAWDL     func(bool)
	awdlEnabled bool
	stopFunc    func()
}

func newDiscoveryCache() *discoveryCache {
	return &discoveryCache{
		endpoints: make(map[endpointKey]discoveredEndpoint),
	}
}

func (c *discoveryCache) start(ctx context.Context, fingerprint string, trace bool) {
	if c == nil || fingerprint == "" {
		return
	}
	stop, setAWDL, ok := startBonjourBrowser(ctx, fingerprint, c, trace)
	if !ok {
		return
	}
	c.mu.Lock()
	c.bonjour = true
	c.setAWDL = setAWDL
	c.stopFunc = stop
	c.mu.Unlock()
}

func (c *discoveryCache) stop() {
	if c == nil {
		return
	}
	c.mu.Lock()
	stop := c.stopFunc
	c.stopFunc = nil
	c.setAWDL = nil
	c.bonjour = false
	c.mu.Unlock()
	if stop != nil {
		stop()
	}
}

func (c *discoveryCache) bonjourActive() bool {
	if c == nil {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.bonjour
}

func (c *discoveryCache) setAWDLEnabled(enabled bool) {
	if c == nil {
		return
	}
	c.mu.Lock()
	if !c.bonjour || c.awdlEnabled == enabled || c.setAWDL == nil {
		c.mu.Unlock()
		return
	}
	c.awdlEnabled = enabled
	fn := c.setAWDL
	c.mu.Unlock()
	fn(enabled)
}

func (c *discoveryCache) changed() <-chan struct{} {
	if c == nil {
		return nil
	}
	return c.events.changed()
}

func (c *discoveryCache) setPeerHost(host string) {
	if c == nil {
		return
	}
	host = normalizeLocalAlias(host)
	if host == "" {
		return
	}
	c.mu.Lock()
	changed := c.peerHost != host
	c.peerHost = host
	c.mu.Unlock()
	if changed {
		c.events.notify()
	}
}

func (c *discoveryCache) resolvedPeerHost() string {
	if c == nil {
		return ""
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.peerHost
}

func (c *discoveryCache) upsert(ep discoveredEndpoint) {
	if c == nil || ep.kind == "" || !ep.addr.IsValid() || ep.port == 0 {
		return
	}
	key := endpointKey{ifIndex: ep.ifIndex, addr: ep.addr.String(), port: ep.port}
	c.mu.Lock()
	prev, existed := c.endpoints[key]
	c.endpoints[key] = ep
	changed := !existed || prev != ep
	c.mu.Unlock()
	if changed {
		c.events.notify()
	}
}

func (c *discoveryCache) remove(ifIndex int, addr netip.Addr, port uint16) {
	if c == nil {
		return
	}
	key := endpointKey{ifIndex: ifIndex, addr: addr.String(), port: port}
	c.mu.Lock()
	_, existed := c.endpoints[key]
	delete(c.endpoints, key)
	c.mu.Unlock()
	if existed {
		c.events.notify()
	}
}

func (c *discoveryCache) removeInterface(ifIndex int) {
	if c == nil {
		return
	}
	c.mu.Lock()
	changed := false
	for k := range c.endpoints {
		if k.ifIndex == ifIndex {
			delete(c.endpoints, k)
			changed = true
		}
	}
	c.mu.Unlock()
	if changed {
		c.events.notify()
	}
}

func (c *discoveryCache) paths(kind, fallbackPort string) []path {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	var eps []discoveredEndpoint
	for _, ep := range c.endpoints {
		if ep.kind == kind {
			eps = append(eps, ep)
		}
	}
	c.mu.Unlock()
	if len(eps) == 0 {
		return nil
	}

	// Prefer deterministic order: IPv4 first on LAN/Thunderbolt (or IPv6 link-local alongside),
	// sorted by address string.
	slices.SortFunc(eps, func(a, b discoveredEndpoint) int {
		if a.addr.Is4() != b.addr.Is4() {
			if a.addr.Is4() {
				return -1
			}
			return 1
		}
		return strings.Compare(a.addr.String(), b.addr.String())
	})

	localIfs := links()
	var result []path
	seen := make(map[string]bool)
	for _, ep := range eps {
		port := fallbackPort
		if ep.port != 0 {
			port = strconv.Itoa(int(ep.port))
		}
		addr := ep.addr
		if addr.Is6() && addr.IsLinkLocalUnicast() && addr.Zone() == "" && ep.ifName != "" {
			addr = addr.WithZone(ep.ifName)
		}
		endpoint := net.JoinHostPort(addr.String(), port)
		if seen[endpoint] {
			continue
		}
		seen[endpoint] = true

		link := localLink{index: ep.ifIndex, name: ep.ifName, kind: kind}
		if addr.Is4() {
			ip4 := net.IP(addr.AsSlice())
			for _, candidate := range localIfs {
				if candidate.index == ep.ifIndex && candidate.subnet != nil && candidate.subnet.Contains(ip4) {
					link = candidate
					break
				}
			}
		}
		result = append(result, path{kind: kind, address: endpoint, link: link})
	}
	return result
}
