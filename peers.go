package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

const peersFile = "peers.json"

type peerRecord struct {
	Hostname  string      `json:"hostname,omitempty"`
	Loopback  string      `json:"loopback,omitempty"`
	Tailscale []string    `json:"tailscale,omitempty"`
	OpenVPN   string      `json:"openvpn,omitempty"`
	LastRoute *savedRoute `json:"lastRoute,omitempty"`
}

var peersMu sync.Mutex

func loadPeersLocked(dir string) map[string]peerRecord {
	result := make(map[string]peerRecord)
	if dir == "" {
		return result
	}
	data, err := os.ReadFile(filepath.Join(dir, peersFile))
	if err != nil {
		return result
	}
	_ = json.Unmarshal(data, &result)
	if result == nil {
		result = make(map[string]peerRecord)
	}
	return result
}

func savePeersLocked(dir string, peers map[string]peerRecord) error {
	if dir == "" {
		return nil
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(peers, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return writePrivateFile(dir, filepath.Join(dir, peersFile), data)
}

func updatePeerRecord(dir, fingerprint string, fn func(*peerRecord)) error {
	if dir == "" || fingerprint == "" {
		return nil
	}
	peersMu.Lock()
	defer peersMu.Unlock()
	peers := loadPeersLocked(dir)
	rec := peers[fingerprint]
	fn(&rec)
	peers[fingerprint] = rec
	return savePeersLocked(dir, peers)
}

func getPeerRecord(dir, fingerprint string) (peerRecord, bool) {
	if dir == "" || fingerprint == "" {
		return peerRecord{}, false
	}
	peersMu.Lock()
	defer peersMu.Unlock()
	peers := loadPeersLocked(dir)
	rec, ok := peers[fingerprint]
	return rec, ok
}

func resolvePrimaryPeerFP(dir string) string {
	fp, err := hostFingerprint(dir, false)
	if err == nil && fp != "" {
		return fp
	}
	peersMu.Lock()
	defer peersMu.Unlock()
	for k := range loadPeersLocked(dir) {
		return k
	}
	return ""
}

// ensurePeerLoopbacks assigns stable loopback IPs (127.0.0.2, 127.0.0.3, ...)
// for all fingerprints in order and persists them to peers.json.
func ensurePeerLoopbacks(dir string, fingerprints []string) map[string]string {
	result := make(map[string]string, len(fingerprints))
	if dir == "" || len(fingerprints) == 0 {
		return result
	}
	peersMu.Lock()
	defer peersMu.Unlock()

	peers := loadPeersLocked(dir)
	used := make(map[string]bool)
	for _, fp := range fingerprints {
		if lb := peers[fp].Loopback; lb != "" && !used[lb] {
			result[fp] = lb
			used[lb] = true
		}
	}
	changed := false
	nextOctet := 2
	for _, fp := range fingerprints {
		if result[fp] != "" {
			continue
		}
		for nextOctet <= 254 {
			candidate := fmt.Sprintf("127.0.0.%d", nextOctet)
			nextOctet++
			if !used[candidate] {
				result[fp] = candidate
				used[candidate] = true
				rec := peers[fp]
				rec.Loopback = candidate
				peers[fp] = rec
				changed = true
				break
			}
		}
	}
	if changed {
		_ = savePeersLocked(dir, peers)
	}
	return result
}

// migrateLegacyPeerFiles merges legacy per-field files (tailscale.json,
// openvpn-addresses, peer-host.txt, last-route-<fp>.json) into peers.json
// indexed by fingerprint, and removes the superseded legacy files.
func migrateLegacyPeerFiles(dir, fingerprint string) {
	if dir == "" || fingerprint == "" {
		return
	}
	peersMu.Lock()
	defer peersMu.Unlock()

	peers := loadPeersLocked(dir)
	rec := peers[fingerprint]
	changed := false
	var toRemove []string

	// 1. tailscale.json
	tsPath := filepath.Join(dir, tailscaleFile)
	if data, err := os.ReadFile(tsPath); err == nil {
		var addrs []string
		if json.Unmarshal(data, &addrs) == nil && len(addrs) > 0 && len(rec.Tailscale) == 0 {
			rec.Tailscale = addrs
			changed = true
		}
		toRemove = append(toRemove, tsPath)
	}

	// 2. openvpn-addresses
	ovpnPath := filepath.Join(dir, openVPNFile)
	if f, err := os.Open(ovpnPath); err == nil {
		data, readErr := io.ReadAll(io.LimitReader(f, maxOpenVPNHint+1))
		f.Close()
		if readErr == nil && len(data) <= maxOpenVPNHint {
			val := strings.Join(parseLinkAddresses(strings.TrimSpace(string(data))), ",")
			if val != "" && rec.OpenVPN == "" {
				rec.OpenVPN = val
				changed = true
			}
		}
		toRemove = append(toRemove, ovpnPath)
	}

	// 3. peer-host.txt
	hostPath := filepath.Join(dir, peerHostFile)
	if data, err := os.ReadFile(hostPath); err == nil {
		if h := normalizeLocalAlias(string(data)); h != "" && rec.Hostname == "" {
			rec.Hostname = h
			changed = true
		}
		toRemove = append(toRemove, hostPath)
	}

	// 4. last-route-<fp>.json / last-route.json
	for _, lrName := range []string{"last-route-" + fingerprint + ".json", "last-route.json"} {
		lrPath := filepath.Join(dir, lrName)
		if data, err := os.ReadFile(lrPath); err == nil {
			var lr savedRoute
			if json.Unmarshal(data, &lr) == nil && lr.Kind != "" && lr.Address != "" && rec.LastRoute == nil {
				rec.LastRoute = &lr
				changed = true
			}
			toRemove = append(toRemove, lrPath)
		}
	}

	if changed {
		peers[fingerprint] = rec
		if err := savePeersLocked(dir, peers); err != nil {
			return
		}
	}
	for _, p := range toRemove {
		if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
			continue
		}
	}
}
