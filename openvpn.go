package main

import (
	"context"
	"errors"
	"io"
	"log"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	openVPNProtocol    = "smooth-openvpn/1"
	routeHintsProtocol = "smooth-route-hints/1"
	openVPNFile        = "openvpn-addresses"
	maxOpenVPNHint     = 512
)

type routeHints struct {
	openVPN, bridge *linkAddresses
}

type linkAddresses struct {
	mu     sync.Mutex
	value  string // a comma-separated list of IPs
	events networkChanges
}

func (a *linkAddresses) load() string {
	if a == nil {
		return ""
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.value
}

func (a *linkAddresses) store(value string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.value != value {
		a.value = value
		a.events.notify()
	}
}

func (a *linkAddresses) changed() <-chan struct{} {
	if a == nil {
		return nil
	}
	return a.events.changed()
}

func parseLinkAddresses(value string) []string {
	var addresses []string
	for _, field := range strings.Split(value, ",") {
		ip, err := netip.ParseAddr(field)
		if err == nil && ip.Zone() == "" && !ip.IsUnspecified() && !ip.IsMulticast() {
			addresses = append(addresses, ip.String())
		}
	}
	slices.Sort(addresses)
	return slices.Compact(addresses)
}

var (
	openVPNLogFlag      = regexp.MustCompile(` --log(?:-append)?[ =]+(.+?)(?: +--[a-z]|$)`)
	openVPNInterfaceLog = regexp.MustCompile(`(?m)(?:Opened utun device|TUN/TAP device) ((?:utun|tun|tap)[0-9]+)\b`)
)

func openVPNInterface(r io.ReaderAt, size int64) string {
	// Tunnelblick opens the device near the beginning of its log. A reconnect
	// may open a different device near the end.
	const window = 64 << 10
	first := make([]byte, min(window, size))
	r.ReadAt(first, 0)
	sample := first
	if size > window {
		tail := make([]byte, min(window, size-window))
		r.ReadAt(tail, size-int64(len(tail)))
		sample = append(append(first, '\n'), tail...)
	}
	matches := openVPNInterfaceLog.FindAllSubmatch(sample, -1)
	if len(matches) == 0 {
		return ""
	}
	return string(matches[len(matches)-1][1])
}

func runningOpenVPNAddresses(parent context.Context) string {
	if runtime.GOOS != "darwin" {
		return ""
	}
	ctx, cancel := context.WithTimeout(parent, 2*time.Second)
	defer cancel()
	output, err := exec.CommandContext(ctx, "/bin/ps", "-ww", "-axo", "command=").Output()
	if err != nil {
		return ""
	}
	var addresses []string
	for _, line := range strings.Split(string(output), "\n") {
		command, _, ok := strings.Cut(strings.TrimSpace(line), " --")
		if !ok || filepath.Base(strings.Trim(command, "'\"")) != "openvpn" {
			continue
		}
		match := openVPNLogFlag.FindStringSubmatch(line)
		if len(match) != 2 {
			continue
		}
		logPath := strings.Trim(match[1], "'\"")
		info, err := os.Stat(logPath)
		if err != nil || !info.Mode().IsRegular() || info.Size() == 0 {
			continue
		}
		file, err := os.Open(logPath)
		if err != nil {
			continue
		}
		name := openVPNInterface(file, info.Size())
		file.Close()
		if name == "" {
			continue
		}
		iface, err := net.InterfaceByName(name)
		if err != nil || iface.Flags&net.FlagUp == 0 {
			continue
		}
		local, _ := iface.Addrs()
		for _, address := range local {
			if ip, ok := address.(*net.IPNet); ok && ip.IP.IsGlobalUnicast() {
				addresses = append(addresses, ip.IP.String())
			}
		}
	}
	return strings.Join(parseLinkAddresses(strings.Join(addresses, ",")), ",")
}

func watchRouteHints(ctx context.Context, hints routeHints, hostDir string, changes *networkChanges) {
	ticker := time.NewTicker(upgradeInterval)
	defer ticker.Stop()
	networkChanged := changes.changed()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		case <-networkChanged:
			networkChanged = changes.changed()
		}
		hints.bridge.store(thunderboltAddresses())
		next := runningOpenVPNAddresses(ctx)
		if next != hints.openVPN.load() {
			hints.openVPN.store(next)
			savePairedOpenVPN(hostDir, next)
		}
	}
}

func savePairedOpenVPN(hostDir, value string) {
	dir := pairedClientDir(hostDir)
	if dir == "" || value == "" {
		return
	}
	if err := writePrivateFile(dir, filepath.Join(dir, openVPNFile), []byte(value)); err != nil {
		log.Printf("save OpenVPN addresses: %v", err)
	}
}

func pairedOpenVPN(dir string) string {
	file, err := os.Open(filepath.Join(dir, openVPNFile))
	if errors.Is(err, os.ErrNotExist) {
		return ""
	}
	if err != nil {
		log.Printf("read paired OpenVPN addresses: %v", err)
		return ""
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, maxOpenVPNHint+1))
	if err != nil || len(data) > maxOpenVPNHint {
		return ""
	}
	return strings.Join(parseLinkAddresses(strings.TrimSpace(string(data))), ",")
}
