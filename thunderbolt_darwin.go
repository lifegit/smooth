//go:build darwin

package main

import (
	"context"
	"os/exec"
	"strings"
	"sync"
	"time"
)

var thunderboltCache struct {
	mu      sync.Mutex
	device  string
	wifi    string
	expires time.Time
}

func refreshHardwarePortCache() (tb, wifi string) {
	thunderboltCache.mu.Lock()
	defer thunderboltCache.mu.Unlock()
	now := time.Now()
	if thunderboltCache.device != "" && now.Before(thunderboltCache.expires) {
		return thunderboltCache.device, thunderboltCache.wifi
	}
	tb, wifi = detectHardwareInterfaces()
	if tb == "" {
		tb = "bridge0"
	}
	thunderboltCache.device = tb
	thunderboltCache.wifi = wifi
	thunderboltCache.expires = now.Add(5 * time.Second)
	return tb, wifi
}

func thunderboltInterfaceName() string {
	tb, _ := refreshHardwarePortCache()
	return tb
}

func wifiInterfaceName() string {
	_, wifi := refreshHardwarePortCache()
	return wifi
}

func invalidateThunderboltInterfaceCache() {
	thunderboltCache.mu.Lock()
	thunderboltCache.expires = time.Time{}
	thunderboltCache.mu.Unlock()
}

func detectHardwareInterfaces() (tb, wifi string) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "/usr/sbin/networksetup", "-listallhardwareports").Output()
	if err != nil {
		return "", ""
	}
	return parseHardwareInterfaces(string(out))
}

func parseHardwareInterfaces(output string) (tb, wifi string) {
	var currentKind string
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "Hardware Port:") {
			port := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(line, "Hardware Port:")))
			switch {
			case strings.Contains(port, "thunderbolt bridge"):
				currentKind = "tb"
			case port == "wi-fi" || port == "airport":
				currentKind = "wifi"
			default:
				currentKind = ""
			}
			continue
		}
		if currentKind != "" && strings.HasPrefix(line, "Device:") {
			dev := strings.TrimSpace(strings.TrimPrefix(line, "Device:"))
			if currentKind == "tb" && tb == "" {
				tb = dev
			} else if currentKind == "wifi" && wifi == "" {
				wifi = dev
			}
		}
		if line == "" {
			currentKind = ""
		}
	}
	return tb, wifi
}
