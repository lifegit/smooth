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
	expires time.Time
}

func thunderboltInterfaceName() string {
	thunderboltCache.mu.Lock()
	defer thunderboltCache.mu.Unlock()
	now := time.Now()
	if thunderboltCache.device != "" && now.Before(thunderboltCache.expires) {
		return thunderboltCache.device
	}
	device := detectThunderboltInterface()
	if device == "" {
		device = "bridge0"
	}
	thunderboltCache.device = device
	thunderboltCache.expires = now.Add(5 * time.Second)
	return device
}

func invalidateThunderboltInterfaceCache() {
	thunderboltCache.mu.Lock()
	thunderboltCache.expires = time.Time{}
	thunderboltCache.mu.Unlock()
}

func detectThunderboltInterface() string {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "/usr/sbin/networksetup", "-listallhardwareports").Output()
	if err != nil {
		return ""
	}
	return parseThunderboltDevice(string(out))
}

func parseThunderboltDevice(output string) string {
	var inThunderbolt bool
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "Hardware Port:") {
			port := strings.TrimSpace(strings.TrimPrefix(line, "Hardware Port:"))
			inThunderbolt = strings.EqualFold(port, "Thunderbolt Bridge") ||
				strings.Contains(strings.ToLower(port), "thunderbolt bridge")
			continue
		}
		if inThunderbolt && strings.HasPrefix(line, "Device:") {
			return strings.TrimSpace(strings.TrimPrefix(line, "Device:"))
		}
		if line == "" {
			inThunderbolt = false
		}
	}
	return ""
}
