package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"
)

const tailscaleFile = "tailscale.json"

func localTailscaleAddresses() []string {
	binary, err := exec.LookPath("tailscale")
	if err != nil {
		if runtime.GOOS != "darwin" {
			return nil
		}
		binary = "/Applications/Tailscale.app/Contents/MacOS/Tailscale"
		if _, err := os.Stat(binary); err != nil {
			return nil
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	output, err := exec.CommandContext(ctx, binary, "status", "--json").Output()
	if err != nil {
		return nil
	}
	var status struct {
		Self struct {
			DNSName      string
			TailscaleIPs []string
		}
	}
	if json.Unmarshal(output, &status) != nil {
		return nil
	}

	var addresses []string
	if name := strings.ToLower(status.Self.DNSName); strings.HasSuffix(name, ".ts.net.") {
		addresses = append(addresses, name)
	}
	for _, address := range status.Self.TailscaleIPs {
		if ip, err := netip.ParseAddr(address); err == nil {
			addresses = append(addresses, ip.String())
		}
	}
	return addresses
}

func writePrivateFile(dir, target string, data []byte) error {
	file, err := os.CreateTemp(dir, ".smooth-*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	_, writeErr := file.Write(data)
	if err := errors.Join(writeErr, file.Close()); err != nil {
		return err
	}
	return os.Rename(file.Name(), target)
}

func pairedTailscaleAddresses(dir, fingerprint string) []string {
	if fingerprint == "" {
		fingerprint = resolvePrimaryPeerFP(dir)
	}
	if fingerprint == "" {
		return nil
	}
	migrateLegacyPeerFiles(dir, fingerprint)
	rec, ok := getPeerRecord(dir, fingerprint)
	if !ok {
		return nil
	}
	return rec.Tailscale
}
