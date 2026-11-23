package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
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

// Locate the side-by-side client directory paired with these host credentials.
func pairedClientDir(hostDir string) string {
	hostCert, err := os.ReadFile(filepath.Join(hostDir, "cert.pem"))
	if err != nil {
		return ""
	}
	clientDir := filepath.Join(filepath.Dir(filepath.Clean(hostDir)), clientDirName)
	clientPeer, err := os.ReadFile(filepath.Join(clientDir, "peer.pem"))
	if err != nil || !bytes.Equal(hostCert, clientPeer) {
		return ""
	}
	return clientDir
}

func refreshTailscaleAddresses(hostDir string) {
	clientDir := pairedClientDir(hostDir)
	if clientDir == "" {
		return
	}
	addresses := localTailscaleAddresses()
	if len(addresses) == 0 {
		return
	}
	data, err := json.Marshal(addresses)
	if err != nil {
		log.Printf("encode Tailscale addresses: %v", err)
		return
	}
	target := filepath.Join(clientDir, tailscaleFile)
	if previous, err := os.ReadFile(target); err == nil && bytes.Equal(previous, data) {
		return
	}
	if err := writePrivateFile(clientDir, target, data); err != nil {
		log.Printf("save Tailscale addresses: %v", err)
		return
	}
	log.Printf("saved Tailscale addresses to %s", target)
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

func pairedTailscaleAddresses(dir string) []string {
	data, err := os.ReadFile(filepath.Join(dir, tailscaleFile))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	var addresses []string
	if err == nil {
		err = json.Unmarshal(data, &addresses)
	}
	if err != nil {
		log.Printf("read paired Tailscale addresses: %v", err)
		return nil
	}
	return addresses
}
