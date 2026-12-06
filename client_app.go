package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

const (
	clientBundleID = "local.smooth.client"
	clientAppName  = "Smooth.app"
	clientAppInfo  = `<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>CFBundleDevelopmentRegion</key><string>en</string>
<key>CFBundleDisplayName</key><string>Smooth</string>
<key>CFBundleExecutable</key><string>smooth</string>
<key>CFBundleIdentifier</key><string>` + clientBundleID + `</string>
<key>CFBundleInfoDictionaryVersion</key><string>6.0</string>
<key>CFBundleName</key><string>Smooth</string>
<key>CFBundlePackageType</key><string>APPL</string>
<key>CFBundleVersion</key><string>1</string>
<key>LSUIElement</key><true/>
<key>NSLocalNetworkUsageDescription</key>
<string>Smooth discovers your paired Host and connects to it over Thunderbolt, AWDL, or the local network.</string>
<key>NSBonjourServices</key>
<array>
<string>_smooth._tcp</string>
</array>
</dict></plist>
`
)

func clientAppExecutable(bundle string) string {
	return filepath.Join(bundle, "Contents", "MacOS", "smooth")
}

func registerClientApp(ctx context.Context, bundle string) error {
	// Associate the legacy LaunchAgent with the app known to Launch Services.
	const script = `
ObjC.import("CoreServices");
ObjC.import("Foundation");
function run(argv) {
    var url = $.NSURL.fileURLWithPath(argv[0]);
    var status = $.LSRegisterURL(url, true);
    if (status !== 0) throw Error("LSRegisterURL: " + status);
}
`
	out, err := exec.CommandContext(ctx, "/usr/bin/osascript", "-l", "JavaScript", "-e", script, bundle).CombinedOutput()
	if err != nil {
		return fmt.Errorf("register Smooth.app: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func installClientApp(ctx context.Context, bundle, identity string) error {
	parent := filepath.Dir(bundle)
	if err := os.MkdirAll(parent, 0755); err != nil {
		return err
	}
	exists := false
	if info, err := os.Lstat(bundle); err == nil {
		if !info.IsDir() {
			return fmt.Errorf("cannot replace %s: it is not the Smooth app bundle", bundle)
		}
		out, err := exec.CommandContext(ctx, "/usr/bin/plutil", "-extract", "CFBundleIdentifier", "raw", "-o", "-",
			filepath.Join(bundle, "Contents", "Info.plist")).Output()
		if err != nil || strings.TrimSpace(string(out)) != clientBundleID {
			return fmt.Errorf("cannot replace %s: it does not have the Smooth bundle identifier", bundle)
		}
		exists = true
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}

	stage, err := os.MkdirTemp(parent, ".smooth-app-*")
	if err != nil {
		return err
	}
	keepBackup := false
	defer func() {
		if !keepBackup {
			os.RemoveAll(stage)
		}
	}()
	stagedApp := filepath.Join(stage, clientAppName)
	executable := clientAppExecutable(stagedApp)
	if err := os.MkdirAll(filepath.Dir(executable), 0755); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(stagedApp, "Contents", "Info.plist"), []byte(clientAppInfo), 0644); err != nil {
		return err
	}
	if err := copyInstalledFile(installedCommand, executable, 0755, -1, -1); err != nil {
		return err
	}
	for _, args := range [][]string{
		{"--force", "--sign", identity, "--timestamp=none", stagedApp},
		{"--verify", "--strict", stagedApp},
	} {
		out, err := exec.CommandContext(ctx, "/usr/bin/codesign", args...).CombinedOutput()
		if err != nil {
			return fmt.Errorf("sign or verify Smooth.app: %w: %s", err, strings.TrimSpace(string(out)))
		}
	}

	previous := filepath.Join(stage, "previous.app")
	if exists {
		if err := os.Rename(bundle, previous); err != nil {
			return err
		}
	}
	if err := os.Rename(stagedApp, bundle); err != nil {
		if exists {
			if restoreErr := os.Rename(previous, bundle); restoreErr != nil {
				keepBackup = true
				return errors.Join(err, fmt.Errorf("restore previous app from %s: %w", previous, restoreErr))
			}
		}
		return err
	}
	return registerClientApp(ctx, bundle)
}

// Run from the bundled LaunchAgent so macOS attributes the network operation
// to Smooth rather than to the installer or the user's terminal.
func (r routeConfig) checkLocalNetwork(parent context.Context) {
	ctx, cancel := context.WithTimeout(parent, 5*time.Second)
	defer cancel()

	log.Print("Checking local network access from Smooth.app")
	for _, link := range links() {
		// Connect a UDP socket to a local address without sending any data.
		dial := net.Dialer{
			LocalAddr: &net.UDPAddr{IP: link.ip},
			Control:   socketControl(link.index, false, true),
		}
		conn, err := dial.DialContext(ctx, "udp4", net.JoinHostPort(link.broadcast().String(), "9"))
		if err != nil {
			log.Printf("Local network socket on %s %s: %v", link.kind, link.ip, err)
			continue
		}
		conn.Close()
	}

	r.traceDiscovery = true
	for _, kind := range r.priority {
		if kind != "thunderbolt" && kind != "lan" {
			continue
		}
		candidates := r.candidates(kind)
		if len(candidates) == 0 {
			continue
		}
		conn, found, err := choosePath(ctx, candidates, r.tls)
		if err != nil {
			log.Printf("Local network TCP check via %s: %v", kind, err)
			continue
		}
		closeLink(conn)
		log.Printf("Local network TCP check succeeded via %s %s", kind, found.address)
		return
	}
	log.Print("Local network check did not reach the paired Host")
}
