//go:build darwin

package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/xml"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

const (
	transparentLoopbackIP    = "127.0.0.2"
	transparentListenPort    = "42180"
	transparentListenPortNum = 42180
	pfAnchorName             = "com.apple/smooth"
	pfHelperSocket           = "/var/run/smooth-pf.sock"
	pfHelperLabel            = "local.smooth.pf"
	pfHelperPlist            = "/Library/LaunchDaemons/local.smooth.pf.plist"
)

const (
	pfOpLookup      byte = 1
	pfOpAddLoopback byte = 2
)

// Darwin XNU <net/pfvar.h> ABI constants for DIOCNATLOOK.
const (
	diocNatLook = 0xc0544417 // _IOWR('D', 23, struct pfioc_natlook)
	pfIn        = 1
	pfOut       = 2
)

// pfiocNatlook matches XNU's struct pfioc_natlook (84 bytes).
type pfiocNatlook struct {
	saddr        [16]byte
	daddr        [16]byte
	rsaddr       [16]byte
	rdaddr       [16]byte
	sxport       [4]byte
	dxport       [4]byte
	rsxport      [4]byte
	rdxport      [4]byte
	af           uint8
	proto        uint8
	protoVariant uint8
	direction    uint8
}

func isValidPeerLoopback(ip net.IP) bool {
	v4 := ip.To4()
	return v4 != nil && v4[0] == 127 && v4[1] == 0 && v4[2] == 0 && v4[3] >= 2 && v4[3] <= 254
}

func pfAnchorRules(loopbackIP string, listenPort int) string {
	return pfAnchorRulesMulti(loopbackIP, []string{loopbackIP}, listenPort)
}

func pfAnchorRulesMulti(listenIP string, targetIPs []string, listenPort int) string {
	var b strings.Builder
	fmt.Fprintf(&b, "no rdr on lo0 inet proto tcp from any to %s port %d\n", listenIP, listenPort)
	for _, ip := range targetIPs {
		fmt.Fprintf(&b, "rdr pass on lo0 inet proto tcp from any to %s -> %s port %d\n", ip, listenIP, listenPort)
	}
	for _, ip := range targetIPs {
		if ip == listenIP {
			fmt.Fprintf(&b, "pass out route-to (lo0 127.0.0.1) inet proto tcp from any to %s port != %d keep state\n", ip, listenPort)
		} else {
			fmt.Fprintf(&b, "pass out route-to (lo0 127.0.0.1) inet proto tcp from any to %s keep state\n", ip)
		}
	}
	return b.String()
}

func ensureLoopbackAlias(ctx context.Context, ip string) error {
	out, err := exec.CommandContext(ctx, "/sbin/ifconfig", "lo0", "alias", ip, "up").CombinedOutput()
	if err != nil {
		return fmt.Errorf("ifconfig lo0 alias %s: %w: %s", ip, err, strings.TrimSpace(string(out)))
	}
	return nil
}

func removeLoopbackAlias(ctx context.Context, ip string) {
	_ = exec.CommandContext(ctx, "/sbin/ifconfig", "lo0", "-alias", ip).Run()
}

func loadPFAnchorRules(ctx context.Context, listenIP string, targetIPs []string, listenPort int) error {
	cmd := exec.CommandContext(ctx, "/sbin/pfctl", "-a", pfAnchorName, "-f", "-")
	cmd.Stdin = bytes.NewBufferString(pfAnchorRulesMulti(listenIP, targetIPs, listenPort))
	if ruleOut, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("pfctl load anchor %s: %w: %s", pfAnchorName, err, strings.TrimSpace(string(ruleOut)))
	}
	return nil
}

func pfAnchorLoaded(ctx context.Context) bool {
	out, err := exec.CommandContext(ctx, "/sbin/pfctl", "-a", pfAnchorName, "-s", "nat").CombinedOutput()
	if err != nil {
		return false
	}
	return strings.Contains(string(out), "rdr pass on lo0")
}

func enablePFAnchor(ctx context.Context, listenIP string, targetIPs []string, listenPort int) (string, error) {
	out, err := exec.CommandContext(ctx, "/sbin/pfctl", "-E").CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("pfctl -E: %w: %s", err, strings.TrimSpace(string(out)))
	}
	token := parsePFToken(string(out))
	if err := loadPFAnchorRules(ctx, listenIP, targetIPs, listenPort); err != nil {
		if token != "" {
			_ = exec.Command("/sbin/pfctl", "-X", token).Run()
		}
		return "", err
	}
	return token, nil
}

func disablePFAnchor(token string) {
	_ = exec.Command("/sbin/pfctl", "-a", pfAnchorName, "-F", "all").Run()
	if token != "" {
		_ = exec.Command("/sbin/pfctl", "-X", token).Run()
	}
}

func parsePFToken(output string) string {
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "Token") {
			if _, after, ok := strings.Cut(line, ":"); ok {
				return strings.TrimSpace(after)
			}
		}
	}
	return ""
}

func lookupOriginalDestFD(pfFD int, srcIP net.IP, srcPort uint16, dstIP net.IP, dstPort uint16) (net.IP, uint16, error) {
	s4 := srcIP.To4()
	d4 := dstIP.To4()
	if s4 == nil || d4 == nil {
		return nil, 0, errors.New("only IPv4 NAT lookup is supported")
	}
	for _, dir := range []uint8{pfOut, pfIn} {
		var nl pfiocNatlook
		copy(nl.saddr[:4], s4)
		copy(nl.daddr[:4], d4)
		binary.BigEndian.PutUint16(nl.sxport[:2], srcPort)
		binary.BigEndian.PutUint16(nl.dxport[:2], dstPort)
		nl.af = syscall.AF_INET
		nl.proto = syscall.IPPROTO_TCP
		nl.direction = dir

		_, _, errno := syscall.Syscall(
			syscall.SYS_IOCTL,
			uintptr(pfFD),
			uintptr(diocNatLook),
			uintptr(unsafe.Pointer(&nl)),
		)
		if errno == 0 {
			port := binary.BigEndian.Uint16(nl.rdxport[:2])
			if port != 0 {
				origIP := net.IPv4(nl.rdaddr[0], nl.rdaddr[1], nl.rdaddr[2], nl.rdaddr[3]).To4()
				return origIP, port, nil
			}
		}
	}
	return nil, 0, errors.New("pf NAT state not found")
}

type pfHelperState struct {
	mu         sync.Mutex
	listenIP   string
	listenPort int
	targetIPs  []string
	pfFD       int
}

func (s *pfHelperState) addLoopback(ctx context.Context, ip string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !slices.Contains(s.targetIPs, ip) {
		if err := ensureLoopbackAlias(ctx, ip); err != nil {
			return err
		}
		s.targetIPs = append(s.targetIPs, ip)
		if err := loadPFAnchorRules(ctx, s.listenIP, s.targetIPs, s.listenPort); err != nil {
			return err
		}
		logInfo("pf-helper added loopback %s -> %s:%d", ip, s.listenIP, s.listenPort)
	}
	return nil
}

func (s *pfHelperState) healIfNeeded(ctx context.Context) {
	s.mu.Lock()
	ips := append([]string(nil), s.targetIPs...)
	listenIP, listenPort := s.listenIP, s.listenPort
	s.mu.Unlock()

	if pfAnchorLoaded(ctx) {
		return
	}
	for _, ip := range ips {
		_ = ensureLoopbackAlias(ctx, ip)
	}
	if err := loadPFAnchorRules(ctx, listenIP, ips, listenPort); err != nil {
		logError("pf-helper self-heal failed: %v", err)
		return
	}
	logWarn("pf-helper self-healed anchor %s for %v", pfAnchorName, ips)
}

// runPFHelper is an internal root daemon (LaunchDaemon) that configures lo0 aliases +
// pf redirect anchor, self-heals on network events, and serves DIOCNATLOOK over a restricted Unix socket.
func runPFHelper(ctx context.Context, args []string) error {
	if os.Geteuid() != 0 {
		return errors.New("pf helper requires root privileges")
	}
	flags := flag.NewFlagSet("pf-helper", flag.ContinueOnError)
	gid := flags.Int("gid", 0, "group ID allowed to access the helper socket")
	loopbackIP := flags.String("ip", transparentLoopbackIP, "primary loopback alias IP")
	listenPort := flags.Int("port", transparentListenPortNum, "transparent proxy listen port")
	if err := flags.Parse(args); err != nil {
		return err
	}

	if err := ensureLoopbackAlias(ctx, *loopbackIP); err != nil {
		return err
	}
	token, err := enablePFAnchor(ctx, *loopbackIP, []string{*loopbackIP}, *listenPort)
	if err != nil {
		return err
	}
	defer disablePFAnchor(token)

	pfFile, err := os.OpenFile("/dev/pf", os.O_RDONLY, 0)
	if err != nil {
		return fmt.Errorf("open /dev/pf: %w", err)
	}
	defer pfFile.Close()

	state := &pfHelperState{
		listenIP:   *loopbackIP,
		listenPort: *listenPort,
		targetIPs:  []string{*loopbackIP},
		pfFD:       int(pfFile.Fd()),
	}
	defer func() {
		state.mu.Lock()
		ips := append([]string(nil), state.targetIPs...)
		state.mu.Unlock()
		for _, ip := range ips {
			removeLoopbackAlias(context.Background(), ip)
		}
	}()

	// Self-heal pf anchor if another firewall/VPN reloads the main ruleset on network changes.
	changes := startNetworkChanges(ctx)
	go func() {
		ch := changes.changed()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ch:
				ch = changes.changed()
				state.healIfNeeded(ctx)
			}
		}
	}()

	_ = os.Remove(pfHelperSocket)
	ln, err := net.Listen("unix", pfHelperSocket)
	if err != nil {
		return fmt.Errorf("listen %s: %w", pfHelperSocket, err)
	}
	defer func() {
		ln.Close()
		os.Remove(pfHelperSocket)
	}()
	if *gid > 0 {
		_ = os.Chown(pfHelperSocket, 0, *gid)
	}
	if err := os.Chmod(pfHelperSocket, 0660); err != nil {
		return fmt.Errorf("chmod %s: %w", pfHelperSocket, err)
	}

	stopLn := context.AfterFunc(ctx, func() { ln.Close() })
	defer stopLn()

	logInfo("pf-helper active: %s:* -> %s:%d (anchor %s)", *loopbackIP, *loopbackIP, *listenPort, pfAnchorName)

	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		go handlePFHelperConn(ctx, conn, state)
	}
}

func handlePFHelperConn(ctx context.Context, conn net.Conn, state *pfHelperState) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	var op [1]byte
	if _, err := io.ReadFull(conn, op[:]); err != nil {
		return
	}
	switch op[0] {
	case pfOpLookup:
		var req [12]byte
		if _, err := io.ReadFull(conn, req[:]); err != nil {
			return
		}
		srcIP := net.IPv4(req[0], req[1], req[2], req[3])
		srcPort := binary.BigEndian.Uint16(req[4:6])
		dstIP := net.IPv4(req[6], req[7], req[8], req[9])
		dstPort := binary.BigEndian.Uint16(req[10:12])

		origIP, origPort, err := lookupOriginalDestFD(state.pfFD, srcIP, srcPort, dstIP, dstPort)
		var resp [6]byte
		if err == nil && origIP != nil {
			copy(resp[0:4], origIP.To4())
			binary.BigEndian.PutUint16(resp[4:6], origPort)
		}
		_, _ = conn.Write(resp[:])
	case pfOpAddLoopback:
		var rawIP [4]byte
		if _, err := io.ReadFull(conn, rawIP[:]); err != nil {
			return
		}
		ip := net.IPv4(rawIP[0], rawIP[1], rawIP[2], rawIP[3])
		if !isValidPeerLoopback(ip) {
			_, _ = conn.Write([]byte{0})
			return
		}
		if err := state.addLoopback(ctx, ip.String()); err != nil {
			logError("pf-helper add loopback %s failed: %v", ip, err)
			_, _ = conn.Write([]byte{0})
			return
		}
		_, _ = conn.Write([]byte{1})
	}
}

func pfHelperAvailable() bool {
	conn, err := net.DialTimeout("unix", pfHelperSocket, 200*time.Millisecond)
	if err != nil {
		return false
	}
	conn.Close()
	return true
}

func registerLoopbackIP(ipStr string) error {
	ip := net.ParseIP(ipStr).To4()
	if !isValidPeerLoopback(ip) {
		return fmt.Errorf("invalid peer loopback IP %q", ipStr)
	}
	if ipStr == transparentLoopbackIP {
		return nil
	}
	conn, err := net.DialTimeout("unix", pfHelperSocket, 500*time.Millisecond)
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	var req [5]byte
	req[0] = pfOpAddLoopback
	copy(req[1:5], ip)
	if err := writeAll(conn, req[:]); err != nil {
		return err
	}
	var resp [1]byte
	if _, err := io.ReadFull(conn, resp[:]); err != nil {
		return err
	}
	if resp[0] != 1 {
		return fmt.Errorf("pf-helper rejected loopback %s", ipStr)
	}
	return nil
}

func lookupOriginalDest(tcpConn *net.TCPConn) (string, uint16, error) {
	src, ok1 := tcpConn.RemoteAddr().(*net.TCPAddr)
	dst, ok2 := tcpConn.LocalAddr().(*net.TCPAddr)
	if !ok1 || !ok2 {
		return "", 0, errors.New("not a TCP address")
	}
	s4 := src.IP.To4()
	d4 := dst.IP.To4()
	if s4 == nil || d4 == nil {
		return "", 0, errors.New("non-IPv4 connection")
	}
	if os.Geteuid() == 0 {
		if f, err := os.OpenFile("/dev/pf", os.O_RDONLY, 0); err == nil {
			defer f.Close()
			origIP, origPort, err := lookupOriginalDestFD(int(f.Fd()), s4, uint16(src.Port), d4, uint16(dst.Port))
			if err != nil {
				return "", 0, err
			}
			return origIP.String(), origPort, nil
		}
	}

	conn, err := net.DialTimeout("unix", pfHelperSocket, 500*time.Millisecond)
	if err != nil {
		return "", 0, fmt.Errorf("connect pf-helper: %w", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(500 * time.Millisecond))

	var req [13]byte
	req[0] = pfOpLookup
	copy(req[1:5], s4)
	binary.BigEndian.PutUint16(req[5:7], uint16(src.Port))
	copy(req[7:11], d4)
	binary.BigEndian.PutUint16(req[11:13], uint16(dst.Port))
	if err := writeAll(conn, req[:]); err != nil {
		return "", 0, err
	}
	var resp [6]byte
	if _, err := io.ReadFull(conn, resp[:]); err != nil {
		return "", 0, err
	}
	port := binary.BigEndian.Uint16(resp[4:6])
	if port == 0 {
		return "", 0, errors.New("original destination not found in pf state")
	}
	origIP := net.IPv4(resp[0], resp[1], resp[2], resp[3]).String()
	return origIP, port, nil
}

func pfHelperPlistContents(gid int) []byte {
	var b bytes.Buffer
	b.WriteString("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<plist version=\"1.0\"><dict>\n")
	tag := func(value string) {
		b.WriteString("<string>")
		_ = xml.EscapeText(&b, []byte(value))
		b.WriteString("</string>\n")
	}
	kv := func(key, val string) {
		fmt.Fprintf(&b, "<key>%s</key>", key)
		tag(val)
	}
	kv("Label", pfHelperLabel)
	b.WriteString("<key>ProgramArguments</key><array>\n")
	for _, arg := range []string{installedCommand, "--pf-helper", "-gid", strconv.Itoa(gid)} {
		tag(arg)
	}
	b.WriteString("</array>\n<key>RunAtLoad</key><true/>\n<key>KeepAlive</key><true/>\n<key>ThrottleInterval</key><integer>3</integer>\n")
	kv("StandardOutPath", "/Library/Logs/Smooth/pf.log")
	kv("StandardErrorPath", "/Library/Logs/Smooth/pf.log")
	b.WriteString("</dict></plist>\n")
	return b.Bytes()
}

func installPFHelper(ctx context.Context, gid int) error {
	if err := os.MkdirAll("/Library/Logs/Smooth", 0755); err != nil {
		return err
	}
	rotateLogIfLarge("/Library/Logs/Smooth/pf.log")
	if err := os.MkdirAll(filepath.Dir(pfHelperPlist), 0755); err != nil {
		return err
	}
	if err := installFile(pfHelperPlist, 0644, 0, 0, bytes.NewReader(pfHelperPlistContents(gid))); err != nil {
		return err
	}
	service := "system/" + pfHelperLabel
	_ = launchctl(ctx, "enable", service)
	if launchctl(ctx, "print", service) == nil {
		_ = launchctl(ctx, "bootout", service)
		time.Sleep(200 * time.Millisecond)
	}
	if err := launchctl(ctx, "bootstrap", "system", pfHelperPlist); err != nil {
		return err
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if pfHelperAvailable() {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	fmt.Println("Transparent PF helper enabled.")
	return nil
}

func disablePFHelper(ctx context.Context) error {
	service := "system/" + pfHelperLabel
	_ = launchctl(ctx, "disable", service)
	if launchctl(ctx, "print", service) == nil {
		_ = launchctl(ctx, "bootout", service)
	}
	_ = os.Remove(pfHelperPlist)
	_ = os.Remove(pfHelperSocket)
	disablePFAnchor("")
	removeLoopbackAlias(ctx, transparentLoopbackIP)
	fmt.Println("Transparent PF helper disabled.")
	return nil
}
