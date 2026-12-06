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
	"log"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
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

func pfAnchorRules(loopbackIP string, listenPort int) string {
	return fmt.Sprintf(
		"no rdr on lo0 inet proto tcp from any to %s port %d\n"+
			"rdr pass on lo0 inet proto tcp from any to %s -> %s port %d\n"+
			"pass out route-to (lo0 127.0.0.1) inet proto tcp from any to %s port != %d keep state\n",
		loopbackIP, listenPort,
		loopbackIP, loopbackIP, listenPort,
		loopbackIP, listenPort,
	)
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

func enablePFAnchor(ctx context.Context, loopbackIP string, listenPort int) (string, error) {
	// Enable PF with a reference token so disabling won't turn off PF for other services.
	out, err := exec.CommandContext(ctx, "/sbin/pfctl", "-E").CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("pfctl -E: %w: %s", err, strings.TrimSpace(string(out)))
	}
	token := parsePFToken(string(out))

	cmd := exec.CommandContext(ctx, "/sbin/pfctl", "-a", pfAnchorName, "-f", "-")
	cmd.Stdin = bytes.NewBufferString(pfAnchorRules(loopbackIP, listenPort))
	if ruleOut, err := cmd.CombinedOutput(); err != nil {
		if token != "" {
			_ = exec.Command("/sbin/pfctl", "-X", token).Run()
		}
		return "", fmt.Errorf("pfctl load anchor %s: %w: %s", pfAnchorName, err, strings.TrimSpace(string(ruleOut)))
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

func lookupOriginalPortFD(pfFD int, srcIP net.IP, srcPort uint16, dstIP net.IP, dstPort uint16) (uint16, error) {
	s4 := srcIP.To4()
	d4 := dstIP.To4()
	if s4 == nil || d4 == nil {
		return 0, errors.New("only IPv4 NAT lookup is supported")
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
				return port, nil
			}
		}
	}
	return 0, errors.New("pf NAT state not found")
}

// runPFHelper is an internal root daemon (LaunchDaemon) that configures lo0 alias +
// pf redirect anchor and serves DIOCNATLOOK queries over a restricted Unix socket.
func runPFHelper(ctx context.Context, args []string) error {
	if os.Geteuid() != 0 {
		return errors.New("pf helper requires root privileges")
	}
	flags := flag.NewFlagSet("pf-helper", flag.ContinueOnError)
	gid := flags.Int("gid", 0, "group ID allowed to access the helper socket")
	loopbackIP := flags.String("ip", transparentLoopbackIP, "loopback alias IP")
	listenPort := flags.Int("port", transparentListenPortNum, "transparent proxy listen port")
	if err := flags.Parse(args); err != nil {
		return err
	}

	if err := ensureLoopbackAlias(ctx, *loopbackIP); err != nil {
		return err
	}
	token, err := enablePFAnchor(ctx, *loopbackIP, *listenPort)
	if err != nil {
		return err
	}
	defer disablePFAnchor(token)

	pfFile, err := os.OpenFile("/dev/pf", os.O_RDONLY, 0)
	if err != nil {
		return fmt.Errorf("open /dev/pf: %w", err)
	}
	defer pfFile.Close()
	pfFD := int(pfFile.Fd())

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

	log.Printf("pf-helper active: %s:* -> %s:%d (anchor %s)", *loopbackIP, *loopbackIP, *listenPort, pfAnchorName)

	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		go handlePFLookupConn(conn, pfFD)
	}
}

func handlePFLookupConn(conn net.Conn, pfFD int) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(time.Second))
	var req [12]byte
	if _, err := io.ReadFull(conn, req[:]); err != nil {
		return
	}
	srcIP := net.IPv4(req[0], req[1], req[2], req[3])
	srcPort := binary.BigEndian.Uint16(req[4:6])
	dstIP := net.IPv4(req[6], req[7], req[8], req[9])
	dstPort := binary.BigEndian.Uint16(req[10:12])

	origPort, err := lookupOriginalPortFD(pfFD, srcIP, srcPort, dstIP, dstPort)
	var resp [2]byte
	if err == nil {
		binary.BigEndian.PutUint16(resp[:], origPort)
	}
	_, _ = conn.Write(resp[:])
}

func pfHelperAvailable() bool {
	conn, err := net.DialTimeout("unix", pfHelperSocket, 200*time.Millisecond)
	if err != nil {
		return false
	}
	conn.Close()
	return true
}

func lookupOriginalPort(tcpConn *net.TCPConn) (uint16, error) {
	src, ok1 := tcpConn.RemoteAddr().(*net.TCPAddr)
	dst, ok2 := tcpConn.LocalAddr().(*net.TCPAddr)
	if !ok1 || !ok2 {
		return 0, errors.New("not a TCP address")
	}
	s4 := src.IP.To4()
	d4 := dst.IP.To4()
	if s4 == nil || d4 == nil {
		return 0, errors.New("non-IPv4 connection")
	}
	if os.Geteuid() == 0 {
		if f, err := os.OpenFile("/dev/pf", os.O_RDONLY, 0); err == nil {
			defer f.Close()
			return lookupOriginalPortFD(int(f.Fd()), s4, uint16(src.Port), d4, uint16(dst.Port))
		}
	}

	conn, err := net.DialTimeout("unix", pfHelperSocket, 500*time.Millisecond)
	if err != nil {
		return 0, fmt.Errorf("connect pf-helper: %w", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(500 * time.Millisecond))

	var req [12]byte
	copy(req[0:4], s4)
	binary.BigEndian.PutUint16(req[4:6], uint16(src.Port))
	copy(req[6:10], d4)
	binary.BigEndian.PutUint16(req[10:12], uint16(dst.Port))
	if err := writeAll(conn, req[:]); err != nil {
		return 0, err
	}
	var resp [2]byte
	if _, err := io.ReadFull(conn, resp[:]); err != nil {
		return 0, err
	}
	port := binary.BigEndian.Uint16(resp[:])
	if port == 0 {
		return 0, errors.New("original destination port not found in pf state")
	}
	return port, nil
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
	b.WriteString("</array>\n<key>RunAtLoad</key><true/>\n<key>KeepAlive</key><true/>\n")
	kv("StandardOutPath", "/Library/Logs/Smooth/pf.log")
	kv("StandardErrorPath", "/Library/Logs/Smooth/pf.log")
	b.WriteString("</dict></plist>\n")
	return b.Bytes()
}

func installPFHelper(ctx context.Context, gid int) error {
	if err := os.MkdirAll("/Library/Logs/Smooth", 0755); err != nil {
		return err
	}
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
