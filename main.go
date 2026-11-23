package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const gatewayPort = "42181"
const clientName = "smooth.localhost"
const defaultPriority = "thunderbolt,lan,openvpn,tailscale"

type stream interface {
	net.Conn
	CloseWrite() error
}

type path struct {
	kind, address string
	link          localLink
}

type service struct {
	id       byte
	name     string
	hostPort string
}

var services = []service{
	{1, "ssh", "22"},
	{2, "rustdesk", "21118"},
}

func relay(left, right stream) {
	done := make(chan struct{}, 2)
	copyStream := func(dst, src stream) {
		_, err := io.Copy(dst, src)
		if err == nil {
			err = dst.CloseWrite()
		}
		if err != nil {
			left.Close()
			right.Close()
		}
		done <- struct{}{}
	}
	go copyStream(left, right)
	go copyStream(right, left)
	<-done
	<-done
}

func serveHost(raw net.Conn, config *tls.Config, sessions *hostSessions) {
	defer raw.Close()
	raw.SetDeadline(time.Now().Add(4 * time.Second))
	peer := tls.Server(raw, config)
	defer peer.Close()
	var request [1]byte
	if _, err := io.ReadFull(peer, request[:]); err != nil {
		return
	}
	if request[0] == sessionMarker {
		sessions.handle(peer)
		return
	}
	for _, service := range services {
		if request[0] != service.id {
			continue
		}
		local, err := dialBackend(service)
		if err != nil {
			peer.Write([]byte{0})
			log.Printf("%s backend: %v", service.name, err)
			return
		}
		defer local.Close()
		if _, err := peer.Write([]byte{1}); err != nil {
			return
		}
		raw.SetDeadline(time.Time{})
		status := sessions.trackLegacy(peer, service.name)
		defer status.close()
		relay(peer, local)
		return
	}
}

func dialBackend(service service) (*net.TCPConn, error) {
	conn, err := net.DialTimeout("tcp4", "127.0.0.1:"+service.hostPort, time.Second)
	if err != nil {
		return nil, err
	}
	return conn.(*net.TCPConn), nil
}

func dialPath(ctx context.Context, candidate path, config *tls.Config) (*tls.Conn, error) {
	dial := net.Dialer{KeepAlive: 5 * time.Second}
	network := "tcp"
	if candidate.link.ip != nil {
		network = "tcp4"
		dial.LocalAddr = &net.TCPAddr{IP: candidate.link.ip}
		dial.Control = socketControl(candidate.link.index, false)
	}
	conn, err := dial.DialContext(ctx, network, candidate.address)
	if err != nil {
		return nil, err
	}
	secure := tls.Client(conn, config)
	if err := secure.HandshakeContext(ctx); err != nil {
		conn.Close()
		return nil, err
	}
	return secure, nil
}

func choosePath(parent context.Context, paths []path, config *tls.Config) (*tls.Conn, path, error) {
	ctx, cancel := context.WithTimeout(parent, 2*time.Second)
	defer cancel()
	if len(paths) == 1 {
		conn, err := dialPath(ctx, paths[0], config)
		return conn, paths[0], err
	}
	type result struct {
		conn *tls.Conn
		path path
		err  error
	}
	results := make(chan result)
	for _, candidate := range paths {
		go func(candidate path) {
			conn, err := dialPath(ctx, candidate, config)
			select {
			case results <- result{conn, candidate, err}:
			case <-ctx.Done():
				if conn != nil {
					closeLink(conn)
				}
			}
		}(candidate)
	}
	var lastErr error
	for range paths {
		select {
		case result := <-results:
			if result.err == nil {
				return result.conn, result.path, nil
			}
			lastErr = result.err
		case <-ctx.Done():
			return nil, path{}, ctx.Err()
		}
	}
	return nil, path{}, lastErr
}

func accept(parent context.Context, listener net.Listener, capacity int, handler func(net.Conn)) error {
	ctx, cancel := context.WithCancel(parent)
	var workers sync.WaitGroup
	defer workers.Wait()
	defer cancel()
	stopListener := context.AfterFunc(ctx, func() { listener.Close() })
	defer stopListener()

	slots := make(chan struct{}, capacity)
	for {
		conn, err := listener.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		select {
		case slots <- struct{}{}:
			workers.Add(1)
			go func() {
				defer workers.Done()
				defer func() { <-slots }()
				stopConn := context.AfterFunc(ctx, func() { conn.Close() })
				defer stopConn()
				defer conn.Close()
				handler(conn)
			}()
		default:
			conn.Close()
		}
	}
}

func manualLANPaths(address, port string) []path {
	endpoint := net.JoinHostPort(address, port)
	if runtime.GOOS == "android" {
		// Android can deny network-interface enumeration to unprivileged apps.
		// Use the system route for an explicitly configured LAN address.
		return []path{{kind: "lan", address: endpoint}}
	}
	ip := net.ParseIP(address)
	var paths []path
	for _, link := range links() {
		if link.kind == "lan" && link.subnet.Contains(ip) {
			paths = append(paths, path{"lan", endpoint, link})
		}
	}
	return paths
}

func run(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return errors.New("use init, host, client, proxy-ssh, status or install; each accepts -h")
	}
	mode := args[0]
	if mode == "install" || mode == "autostart" {
		return runInstall(ctx, args[1:])
	}
	if mode == "status" {
		flags := flag.NewFlagSet(mode, flag.ContinueOnError)
		flags.Usage = func() {
			fmt.Fprintln(flags.Output(), "Usage: status")
			fmt.Fprintln(flags.Output(), "Show local host and client sessions, their links and reconnecting state.")
		}
		if err := flags.Parse(args[1:]); err != nil {
			return err
		}
		if flags.NArg() != 0 {
			return errors.New("unexpected positional arguments")
		}
		dir, err := sessionStatusDir()
		if err != nil {
			return err
		}
		return printSessionStatus(os.Stdout, dir)
	}
	flags := flag.NewFlagSet(mode, flag.ContinueOnError)
	var defaultDir string
	switch mode {
	case "init":
		defaultDir = "."
	case "host":
		defaultDir = hostDirName
	case "client", "proxy-ssh":
		defaultDir = clientDirName
	}
	dirHelp := "credential directory"
	if mode == "init" {
		dirHelp = "parent directory for .host and .client"
	}
	dir := flags.String("dir", defaultDir, dirHelp)
	var port, vpn, tailscale, lan, sshPort, rustdeskPort, order *string
	var traceDiscovery, requestLocalNetwork bool
	if mode == "host" || mode == "client" || mode == "proxy-ssh" {
		port = flags.String("port", gatewayPort, "host gateway TCP port")
	}
	if mode == "client" {
		if runtime.GOOS == "darwin" {
			flags.BoolVar(&requestLocalNetwork, "request-local-network", false, "check local network access at startup")
		}
		sshPort = flags.String("ssh-port", "2222", "local SSH listener port (0 disables it)")
		rustdeskPort = flags.String("rustdesk-port", "2223", "local RustDesk listener port")
	}
	if mode == "client" || mode == "proxy-ssh" {
		flags.BoolVar(&traceDiscovery, "trace-discovery", os.Getenv("SMOOTH_TRACE_DISCOVERY") == "1", "log discovery replies and connection attempts")
		order = flags.String("priority", defaultPriority, "comma-separated paths to try in order")
		lan = flags.String("lan", "", "optional host LAN IPv4 for networks blocking discovery")
		vpn = flags.String("openvpn", "", "host OpenVPN IP or DNS name")
		tailscale = flags.String("tailscale", "", "override the paired host Tailscale address")
	}
	if err := flags.Parse(args[1:]); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return errors.New("unexpected positional arguments")
	}
	if *dir == "" {
		return errors.New("-dir is required")
	}
	if mode == "init" {
		if err := initCredentials(*dir); err != nil {
			return err
		}
		hostDir := filepath.Join(*dir, hostDirName)
		refreshTailscaleAddresses(hostDir)
		savePairedOpenVPN(hostDir, runningOpenVPNAddresses(ctx))
		return nil
	}
	if mode != "host" && mode != "client" && mode != "proxy-ssh" {
		return fmt.Errorf("unknown mode %q", mode)
	}
	dirSpecified := false
	flags.Visit(func(f *flag.Flag) { dirSpecified = dirSpecified || f.Name == "dir" })
	if !dirSpecified {
		if _, err := os.Stat(*dir); errors.Is(err, os.ErrNotExist) {
			if installed := installedCredentials(mode); installed != "" {
				if info, err := os.Stat(installed); err == nil && info.IsDir() {
					*dir = installed
				}
			}
		}
	}
	number, err := strconv.Atoi(*port)
	if err != nil || number < 1 || number > 65535 {
		return errors.New("-port must be between 1 and 65535")
	}
	config, err := tlsConfig(*dir, mode == "host")
	if err != nil {
		return err
	}
	statusDir, err := sessionStatusDir()
	if err != nil {
		log.Printf("session status: %v", err)
	}
	if mode == "host" {
		discovery, err := net.ListenPacket("udp4", ":"+discoveryPort)
		if err != nil {
			return err
		}
		defer discovery.Close()
		stopDiscovery := context.AfterFunc(ctx, func() { discovery.Close() })
		defer stopDiscovery()
		listener, err := net.Listen("tcp", ":"+*port)
		if err != nil {
			return err
		}
		defer listener.Close()
		refreshTailscaleAddresses(*dir)
		go func() {
			if err := respondDiscovery(discovery); ctx.Err() == nil {
				log.Print(err)
				listener.Close()
			}
		}()
		log.Printf("host listening on TCP %s and UDP %s", *port, discoveryPort)
		hints := routeHints{openVPN: &linkAddresses{}, bridge: &linkAddresses{}}
		initial := runningOpenVPNAddresses(ctx)
		hints.openVPN.store(initial)
		hints.bridge.store(thunderboltAddresses())
		savePairedOpenVPN(*dir, initial)
		watchCtx, stopWatch := context.WithCancel(ctx)
		defer stopWatch()
		go watchRouteHints(watchCtx, hints, *dir, startNetworkChanges(watchCtx))
		sessions := &hostSessions{byID: make(map[sessionID]*hostSession), statusDir: statusDir, hints: hints}
		defer sessions.close()
		return accept(ctx, listener, 2*maxSessions, func(conn net.Conn) { serveHost(conn, config, sessions) })
	}

	priority := strings.Split(*order, ",")
	seen := make(map[string]bool)
	for i, kind := range priority {
		kind = strings.TrimSpace(kind)
		switch kind {
		case "thunderbolt", "lan", "openvpn", "tailscale":
		default:
			return fmt.Errorf("unknown path %q in -priority", kind)
		}
		if seen[kind] {
			return fmt.Errorf("duplicate path %q in -priority", kind)
		}
		seen[kind] = true
		priority[i] = kind
	}
	var remote []path
	if *lan != "" {
		if net.ParseIP(*lan).To4() == nil {
			return errors.New("-lan requires an IPv4 address")
		}
	}
	if *vpn != "" {
		remote = append(remote, path{kind: "openvpn", address: net.JoinHostPort(*vpn, *port)})
	}
	tailscaleAddresses := []string{*tailscale}
	if *tailscale == "" {
		tailscaleAddresses = pairedTailscaleAddresses(*dir)
	}
	for _, address := range tailscaleAddresses {
		if address != "" {
			remote = append(remote, path{kind: "tailscale", address: net.JoinHostPort(address, *port)})
		}
	}

	hints := routeHints{openVPN: &linkAddresses{}, bridge: &linkAddresses{}}
	hints.openVPN.store(pairedOpenVPN(*dir))
	routes := routeConfig{
		tls: config, port: *port, lan: *lan, remote: remote, priority: priority,
		statusDir: statusDir, hints: hints, network: startNetworkChanges(ctx), traceDiscovery: traceDiscovery,
	}
	if mode == "proxy-ssh" {
		app := application{os.Stdin, os.Stdout, os.Stdout.Close, os.Stdin.Close}
		return routes.serve(ctx, app, services[0])
	}

	localPorts := []string{*sshPort, *rustdeskPort}
	type localListener struct {
		net.Listener
		service service
	}
	var listeners []localListener
	for i, localPort := range localPorts {
		number, err := strconv.Atoi(localPort)
		if i == 0 && err == nil && number == 0 {
			continue
		}
		if err != nil || number < 1 || number > 65535 {
			return errors.New("local ports must be between 1 and 65535")
		}
		for _, loopback := range []struct{ network, address string }{
			{"tcp4", "127.0.0.1"}, {"tcp6", "::1"},
		} {
			listener, err := net.Listen(loopback.network, net.JoinHostPort(loopback.address, localPort))
			if loopback.network == "tcp6" && (errors.Is(err, syscall.EAFNOSUPPORT) || errors.Is(err, syscall.EADDRNOTAVAIL)) {
				continue
			}
			if err != nil {
				return err
			}
			defer listener.Close()
			listeners = append(listeners, localListener{listener, services[i]})
		}
		log.Printf("%s listening on %s", services[i].name, net.JoinHostPort(clientName, localPort))
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	failures := make(chan error, len(listeners))
	for _, listener := range listeners {
		service := listener.service
		go func(listener net.Listener) {
			failures <- accept(ctx, listener, 64, func(conn net.Conn) {
				if err := routes.serve(ctx, socketApplication(conn.(*net.TCPConn)), service); err != nil && ctx.Err() == nil {
					log.Printf("%s: %v", service.name, err)
				}
			})
		}(listener)
	}
	if requestLocalNetwork {
		go routes.checkLocalNetwork(ctx)
	}
	err = <-failures
	cancel()
	for i := 1; i < len(listeners); i++ {
		<-failures
	}
	return err
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer stop()
	if err := run(ctx, os.Args[1:]); err != nil && !errors.Is(err, flag.ErrHelp) && !errors.Is(err, context.Canceled) {
		log.Fatal(err)
	}
}
