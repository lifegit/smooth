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
	"net/netip"
	"os"
	"os/signal"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const gatewayPort = "42181"
const defaultPriority = "thunderbolt,lan,awdl,openvpn,tailscale"

type stream interface {
	net.Conn
	CloseWrite() error
}

type path struct {
	kind, address string
	link          localLink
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
	}
}

func dialBackend(port uint16) (*net.TCPConn, error) {
	portStr := strconv.Itoa(int(port))
	conn, err := net.DialTimeout("tcp4", "127.0.0.1:"+portStr, time.Second)
	if err != nil {
		if conn6, err6 := net.DialTimeout("tcp6", "[::1]:"+portStr, time.Second); err6 == nil {
			return conn6.(*net.TCPConn), nil
		}
		return nil, err
	}
	return conn.(*net.TCPConn), nil
}

func dialPath(ctx context.Context, candidate path, config *tls.Config) (*tls.Conn, error) {
	dial := net.Dialer{KeepAlive: 5 * time.Second}
	network := "tcp"
	address := candidate.address
	if host, port, err := net.SplitHostPort(address); err == nil {
		if addr, err := netip.ParseAddr(host); err == nil && addr.Is6() {
			network = "tcp6"
			if addr.IsLinkLocalUnicast() && addr.Zone() == "" && candidate.link.name != "" {
				address = net.JoinHostPort(addr.WithZone(candidate.link.name).String(), port)
			}
			if candidate.link.index != 0 {
				dial.Control = socketControl(candidate.link.index, true, false)
			}
		} else if candidate.link.ip != nil {
			network = "tcp4"
			dial.LocalAddr = &net.TCPAddr{IP: candidate.link.ip}
			dial.Control = socketControl(candidate.link.index, false, false)
		}
	} else if candidate.link.ip != nil {
		network = "tcp4"
		dial.LocalAddr = &net.TCPAddr{IP: candidate.link.ip}
		dial.Control = socketControl(candidate.link.index, false, false)
	}
	conn, err := dial.DialContext(ctx, network, address)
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
		return errors.New("use pair, run, status or install; each accepts -h")
	}
	mode := args[0]
	if mode == "--pf-helper" {
		return runPFHelper(ctx, args[1:])
	}
	if mode == "pair" {
		return runPair(ctx, args[1:])
	}
	if mode == "install" || mode == "autostart" {
		return runInstall(ctx, args[1:])
	}
	if mode == "status" {
		flags := flag.NewFlagSet(mode, flag.ContinueOnError)
		flags.Usage = func() {
			fmt.Fprintln(flags.Output(), "Usage: status")
			fmt.Fprintln(flags.Output(), "Show active local alias, host/client sessions, their links and reconnecting state.")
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
	if mode != "run" {
		return fmt.Errorf("unknown mode %q (use pair, run, status or install)", mode)
	}

	flags := flag.NewFlagSet(mode, flag.ContinueOnError)
	defaultDir := defaultSmoothDir()
	dir := flags.String("dir", defaultDir, "credential directory")
	port := flags.String("port", gatewayPort, "peer gateway TCP port")
	logLevelFlag := flags.String("log-level", "", "log level: debug, info, warn, error (default info)")
	var vpn, tailscale, lan, order *string
	var traceDiscovery, requestLocalNetwork, hostOnly, clientOnly bool
	flags.BoolVar(&hostOnly, "host-only", false, "only accept inbound connections (for boot-time daemon)")
	flags.BoolVar(&clientOnly, "client-only", false, "only open outbound local proxy without listening on gateway port")
	if runtime.GOOS == "darwin" {
		flags.BoolVar(&requestLocalNetwork, "request-local-network", false, "check local network access at startup")
	}
	flags.BoolVar(&traceDiscovery, "trace-discovery", os.Getenv("SMOOTH_TRACE_DISCOVERY") == "1", "log discovery replies and connection attempts")
	order = flags.String("priority", defaultPriority, "comma-separated paths to try in order")
	lan = flags.String("lan", "", "optional peer LAN IPv4 for networks blocking discovery")
	vpn = flags.String("openvpn", "", "peer OpenVPN IP or DNS name")
	tailscale = flags.String("tailscale", "", "override the paired peer Tailscale address")

	if err := flags.Parse(args[1:]); err != nil {
		return err
	}
	if *logLevelFlag != "" {
		if err := setLogLevel(*logLevelFlag); err != nil {
			return err
		}
	}
	if traceDiscovery {
		_ = setLogLevel("debug")
	}
	if flags.NArg() != 0 {
		return errors.New("unexpected positional arguments")
	}
	if *dir == "" {
		return errors.New("-dir is required")
	}
	if hostOnly && clientOnly {
		return errors.New("-host-only and -client-only cannot both be set")
	}
	dirSpecified := false
	flags.Visit(func(f *flag.Flag) { dirSpecified = dirSpecified || f.Name == "dir" })
	if !dirSpecified {
		if _, err := os.Stat(*dir); errors.Is(err, os.ErrNotExist) {
			if info, err := os.Stat(peerDirName); err == nil && info.IsDir() {
				*dir = peerDirName
			}
		}
	}
	number, err := strconv.Atoi(*port)
	if err != nil || number < 1 || number > 65535 {
		return errors.New("-port must be between 1 and 65535")
	}
	statusDir, err := sessionStatusDir()
	if err != nil {
		log.Printf("session status: %v", err)
	}

	enableHost := !clientOnly
	enableClient := !hostOnly

	var hostTLS, clientTLS *tls.Config
	var hostFP string
	var peerFPs []string
	if enableHost {
		hostTLS, err = tlsConfig(*dir, true)
		if err != nil {
			return err
		}
		hostFP, err = hostFingerprint(*dir, true)
		if err != nil {
			log.Printf("host fingerprint: %v", err)
		}
	}
	if enableClient {
		clientTLS, err = tlsConfig(*dir, false)
		if err != nil {
			return err
		}
		peerFPs, err = peerFingerprints(*dir)
		if err != nil {
			return fmt.Errorf("read peer fingerprints: %w", err)
		}
	}

	runInbound := func(ctx context.Context) error {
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
		stopBonjour := startBonjourAdvertiser(ctx, hostFP, number)
		defer stopBonjour()
		go func() {
			if err := respondDiscovery(discovery, hostFP); ctx.Err() == nil {
				logError("discovery listener failed: %v", err)
				listener.Close()
			}
		}()
		logInfo("host listening on TCP %s and UDP %s", *port, discoveryPort)
		hints := routeHints{openVPN: &linkAddresses{}, bridge: &linkAddresses{}}
		hints.openVPN.store(runningOpenVPNAddresses(ctx))
		hints.bridge.store(thunderboltAddresses())
		watchCtx, stopWatch := context.WithCancel(ctx)
		defer stopWatch()
		go watchRouteHints(watchCtx, hints, startNetworkChanges(watchCtx))
		sessions := &hostSessions{byID: make(map[sessionID]*hostSession), statusDir: statusDir, hints: hints, gatewayPort: uint16(number)}
		defer sessions.close()
		return accept(ctx, listener, 2*maxSessions, func(conn net.Conn) { serveHost(conn, hostTLS, sessions) })
	}

	if enableHost && !enableClient {
		return runInbound(ctx)
	}

	priority := strings.Split(*order, ",")
	seen := make(map[string]bool)
	for i, kind := range priority {
		kind = strings.TrimSpace(kind)
		switch kind {
		case "thunderbolt", "lan", "awdl", "openvpn", "tailscale":
		default:
			return fmt.Errorf("unknown path %q in -priority", kind)
		}
		if seen[kind] {
			return fmt.Errorf("duplicate path %q in -priority", kind)
		}
		seen[kind] = true
		priority[i] = kind
	}
	if *lan != "" {
		if net.ParseIP(*lan).To4() == nil {
			return errors.New("-lan requires an IPv4 address")
		}
	}

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	// Wait briefly at boot in case Smooth.app launches just ahead of local.smooth.pf.
	if !pfHelperAvailable() {
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) && ctx.Err() == nil {
			if pfHelperAvailable() {
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
	}
	if !pfHelperAvailable() {
		return errors.New("pf-helper is not running; run 'smooth install' first to enable transparent .local takeover")
	}
	transparentListener, err := net.Listen("tcp4", net.JoinHostPort(transparentLoopbackIP, transparentListenPort))
	if err != nil {
		return fmt.Errorf("listen %s:%s: %w", transparentLoopbackIP, transparentListenPort, err)
	}
	defer transparentListener.Close()
	logInfo("transparent proxy listening on %s:%s (all TCP ports)", transparentLoopbackIP, transparentListenPort)

	if len(peerFPs) > 0 {
		migrateLegacyPeerFiles(*dir, peerFPs[0])
	}
	loopbacks := ensurePeerLoopbacks(*dir, peerFPs)
	sharedNetChanges := startNetworkChanges(ctx)
	peersByIP := make(map[string]*routeConfig, len(peerFPs))
	var primaryRoutes *routeConfig
	var caches []*discoveryCache
	defer func() {
		for _, c := range caches {
			c.stop()
		}
	}()

	for i, fp := range peerFPs {
		lb := loopbacks[fp]
		if lb == "" {
			continue
		}
		if err := registerLoopbackIP(lb); err != nil {
			logWarn("register loopback %s for peer %s: %v", lb, fp, err)
			continue
		}
		var remote []path
		if *vpn != "" && i == 0 {
			remote = append(remote, path{kind: "openvpn", address: net.JoinHostPort(*vpn, *port)})
		}
		tailscaleAddresses := pairedTailscaleAddresses(*dir, fp)
		if *tailscale != "" && i == 0 {
			tailscaleAddresses = []string{*tailscale}
		}
		for _, address := range tailscaleAddresses {
			if address != "" {
				remote = append(remote, path{kind: "tailscale", address: net.JoinHostPort(address, *port)})
			}
		}

		hints := routeHints{
			openVPN:     &linkAddresses{},
			bridge:      &linkAddresses{},
			credDir:     *dir,
			fingerprint: fp,
		}
		hints.openVPN.store(pairedOpenVPN(*dir, fp))
		cache := newDiscoveryCache()
		cache.start(ctx, fp, traceDiscovery)
		caches = append(caches, cache)

		rc := &routeConfig{
			tls: pinPeerFingerprint(clientTLS, fp), port: *port, lan: *lan, remote: remote, priority: priority,
			statusDir: statusDir, lastRouteDir: *dir, fingerprint: fp, discovery: cache,
			hints: hints, network: sharedNetChanges, traceDiscovery: traceDiscovery,
		}
		peersByIP[lb] = rc
		if primaryRoutes == nil {
			primaryRoutes = rc
		}
		initialHost := pairedPeerHost(*dir, fp)
		go watchPeerAlias(ctx, *dir, fp, lb, statusDir, cache, initialHost)
	}
	if primaryRoutes == nil {
		return errors.New("no paired peers available for outbound routing")
	}

	totalWorkers := 1
	if enableHost {
		totalWorkers++
	}
	failures := make(chan error, totalWorkers)
	if enableHost {
		go func() {
			failures <- runInbound(ctx)
		}()
	}
	go func() {
		failures <- accept(ctx, transparentListener, 128, func(conn net.Conn) {
			tcpConn, ok := conn.(*net.TCPConn)
			if !ok {
				conn.Close()
				return
			}
			origIP, origPort, err := lookupOriginalDest(tcpConn)
			if err != nil {
				logError("transparent lookup failed for %s: %v", conn.RemoteAddr(), err)
				conn.Close()
				return
			}
			target := peersByIP[origIP]
			if target == nil {
				target = primaryRoutes
			}
			if err := target.serve(ctx, socketApplication(tcpConn), origPort); err != nil && ctx.Err() == nil {
				logWarn("%s:%d: %v", origIP, origPort, err)
			}
		})
	}()
	if requestLocalNetwork {
		go primaryRoutes.checkLocalNetwork(ctx)
	}
	err = <-failures
	cancel()
	for i := 1; i < totalWorkers; i++ {
		<-failures
	}
	return err
}

func watchPeerAlias(ctx context.Context, credDir, fingerprint, loopbackIP, statusDir string, cache *discoveryCache, initialHost string) {
	var currentHost string
	var stopHost func()
	var st *aliasStatus

	switchHost := func(host string) {
		host = normalizeLocalAlias(host)
		if host == "" || strings.EqualFold(host, currentHost) {
			return
		}
		if st != nil {
			st.close()
			st = nil
		}
		if stopHost != nil {
			stopHost()
			stopHost = nil
		}
		fn, ok := startLocalAlias(ctx, host, loopbackIP)
		if !ok {
			currentHost = ""
			return
		}
		stopHost = fn
		currentHost = host
		st = startAliasStatus(statusDir, host, loopbackIP, "transparent all TCP ports")
	}

	defer func() {
		if st != nil {
			st.close()
		}
		if stopHost != nil {
			stopHost()
		}
	}()

	if initialHost != "" {
		switchHost(initialHost)
	}
	if cache == nil {
		<-ctx.Done()
		return
	}
	for {
		if host := cache.resolvedPeerHost(); host != "" && !strings.EqualFold(host, currentHost) {
			savePeerHost(credDir, fingerprint, host)
			switchHost(host)
		}
		changed := cache.changed()
		select {
		case <-ctx.Done():
			return
		case <-changed:
		}
	}
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer stop()
	if err := run(ctx, os.Args[1:]); err != nil && !errors.Is(err, flag.ErrHelp) && !errors.Is(err, context.Canceled) {
		log.Fatal(err)
	}
}
