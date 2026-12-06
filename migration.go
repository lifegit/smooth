package main

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"strconv"
	"sync"
	"time"
)

const (
	sessionMarker  = 0x80
	smoothProtocol = "smooth/2"
	maxSessions    = 128
)

const (
	sessionRejected byte = iota
	sessionAccepted
	sessionMissing
)

// Index zero is reserved for peers that do not report a link kind.
var linkNames = [...]string{"", "thunderbolt", "lan", "openvpn", "tailscale", "awdl"}

type sessionID [16]byte

type attachRequest struct {
	id         sessionID
	targetPort uint16
	generation uint64
	resume     bool
}

func (r attachRequest) encode(linkCode byte) [29]byte {
	var packet [29]byte
	packet[0] = sessionMarker
	if r.resume {
		packet[1] = 1
	}
	binary.BigEndian.PutUint16(packet[2:4], r.targetPort)
	copy(packet[4:20], r.id[:])
	binary.BigEndian.PutUint64(packet[20:28], r.generation)
	packet[28] = linkCode
	return packet
}

func readAttach(r io.Reader) (attachRequest, string, error) {
	var packet [28]byte
	if _, err := io.ReadFull(r, packet[:]); err != nil {
		return attachRequest{}, "", err
	}
	targetPort := binary.BigEndian.Uint16(packet[1:3])
	generation := binary.BigEndian.Uint64(packet[19:27])
	linkCode := packet[27]
	if packet[0] > 1 || targetPort == 0 || generation == 0 || linkCode == 0 || int(linkCode) >= len(linkNames) {
		return attachRequest{}, "", errors.New("invalid session request")
	}
	return attachRequest{
		id:         sessionID(packet[3:19]),
		targetPort: targetPort,
		generation: generation,
		resume:     packet[0] == 1,
	}, linkNames[linkCode], nil
}

type hostSession struct {
	targetPort uint16
	*wireSession
	statusMu sync.Mutex
	status   *sessionStatus
}

func (s *hostSession) attachLink(conn net.Conn, generation uint64, kind string) bool {
	s.statusMu.Lock()
	defer s.statusMu.Unlock()
	if !s.attach(conn, generation) {
		return false
	}
	s.status.update("connected", path{kind: kind, address: conn.RemoteAddr().String()})
	return true
}

func (s *hostSession) detachLink(conn net.Conn) bool {
	s.statusMu.Lock()
	defer s.statusMu.Unlock()
	if !s.detach(conn) || s.ctx.Err() != nil {
		return false
	}
	s.status.update("reconnecting", path{})
	return true
}

type hostSessions struct {
	mu          sync.Mutex
	byID        map[sessionID]*hostSession
	statusDir   string
	cleanup     sync.WaitGroup
	hints       routeHints
	gatewayPort uint16
}

func (h *hostSessions) findOrCreate(req attachRequest) (*hostSession, byte) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if existing, ok := h.byID[req.id]; ok {
		if existing.targetPort != req.targetPort {
			return nil, sessionRejected
		}
		if existing.ctx.Err() != nil {
			return nil, sessionMissing
		}
		return existing, sessionAccepted
	}
	if req.resume {
		return nil, sessionMissing
	}
	if len(h.byID) >= maxSessions {
		return nil, sessionRejected
	}
	if req.targetPort == 0 || (h.gatewayPort != 0 && req.targetPort == h.gatewayPort) {
		return nil, sessionRejected
	}
	local, err := dialBackend(req.targetPort)
	if err != nil {
		logWarn(":%d backend: %v", req.targetPort, err)
		return nil, sessionRejected
	}
	s := &hostSession{
		targetPort:  req.targetPort,
		wireSession: newWireSession(context.Background(), socketApplication(local)),
		status:      startSessionStatus(h.statusDir, req.id, hostRole, strconv.Itoa(int(req.targetPort))),
	}
	h.byID[req.id] = s
	h.cleanup.Add(1)
	go func() {
		defer h.cleanup.Done()
		<-s.ctx.Done()
		s.statusMu.Lock()
		s.status.close()
		s.statusMu.Unlock()
		h.mu.Lock()
		delete(h.byID, req.id)
		h.mu.Unlock()
	}()
	return s, sessionAccepted
}

func (h *hostSessions) close() {
	h.mu.Lock()
	for _, s := range h.byID {
		s.cancel()
	}
	h.mu.Unlock()
	h.cleanup.Wait()
}

func (h *hostSessions) handle(peer *tls.Conn) {
	req, kind, err := readAttach(peer)
	if err != nil {
		return
	}
	s, status := h.findOrCreate(req)
	if status != sessionAccepted {
		writeAll(peer, []byte{status})
		return
	}
	if !s.attachLink(peer, req.generation, kind) {
		writeAll(peer, []byte{sessionRejected})
		return
	}
	if err := writeAll(peer, []byte{sessionAccepted}); err == nil {
		peer.SetDeadline(time.Time{})
		if errors.Is(s.runLink(peer, false, h.hints), errSessionComplete) {
			s.cancel()
			return
		}
	}
	if !s.detachLink(peer) {
		return
	}
	// A newer attached link invalidates this timer.
	time.AfterFunc(hostRetention, func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.generation == req.generation && s.link == nil {
			s.cancel()
		}
	})
}

type routeConfig struct {
	tls            *tls.Config
	port, lan      string
	remote         []path
	priority       []string
	statusDir      string
	lastRouteDir   string
	fingerprint    string
	discovery      *discoveryCache
	hints          routeHints
	network        *networkChanges
	traceDiscovery bool
}

func appendUniquePaths(dst []path, seen map[string]bool, items ...path) []path {
	for _, item := range items {
		key := fmt.Sprintf("%s|%d|%s", item.kind, item.link.index, item.address)
		if seen[key] {
			continue
		}
		seen[key] = true
		dst = append(dst, item)
	}
	return dst
}

func (r routeConfig) awdlRank() int {
	for i, kind := range r.priority {
		if kind == "awdl" {
			return i
		}
	}
	return -1
}

func (r routeConfig) candidates(kind string) []path {
	var candidates []path
	seen := make(map[string]bool)

	if kind == "thunderbolt" || kind == "lan" || kind == "awdl" {
		if r.discovery != nil {
			candidates = appendUniquePaths(candidates, seen, r.discovery.paths(kind, r.port)...)
		}
	}
	if record, ok := loadLastRoute(r.lastRouteDir, r.fingerprint); ok {
		if saved, ok := savedRouteToPath(record, kind); ok {
			candidates = appendUniquePaths(candidates, seen, saved)
		}
	}
	if (kind == "thunderbolt" || kind == "lan") && (r.discovery == nil || !r.discovery.bonjourActive() || len(candidates) == 0) {
		candidates = appendUniquePaths(candidates, seen, localPaths(kind, r.port, r.fingerprint, r.traceDiscovery)...)
	}
	if kind == "thunderbolt" && len(candidates) == 0 {
		if addresses := r.hints.bridge.load(); addresses != "" {
			candidates = appendUniquePaths(candidates, seen, advertisedBridgePaths(links(), addresses, r.port)...)
		}
	}
	if kind == "lan" && r.lan != "" {
		candidates = appendUniquePaths(candidates, seen, manualLANPaths(r.lan, r.port)...)
	}
	for _, candidate := range r.remote {
		if candidate.kind == kind {
			candidates = appendUniquePaths(candidates, seen, candidate)
		}
	}
	if kind == "openvpn" && len(candidates) == 0 {
		for _, address := range parseLinkAddresses(r.hints.openVPN.load()) {
			candidates = appendUniquePaths(candidates, seen, path{kind: kind, address: net.JoinHostPort(address, r.port)})
		}
	}
	return candidates
}

func attachRemote(ctx context.Context, conn *tls.Conn, req attachRequest, kind string) error {
	deadline := time.Now().Add(2 * time.Second)
	if limit, ok := ctx.Deadline(); ok && limit.Before(deadline) {
		deadline = limit
	}
	conn.SetDeadline(deadline)
	var linkCode byte
	for code := 1; code < len(linkNames); code++ {
		if linkNames[code] == kind {
			linkCode = byte(code)
			break
		}
	}
	if linkCode == 0 {
		return errors.New("cannot report an unknown link kind")
	}
	packet := req.encode(linkCode)
	if err := writeAll(conn, packet[:]); err != nil {
		return err
	}
	var response [1]byte
	if _, err := io.ReadFull(conn, response[:]); err != nil {
		return err
	}
	switch response[0] {
	case sessionAccepted:
		return conn.SetDeadline(time.Time{})
	case sessionMissing:
		return errSessionMissing
	default:
		return errors.New("host rejected the session")
	}
}

func (r routeConfig) waitForAWDL(ctx context.Context) {
	if r.discovery == nil || !r.discovery.bonjourActive() {
		return
	}
	r.discovery.setAWDLEnabled(true)
	if len(r.discovery.paths("awdl", r.port)) > 0 {
		return
	}
	timer := time.NewTimer(600 * time.Millisecond)
	defer timer.Stop()
	for {
		changed := r.discovery.changed()
		if len(r.discovery.paths("awdl", r.port)) > 0 {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			return
		case <-changed:
		}
	}
}

func (r routeConfig) updateAWDLState(rank int) {
	if r.discovery == nil || !r.discovery.bonjourActive() {
		return
	}
	awdlRank := r.awdlRank()
	if awdlRank < 0 {
		r.discovery.setAWDLEnabled(false)
		return
	}
	if rank < awdlRank {
		// Already on a higher-priority link (thunderbolt or lan); keep P2P off to avoid Wi-Fi channel hopping.
		r.discovery.setAWDLEnabled(false)
	} else {
		// Running on awdl or a lower-priority link (openvpn/tailscale); keep P2P active to stay on or upgrade to awdl.
		r.discovery.setAWDLEnabled(true)
	}
}

// splitLANCandidates partitions LAN paths into wired (Ethernet) first, then Wi-Fi,
// so wired Ethernet is always tried before Wi-Fi when both are connected.
func splitLANCandidates(candidates []path) [][]path {
	wifi := wifiInterfaceName()
	if wifi == "" || len(candidates) <= 1 {
		return [][]path{candidates}
	}
	var wired, wireless []path
	for _, c := range candidates {
		if c.link.name == wifi {
			wireless = append(wireless, c)
		} else {
			wired = append(wired, c)
		}
	}
	if len(wired) == 0 || len(wireless) == 0 {
		return [][]path{candidates}
	}
	return [][]path{wired, wireless}
}

func (r routeConfig) establish(ctx context.Context, req *attachRequest, limit int) (*tls.Conn, path, int, error) {
	var lastErr error
	for rank, kind := range r.priority[:limit] {
		if err := ctx.Err(); err != nil {
			return nil, path{}, 0, err
		}
		if kind == "awdl" {
			r.waitForAWDL(ctx)
		}
		candidates := r.candidates(kind)
		if len(candidates) == 0 {
			continue
		}
		batches := [][]path{candidates}
		if kind == "lan" {
			batches = splitLANCandidates(candidates)
		}
		for _, batch := range batches {
			if r.traceDiscovery {
				for _, candidate := range batch {
					log.Printf("probe %s: TCP/TLS to %s", kind, candidate.address)
				}
			}
			conn, chosen, err := choosePath(ctx, batch, r.tls)
			if err == nil {
				req.generation++
				err = attachRemote(ctx, conn, *req, chosen.kind)
				if err == nil {
					saveLastRoute(r.lastRouteDir, r.fingerprint, chosen)
					r.updateAWDLState(rank)
					return conn, chosen, rank, nil
				}
				closeLink(conn)
				if errors.Is(err, errSessionMissing) {
					return nil, path{}, 0, err
				}
			}
			if r.traceDiscovery {
				log.Printf("probe %s failed: %v", kind, err)
			}
			lastErr = fmt.Errorf("%s: %w", kind, err)
		}
	}
	if lastErr != nil {
		return nil, path{}, 0, fmt.Errorf("no reachable path: %w", lastErr)
	}
	return nil, path{}, 0, errors.New("no reachable path")
}

func (r routeConfig) serve(ctx context.Context, app application, targetPort uint16) error {
	defer app.close()
	req := attachRequest{targetPort: targetPort}
	if _, err := rand.Read(req.id[:]); err != nil {
		return err
	}
	portLabel := strconv.Itoa(int(targetPort))
	status := startSessionStatus(r.statusDir, req.id, clientRole, portLabel)
	defer status.close()
	conn, chosen, rank, err := r.establish(ctx, &req, len(r.priority))
	if err != nil {
		return err
	}
	s := newWireSession(ctx, app)
	defer s.cancel()
	req.resume = true

	for {
		if !s.attach(conn, req.generation) {
			closeLink(conn)
			return s.ctx.Err()
		}
		status.update("connected", chosen)
		if req.generation == 1 {
			logDebug(":%d connected via %s %s", targetPort, chosen.kind, chosen.address)
		} else {
			logInfo(":%d migrated to %s %s", targetPort, chosen.kind, chosen.address)
		}
		done := make(chan error, 1)
		go func(link *tls.Conn) {
			err := s.runLink(link, true, r.hints)
			s.detach(link)
			done <- err
		}(conn)

		next, candidate, nextRank, err := r.monitor(s.ctx, &req, rank, done, status)
		if errors.Is(err, errSessionComplete) {
			return nil
		}
		if err != nil {
			return err
		}
		conn, chosen, rank = next, candidate, nextRank
	}
}

// Probe better paths purely on network, discovery, and peer route-hint events.
func (r routeConfig) monitor(ctx context.Context, req *attachRequest, rank int, done <-chan error, status *sessionStatus) (*tls.Conn, path, int, error) {
	networkChanged := r.network.changed()
	discoveryChanged := r.discovery.changed()
	openVPNChanged := r.hints.openVPN.changed()
	bridgeChanged := r.hints.bridge.changed()
	for {
		select {
		case <-ctx.Done():
			return nil, path{}, 0, ctx.Err()
		case err := <-done:
			if errors.Is(err, errSessionComplete) {
				return nil, path{}, 0, err
			}
			status.update("reconnecting", path{})
			return r.reconnect(ctx, req)
		case <-networkChanged:
			networkChanged = r.network.changed()
		case <-discoveryChanged:
			discoveryChanged = r.discovery.changed()
		case <-openVPNChanged:
			openVPNChanged = r.hints.openVPN.changed()
		case <-bridgeChanged:
			bridgeChanged = r.hints.bridge.changed()
		}

		if rank == 0 {
			continue
		}
		conn, chosen, nextRank, err := r.establish(ctx, req, rank)
		if err != nil {
			continue
		}
		select {
		case previousErr := <-done:
			if errors.Is(previousErr, errSessionComplete) {
				closeLink(conn)
				return nil, path{}, 0, previousErr
			}
		default:
		}
		return conn, chosen, nextRank, nil
	}
}

func (r routeConfig) reconnect(parent context.Context, req *attachRequest) (*tls.Conn, path, int, error) {
	ctx, cancel := context.WithTimeout(parent, resumeTimeout)
	defer cancel()
	for {
		conn, chosen, rank, err := r.establish(ctx, req, len(r.priority))
		if err == nil || errors.Is(err, errSessionMissing) {
			return conn, chosen, rank, err
		}
		select {
		case <-ctx.Done():
			return nil, path{}, 0, fmt.Errorf("session could not resume: %w", ctx.Err())
		case <-time.After(500 * time.Millisecond):
		}
	}
}
