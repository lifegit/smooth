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
	"sync"
	"time"
)

const (
	sessionMarker      = 0x80
	linkStatusProtocol = "smooth-link-status/1"
	maxSessions        = 128
	upgradeInterval    = 15 * time.Second
)

const (
	sessionRejected byte = iota
	sessionAccepted
	sessionMissing
)

// Index zero is reserved for peers that do not report a link kind.
var linkNames = [...]string{"", "thunderbolt", "lan", "openvpn", "tailscale"}

type sessionID [16]byte

type attachRequest struct {
	id         sessionID
	service    byte
	generation uint64
	resume     bool
}

func (r attachRequest) encode() [27]byte {
	var packet [27]byte
	packet[0], packet[2] = sessionMarker, r.service
	if r.resume {
		packet[1] = 1
	}
	copy(packet[3:19], r.id[:])
	binary.BigEndian.PutUint64(packet[19:], r.generation)
	return packet
}

func readAttach(r io.Reader, withLinkStatus bool) (attachRequest, string, error) {
	var packet [26]byte
	if _, err := io.ReadFull(r, packet[:]); err != nil {
		return attachRequest{}, "", err
	}
	generation := binary.BigEndian.Uint64(packet[18:])
	if packet[0] > 1 || generation == 0 {
		return attachRequest{}, "", errors.New("invalid session request")
	}
	kind := "unknown"
	if withLinkStatus {
		var code [1]byte
		if _, err := io.ReadFull(r, code[:]); err != nil {
			return attachRequest{}, "", err
		}
		if code[0] == 0 || int(code[0]) >= len(linkNames) {
			return attachRequest{}, "", errors.New("invalid link kind")
		}
		kind = linkNames[code[0]]
	}
	return attachRequest{sessionID(packet[2:18]), packet[1], generation, packet[0] == 1}, kind, nil
}

type hostSession struct {
	service byte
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
	mu        sync.Mutex
	byID      map[sessionID]*hostSession
	statusDir string
	cleanup   sync.WaitGroup
	hints     routeHints
}

func (h *hostSessions) findOrCreate(req attachRequest) (*hostSession, byte) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if existing, ok := h.byID[req.id]; ok {
		if existing.service != req.service {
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
	for _, service := range services {
		if service.id != req.service {
			continue
		}
		local, err := dialBackend(service)
		if err != nil {
			log.Printf("%s backend: %v", service.name, err)
			return nil, sessionRejected
		}
		s := &hostSession{
			service:     req.service,
			wireSession: newWireSession(context.Background(), socketApplication(local)),
			status:      startSessionStatus(h.statusDir, req.id, hostRole, service.name),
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
	return nil, sessionRejected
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
	req, kind, err := readAttach(peer, reportsLinkStatus(peer))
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

func (h *hostSessions) trackLegacy(peer net.Conn, service string) *sessionStatus {
	var id sessionID
	if _, err := rand.Read(id[:]); err != nil {
		return nil
	}
	status := startSessionStatus(h.statusDir, id, hostRole, service)
	status.update("connected", path{kind: "unknown", address: peer.RemoteAddr().String()})
	return status
}

type routeConfig struct {
	tls            *tls.Config
	port, lan      string
	remote         []path
	priority       []string
	statusDir      string
	hints          routeHints
	network        *networkChanges
	traceDiscovery bool
}

func (r routeConfig) candidates(kind string) []path {
	var candidates []path
	if kind == "thunderbolt" || kind == "lan" {
		candidates = localPaths(kind, r.port, r.traceDiscovery)
	}
	if kind == "thunderbolt" && len(candidates) == 0 {
		if addresses := r.hints.bridge.load(); addresses != "" {
			candidates = advertisedBridgePaths(links(), addresses, r.port)
		}
	}
	if kind == "lan" && r.lan != "" {
		candidates = append(candidates, manualLANPaths(r.lan, r.port)...)
	}
	for _, candidate := range r.remote {
		if candidate.kind == kind {
			candidates = append(candidates, candidate)
		}
	}
	if kind == "openvpn" && len(candidates) == 0 {
		for _, address := range parseLinkAddresses(r.hints.openVPN.load()) {
			candidates = append(candidates, path{kind: kind, address: net.JoinHostPort(address, r.port)})
		}
	}
	return candidates
}

func reportsLinkStatus(conn *tls.Conn) bool {
	protocol := conn.ConnectionState().NegotiatedProtocol
	return protocol == linkStatusProtocol || protocol == openVPNProtocol || protocol == routeHintsProtocol
}

func attachRemote(ctx context.Context, conn *tls.Conn, req attachRequest, kind string) error {
	deadline := time.Now().Add(2 * time.Second)
	if limit, ok := ctx.Deadline(); ok && limit.Before(deadline) {
		deadline = limit
	}
	conn.SetDeadline(deadline)
	packet := req.encode()
	handshake := packet[:]
	if reportsLinkStatus(conn) {
		for code := 1; code < len(linkNames); code++ {
			if linkNames[code] == kind {
				handshake = append(handshake, byte(code))
				break
			}
		}
		if len(handshake) == len(packet) {
			return errors.New("cannot report an unknown link kind")
		}
	}
	if err := writeAll(conn, handshake); err != nil {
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

func (r routeConfig) establish(ctx context.Context, req *attachRequest, limit int) (*tls.Conn, path, int, error) {
	var lastErr error
	for rank, kind := range r.priority[:limit] {
		if err := ctx.Err(); err != nil {
			return nil, path{}, 0, err
		}
		candidates := r.candidates(kind)
		if len(candidates) == 0 {
			continue
		}
		if r.traceDiscovery {
			for _, candidate := range candidates {
				log.Printf("probe %s: TCP/TLS to %s", kind, candidate.address)
			}
		}
		conn, chosen, err := choosePath(ctx, candidates, r.tls)
		if err == nil {
			req.generation++
			err = attachRemote(ctx, conn, *req, chosen.kind)
			if err == nil {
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
	if lastErr != nil {
		return nil, path{}, 0, fmt.Errorf("no reachable path: %w", lastErr)
	}
	return nil, path{}, 0, errors.New("no reachable path")
}

func (r routeConfig) serve(ctx context.Context, app application, service service) error {
	defer app.close()
	req := attachRequest{service: service.id}
	if _, err := rand.Read(req.id[:]); err != nil {
		return err
	}
	status := startSessionStatus(r.statusDir, req.id, clientRole, service.name)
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
		log.Printf("%s via %s %s", service.name, chosen.kind, chosen.address)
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

// Probe better paths on network changes and periodically when none are reported.
func (r routeConfig) monitor(ctx context.Context, req *attachRequest, rank int, done <-chan error, status *sessionStatus) (*tls.Conn, path, int, error) {
	ticker := time.NewTicker(upgradeInterval)
	defer ticker.Stop()
	networkChanged := r.network.changed()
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
		case <-openVPNChanged:
			openVPNChanged = r.hints.openVPN.changed()
		case <-bridgeChanged:
			bridgeChanged = r.hints.bridge.changed()
		case <-ticker.C:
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
