package main

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"time"
)

const (
	frameSize       = 32 * 1024
	frameHeaderSize = 21
	frameWindow     = 64
	heartbeat       = time.Second
	linkTimeout     = 4 * heartbeat
	resumeTimeout   = 30 * time.Second
	hostRetention   = 45 * time.Second
)

const (
	pulse byte = iota
	data
	end
	finish
	openVPNAdvertisement
)

type frame struct {
	kind byte
	seq  uint64
	body []byte
}

type application struct {
	io.Reader
	io.Writer
	closeWrite func() error
	close      func() error
}

func socketApplication(conn stream) application {
	return application{conn, conn, conn.CloseWrite, conn.Close}
}

type wireSession struct {
	ctx    context.Context
	cancel context.CancelFunc
	app    application

	mu         sync.Mutex
	changed    chan struct{}
	link       net.Conn
	generation uint64
	queue      []frame
	sent       uint64
	acked      uint64
	incoming   []frame
	received   uint64
	delivered  uint64
	endSent    bool
	endSeen    bool
	endWritten bool
}

func newWireSession(parent context.Context, app application) *wireSession {
	ctx, cancel := context.WithCancel(parent)
	s := &wireSession{ctx: ctx, cancel: cancel, app: app, changed: make(chan struct{})}
	go s.readApplication()
	go s.writeApplication()
	go func() {
		<-ctx.Done()
		app.close()
	}()
	return s
}

// notify wakes both link pumps and application pumps after a state change.
func (s *wireSession) notify() {
	close(s.changed)
	s.changed = make(chan struct{})
}

func (s *wireSession) enqueue(kind byte, body []byte) bool {
	for {
		s.mu.Lock()
		if s.ctx.Err() != nil {
			s.mu.Unlock()
			return false
		}
		if len(s.queue) < frameWindow {
			s.sent++
			s.queue = append(s.queue, frame{kind, s.sent, body})
			s.endSent = kind == end
			s.notify()
			s.mu.Unlock()
			return true
		}
		changed := s.changed
		s.mu.Unlock()
		select {
		case <-changed:
		case <-s.ctx.Done():
			return false
		}
	}
}

func (s *wireSession) readApplication() {
	buffer := make([]byte, frameSize)
	for {
		n, err := s.app.Read(buffer)
		if n > 0 && !s.enqueue(data, append([]byte(nil), buffer[:n]...)) {
			return
		}
		if errors.Is(err, io.EOF) {
			s.enqueue(end, nil)
			return
		}
		if err != nil {
			s.cancel()
			return
		}
	}
}

func (s *wireSession) writeApplication() {
	for {
		s.mu.Lock()
		changed := s.changed
		if len(s.incoming) == 0 {
			s.mu.Unlock()
			select {
			case <-changed:
				continue
			case <-s.ctx.Done():
				return
			}
		}
		f := s.incoming[0]
		s.incoming[0] = frame{}
		s.incoming = s.incoming[1:]
		s.mu.Unlock()

		var err error
		if f.kind == end {
			err = s.app.closeWrite()
		} else {
			err = writeAll(s.app, f.body)
		}
		if err != nil {
			s.cancel()
			return
		}
		s.mu.Lock()
		s.delivered = f.seq
		s.endWritten = f.kind == end
		s.notify()
		s.mu.Unlock()
		if f.kind == end {
			return
		}
	}
}

func writeAll(w io.Writer, body []byte) error {
	for len(body) != 0 {
		n, err := w.Write(body)
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		body = body[n:]
	}
	return nil
}

func writeFrame(w io.Writer, scratch []byte, f frame, ack uint64) error {
	// Keep the header and payload in one TLS write for small interactive messages.
	packet := scratch[:frameHeaderSize+len(f.body)]
	packet[0] = f.kind
	binary.BigEndian.PutUint64(packet[1:9], f.seq)
	binary.BigEndian.PutUint64(packet[9:17], ack)
	binary.BigEndian.PutUint32(packet[17:21], uint32(len(f.body)))
	copy(packet[frameHeaderSize:], f.body)
	return writeAll(w, packet)
}

func readFrame(r io.Reader, header []byte, acceptOpenVPN bool) (frame, uint64, error) {
	if _, err := io.ReadFull(r, header); err != nil {
		return frame{}, 0, err
	}
	kind := header[0]
	size := binary.BigEndian.Uint32(header[17:21])
	seq := binary.BigEndian.Uint64(header[1:9])
	switch kind {
	case data:
		if size == 0 || size > frameSize || seq == 0 {
			return frame{}, 0, errors.New("invalid data frame")
		}
	case openVPNAdvertisement:
		if !acceptOpenVPN || size > maxOpenVPNHint || seq != 0 {
			return frame{}, 0, errors.New("invalid OpenVPN advertisement")
		}
	case pulse, end, finish:
		if size != 0 || (kind == end) != (seq != 0) {
			return frame{}, 0, errors.New("invalid control frame")
		}
	default:
		return frame{}, 0, errors.New("unknown frame")
	}
	f := frame{kind: kind, seq: seq, body: make([]byte, size)}
	_, err := io.ReadFull(r, f.body)
	return f, binary.BigEndian.Uint64(header[9:17]), err
}

func (s *wireSession) applyFrame(conn net.Conn, f frame, ack uint64, client bool, openVPN *openVPNAddresses) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.link != conn || s.ctx.Err() != nil {
		return context.Canceled
	}
	if ack > s.sent {
		return errors.New("invalid acknowledgement")
	}
	if ack > s.acked {
		count := int(ack - s.acked)
		clear(s.queue[:count])
		s.queue = s.queue[count:]
		s.acked = ack
		s.notify()
	}
	if f.kind == openVPNAdvertisement {
		if openVPN != nil {
			openVPN.store(strings.Join(parseOpenVPNAddresses(string(f.body)), ","))
		}
		return nil
	}
	if f.kind == finish {
		if client || !s.endSeen || !s.endSent || ack != s.sent {
			return errors.New("unexpected session completion")
		}
		return errSessionComplete
	}
	if f.kind == pulse || f.seq <= s.received {
		return nil
	}
	if f.seq != s.received+1 || s.endSeen || len(s.incoming) >= frameWindow {
		return errors.New("unexpected frame sequence")
	}
	s.incoming = append(s.incoming, f)
	s.received = f.seq
	s.endSeen = f.kind == end
	s.notify()
	return nil
}

func (s *wireSession) readLink(conn net.Conn, client, acceptOpenVPN bool, openVPN *openVPNAddresses) error {
	var header [frameHeaderSize]byte
	for {
		conn.SetReadDeadline(time.Now().Add(linkTimeout))
		f, ack, err := readFrame(conn, header[:], acceptOpenVPN)
		if err != nil {
			return err
		}
		if err := s.applyFrame(conn, f, ack, client, openVPN); err != nil {
			return err
		}
	}
}

var errSessionComplete = errors.New("session complete")

func (s *wireSession) writeLink(ctx context.Context, conn net.Conn, client bool, openVPN *openVPNAddresses) error {
	ticker := time.NewTicker(heartbeat)
	defer ticker.Stop()
	var cursor, lastAck uint64
	ping := true
	var lastAdvertisement string
	advertised := false
	packet := make([]byte, frameHeaderSize+frameSize)
	for {
		var openVPNChanged <-chan struct{}
		if !client {
			openVPNChanged = openVPN.changed()
		}
		s.mu.Lock()
		if s.link != conn {
			s.mu.Unlock()
			return context.Canceled
		}
		ack, changed := s.delivered, s.changed
		if cursor < s.acked {
			cursor = s.acked
		}
		complete := client && s.endWritten && s.endSent && s.acked == s.sent
		var next frame
		if cursor < s.sent {
			next = s.queue[cursor-s.acked]
		}
		s.mu.Unlock()

		if complete {
			conn.SetWriteDeadline(time.Now().Add(linkTimeout))
			if err := writeFrame(conn, packet, frame{kind: finish}, ack); err != nil {
				return err
			}
			return errSessionComplete
		}
		if !client && openVPN != nil {
			value := openVPN.load()
			if len(value) <= maxOpenVPNHint && (!advertised || value != lastAdvertisement) {
				conn.SetWriteDeadline(time.Now().Add(linkTimeout))
				if err := writeFrame(conn, packet, frame{kind: openVPNAdvertisement, body: []byte(value)}, ack); err != nil {
					return err
				}
				lastAdvertisement, advertised = value, true
				lastAck = ack
			}
		}
		if next.kind != pulse || lastAck != ack || ping {
			conn.SetWriteDeadline(time.Now().Add(linkTimeout))
			if err := writeFrame(conn, packet, next, ack); err != nil {
				return err
			}
			if next.kind != pulse {
				cursor = next.seq
			}
			lastAck, ping = ack, false
			continue
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-changed:
		case <-openVPNChanged:
		case <-ticker.C:
			ping = true
		}
	}
}

// Links can be replaced independently of the application sockets.
func (s *wireSession) attach(conn net.Conn, generation uint64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ctx.Err() != nil || generation <= s.generation {
		return false
	}
	previous := s.link
	s.generation, s.link = generation, conn
	s.notify()
	if previous != nil {
		closeLink(previous)
	}
	return true
}

func (s *wireSession) detach(conn net.Conn) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.link != conn {
		return false
	}
	s.link = nil
	s.notify()
	return true
}

func closeLink(conn net.Conn) {
	// Abort the transport immediately, including a TLS write already in progress.
	if tlsConn, ok := conn.(interface{ NetConn() net.Conn }); ok {
		conn = tlsConn.NetConn()
	}
	conn.Close()
}

func (s *wireSession) runLink(conn *tls.Conn, client bool, openVPN *openVPNAddresses) error {
	ctx, cancel := context.WithCancel(s.ctx)
	defer cancel()
	defer closeLink(conn)
	withOpenVPN := conn.ConnectionState().NegotiatedProtocol == openVPNProtocol
	if !withOpenVPN {
		openVPN = nil
	}
	results := make(chan error, 2)
	go func() { results <- s.readLink(conn, client, client && withOpenVPN, openVPN) }()
	go func() { results <- s.writeLink(ctx, conn, client, openVPN) }()
	var err error
	select {
	case err = <-results:
	case <-s.ctx.Done():
		err = s.ctx.Err()
	}
	return err
}

var errSessionMissing = errors.New("host no longer has this session")
