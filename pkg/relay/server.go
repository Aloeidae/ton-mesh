package relay

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Aloeidae/ton-mesh/pkg/types"
)

const (
	defaultAcceptTimeout     = 15 * time.Second
	defaultHandshakeTimeout  = 10 * time.Second
	defaultMaxPendingPerPeer = 32
	defaultMaxTotalPending   = 1024
)

type RelayStats struct {
	RegisteredPeers int
	ActiveSessions  int64
	TotalSessions   uint64
	BytesRelayed    uint64
}

type registeredPeer struct {
	id      types.ADNLID
	conn    net.Conn
	writeMu sync.Mutex
}

func (p *registeredPeer) sendIncoming(sourceID types.ADNLID, sessionID uint64) error {
	var frame [1 + 32 + 8]byte
	frame[0] = MsgIncoming
	copy(frame[1:33], sourceID[:])
	binary.BigEndian.PutUint64(frame[33:41], sessionID)

	p.writeMu.Lock()
	defer p.writeMu.Unlock()
	_ = p.conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_, err := p.conn.Write(frame[:])
	_ = p.conn.SetWriteDeadline(time.Time{})
	return err
}

type pendingSession struct {
	targetID types.ADNLID
	acceptCh chan net.Conn
}

// Server splices TCP streams between registered peers without inspecting payloads.
type Server struct {
	listenAddr        string
	maxPendingPerPeer int
	maxTotalPending   int

	mu       sync.Mutex
	acl      types.ACLProvider
	ln       net.Listener
	started  bool
	closed   bool
	cancel   context.CancelFunc
	peers    map[types.ADNLID]*registeredPeer
	pending  map[uint64]*pendingSession
	active   map[net.Conn]struct{}
	wg       sync.WaitGroup

	activeSessions atomic.Int64
	totalSessions  atomic.Uint64
	bytesRelayed   atomic.Uint64
}

func NewServer(listenAddr string) *Server {
	return &Server{
		listenAddr:        listenAddr,
		maxPendingPerPeer: defaultMaxPendingPerPeer,
		maxTotalPending:   defaultMaxTotalPending,
		peers:             make(map[types.ADNLID]*registeredPeer),
		pending:           make(map[uint64]*pendingSession),
		active:            make(map[net.Conn]struct{}),
	}
}

func (s *Server) SetACL(acl types.ACLProvider) {
	s.mu.Lock()
	s.acl = acl
	s.mu.Unlock()
}

func (s *Server) SetPendingLimits(perPeer, total int) {
	s.mu.Lock()
	if perPeer > 0 {
		s.maxPendingPerPeer = perPeer
	}
	if total > 0 {
		s.maxTotalPending = total
	}
	s.mu.Unlock()
}

func (s *Server) checkACL(ctx context.Context, id types.ADNLID) bool {
	s.mu.Lock()
	acl := s.acl
	s.mu.Unlock()
	if acl == nil {
		return true
	}
	dec, err := acl.IsAuthorized(ctx, id)
	return err == nil && dec != nil && dec.Allowed
}

func (s *Server) Start(ctx context.Context) error {
	s.mu.Lock()
	if s.started {
		s.mu.Unlock()
		return errors.New("relay: server already started")
	}
	if s.closed {
		s.mu.Unlock()
		return errors.New("relay: server closed")
	}

	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", s.listenAddr)
	if err != nil {
		s.mu.Unlock()
		return fmt.Errorf("relay: listen %s: %w", s.listenAddr, err)
	}

	srvCtx, cancel := context.WithCancel(ctx)
	s.ln = ln
	s.cancel = cancel
	s.started = true
	s.mu.Unlock()

	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		<-srvCtx.Done()
		_ = s.Close()
	}()

	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		s.acceptLoop(srvCtx, ln)
	}()

	return nil
}

func (s *Server) Addr() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ln == nil {
		return ""
	}
	return s.ln.Addr().String()
}

func (s *Server) Stats() RelayStats {
	s.mu.Lock()
	regPeers := len(s.peers)
	s.mu.Unlock()

	return RelayStats{
		RegisteredPeers: regPeers,
		ActiveSessions:  s.activeSessions.Load(),
		TotalSessions:   s.totalSessions.Load(),
		BytesRelayed:    s.bytesRelayed.Load(),
	}
}

func (s *Server) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	ln := s.ln
	cancel := s.cancel

	peers := make([]*registeredPeer, 0, len(s.peers))
	for _, p := range s.peers {
		peers = append(peers, p)
	}
	s.peers = make(map[types.ADNLID]*registeredPeer)

	activeConns := make([]net.Conn, 0, len(s.active))
	for c := range s.active {
		activeConns = append(activeConns, c)
	}
	s.active = make(map[net.Conn]struct{})
	s.pending = make(map[uint64]*pendingSession)
	s.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	var err error
	if ln != nil {
		err = ln.Close()
	}
	for _, p := range peers {
		_ = p.conn.Close()
	}
	for _, c := range activeConns {
		_ = c.Close()
	}
	return err
}

func (s *Server) acceptLoop(ctx context.Context, ln net.Listener) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		s.wg.Add(1)
		go func(c net.Conn) {
			defer s.wg.Done()
			s.handleConn(ctx, c)
		}(conn)
	}
}

func (s *Server) handleConn(ctx context.Context, conn net.Conn) {
	_ = conn.SetReadDeadline(time.Now().Add(defaultHandshakeTimeout))
	var msgType [1]byte
	if _, err := io.ReadFull(conn, msgType[:]); err != nil {
		_ = conn.Close()
		return
	}

	switch msgType[0] {
	case MsgRegister:
		s.handleRegister(ctx, conn)
	case MsgConnect:
		s.handleConnect(ctx, conn)
	case MsgAccept:
		s.handleAccept(conn)
	case MsgPing:
		_, _ = conn.Write([]byte{MsgPong})
		_ = conn.Close()
	default:
		_ = writeErrorMsg(conn, fmt.Sprintf("unknown message type 0x%02x", msgType[0]))
		_ = conn.Close()
	}
}

func (s *Server) handleRegister(ctx context.Context, conn net.Conn) {
	// [32B adnl_id][32B ed25519_pubkey][8B timestamp][64B ed25519_sig] = 136 bytes
	var body [32 + 32 + 8 + 64]byte
	if _, err := io.ReadFull(conn, body[:]); err != nil {
		_ = conn.Close()
		return
	}
	_ = conn.SetReadDeadline(time.Time{})

	var adnlID types.ADNLID
	copy(adnlID[:], body[0:32])
	pub := ed25519.PublicKey(append([]byte(nil), body[32:64]...))
	timestamp := int64(binary.BigEndian.Uint64(body[64:72]))
	sig := body[72:136]

	if deriveADNLID(pub) != adnlID {
		_ = writeErrorMsg(conn, ErrADNLIDMismatch.Error())
		_ = conn.Close()
		return
	}

	// Reject stale registration replays.
	now := time.Now().Unix()
	diff := now - timestamp
	if diff < 0 {
		diff = -diff
	}
	if diff > maxTimestampSkew {
		_ = writeErrorMsg(conn, "registration timestamp out of allowed window")
		_ = conn.Close()
		return
	}

	payload := registerSignPayload(adnlID, pub, timestamp)
	if !ed25519.Verify(pub, payload, sig) {
		_ = writeErrorMsg(conn, ErrInvalidSignature.Error())
		_ = conn.Close()
		return
	}
	if !s.checkACL(ctx, adnlID) {
		_ = writeErrorMsg(conn, "peer not authorized by relay ACL")
		_ = conn.Close()
		return
	}

	peer := &registeredPeer{
		id:   adnlID,
		conn: conn,
	}

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		_ = conn.Close()
		return
	}
	old := s.peers[adnlID]
	s.peers[adnlID] = peer
	s.mu.Unlock()

	if old != nil {
		_ = old.conn.Close()
	}

	peer.writeMu.Lock()
	_, err := conn.Write([]byte{MsgRegisterOK})
	peer.writeMu.Unlock()
	if err != nil {
		s.removePeer(adnlID, peer)
		_ = conn.Close()
		return
	}

	// Hold control conn open until disconnect.
	defer func() {
		s.removePeer(adnlID, peer)
		_ = conn.Close()
	}()

	var buf [64]byte
	for {
		if ctx.Err() != nil {
			return
		}
		if _, err := conn.Read(buf[:]); err != nil {
			return
		}
	}
}

func (s *Server) removePeer(id types.ADNLID, peer *registeredPeer) {
	s.mu.Lock()
	if cur, ok := s.peers[id]; ok && cur == peer {
		delete(s.peers, id)
	}
	s.mu.Unlock()
}

func (s *Server) handleConnect(ctx context.Context, conn net.Conn) {
	// [32B target_adnl_id][32B source_adnl_id] = 64 bytes
	var body [64]byte
	if _, err := io.ReadFull(conn, body[:]); err != nil {
		_ = conn.Close()
		return
	}
	_ = conn.SetReadDeadline(time.Time{})

	var targetID, sourceID types.ADNLID
	copy(targetID[:], body[0:32])
	copy(sourceID[:], body[32:64])

	if !s.checkACL(ctx, sourceID) {
		_ = writeErrorMsg(conn, "source peer not authorized by relay ACL")
		_ = conn.Close()
		return
	}

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		_ = conn.Close()
		return
	}
	targetPeer, ok := s.peers[targetID]
	if !ok {
		s.mu.Unlock()
		_ = writeErrorMsg(conn, ErrPeerNotFound.Error())
		_ = conn.Close()
		return
	}
	if len(s.pending) >= s.maxTotalPending {
		s.mu.Unlock()
		_ = writeErrorMsg(conn, "relay pending session capacity reached")
		_ = conn.Close()
		return
	}
	peerPending := 0
	for _, p := range s.pending {
		if p.targetID == targetID {
			peerPending++
		}
	}
	if peerPending >= s.maxPendingPerPeer {
		s.mu.Unlock()
		_ = writeErrorMsg(conn, "target peer pending session limit reached")
		_ = conn.Close()
		return
	}

	sessionID, err := randomUint64()
	if err != nil {
		s.mu.Unlock()
		_ = writeErrorMsg(conn, "failed to allocate session id")
		_ = conn.Close()
		return
	}
	ps := &pendingSession{
		targetID: targetID,
		acceptCh: make(chan net.Conn, 1),
	}
	s.pending[sessionID] = ps
	s.mu.Unlock()

	cleanupPending := func() {
		s.mu.Lock()
		delete(s.pending, sessionID)
		s.mu.Unlock()
	}

	if err := targetPeer.sendIncoming(sourceID, sessionID); err != nil {
		cleanupPending()
		_ = writeErrorMsg(conn, "failed to notify target peer")
		_ = conn.Close()
		return
	}

	timer := time.NewTimer(defaultAcceptTimeout)
	defer timer.Stop()

	var targetConn net.Conn
	select {
	case targetConn = <-ps.acceptCh:
	case <-timer.C:
		cleanupPending()
		_ = writeErrorMsg(conn, "timed out waiting for target peer to accept")
		_ = conn.Close()
		return
	case <-ctx.Done():
		cleanupPending()
		_ = conn.Close()
		return
	}

	if _, err := conn.Write([]byte{MsgBridged}); err != nil {
		_ = conn.Close()
		_ = targetConn.Close()
		return
	}
	if _, err := targetConn.Write([]byte{MsgBridged}); err != nil {
		_ = conn.Close()
		_ = targetConn.Close()
		return
	}

	s.splice(conn, targetConn)
}

func (s *Server) handleAccept(conn net.Conn) {
	// [8B session_id]
	var idBuf [8]byte
	if _, err := io.ReadFull(conn, idBuf[:]); err != nil {
		_ = conn.Close()
		return
	}
	_ = conn.SetReadDeadline(time.Time{})

	sessionID := binary.BigEndian.Uint64(idBuf[:])

	s.mu.Lock()
	ps, ok := s.pending[sessionID]
	if ok {
		delete(s.pending, sessionID)
	}
	s.mu.Unlock()

	if !ok {
		_ = writeErrorMsg(conn, ErrSessionNotFound.Error())
		_ = conn.Close()
		return
	}

	select {
	case ps.acceptCh <- conn:
	default:
		_ = conn.Close()
	}
}

func (s *Server) splice(a, b net.Conn) {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		_ = a.Close()
		_ = b.Close()
		return
	}
	s.active[a] = struct{}{}
	s.active[b] = struct{}{}
	s.mu.Unlock()

	s.activeSessions.Add(1)
	s.totalSessions.Add(1)
	defer func() {
		s.activeSessions.Add(-1)
		s.mu.Lock()
		delete(s.active, a)
		delete(s.active, b)
		s.mu.Unlock()
		_ = a.Close()
		_ = b.Close()
	}()

	var wg sync.WaitGroup
	wg.Add(2)

	copyHalf := func(dst, src net.Conn) {
		defer wg.Done()
		n, err := io.Copy(dst, src)
		if n > 0 {
			s.bytesRelayed.Add(uint64(n))
		}
		if err == nil {
			if tcpDst, ok := dst.(*net.TCPConn); ok {
				_ = tcpDst.CloseWrite()
				return
			}
		}
		_ = dst.Close()
	}

	go copyHalf(a, b)
	go copyHalf(b, a)
	wg.Wait()
}

func randomUint64() (uint64, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return 0, err
	}
	return binary.BigEndian.Uint64(b[:]), nil
}
