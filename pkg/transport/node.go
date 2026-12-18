package transport

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hashicorp/yamux"
	"github.com/Aloeidae/ton-mesh/pkg/auth"
	"github.com/Aloeidae/ton-mesh/pkg/relay"
	"github.com/Aloeidae/ton-mesh/pkg/types"
)

const (
	StreamTypePing       byte = 0x01
	StreamTypeTCPForward byte = 0x02
	StreamTypePacket     byte = 0x03
)

const (
	streamStatusOK  byte = 0x00
	streamStatusErr byte = 0x01

	maxForwardAddrLen              = 512
	maxStreamErrLen                = 512
	maxPacketSize                  = 65535
	maxConcurrentInboundHandshakes = 64
	streamHeaderTimeout            = 5 * time.Second
)

var (
	ErrNodeClosed      = errors.New("transport: node closed")
	ErrNoEndpoints     = errors.New("transport: no reachable direct or relay endpoints for peer")
	ErrTargetForbidden = errors.New("transport: target address forbidden by peer policy")
)

var _ types.TunnelDialer = (*Node)(nil)

type NodeConfig struct {
	PrivateKey         ed25519.PrivateKey
	MeshID             [32]byte
	Transport          string
	ListenAddr         string
	ACL                types.ACLProvider
	DeviceCert         *auth.DeviceCert
	Discovery          types.DiscoveryProvider
	RelayAddrs         []string
	RelayPool          *relay.RelayPool
	AllowedTargetCheck func(addr string) bool
	TargetResolver     func(serviceAddr string) (string, error)
	PacketHandler      func(from types.ADNLID, pkt []byte)
	HandshakeTimeout   time.Duration
	DialTimeout        time.Duration
	EnablePQC          bool
}

type peerSession struct {
	rttMsBits atomic.Uint64

	remoteID       types.ADNLID
	peerName       string
	meshIP         string
	endpoint       string
	viaRelay       bool
	connectedSince time.Time
	deviceCert     *auth.DeviceCert

	encConn *EncryptedConn
	yamux   *yamux.Session

	pktMu     sync.Mutex
	pktStream net.Conn
}

func (s *peerSession) setRTT(d time.Duration) {
	ms := float64(d.Microseconds()) / 1000.0
	s.rttMsBits.Store(math.Float64bits(ms))
}

func (s *peerSession) rttMs() float64 {
	return math.Float64frombits(s.rttMsBits.Load())
}

func (s *peerSession) close() {
	s.pktMu.Lock()
	if s.pktStream != nil {
		_ = s.pktStream.Close()
		s.pktStream = nil
	}
	s.pktMu.Unlock()

	if s.yamux != nil {
		_ = s.yamux.Close()
	}
	if s.encConn != nil {
		_ = s.encConn.Close()
	}
}

// Node manages authenticated yamux sessions over direct (TCP or QUIC) or relayed links.
type Node struct {
	cfg        NodeConfig
	localID    types.ADNLID
	inboundSem chan struct{}

	mu           sync.Mutex
	started      bool
	closed       bool
	ctx          context.Context
	cancel       context.CancelFunc
	ln           net.Listener
	quicLn       *QUICListener
	relayPool    *relay.RelayPool
	relayClients map[string]*relay.Client
	sessions     map[types.ADNLID]*peerSession
	dialLocks    map[types.ADNLID]*sync.Mutex
	wg           sync.WaitGroup
}

func NewNode(cfg NodeConfig) (*Node, error) {
	if len(cfg.PrivateKey) != ed25519.PrivateKeySize {
		return nil, errors.New("transport: invalid ed25519 private key")
	}
	proto, err := NormalizeTransport(cfg.Transport)
	if err != nil {
		return nil, err
	}
	cfg.Transport = proto
	if cfg.HandshakeTimeout <= 0 {
		cfg.HandshakeTimeout = 10 * time.Second
	}
	if cfg.DialTimeout <= 0 {
		cfg.DialTimeout = 5 * time.Second
	}
	if cfg.AllowedTargetCheck == nil {
		cfg.AllowedTargetCheck = defaultAllowedTargetCheck
	}

	pub := cfg.PrivateKey.Public().(ed25519.PublicKey)
	return &Node{
		cfg:          cfg,
		localID:      DeriveADNLID(pub),
		inboundSem:   make(chan struct{}, maxConcurrentInboundHandshakes),
		relayClients: make(map[string]*relay.Client),
		sessions:     make(map[types.ADNLID]*peerSession),
		dialLocks:    make(map[types.ADNLID]*sync.Mutex),
	}, nil
}

// Default to loopback-only targets to prevent open-proxy abuse.
func defaultAllowedTargetCheck(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func (n *Node) LocalID() types.ADNLID {
	return n.localID
}

func (n *Node) Transport() string {
	return n.cfg.Transport
}

func (n *Node) ListenAddr() string {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.quicLn != nil {
		return n.quicLn.Addr()
	}
	if n.ln == nil {
		return ""
	}
	return n.ln.Addr().String()
}

func (n *Node) Start(ctx context.Context) error {
	n.mu.Lock()
	if n.started {
		n.mu.Unlock()
		return errors.New("transport: node already started")
	}
	if n.closed {
		n.mu.Unlock()
		return ErrNodeClosed
	}

	nodeCtx, cancel := context.WithCancel(ctx)
	var (
		ln     net.Listener
		quicLn *QUICListener
	)
	if n.cfg.ListenAddr != "" {
		var err error
		if n.cfg.Transport == TransportQUIC {
			quicLn, err = ListenQUIC(n.cfg.ListenAddr, n.cfg.PrivateKey)
			if err != nil {
				cancel()
				n.mu.Unlock()
				return fmt.Errorf("transport: listen quic %s: %w", n.cfg.ListenAddr, err)
			}
		} else {
			var lc net.ListenConfig
			ln, err = lc.Listen(nodeCtx, "tcp", n.cfg.ListenAddr)
			if err != nil {
				cancel()
				n.mu.Unlock()
				return fmt.Errorf("transport: listen %s: %w", n.cfg.ListenAddr, err)
			}
		}
	}

	// Register relays synchronously so the node is reachable when Start returns.
	var (
		pool    *relay.RelayPool
		clients map[string]*relay.Client
	)
	if n.cfg.RelayPool != nil {
		pool = n.cfg.RelayPool
		if !pool.Started() {
			if err := pool.Start(nodeCtx); err != nil {
				if ln != nil {
					_ = ln.Close()
				}
				if quicLn != nil {
					closeCtx, closeCancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
					_ = quicLn.Close(closeCtx)
					closeCancel()
				}
				cancel()
				n.mu.Unlock()
				return fmt.Errorf("transport: start relay pool: %w", err)
			}
		}
		clients = make(map[string]*relay.Client)
	} else {
		clients = make(map[string]*relay.Client, len(n.cfg.RelayAddrs))
		for _, rAddr := range n.cfg.RelayAddrs {
			rAddr = strings.TrimSpace(rAddr)
			if rAddr == "" {
				continue
			}
			if _, dup := clients[rAddr]; dup {
				continue
			}
			rc := relay.NewClient(rAddr, n.cfg.PrivateKey, n.localID)
			if err := rc.Register(nodeCtx); err != nil {
				for _, c := range clients {
					_ = c.Close()
				}
				if ln != nil {
					_ = ln.Close()
				}
				if quicLn != nil {
					closeCtx, closeCancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
					_ = quicLn.Close(closeCtx)
					closeCancel()
				}
				cancel()
				n.mu.Unlock()
				return fmt.Errorf("transport: register with relay %s: %w", rAddr, err)
			}
			clients[rAddr] = rc
		}
	}

	n.ctx = nodeCtx
	n.cancel = cancel
	n.ln = ln
	n.quicLn = quicLn
	n.relayPool = pool
	n.relayClients = clients
	n.started = true
	n.mu.Unlock()

	n.wg.Add(1)
	go func() {
		defer n.wg.Done()
		<-nodeCtx.Done()
		_ = n.Close()
	}()

	if ln != nil {
		n.wg.Add(1)
		go func() {
			defer n.wg.Done()
			n.acceptDirectLoop(nodeCtx, ln)
		}()
	}

	if quicLn != nil {
		n.wg.Add(1)
		go func() {
			defer n.wg.Done()
			n.acceptQUICLoop(nodeCtx, quicLn)
		}()
	}

	if pool != nil {
		n.wg.Add(1)
		go func(p *relay.RelayPool) {
			defer n.wg.Done()
			n.acceptRelayPoolLoop(nodeCtx, p)
		}(pool)
	}

	for rAddr, rc := range clients {
		n.wg.Add(1)
		go func(addr string, c *relay.Client) {
			defer n.wg.Done()
			n.acceptRelayLoop(nodeCtx, addr, c)
		}(rAddr, rc)
	}

	return nil
}

func (n *Node) Close() error {
	n.mu.Lock()
	if n.closed {
		n.mu.Unlock()
		return nil
	}
	n.closed = true
	ln := n.ln
	quicLn := n.quicLn
	pool := n.relayPool
	n.relayPool = nil
	cancel := n.cancel

	relays := make([]*relay.Client, 0, len(n.relayClients))
	for _, rc := range n.relayClients {
		relays = append(relays, rc)
	}
	n.relayClients = make(map[string]*relay.Client)

	sessions := make([]*peerSession, 0, len(n.sessions))
	for _, sess := range n.sessions {
		sessions = append(sessions, sess)
	}
	n.sessions = make(map[types.ADNLID]*peerSession)
	n.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	var err error
	if ln != nil {
		err = ln.Close()
	}
	for _, sess := range sessions {
		sess.close()
	}
	if quicLn != nil {
		closeCtx, closeCancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
		qErr := quicLn.Close(closeCtx)
		closeCancel()
		if err == nil {
			err = qErr
		}
	}
	for _, rc := range relays {
		_ = rc.Close()
	}
	if pool != nil {
		_ = pool.Close()
	}
	return err
}

func (n *Node) acceptDirectLoop(ctx context.Context, ln net.Listener) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		n.wg.Add(1)
		go func(c net.Conn) {
			defer n.wg.Done()
			n.handleInboundConn(ctx, c, c.RemoteAddr().String(), false)
		}(conn)
	}
}

func (n *Node) acceptQUICLoop(ctx context.Context, qln *QUICListener) {
	for {
		qconn, err := qln.AcceptConn(ctx)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		n.wg.Add(1)
		go func() {
			defer n.wg.Done()
			hsCtx, hsCancel := context.WithTimeout(ctx, n.cfg.HandshakeTimeout)
			sConn, err := qln.AcceptStreamFromConn(hsCtx, qconn)
			hsCancel()
			if err != nil {
				return
			}
			n.handleInboundConn(ctx, sConn, "quic://"+sConn.RemoteAddr().String(), false)
		}()
	}
}

func (n *Node) acceptRelayLoop(ctx context.Context, relayAddr string, rc *relay.Client) {
	for {
		conn, _, err := rc.Accept()
		if err != nil {
			return
		}
		n.wg.Add(1)
		go func(c net.Conn) {
			defer n.wg.Done()
			n.handleInboundConn(ctx, c, "relay://"+relayAddr, true)
		}(conn)
	}
}

func (n *Node) acceptRelayPoolLoop(ctx context.Context, pool *relay.RelayPool) {
	for {
		conn, _, relayAddr, err := pool.Accept()
		if err != nil {
			return
		}
		n.wg.Add(1)
		go func(c net.Conn, rAddr string) {
			defer n.wg.Done()
			n.handleInboundConn(ctx, c, "relay://"+rAddr, true)
		}(conn, relayAddr)
	}
}

func (n *Node) handleInboundConn(ctx context.Context, conn net.Conn, endpoint string, viaRelay bool) {
	select {
	case n.inboundSem <- struct{}{}:
	default:
		_ = conn.Close()
		return
	}

	var (
		res *HandshakeResult
		err error
	)
	if n.cfg.EnablePQC {
		res, err = ServerHandshakePQCWithCert(ctx, conn, n.cfg.PrivateKey, n.cfg.MeshID, n.cfg.ACL, n.cfg.DeviceCert, n.cfg.HandshakeTimeout)
	} else {
		res, err = ServerHandshakeWithCert(ctx, conn, n.cfg.PrivateKey, n.cfg.MeshID, n.cfg.ACL, n.cfg.DeviceCert, n.cfg.HandshakeTimeout)
	}
	<-n.inboundSem
	if err != nil {
		_ = conn.Close()
		return
	}

	ymxCfg := NewYamuxConfig()
	ymxSess, err := yamux.Server(res.Conn, ymxCfg)
	if err != nil {
		_ = res.Conn.Close()
		return
	}

	sess := &peerSession{
		remoteID:       res.RemoteID,
		endpoint:       endpoint,
		viaRelay:       viaRelay,
		connectedSince: time.Now(),
		deviceCert:     res.RemoteCert,
		encConn:        res.Conn,
		yamux:          ymxSess,
	}
	if res.PeerInfo != nil {
		sess.peerName = res.PeerInfo.Name
		if res.PeerInfo.MeshIP.IsValid() {
			sess.meshIP = res.PeerInfo.MeshIP.String()
		}
	}

	if !n.registerSession(sess) {
		sess.close()
		return
	}

	n.serveSessionStreams(ctx, sess)
}

func NewYamuxConfig() *yamux.Config {
	cfg := yamux.DefaultConfig()
	cfg.LogOutput = io.Discard
	cfg.EnableKeepAlive = true
	cfg.KeepAliveInterval = 15 * time.Second
	cfg.ConnectionWriteTimeout = 10 * time.Second
	return cfg
}

func (n *Node) registerSession(sess *peerSession) bool {
	n.mu.Lock()
	if n.closed {
		n.mu.Unlock()
		return false
	}
	old := n.sessions[sess.remoteID]
	n.sessions[sess.remoteID] = sess
	n.mu.Unlock()

	if old != nil && old != sess {
		old.close()
	}
	return true
}

func (n *Node) removeSession(sess *peerSession) {
	n.mu.Lock()
	if cur, ok := n.sessions[sess.remoteID]; ok && cur == sess {
		delete(n.sessions, sess.remoteID)
	}
	n.mu.Unlock()
}

func (n *Node) serveSessionStreams(ctx context.Context, sess *peerSession) {
	defer func() {
		n.removeSession(sess)
		sess.close()
	}()

	for {
		stream, err := sess.yamux.Accept()
		if err != nil {
			return
		}
		n.wg.Add(1)
		go func(st net.Conn) {
			defer n.wg.Done()
			n.handleStream(ctx, sess, st)
		}(stream)
	}
}

func (n *Node) handleStream(ctx context.Context, sess *peerSession, stream net.Conn) {
	_ = stream.SetReadDeadline(time.Now().Add(streamHeaderTimeout))
	var hdr [1]byte
	if _, err := io.ReadFull(stream, hdr[:]); err != nil {
		_ = stream.Close()
		return
	}

	switch hdr[0] {
	case StreamTypePing:
		n.handlePingStream(stream)
	case StreamTypeTCPForward:
		n.handleTCPForwardStream(ctx, stream)
	case StreamTypePacket:
		_ = stream.SetReadDeadline(time.Time{})
		n.handlePacketStream(sess.remoteID, stream)
	default:
		_ = stream.Close()
	}
}

func (n *Node) handlePingStream(stream net.Conn) {
	defer stream.Close()
	_ = stream.SetDeadline(time.Now().Add(streamHeaderTimeout))
	var nonce [8]byte
	if _, err := io.ReadFull(stream, nonce[:]); err != nil {
		return
	}
	var resp [9]byte
	resp[0] = StreamTypePing
	copy(resp[1:], nonce[:])
	_, _ = stream.Write(resp[:])
}

func (n *Node) handleTCPForwardStream(ctx context.Context, stream net.Conn) {
	defer stream.Close()
	_ = stream.SetReadDeadline(time.Now().Add(streamHeaderTimeout))

	var lenBuf [2]byte
	if _, err := io.ReadFull(stream, lenBuf[:]); err != nil {
		return
	}
	addrLen := int(binary.BigEndian.Uint16(lenBuf[:]))
	if addrLen == 0 || addrLen > maxForwardAddrLen {
		writeStreamErr(stream, "invalid forward target address length")
		return
	}
	addrBytes := make([]byte, addrLen)
	if _, err := io.ReadFull(stream, addrBytes); err != nil {
		return
	}
	_ = stream.SetReadDeadline(time.Time{})
	targetAddr := string(addrBytes)

	if !n.cfg.AllowedTargetCheck(targetAddr) {
		writeStreamErr(stream, ErrTargetForbidden.Error())
		return
	}

	dialAddr := targetAddr
	if n.cfg.TargetResolver != nil {
		resolved, err := n.cfg.TargetResolver(targetAddr)
		if err != nil {
			writeStreamErr(stream, err.Error())
			return
		}
		dialAddr = resolved
		if !n.cfg.AllowedTargetCheck(dialAddr) {
			writeStreamErr(stream, ErrTargetForbidden.Error())
			return
		}
	}

	dialer := net.Dialer{Timeout: n.cfg.DialTimeout}
	targetConn, err := dialer.DialContext(ctx, "tcp", dialAddr)
	if err != nil {
		writeStreamErr(stream, err.Error())
		return
	}
	defer targetConn.Close()

	if _, err := stream.Write([]byte{streamStatusOK}); err != nil {
		return
	}

	spliceConns(stream, targetConn)
}

func (n *Node) handlePacketStream(from types.ADNLID, stream net.Conn) {
	defer stream.Close()
	var lenBuf [4]byte
	for {
		if _, err := io.ReadFull(stream, lenBuf[:]); err != nil {
			return
		}
		pktLen := int(binary.BigEndian.Uint32(lenBuf[:]))
		if pktLen == 0 || pktLen > maxPacketSize {
			return
		}
		pkt := make([]byte, pktLen)
		if _, err := io.ReadFull(stream, pkt); err != nil {
			return
		}
		if n.cfg.PacketHandler != nil {
			n.cfg.PacketHandler(from, pkt)
		}
	}
}

func writeStreamErr(w io.Writer, msg string) {
	if len(msg) > maxStreamErrLen {
		msg = msg[:maxStreamErrLen]
	}
	buf := make([]byte, 1+2+len(msg))
	buf[0] = streamStatusErr
	binary.BigEndian.PutUint16(buf[1:3], uint16(len(msg)))
	copy(buf[3:], msg)
	_, _ = w.Write(buf)
}

func readStreamErr(r io.Reader) string {
	var lenBuf [2]byte
	if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
		return "remote stream error"
	}
	n := int(binary.BigEndian.Uint16(lenBuf[:]))
	if n > maxStreamErrLen {
		return "remote stream error"
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return "remote stream error"
	}
	return string(buf)
}

func spliceConns(a, b net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)
	copyHalf := func(dst, src net.Conn) {
		defer wg.Done()
		_, err := io.Copy(dst, src)
		if err == nil {
			if cw, ok := dst.(interface{ CloseWrite() error }); ok {
				_ = cw.CloseWrite()
				return
			}
		}
		_ = dst.Close()
	}
	go copyHalf(a, b)
	go copyHalf(b, a)
	wg.Wait()
}

func (n *Node) getDialLock(target types.ADNLID) *sync.Mutex {
	n.mu.Lock()
	defer n.mu.Unlock()
	mu, ok := n.dialLocks[target]
	if !ok {
		mu = &sync.Mutex{}
		n.dialLocks[target] = mu
	}
	return mu
}

func (n *Node) getOrDialSession(ctx context.Context, target types.ADNLID) (*peerSession, error) {
	n.mu.Lock()
	if n.closed {
		n.mu.Unlock()
		return nil, ErrNodeClosed
	}
	if sess, ok := n.sessions[target]; ok && !sess.yamux.IsClosed() {
		n.mu.Unlock()
		return sess, nil
	}
	n.mu.Unlock()

	dMu := n.getDialLock(target)
	dMu.Lock()
	defer dMu.Unlock()

	n.mu.Lock()
	if n.closed {
		n.mu.Unlock()
		return nil, ErrNodeClosed
	}
	if sess, ok := n.sessions[target]; ok && !sess.yamux.IsClosed() {
		n.mu.Unlock()
		return sess, nil
	}
	nodeCtx := n.ctx
	if nodeCtx == nil {
		nodeCtx = context.Background()
	}
	n.mu.Unlock()

	var peerInfo *types.PeerInfo
	if n.cfg.ACL != nil {
		dec, aclErr := n.cfg.ACL.IsAuthorized(ctx, target)
		if aclErr != nil {
			return nil, fmt.Errorf("%w: %v", ErrUnauthorized, aclErr)
		}
		if dec != nil && dec.Allowed {
			peerInfo = dec.Peer
		} else if dec != nil && dec.NeedsCert {
			// Defer peer cert verification to ClientHandshakeWithCert.
			peerInfo = dec.Peer
		} else {
			reason := "denied"
			if dec != nil && dec.Reason != "" {
				reason = dec.Reason
			}
			return nil, fmt.Errorf("%w: %s", ErrUnauthorized, reason)
		}
	}

	directEndpoints, relayEndpoints, discoveredName, discoveredIP := n.resolveTargetRoutes(ctx, target, peerInfo)
	if len(directEndpoints) == 0 && len(relayEndpoints) == 0 {
		return nil, fmt.Errorf("%w: %s", ErrNoEndpoints, target.ShortHex())
	}

	var (
		rawConn   net.Conn
		chosenEP  string
		viaRelay  bool
		lastErr   error
	)

	dialer := net.Dialer{Timeout: n.cfg.DialTimeout}
	for _, ep := range directEndpoints {
		var (
			conn net.Conn
			err  error
		)
		if n.cfg.Transport == TransportQUIC {
			dialCtx, dialCancel := context.WithTimeout(ctx, n.cfg.DialTimeout)
			conn, err = DialQUIC(dialCtx, ep, n.cfg.PrivateKey)
			dialCancel()
			if err == nil {
				rawConn = conn
				chosenEP = "quic://" + ep
				viaRelay = false
				break
			}
		} else {
			conn, err = dialer.DialContext(ctx, "tcp", ep)
			if err == nil {
				rawConn = conn
				chosenEP = ep
				viaRelay = false
				break
			}
		}
		lastErr = err
	}

	if rawConn == nil {
		for _, rAddr := range relayEndpoints {
			conn, err := n.dialViaRelay(ctx, rAddr, target)
			if err == nil {
				rawConn = conn
				chosenEP = "relay://" + rAddr
				viaRelay = true
				break
			}
			lastErr = err
		}
	}

	if rawConn == nil {
		if lastErr != nil {
			return nil, fmt.Errorf("transport: dial peer %s failed: %w", target.ShortHex(), lastErr)
		}
		return nil, fmt.Errorf("%w: %s", ErrNoEndpoints, target.ShortHex())
	}

	var (
		hsRes *HandshakeResult
		err   error
	)
	if n.cfg.EnablePQC {
		hsRes, err = ClientHandshakePQCWithCert(ctx, rawConn, n.cfg.PrivateKey, n.cfg.MeshID, n.cfg.ACL, target, n.cfg.DeviceCert, n.cfg.HandshakeTimeout)
	} else {
		hsRes, err = ClientHandshakeWithCert(ctx, rawConn, n.cfg.PrivateKey, n.cfg.MeshID, n.cfg.ACL, target, n.cfg.DeviceCert, n.cfg.HandshakeTimeout)
	}
	if err != nil {
		_ = rawConn.Close()
		return nil, err
	}

	ymxSess, err := yamux.Client(hsRes.Conn, NewYamuxConfig())
	if err != nil {
		_ = hsRes.Conn.Close()
		return nil, fmt.Errorf("transport: init yamux client: %w", err)
	}

	sess := &peerSession{
		remoteID:       target,
		peerName:       discoveredName,
		meshIP:         discoveredIP,
		endpoint:       chosenEP,
		viaRelay:       viaRelay,
		connectedSince: time.Now(),
		deviceCert:     hsRes.RemoteCert,
		encConn:        hsRes.Conn,
		yamux:          ymxSess,
	}
	if hsRes.PeerInfo != nil {
		if hsRes.PeerInfo.Name != "" {
			sess.peerName = hsRes.PeerInfo.Name
		}
		if hsRes.PeerInfo.MeshIP.IsValid() {
			sess.meshIP = hsRes.PeerInfo.MeshIP.String()
		}
	}

	if !n.registerSession(sess) {
		sess.close()
		return nil, ErrNodeClosed
	}

	// Accept reverse-initiated streams on outbound sessions.
	n.wg.Add(1)
	go func() {
		defer n.wg.Done()
		n.serveSessionStreams(nodeCtx, sess)
	}()

	return sess, nil
}

func (n *Node) resolveTargetRoutes(
	ctx context.Context,
	target types.ADNLID,
	peerInfo *types.PeerInfo,
) (direct []string, relays []string, name string, meshIP string) {
	seenDirect := make(map[string]struct{})
	seenRelay := make(map[string]struct{})
	addDirect := func(ep string) {
		ep = strings.TrimSpace(ep)
		if ep == "" {
			return
		}
		if _, ok := seenDirect[ep]; !ok {
			seenDirect[ep] = struct{}{}
			direct = append(direct, ep)
		}
	}
	addRelay := func(r string) {
		r = strings.TrimSpace(r)
		if r == "" {
			return
		}
		if _, ok := seenRelay[r]; !ok {
			seenRelay[r] = struct{}{}
			relays = append(relays, r)
		}
	}

	n.mu.Lock()
	pool := n.relayPool
	n.mu.Unlock()
	if pool != nil {
		for _, r := range pool.HealthyRelays() {
			addRelay(r)
		}
	}

	if n.cfg.Discovery != nil {
		if rec, err := n.cfg.Discovery.Lookup(ctx, n.cfg.MeshID, target); err == nil && rec != nil {
			if rec.Name != "" {
				name = rec.Name
			}
			if rec.MeshIP != "" {
				meshIP = rec.MeshIP
			}
			for _, ep := range rec.Endpoints {
				addDirect(ep)
			}
			for _, r := range rec.Relays {
				addRelay(r)
			}
		}
	}

	if peerInfo != nil {
		if name == "" {
			name = peerInfo.Name
		}
		if meshIP == "" && peerInfo.MeshIP.IsValid() {
			meshIP = peerInfo.MeshIP.String()
		}
		for _, ep := range peerInfo.Endpoints {
			addDirect(ep)
		}
		for _, r := range peerInfo.RelayEndpoints {
			addRelay(r)
		}
	}

	for _, r := range n.cfg.RelayAddrs {
		addRelay(r)
	}
	return direct, relays, name, meshIP
}

func (n *Node) dialViaRelay(ctx context.Context, relayAddr string, target types.ADNLID) (net.Conn, error) {
	n.mu.Lock()
	pool := n.relayPool
	rc := n.relayClients[relayAddr]
	n.mu.Unlock()

	if pool != nil {
		return pool.DialVia(ctx, relayAddr, target)
	}
	if rc != nil {
		return rc.DialPeer(ctx, target)
	}
	tmp := relay.NewClient(relayAddr, n.cfg.PrivateKey, n.localID)
	defer tmp.Close()
	return tmp.DialPeer(ctx, target)
}

func (n *Node) DialStream(ctx context.Context, target types.ADNLID, serviceAddr string) (net.Conn, error) {
	if len(serviceAddr) == 0 || len(serviceAddr) > maxForwardAddrLen {
		return nil, fmt.Errorf("transport: invalid service address %q", serviceAddr)
	}

	sess, err := n.getOrDialSession(ctx, target)
	if err != nil {
		return nil, err
	}

	stream, err := OpenTCPForwardStream(ctx, sess.yamux, serviceAddr)
	if err != nil {
		if !sess.yamux.IsClosed() {
			return nil, err
		}
		// Drop stale session and retry once.
		n.removeSession(sess)
		sess.close()
		sess, err = n.getOrDialSession(ctx, target)
		if err != nil {
			return nil, err
		}
		return OpenTCPForwardStream(ctx, sess.yamux, serviceAddr)
	}
	return stream, nil
}

// OpenTCPForwardStream opens a multiplexed TCP forward stream over an authenticated yamux session.
func OpenTCPForwardStream(ctx context.Context, sess *yamux.Session, serviceAddr string) (net.Conn, error) {
	if len(serviceAddr) == 0 || len(serviceAddr) > maxForwardAddrLen {
		return nil, fmt.Errorf("transport: invalid service address %q", serviceAddr)
	}

	stream, err := sess.Open()
	if err != nil {
		return nil, fmt.Errorf("transport: open yamux stream: %w", err)
	}

	stopCancel := context.AfterFunc(ctx, func() {
		_ = stream.Close()
	})

	req := make([]byte, 1+2+len(serviceAddr))
	req[0] = StreamTypeTCPForward
	binary.BigEndian.PutUint16(req[1:3], uint16(len(serviceAddr)))
	copy(req[3:], serviceAddr)

	if _, err := stream.Write(req); err != nil {
		stopCancel()
		_ = stream.Close()
		return nil, fmt.Errorf("transport: send forward request: %w", err)
	}

	var status [1]byte
	if _, err := io.ReadFull(stream, status[:]); err != nil {
		stopCancel()
		_ = stream.Close()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("transport: read forward status: %w", err)
	}

	if status[0] != streamStatusOK {
		errMsg := readStreamErr(stream)
		stopCancel()
		_ = stream.Close()
		return nil, fmt.Errorf("transport: remote forward to %s failed: %s", serviceAddr, errMsg)
	}

	stopCancel()
	return stream, nil
}

func (n *Node) Ping(ctx context.Context, target types.ADNLID) (time.Duration, error) {
	var lastErr error
	for attempt := 0; attempt < 2; attempt++ {
		sess, err := n.getOrDialSession(ctx, target)
		if err != nil {
			return 0, err
		}

		rtt, err := pingOnSession(ctx, sess)
		if err == nil {
			return rtt, nil
		}
		lastErr = err
		if !sess.yamux.IsClosed() || ctx.Err() != nil {
			return 0, err
		}
		n.removeSession(sess)
		sess.close()
	}
	return 0, lastErr
}

func pingOnSession(ctx context.Context, sess *peerSession) (time.Duration, error) {
	stream, err := sess.yamux.Open()
	if err != nil {
		return 0, fmt.Errorf("transport: open ping stream: %w", err)
	}
	defer stream.Close()

	stopCancel := context.AfterFunc(ctx, func() {
		_ = stream.Close()
	})
	defer stopCancel()

	var req [9]byte
	req[0] = StreamTypePing
	if _, err := io.ReadFull(rand.Reader, req[1:]); err != nil {
		return 0, err
	}

	start := time.Now()
	if _, err := stream.Write(req[:]); err != nil {
		return 0, fmt.Errorf("transport: send ping: %w", err)
	}

	var resp [9]byte
	if _, err := io.ReadFull(stream, resp[:]); err != nil {
		if ctx.Err() != nil {
			return 0, ctx.Err()
		}
		return 0, fmt.Errorf("transport: read pong: %w", err)
	}
	rtt := time.Since(start)

	if resp[0] != StreamTypePing || resp != req {
		return 0, errors.New("transport: ping echo payload mismatch")
	}
	sess.setRTT(rtt)
	return rtt, nil
}

func (n *Node) SendPacket(ctx context.Context, target types.ADNLID, pkt []byte) error {
	if len(pkt) == 0 || len(pkt) > maxPacketSize {
		return fmt.Errorf("transport: invalid packet length %d", len(pkt))
	}

	for attempt := 0; attempt < 2; attempt++ {
		sess, err := n.getOrDialSession(ctx, target)
		if err != nil {
			return err
		}

		if err := writePacketOnSession(sess, pkt); err == nil {
			return nil
		}

		if sess.yamux.IsClosed() {
			n.removeSession(sess)
			sess.close()
		}
	}
	return fmt.Errorf("transport: send packet to %s failed after retry", target.ShortHex())
}

func writePacketOnSession(sess *peerSession, pkt []byte) error {
	sess.pktMu.Lock()
	defer sess.pktMu.Unlock()

	if sess.pktStream == nil {
		st, err := sess.yamux.Open()
		if err != nil {
			return err
		}
		if _, err := st.Write([]byte{StreamTypePacket}); err != nil {
			_ = st.Close()
			return err
		}
		sess.pktStream = st
	}

	frame := make([]byte, 4+len(pkt))
	binary.BigEndian.PutUint32(frame[:4], uint32(len(pkt)))
	copy(frame[4:], pkt)

	if _, err := sess.pktStream.Write(frame); err != nil {
		_ = sess.pktStream.Close()
		sess.pktStream = nil
		return err
	}
	return nil
}

func (n *Node) EnforceACL(ctx context.Context) error {
	if n.cfg.ACL == nil {
		return nil
	}

	n.mu.Lock()
	snapshot := make([]*peerSession, 0, len(n.sessions))
	for _, sess := range n.sessions {
		snapshot = append(snapshot, sess)
	}
	n.mu.Unlock()

	var firstErr error
	for _, sess := range snapshot {
		var (
			decision *types.ACLDecision
			err      error
		)
		if sess.deviceCert != nil {
			if certACL, ok := n.cfg.ACL.(auth.CertACLProvider); ok {
				decision, err = certACL.AuthorizeWithCert(ctx, sess.remoteID, sess.deviceCert)
			} else {
				decision, err = n.cfg.ACL.IsAuthorized(ctx, sess.remoteID)
			}
		} else {
			decision, err = n.cfg.ACL.IsAuthorized(ctx, sess.remoteID)
		}
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			// Fail closed on ACL error.
			n.removeSession(sess)
			sess.close()
			continue
		}
		if decision == nil || !decision.Allowed {
			n.removeSession(sess)
			sess.close()
		}
	}
	return firstErr
}

func (n *Node) ConnectedPeers() []types.PeerStatus {
	n.mu.Lock()
	defer n.mu.Unlock()

	out := make([]types.PeerStatus, 0, len(n.sessions))
	for _, sess := range n.sessions {
		if sess.yamux.IsClosed() {
			continue
		}
		out = append(out, types.PeerStatus{
			ADNLID:         sess.remoteID,
			Name:           sess.peerName,
			MeshIP:         sess.meshIP,
			Endpoint:       sess.endpoint,
			ViaRelay:       sess.viaRelay,
			RTTMs:          sess.rttMs(),
			BytesTx:        sess.encConn.BytesTx(),
			BytesRx:        sess.encConn.BytesRx(),
			ConnectedSince: sess.connectedSince,
		})
	}
	return out
}
