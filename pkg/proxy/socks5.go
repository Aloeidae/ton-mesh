package proxy

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/Aloeidae/ton-mesh/pkg/types"
)

const (
	socks5Version byte = 0x05

	authNoAuth       byte = 0x00
	authNoAcceptable byte = 0xFF

	cmdConnect byte = 0x01

	atypIPv4   byte = 0x01
	atypDomain byte = 0x03
	atypIPv6   byte = 0x04

	repSucceeded            byte = 0x00
	repGeneralFailure       byte = 0x01
	repHostUnreachable      byte = 0x04
	repConnectionRefused    byte = 0x05
	repCommandNotSupported  byte = 0x07
	repAddrTypeNotSupported byte = 0x08

	socks5HandshakeTimeout = 10 * time.Second
)

type SOCKS5Server struct {
	listenAddr string
	resolver   types.DNSResolver
	dialer     types.TunnelDialer

	mu      sync.Mutex
	ln      net.Listener
	started bool
	closed  bool
	cancel  context.CancelFunc
	wg      sync.WaitGroup
}

func NewSOCKS5Server(listenAddr string, resolver types.DNSResolver, dialer types.TunnelDialer) *SOCKS5Server {
	return &SOCKS5Server{
		listenAddr: listenAddr,
		resolver:   resolver,
		dialer:     dialer,
	}
}

func (s *SOCKS5Server) Start(ctx context.Context) error {
	if s.dialer == nil {
		return errors.New("proxy: nil TunnelDialer")
	}

	s.mu.Lock()
	if s.started {
		s.mu.Unlock()
		return errors.New("proxy: SOCKS5 server already started")
	}
	if s.closed {
		s.mu.Unlock()
		return errors.New("proxy: SOCKS5 server closed")
	}

	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", s.listenAddr)
	if err != nil {
		s.mu.Unlock()
		return fmt.Errorf("proxy: socks5 listen %s: %w", s.listenAddr, err)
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

func (s *SOCKS5Server) Addr() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ln == nil {
		return ""
	}
	return s.ln.Addr().String()
}

func (s *SOCKS5Server) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	ln := s.ln
	cancel := s.cancel
	s.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	if ln != nil {
		return ln.Close()
	}
	return nil
}

func (s *SOCKS5Server) acceptLoop(ctx context.Context, ln net.Listener) {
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

func (s *SOCKS5Server) handleConn(ctx context.Context, conn net.Conn) {
	defer conn.Close()

	_ = conn.SetDeadline(time.Now().Add(socks5HandshakeTimeout))

	var hdr [2]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return
	}
	if hdr[0] != socks5Version {
		return
	}
	nMethods := int(hdr[1])
	methods := make([]byte, nMethods)
	if _, err := io.ReadFull(conn, methods); err != nil {
		return
	}

	noAuthSupported := false
	for _, m := range methods {
		if m == authNoAuth {
			noAuthSupported = true
			break
		}
	}
	if !noAuthSupported {
		_, _ = conn.Write([]byte{socks5Version, authNoAcceptable})
		return
	}
	if _, err := conn.Write([]byte{socks5Version, authNoAuth}); err != nil {
		return
	}

	var reqHdr [4]byte
	if _, err := io.ReadFull(conn, reqHdr[:]); err != nil {
		return
	}
	if reqHdr[0] != socks5Version {
		return
	}
	if reqHdr[1] != cmdConnect {
		writeSOCKS5Reply(conn, repCommandNotSupported)
		return
	}

	var targetID types.ADNLID
	var resolveErr error

	switch reqHdr[3] {
	case atypIPv4:
		var ipBytes [4]byte
		if _, err := io.ReadFull(conn, ipBytes[:]); err != nil {
			return
		}
		ip := netip.AddrFrom4(ipBytes)
		if s.resolver == nil {
			resolveErr = errors.New("no resolver configured")
		} else {
			targetID, _, resolveErr = s.resolver.ResolveIP(ctx, ip)
		}
	case atypDomain:
		var lenBuf [1]byte
		if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
			return
		}
		domBytes := make([]byte, int(lenBuf[0]))
		if _, err := io.ReadFull(conn, domBytes); err != nil {
			return
		}
		targetID, resolveErr = ResolvePeer(ctx, s.resolver, string(domBytes))
	case atypIPv6:
		// Drain IPv6 addr + port before replying.
		var discard [18]byte
		_, _ = io.ReadFull(conn, discard[:])
		writeSOCKS5Reply(conn, repAddrTypeNotSupported)
		return
	default:
		writeSOCKS5Reply(conn, repAddrTypeNotSupported)
		return
	}

	var portBuf [2]byte
	if _, err := io.ReadFull(conn, portBuf[:]); err != nil {
		return
	}
	port := binary.BigEndian.Uint16(portBuf[:])
	if port == 0 {
		writeSOCKS5Reply(conn, repConnectionRefused)
		return
	}

	if resolveErr != nil {
		writeSOCKS5Reply(conn, repHostUnreachable)
		return
	}

	serviceAddr := fmt.Sprintf("127.0.0.1:%d", port)
	remoteStream, err := s.dialer.DialStream(ctx, targetID, serviceAddr)
	if err != nil {
		writeSOCKS5Reply(conn, repConnectionRefused)
		return
	}
	defer remoteStream.Close()

	_ = conn.SetDeadline(time.Time{})
	if err := writeSOCKS5Reply(conn, repSucceeded); err != nil {
		return
	}

	spliceConns(conn, remoteStream)
}

func writeSOCKS5Reply(w io.Writer, rep byte) error {
	reply := [10]byte{socks5Version, rep, 0x00, atypIPv4, 0, 0, 0, 0, 0, 0}
	_, err := w.Write(reply[:])
	return err
}
