package proxy

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"

	"github.com/Aloeidae/ton-mesh/pkg/types"
)

type boundForward struct {
	cfg types.ServiceForward
	ln  net.Listener
}

type TCPForwarder struct {
	forwards []types.ServiceForward
	resolver types.DNSResolver
	dialer   types.TunnelDialer

	mu      sync.Mutex
	bound   []boundForward
	started bool
	closed  bool
	cancel  context.CancelFunc
	wg      sync.WaitGroup
}

func NewTCPForwarder(forwards []types.ServiceForward, resolver types.DNSResolver, dialer types.TunnelDialer) *TCPForwarder {
	cp := make([]types.ServiceForward, len(forwards))
	copy(cp, forwards)
	return &TCPForwarder{
		forwards: cp,
		resolver: resolver,
		dialer:   dialer,
	}
}

func (f *TCPForwarder) Start(ctx context.Context) error {
	if f.dialer == nil {
		return errors.New("proxy: nil TunnelDialer")
	}

	f.mu.Lock()
	if f.started {
		f.mu.Unlock()
		return errors.New("proxy: TCP forwarder already started")
	}
	if f.closed {
		f.mu.Unlock()
		return errors.New("proxy: TCP forwarder closed")
	}

	fwdCtx, cancel := context.WithCancel(ctx)
	var lc net.ListenConfig
	bound := make([]boundForward, 0, len(f.forwards))

	for _, cfg := range f.forwards {
		ln, err := lc.Listen(fwdCtx, "tcp", cfg.ListenAddr)
		if err != nil {
			for _, b := range bound {
				_ = b.ln.Close()
			}
			cancel()
			f.mu.Unlock()
			return fmt.Errorf("proxy: forward %q listen %s: %w", cfg.Name, cfg.ListenAddr, err)
		}
		bound = append(bound, boundForward{cfg: cfg, ln: ln})
	}

	f.bound = bound
	f.cancel = cancel
	f.started = true
	f.mu.Unlock()

	f.wg.Add(1)
	go func() {
		defer f.wg.Done()
		<-fwdCtx.Done()
		_ = f.Close()
	}()

	for _, b := range bound {
		f.wg.Add(1)
		go func(bf boundForward) {
			defer f.wg.Done()
			f.acceptLoop(fwdCtx, bf)
		}(b)
	}

	return nil
}

func (f *TCPForwarder) Addrs() map[string]string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make(map[string]string, len(f.bound))
	for _, b := range f.bound {
		key := b.cfg.Name
		if key == "" {
			key = b.cfg.ListenAddr
		}
		out[key] = b.ln.Addr().String()
	}
	return out
}

func (f *TCPForwarder) ListenAddrs() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]string, len(f.bound))
	for i, b := range f.bound {
		out[i] = b.ln.Addr().String()
	}
	return out
}

func (f *TCPForwarder) Close() error {
	f.mu.Lock()
	if f.closed {
		f.mu.Unlock()
		return nil
	}
	f.closed = true
	bound := f.bound
	f.bound = nil
	cancel := f.cancel
	f.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	var firstErr error
	for _, b := range bound {
		if err := b.ln.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func (f *TCPForwarder) acceptLoop(ctx context.Context, bf boundForward) {
	for {
		conn, err := bf.ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		f.wg.Add(1)
		go func(c net.Conn) {
			defer f.wg.Done()
			f.handleConn(ctx, bf.cfg, c)
		}(conn)
	}
}

func (f *TCPForwarder) handleConn(ctx context.Context, cfg types.ServiceForward, localConn net.Conn) {
	defer localConn.Close()

	targetID, err := ResolvePeer(ctx, f.resolver, cfg.TargetPeer)
	if err != nil {
		return
	}
	remoteStream, err := f.dialer.DialStream(ctx, targetID, cfg.TargetAddr)
	if err != nil {
		return
	}
	defer remoteStream.Close()

	spliceConns(localConn, remoteStream)
}
