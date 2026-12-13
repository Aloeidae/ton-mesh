package transport

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"math/big"
	"net"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/quic"
)

const (
	QUICALPN      = "ton-mesh-quic-v1"
	TransportTCP  = "tcp"
	TransportQUIC = "quic"
)

func NormalizeTransport(proto string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(proto)) {
	case "", TransportTCP:
		return TransportTCP, nil
	case TransportQUIC:
		return TransportQUIC, nil
	default:
		return "", fmt.Errorf("transport: unsupported transport %q (want tcp or quic)", proto)
	}
}

// SelfSignedQUICTLS builds a minimal Ed25519 TLS 1.3 config for QUIC transport.
// Peer identity and ACL enforcement happen at the ton-mesh handshake layer above QUIC.
func SelfSignedQUICTLS(priv ed25519.PrivateKey) (*tls.Config, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return nil, errors.New("transport: invalid ed25519 key for QUIC TLS")
	}
	pub := priv.Public().(ed25519.PublicKey)

	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: DeriveADNLID(pub).Hex()},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		return nil, fmt.Errorf("transport: create QUIC cert: %w", err)
	}
	cert := tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
	}

	return &tls.Config{
		MinVersion:         tls.VersionTLS13,
		Certificates:       []tls.Certificate{cert},
		NextProtos:         []string{QUICALPN},
		InsecureSkipVerify: true,
	}, nil
}

// QUICStreamConn adapts a *quic.Stream into a net.Conn for ton-mesh handshakes.
type QUICStreamConn struct {
	stream     *quic.Stream
	localAddr  net.Addr
	remoteAddr net.Addr
	onClose    func()

	mu          sync.Mutex
	readCancel  context.CancelFunc
	writeCancel context.CancelFunc
	closeOnce   sync.Once
}

func (c *QUICStreamConn) Read(p []byte) (int, error) { return c.stream.Read(p) }
func (c *QUICStreamConn) Write(p []byte) (int, error) {
	n, err := c.stream.Write(p)
	if err != nil {
		return n, err
	}
	return n, c.stream.Flush()
}
func (c *QUICStreamConn) Close() error {
	var err error
	c.closeOnce.Do(func() {
		c.mu.Lock()
		if c.readCancel != nil {
			c.readCancel()
			c.readCancel = nil
		}
		if c.writeCancel != nil {
			c.writeCancel()
			c.writeCancel = nil
		}
		c.mu.Unlock()

		if c.onClose != nil {
			// Abort the owning QUIC connection (goroutine-safe) so blocked reads/writes unblock immediately.
			c.onClose()
			return
		}
		err = c.stream.Close()
	})
	return err
}
func (c *QUICStreamConn) LocalAddr() net.Addr  { return c.localAddr }
func (c *QUICStreamConn) RemoteAddr() net.Addr { return c.remoteAddr }
func (c *QUICStreamConn) SetDeadline(t time.Time) error {
	_ = c.SetReadDeadline(t)
	return c.SetWriteDeadline(t)
}
func (c *QUICStreamConn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.readCancel != nil {
		c.readCancel()
		c.readCancel = nil
	}
	if t.IsZero() {
		c.stream.SetReadContext(context.Background())
		return nil
	}
	ctx, cancel := context.WithDeadline(context.Background(), t)
	c.readCancel = cancel
	c.stream.SetReadContext(ctx)
	return nil
}
func (c *QUICStreamConn) SetWriteDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.writeCancel != nil {
		c.writeCancel()
		c.writeCancel = nil
	}
	if t.IsZero() {
		c.stream.SetWriteContext(context.Background())
		return nil
	}
	ctx, cancel := context.WithDeadline(context.Background(), t)
	c.writeCancel = cancel
	c.stream.SetWriteContext(ctx)
	return nil
}

type QUICListener struct {
	endpoint *quic.Endpoint
}

func ListenQUIC(addr string, priv ed25519.PrivateKey) (*QUICListener, error) {
	tlsCfg, err := SelfSignedQUICTLS(priv)
	if err != nil {
		return nil, err
	}
	ep, err := quic.Listen("udp", addr, &quic.Config{TLSConfig: tlsCfg})
	if err != nil {
		return nil, fmt.Errorf("transport: quic listen %s: %w", addr, err)
	}
	return &QUICListener{endpoint: ep}, nil
}

func (l *QUICListener) Addr() string {
	return l.endpoint.LocalAddr().String()
}

func (l *QUICListener) AcceptConn(ctx context.Context) (*quic.Conn, error) {
	return l.endpoint.Accept(ctx)
}

func (l *QUICListener) AcceptStreamFromConn(ctx context.Context, qconn *quic.Conn) (*QUICStreamConn, error) {
	stream, err := qconn.AcceptStream(ctx)
	if err != nil {
		qconn.Abort(err)
		return nil, err
	}
	return &QUICStreamConn{
		stream:     stream,
		localAddr:  net.UDPAddrFromAddrPort(l.endpoint.LocalAddr()),
		remoteAddr: net.UDPAddrFromAddrPort(qconn.RemoteAddr()),
		onClose: func() {
			qconn.Abort(nil)
		},
	}, nil
}

func (l *QUICListener) AcceptStream(ctx context.Context) (*QUICStreamConn, *quic.Conn, error) {
	qconn, err := l.endpoint.Accept(ctx)
	if err != nil {
		return nil, nil, err
	}
	stream, err := qconn.AcceptStream(ctx)
	if err != nil {
		_ = qconn.Close()
		return nil, nil, err
	}
	return &QUICStreamConn{
		stream:     stream,
		localAddr:  net.UDPAddrFromAddrPort(l.endpoint.LocalAddr()),
		remoteAddr: net.UDPAddrFromAddrPort(qconn.RemoteAddr()),
	}, qconn, nil
}

func (l *QUICListener) Close(ctx context.Context) error {
	return l.endpoint.Close(ctx)
}

func clientUDPBindForTarget(remoteAddr string) (network, bindAddr string) {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		return "udp", ":0"
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return "udp", ":0"
	}
	if v4 := ip.To4(); v4 != nil {
		if v4.IsLoopback() {
			return "udp4", "127.0.0.1:0"
		}
		return "udp4", "0.0.0.0:0"
	}
	if ip.IsLoopback() {
		return "udp6", "[::1]:0"
	}
	return "udp6", "[::]:0"
}

// DialQUIC opens an authenticated QUIC stream and binds connection/endpoint cleanup to Close().
func DialQUIC(ctx context.Context, remoteAddr string, priv ed25519.PrivateKey) (net.Conn, error) {
	sConn, qconn, ep, err := DialQUICStream(ctx, remoteAddr, priv)
	if err != nil {
		return nil, err
	}
	sConn.onClose = func() {
		qconn.Abort(nil)
		closeCtx, cancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
		_ = ep.Close(closeCtx)
		cancel()
	}
	return sConn, nil
}

func DialQUICStream(ctx context.Context, remoteAddr string, priv ed25519.PrivateKey) (*QUICStreamConn, *quic.Conn, *quic.Endpoint, error) {
	tlsCfg, err := SelfSignedQUICTLS(priv)
	if err != nil {
		return nil, nil, nil, err
	}
	network, bindAddr := clientUDPBindForTarget(remoteAddr)
	ep, err := quic.Listen(network, bindAddr, nil)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("transport: quic client endpoint: %w", err)
	}
	qconn, err := ep.Dial(ctx, network, remoteAddr, &quic.Config{TLSConfig: tlsCfg})
	if err != nil {
		closeCtx, cancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
		_ = ep.Close(closeCtx)
		cancel()
		return nil, nil, nil, fmt.Errorf("transport: quic dial %s: %w", remoteAddr, err)
	}
	stream, err := qconn.NewStream(ctx)
	if err != nil {
		qconn.Abort(err)
		closeCtx, cancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
		_ = ep.Close(closeCtx)
		cancel()
		return nil, nil, nil, fmt.Errorf("transport: quic open stream: %w", err)
	}
	return &QUICStreamConn{
		stream:     stream,
		localAddr:  net.UDPAddrFromAddrPort(ep.LocalAddr()),
		remoteAddr: net.UDPAddrFromAddrPort(qconn.RemoteAddr()),
	}, qconn, ep, nil
}
