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
	"time"

	"golang.org/x/net/quic"
)

const QUICALPN = "ton-mesh-quic-v1"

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
	stream      *quic.Stream
	localAddr   net.Addr
	remoteAddr  net.Addr
	readCancel  context.CancelFunc
	writeCancel context.CancelFunc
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
	if c.readCancel != nil {
		c.readCancel()
	}
	if c.writeCancel != nil {
		c.writeCancel()
	}
	return c.stream.Close()
}
func (c *QUICStreamConn) LocalAddr() net.Addr  { return c.localAddr }
func (c *QUICStreamConn) RemoteAddr() net.Addr { return c.remoteAddr }
func (c *QUICStreamConn) SetDeadline(t time.Time) error {
	_ = c.SetReadDeadline(t)
	return c.SetWriteDeadline(t)
}
func (c *QUICStreamConn) SetReadDeadline(t time.Time) error {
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

func DialQUICStream(ctx context.Context, remoteAddr string, priv ed25519.PrivateKey) (*QUICStreamConn, *quic.Conn, *quic.Endpoint, error) {
	tlsCfg, err := SelfSignedQUICTLS(priv)
	if err != nil {
		return nil, nil, nil, err
	}
	ep, err := quic.Listen("udp", "127.0.0.1:0", nil)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("transport: quic client endpoint: %w", err)
	}
	qconn, err := ep.Dial(ctx, "udp", remoteAddr, &quic.Config{TLSConfig: tlsCfg})
	if err != nil {
		_ = ep.Close(ctx)
		return nil, nil, nil, fmt.Errorf("transport: quic dial %s: %w", remoteAddr, err)
	}
	stream, err := qconn.NewStream(ctx)
	if err != nil {
		_ = qconn.Close()
		_ = ep.Close(ctx)
		return nil, nil, nil, fmt.Errorf("transport: quic open stream: %w", err)
	}
	return &QUICStreamConn{
		stream:     stream,
		localAddr:  net.UDPAddrFromAddrPort(ep.LocalAddr()),
		remoteAddr: net.UDPAddrFromAddrPort(qconn.RemoteAddr()),
	}, qconn, ep, nil
}
