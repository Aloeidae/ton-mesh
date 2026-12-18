package tunnel

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/Aloeidae/ton-mesh/pkg/acl"
	"github.com/Aloeidae/ton-mesh/pkg/auth"
	"github.com/Aloeidae/ton-mesh/pkg/identity"
	"github.com/Aloeidae/ton-mesh/pkg/transport"
	"github.com/Aloeidae/ton-mesh/pkg/types"
	"github.com/hashicorp/yamux"
	"gopkg.in/yaml.v3"
)

const (
	DefaultServiceName     = "expose:default"
	DefaultExposeListen    = ":19443"
	DefaultConnectListen   = "127.0.0.1:18080"
	defaultEnforceInterval = 10 * time.Second
	defaultHandshakeWait   = 10 * time.Second
	defaultDialWait        = 5 * time.Second
	halfCloseTimeout       = 30 * time.Second
)

var (
	ErrMissingIdentity = errors.New("tunnel: missing node identity")
	ErrMissingTarget   = errors.New("tunnel: missing --target address")
	ErrMissingRemote   = errors.New("tunnel: missing --remote address")
	ErrMissingPeer     = errors.New("tunnel: missing --peer ADNL ID or public key")
	ErrMissingACL      = errors.New("tunnel: missing ACL provider (use --acl, --acl-contract, or --open)")
)

func DefaultMeshID() [32]byte {
	return sha256.Sum256([]byte("ton-mesh:tunnel:v1"))
}

func ResolveMeshID(meshName string) [32]byte {
	name := strings.TrimSpace(meshName)
	if name == "" {
		return DefaultMeshID()
	}
	return sha256.Sum256([]byte(name))
}

// PeerSpec holds the allowed remote peer ADNL ID(s) parsed from --peer.
type PeerSpec struct {
	Raw        string
	ExactID    types.ADNLID
	AllowedIDs []types.ADNLID
}

// ParsePeerSpec parses a 64-hex ADNL ID, a 64-hex Ed25519 public key, or a prefixed form
// (adnl:<hex>, pubkey:<hex>, ed25519:<hex>, <hex>.adnl).
func ParsePeerSpec(raw string) (*PeerSpec, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, ErrMissingPeer
	}
	lower := strings.ToLower(s)

	switch {
	case strings.HasPrefix(lower, "pubkey:"):
		pubBytes, err := decode32Hex(s[len("pubkey:"):])
		if err != nil {
			return nil, fmt.Errorf("invalid peer pubkey: %w", err)
		}
		id := identity.DeriveADNLID(ed25519.PublicKey(pubBytes))
		return &PeerSpec{Raw: s, ExactID: id, AllowedIDs: []types.ADNLID{id}}, nil

	case strings.HasPrefix(lower, "ed25519:"):
		pubBytes, err := decode32Hex(s[len("ed25519:"):])
		if err != nil {
			return nil, fmt.Errorf("invalid peer ed25519 pubkey: %w", err)
		}
		id := identity.DeriveADNLID(ed25519.PublicKey(pubBytes))
		return &PeerSpec{Raw: s, ExactID: id, AllowedIDs: []types.ADNLID{id}}, nil

	case strings.HasPrefix(lower, "adnl:"):
		id, err := types.ParseADNLID(s[len("adnl:"):])
		if err != nil {
			return nil, fmt.Errorf("invalid peer ADNL ID: %w", err)
		}
		return &PeerSpec{Raw: s, ExactID: id, AllowedIDs: []types.ADNLID{id}}, nil

	case strings.HasSuffix(lower, ".adnl"):
		id, err := types.ParseADNLID(strings.TrimSuffix(lower, ".adnl"))
		if err != nil {
			return nil, fmt.Errorf("invalid peer .adnl address: %w", err)
		}
		return &PeerSpec{Raw: s, ExactID: id, AllowedIDs: []types.ADNLID{id}}, nil
	}

	b, err := decode32Hex(s)
	if err != nil {
		return nil, fmt.Errorf("invalid --peer %q (want 64-char hex ADNL ID or Ed25519 pubkey): %w", raw, err)
	}
	var asADNL types.ADNLID
	copy(asADNL[:], b)
	asPub := identity.DeriveADNLID(ed25519.PublicKey(b))
	return &PeerSpec{
		Raw:        s,
		AllowedIDs: []types.ADNLID{asADNL, asPub},
	}, nil
}

func (p *PeerSpec) ACLProvider() types.ACLProvider {
	peers := make([]*types.PeerInfo, 0, len(p.AllowedIDs))
	for _, id := range p.AllowedIDs {
		peers = append(peers, &types.PeerInfo{
			ADNLID: id,
			Roles:  types.RoleMember,
		})
	}
	return acl.NewStaticACL(acl.WithPeers(peers...))
}

func decode32Hex(s string) ([]byte, error) {
	clean := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(s)), "0x")
	b, err := hex.DecodeString(clean)
	if err != nil {
		return nil, err
	}
	if len(b) != 32 {
		return nil, fmt.Errorf("got %d bytes, want 32", len(b))
	}
	return b, nil
}

type staticACLPeerEntry struct {
	ADNLID      string `yaml:"adnl_id"`
	PublicKey   string `yaml:"pubkey"`
	Name        string `yaml:"name"`
	Roles       uint32 `yaml:"roles"`
	NFTItemAddr string `yaml:"nft_item"`
	NFTOwner    string `yaml:"nft_owner"`
}

func (e *staticACLPeerEntry) UnmarshalYAML(value *yaml.Node) error {
	if value.Kind == yaml.ScalarNode {
		var raw string
		if err := value.Decode(&raw); err != nil {
			return err
		}
		e.ADNLID = raw
		return nil
	}
	type rawEntry staticACLPeerEntry
	var r rawEntry
	if err := value.Decode(&r); err != nil {
		return err
	}
	*e = staticACLPeerEntry(r)
	return nil
}

type staticACLFileDoc struct {
	Mode         string               `yaml:"mode"`
	AllowedPeers []staticACLPeerEntry `yaml:"allowed_peers"`
	Peers        []staticACLPeerEntry `yaml:"peers"`
	ACL          *struct {
		Mode         string               `yaml:"mode"`
		AllowedPeers []staticACLPeerEntry `yaml:"allowed_peers"`
		Peers        []staticACLPeerEntry `yaml:"peers"`
	} `yaml:"acl"`
}

// LoadStaticACLFile loads a static peer allowlist from a standalone ACL YAML or a ton-mesh.yaml file.
func LoadStaticACLFile(path string) (*acl.StaticACL, int, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, 0, fmt.Errorf("read static ACL %q: %w", path, err)
	}

	var doc staticACLFileDoc
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil, 0, fmt.Errorf("parse static ACL %q: %w", path, err)
	}

	openMode := strings.EqualFold(strings.TrimSpace(doc.Mode), "open")
	entries := append([]staticACLPeerEntry{}, doc.AllowedPeers...)
	entries = append(entries, doc.Peers...)
	if doc.ACL != nil {
		if strings.EqualFold(strings.TrimSpace(doc.ACL.Mode), "open") {
			openMode = true
		}
		entries = append(entries, doc.ACL.AllowedPeers...)
		entries = append(entries, doc.ACL.Peers...)
	}

	staticACL := acl.NewStaticACL(acl.WithOpenMode(openMode))
	added := 0
	for i, entry := range entries {
		roles := entry.Roles
		if roles == 0 {
			roles = types.RoleMember
		}
		if pk := strings.TrimSpace(entry.PublicKey); pk != "" {
			b, err := decode32Hex(pk)
			if err != nil {
				return nil, 0, fmt.Errorf("static ACL %q entry %d pubkey: %w", path, i, err)
			}
			pub := ed25519.PublicKey(b)
			staticACL.AllowPeer(&types.PeerInfo{
				ADNLID:    identity.DeriveADNLID(pub),
				PublicKey: pub,
				Name:      strings.TrimSpace(entry.Name),
				Roles:     roles,
			})
			added++
			continue
		}
		spec, err := ParsePeerSpec(entry.ADNLID)
		if err != nil {
			return nil, 0, fmt.Errorf("static ACL %q entry %d: %w", path, i, err)
		}
		for _, id := range spec.AllowedIDs {
			staticACL.AllowPeer(&types.PeerInfo{
				ADNLID: id,
				Name:   strings.TrimSpace(entry.Name),
				Roles:  roles,
			})
		}
		added++
	}
	return staticACL, added, nil
}

// LoadPeerNFTBindingsFile extracts optional nft_item / nft_owner peer mappings from a YAML file.
func LoadPeerNFTBindingsFile(path string) (map[types.ADNLID]acl.PeerNFTBinding, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read peer NFT mappings %q: %w", path, err)
	}
	var doc staticACLFileDoc
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("parse peer NFT mappings %q: %w", path, err)
	}
	entries := append([]staticACLPeerEntry{}, doc.AllowedPeers...)
	entries = append(entries, doc.Peers...)
	if doc.ACL != nil {
		entries = append(entries, doc.ACL.AllowedPeers...)
		entries = append(entries, doc.ACL.Peers...)
	}

	var out map[types.ADNLID]acl.PeerNFTBinding
	for i, entry := range entries {
		item := strings.TrimSpace(entry.NFTItemAddr)
		if item == "" {
			continue
		}
		binding := acl.PeerNFTBinding{
			ItemAddress:  item,
			OwnerAddress: strings.TrimSpace(entry.NFTOwner),
		}
		var ids []types.ADNLID
		if pk := strings.TrimSpace(entry.PublicKey); pk != "" {
			b, err := decode32Hex(pk)
			if err != nil {
				return nil, fmt.Errorf("peer NFT mappings %q entry %d pubkey: %w", path, i, err)
			}
			ids = []types.ADNLID{identity.DeriveADNLID(ed25519.PublicKey(b))}
		} else {
			spec, err := ParsePeerSpec(entry.ADNLID)
			if err != nil {
				return nil, fmt.Errorf("peer NFT mappings %q entry %d: %w", path, i, err)
			}
			ids = spec.AllowedIDs
		}
		if out == nil {
			out = make(map[types.ADNLID]acl.PeerNFTBinding)
		}
		for _, id := range ids {
			out[id] = binding
		}
	}
	return out, nil
}

type ExposeConfig struct {
	Identity         *identity.Identity
	DeviceCert       *auth.DeviceCert
	TargetAddr       string
	ListenAddr       string
	Transport        string
	ACL              types.ACLProvider
	MeshID           [32]byte
	Domain           string
	EnablePQC        bool
	EnforceInterval  time.Duration
	HandshakeTimeout time.Duration
	DialTimeout      time.Duration
	Logger           *log.Logger
}

// Exposer accepts mutual-authenticated ton-mesh tunnels and forwards streams to a single local TCP target.
type Exposer struct {
	cfg    ExposeConfig
	node   *transport.Node
	logger *log.Logger

	mu      sync.Mutex
	started bool
	closed  bool
	cancel  context.CancelFunc
	wg      sync.WaitGroup
}

func NewExposer(cfg ExposeConfig) (*Exposer, error) {
	if cfg.Identity == nil || len(cfg.Identity.PrivateKey) != ed25519.PrivateKeySize {
		return nil, ErrMissingIdentity
	}
	cfg.TargetAddr = strings.TrimSpace(cfg.TargetAddr)
	if cfg.TargetAddr == "" {
		return nil, ErrMissingTarget
	}
	if _, _, err := net.SplitHostPort(cfg.TargetAddr); err != nil {
		return nil, fmt.Errorf("tunnel: invalid target address %q: %w", cfg.TargetAddr, err)
	}
	if cfg.ACL == nil {
		return nil, ErrMissingACL
	}
	proto, err := transport.NormalizeTransport(cfg.Transport)
	if err != nil {
		return nil, err
	}
	cfg.Transport = proto
	if strings.TrimSpace(cfg.ListenAddr) == "" {
		cfg.ListenAddr = DefaultExposeListen
	}
	if cfg.MeshID == ([32]byte{}) {
		cfg.MeshID = DefaultMeshID()
	}
	if cfg.EnforceInterval <= 0 {
		cfg.EnforceInterval = defaultEnforceInterval
	}
	if cfg.HandshakeTimeout <= 0 {
		cfg.HandshakeTimeout = defaultHandshakeWait
	}
	if cfg.DialTimeout <= 0 {
		cfg.DialTimeout = defaultDialWait
	}
	logger := cfg.Logger
	if logger == nil {
		logger = log.New(io.Discard, "", 0)
	}

	targetAddr := cfg.TargetAddr
	node, err := transport.NewNode(transport.NodeConfig{
		PrivateKey:       cfg.Identity.PrivateKey,
		MeshID:           cfg.MeshID,
		Transport:        cfg.Transport,
		ListenAddr:       cfg.ListenAddr,
		ACL:              cfg.ACL,
		DeviceCert:       cfg.DeviceCert,
		EnablePQC:        cfg.EnablePQC,
		HandshakeTimeout: cfg.HandshakeTimeout,
		DialTimeout:      cfg.DialTimeout,
		AllowedTargetCheck: func(addr string) bool {
			return addr == DefaultServiceName || addr == targetAddr
		},
		TargetResolver: func(serviceAddr string) (string, error) {
			if serviceAddr == DefaultServiceName || serviceAddr == targetAddr {
				return targetAddr, nil
			}
			return "", transport.ErrTargetForbidden
		},
	})
	if err != nil {
		return nil, err
	}

	return &Exposer{
		cfg:    cfg,
		node:   node,
		logger: logger,
	}, nil
}

func (e *Exposer) Start(ctx context.Context) error {
	e.mu.Lock()
	if e.started {
		e.mu.Unlock()
		return errors.New("tunnel: exposer already started")
	}
	if e.closed {
		e.mu.Unlock()
		return errors.New("tunnel: exposer closed")
	}
	runCtx, cancel := context.WithCancel(ctx)
	e.cancel = cancel
	e.started = true
	e.mu.Unlock()

	if err := e.node.Start(runCtx); err != nil {
		cancel()
		e.mu.Lock()
		e.started = false
		e.cancel = nil
		e.mu.Unlock()
		return err
	}

	e.wg.Add(1)
	go func() {
		defer e.wg.Done()
		ticker := time.NewTicker(e.cfg.EnforceInterval)
		defer ticker.Stop()
		for {
			select {
			case <-runCtx.Done():
				return
			case <-ticker.C:
				if err := e.EnforceACLNow(runCtx); err != nil && runCtx.Err() == nil {
					e.logger.Printf("acl enforce error: %v", err)
				}
			}
		}
	}()

	return nil
}

func (e *Exposer) EnforceACLNow(ctx context.Context) error {
	var errs []error
	if e.cfg.ACL != nil {
		if err := e.cfg.ACL.Sync(ctx); err != nil {
			errs = append(errs, err)
		}
	}
	if err := e.node.EnforceACL(ctx); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

func (e *Exposer) ListenAddr() string {
	return e.node.ListenAddr()
}

func (e *Exposer) ConnectedPeers() []types.PeerStatus {
	return e.node.ConnectedPeers()
}

func (e *Exposer) Close() error {
	e.mu.Lock()
	if e.closed {
		e.mu.Unlock()
		return nil
	}
	e.closed = true
	cancel := e.cancel
	e.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	err := e.node.Close()
	e.wg.Wait()
	return err
}

type ConnectConfig struct {
	Identity         *identity.Identity
	DeviceCert       *auth.DeviceCert
	RemoteAddr       string
	Peer             string
	ListenAddr       string
	Transport        string
	MeshID           [32]byte
	EnablePQC        bool
	HandshakeTimeout time.Duration
	DialTimeout      time.Duration
	Logger           *log.Logger
}

// Connector binds a local TCP listener and tunnels connections to a remote ton-mesh exposer.
type Connector struct {
	cfg      ConnectConfig
	peerSpec *PeerSpec
	peerACL  types.ACLProvider
	logger   *log.Logger

	mu      sync.Mutex
	ln      net.Listener
	encConn *transport.EncryptedConn
	ymxSess *yamux.Session
	dialMu  sync.Mutex
	started bool
	closed  bool
	cancel  context.CancelFunc
	wg      sync.WaitGroup
}

func NewConnector(cfg ConnectConfig) (*Connector, error) {
	if cfg.Identity == nil || len(cfg.Identity.PrivateKey) != ed25519.PrivateKeySize {
		return nil, ErrMissingIdentity
	}
	cfg.RemoteAddr = strings.TrimSpace(cfg.RemoteAddr)
	if cfg.RemoteAddr == "" {
		return nil, ErrMissingRemote
	}
	if _, _, err := net.SplitHostPort(cfg.RemoteAddr); err != nil {
		return nil, fmt.Errorf("tunnel: invalid remote address %q: %w", cfg.RemoteAddr, err)
	}
	spec, err := ParsePeerSpec(cfg.Peer)
	if err != nil {
		return nil, err
	}
	proto, err := transport.NormalizeTransport(cfg.Transport)
	if err != nil {
		return nil, err
	}
	cfg.Transport = proto
	if strings.TrimSpace(cfg.ListenAddr) == "" {
		cfg.ListenAddr = DefaultConnectListen
	}
	if cfg.MeshID == ([32]byte{}) {
		cfg.MeshID = DefaultMeshID()
	}
	if cfg.HandshakeTimeout <= 0 {
		cfg.HandshakeTimeout = defaultHandshakeWait
	}
	if cfg.DialTimeout <= 0 {
		cfg.DialTimeout = defaultDialWait
	}
	logger := cfg.Logger
	if logger == nil {
		logger = log.New(io.Discard, "", 0)
	}

	return &Connector{
		cfg:      cfg,
		peerSpec: spec,
		peerACL:  spec.ACLProvider(),
		logger:   logger,
	}, nil
}

func (c *Connector) Start(ctx context.Context) error {
	c.mu.Lock()
	if c.started {
		c.mu.Unlock()
		return errors.New("tunnel: connector already started")
	}
	if c.closed {
		c.mu.Unlock()
		return errors.New("tunnel: connector closed")
	}

	runCtx, cancel := context.WithCancel(ctx)
	var lc net.ListenConfig
	ln, err := lc.Listen(runCtx, "tcp", c.cfg.ListenAddr)
	if err != nil {
		cancel()
		c.mu.Unlock()
		return fmt.Errorf("tunnel: listen %s: %w", c.cfg.ListenAddr, err)
	}

	c.ln = ln
	c.cancel = cancel
	c.started = true
	c.mu.Unlock()

	c.wg.Add(1)
	go func() {
		defer c.wg.Done()
		<-runCtx.Done()
		_ = c.Close()
	}()

	c.wg.Add(1)
	go func() {
		defer c.wg.Done()
		c.acceptLoop(runCtx, ln)
	}()

	return nil
}

func (c *Connector) ListenAddr() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.ln == nil {
		return ""
	}
	return c.ln.Addr().String()
}

// VerifyConnection eagerly dials and authenticates the remote peer, keeping the session warm.
func (c *Connector) VerifyConnection(ctx context.Context) error {
	_, err := c.getOrDialSession(ctx)
	return err
}

func (c *Connector) Close() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	ln := c.ln
	ymx := c.ymxSess
	enc := c.encConn
	cancel := c.cancel
	c.ymxSess = nil
	c.encConn = nil
	c.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	var err error
	if ln != nil {
		err = ln.Close()
	}
	if ymx != nil {
		_ = ymx.Close()
	}
	if enc != nil {
		_ = enc.Close()
	}
	return err
}

func (c *Connector) acceptLoop(ctx context.Context, ln net.Listener) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		c.wg.Add(1)
		go func(localConn net.Conn) {
			defer c.wg.Done()
			c.handleLocalConn(ctx, localConn)
		}(conn)
	}
}

func (c *Connector) handleLocalConn(ctx context.Context, localConn net.Conn) {
	defer localConn.Close()

	stream, err := c.openRemoteStream(ctx)
	if err != nil {
		c.logger.Printf("tunnel dial failed: %v", err)
		return
	}
	defer stream.Close()

	splice(localConn, stream)
}

func (c *Connector) openRemoteStream(ctx context.Context) (net.Conn, error) {
	sess, err := c.getOrDialSession(ctx)
	if err != nil {
		return nil, err
	}
	stream, err := transport.OpenTCPForwardStream(ctx, sess, DefaultServiceName)
	if err == nil {
		return stream, nil
	}
	if !sess.IsClosed() {
		return nil, err
	}

	c.dropSession(sess)
	sess, err = c.getOrDialSession(ctx)
	if err != nil {
		return nil, err
	}
	return transport.OpenTCPForwardStream(ctx, sess, DefaultServiceName)
}

func (c *Connector) getOrDialSession(ctx context.Context) (*yamux.Session, error) {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil, transport.ErrNodeClosed
	}
	if c.ymxSess != nil && !c.ymxSess.IsClosed() {
		sess := c.ymxSess
		c.mu.Unlock()
		return sess, nil
	}
	c.mu.Unlock()

	c.dialMu.Lock()
	defer c.dialMu.Unlock()

	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil, transport.ErrNodeClosed
	}
	if c.ymxSess != nil && !c.ymxSess.IsClosed() {
		sess := c.ymxSess
		c.mu.Unlock()
		return sess, nil
	}
	c.mu.Unlock()

	var (
		rawConn net.Conn
		err     error
	)
	if c.cfg.Transport == transport.TransportQUIC {
		dialCtx, dialCancel := context.WithTimeout(ctx, c.cfg.DialTimeout)
		rawConn, err = transport.DialQUIC(dialCtx, c.cfg.RemoteAddr, c.cfg.Identity.PrivateKey)
		dialCancel()
	} else {
		dialer := net.Dialer{Timeout: c.cfg.DialTimeout}
		rawConn, err = dialer.DialContext(ctx, "tcp", c.cfg.RemoteAddr)
	}
	if err != nil {
		return nil, fmt.Errorf("tunnel: dial remote %s (%s): %w", c.cfg.RemoteAddr, c.cfg.Transport, err)
	}

	var hsRes *transport.HandshakeResult
	if c.cfg.EnablePQC {
		hsRes, err = transport.ClientHandshakePQCWithCert(
			ctx, rawConn, c.cfg.Identity.PrivateKey, c.cfg.MeshID,
			c.peerACL, c.peerSpec.ExactID, c.cfg.DeviceCert, c.cfg.HandshakeTimeout,
		)
	} else {
		hsRes, err = transport.ClientHandshakeWithCert(
			ctx, rawConn, c.cfg.Identity.PrivateKey, c.cfg.MeshID,
			c.peerACL, c.peerSpec.ExactID, c.cfg.DeviceCert, c.cfg.HandshakeTimeout,
		)
	}
	if err != nil {
		_ = rawConn.Close()
		return nil, err
	}

	ymxSess, err := yamux.Client(hsRes.Conn, transport.NewYamuxConfig())
	if err != nil {
		_ = hsRes.Conn.Close()
		return nil, fmt.Errorf("tunnel: init yamux client: %w", err)
	}

	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		_ = ymxSess.Close()
		_ = hsRes.Conn.Close()
		return nil, transport.ErrNodeClosed
	}
	oldYmx := c.ymxSess
	oldEnc := c.encConn
	c.ymxSess = ymxSess
	c.encConn = hsRes.Conn
	c.mu.Unlock()

	if oldYmx != nil {
		_ = oldYmx.Close()
	}
	if oldEnc != nil {
		_ = oldEnc.Close()
	}
	return ymxSess, nil
}

func (c *Connector) dropSession(sess *yamux.Session) {
	c.mu.Lock()
	var enc *transport.EncryptedConn
	if c.ymxSess == sess {
		c.ymxSess = nil
		enc = c.encConn
		c.encConn = nil
	}
	c.mu.Unlock()

	if sess != nil {
		_ = sess.Close()
	}
	if enc != nil {
		_ = enc.Close()
	}
}

func splice(a, b net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)
	copyHalf := func(dst, src net.Conn) {
		defer wg.Done()
		_, err := io.Copy(dst, src)
		if err == nil {
			if cw, ok := dst.(interface{ CloseWrite() error }); ok {
				_ = cw.CloseWrite()
				_ = dst.SetReadDeadline(time.Now().Add(halfCloseTimeout))
				return
			}
		}
		_ = dst.Close()
	}
	go copyHalf(a, b)
	go copyHalf(b, a)
	wg.Wait()
}
