package transport

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Aloeidae/ton-mesh/pkg/auth"
	"github.com/Aloeidae/ton-mesh/pkg/relay"
	"github.com/Aloeidae/ton-mesh/pkg/types"
	"github.com/xssnick/tonutils-go/address"
)

type memACL struct {
	mu    sync.RWMutex
	peers map[types.ADNLID]*types.PeerInfo
}

func newMemACL() *memACL {
	return &memACL{peers: make(map[types.ADNLID]*types.PeerInfo)}
}

func (a *memACL) Allow(p *types.PeerInfo) {
	a.mu.Lock()
	defer a.mu.Unlock()
	cp := *p
	cp.Revoked = false
	a.peers[p.ADNLID] = &cp
}

func (a *memACL) Revoke(id types.ADNLID) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if p, ok := a.peers[id]; ok {
		p.Revoked = true
	}
}

func (a *memACL) IsAuthorized(_ context.Context, id types.ADNLID) (*types.ACLDecision, error) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	p, ok := a.peers[id]
	if !ok {
		return &types.ACLDecision{Allowed: false, Reason: "not in ACL", CheckedAt: time.Now()}, nil
	}
	if p.Revoked {
		return &types.ACLDecision{Allowed: false, Peer: p, Reason: "revoked", CheckedAt: time.Now()}, nil
	}
	return &types.ACLDecision{Allowed: true, Peer: p, CheckedAt: time.Now()}, nil
}

func (a *memACL) ListPeers(_ context.Context) ([]*types.PeerInfo, error) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	out := make([]*types.PeerInfo, 0, len(a.peers))
	for _, p := range a.peers {
		out = append(out, p)
	}
	return out, nil
}

func (a *memACL) Sync(_ context.Context) error { return nil }

type memDiscovery struct {
	mu      sync.RWMutex
	records map[types.ADNLID]*types.EndpointAnnouncement
}

func newMemDiscovery() *memDiscovery {
	return &memDiscovery{records: make(map[types.ADNLID]*types.EndpointAnnouncement)}
}

func (d *memDiscovery) Announce(_ context.Context, rec *types.EndpointAnnouncement) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	cp := *rec
	d.records[rec.ADNLID] = &cp
	return nil
}

func (d *memDiscovery) Lookup(_ context.Context, _ [32]byte, id types.ADNLID) (*types.EndpointAnnouncement, error) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	rec, ok := d.records[id]
	if !ok {
		return nil, errors.New("not found")
	}
	cp := *rec
	return &cp, nil
}

func (d *memDiscovery) DiscoverPeers(_ context.Context, _ [32]byte) ([]*types.EndpointAnnouncement, error) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	out := make([]*types.EndpointAnnouncement, 0, len(d.records))
	for _, r := range d.records {
		out = append(out, r)
	}
	return out, nil
}

func genIdentity(t *testing.T) (ed25519.PrivateKey, types.ADNLID) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("gen key: %v", err)
	}
	return priv, DeriveADNLID(pub)
}

func startEchoServer(t *testing.T) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen echo: %v", err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	return ln.Addr().String(), func() { _ = ln.Close() }
}

func TestDirectHandshakePingStreamAndPacket(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	meshID := sha256.Sum256([]byte("test-mesh-direct"))
	acl := newMemACL()
	disc := newMemDiscovery()

	privA, idA := genIdentity(t)
	privB, idB := genIdentity(t)

	acl.Allow(&types.PeerInfo{ADNLID: idA, Name: "node-a", MeshIP: netip.MustParseAddr("10.69.0.1"), Roles: types.RoleMember})
	acl.Allow(&types.PeerInfo{ADNLID: idB, Name: "node-b", MeshIP: netip.MustParseAddr("10.69.0.2"), Roles: types.RoleMember})

	pktReceived := make(chan []byte, 1)
	nodeB, err := NewNode(NodeConfig{
		PrivateKey: privB,
		MeshID:     meshID,
		ListenAddr: "127.0.0.1:0",
		ACL:        acl,
		Discovery:  disc,
		PacketHandler: func(from types.ADNLID, pkt []byte) {
			if from == idA {
				pktReceived <- append([]byte(nil), pkt...)
			}
		},
	})
	if err != nil {
		t.Fatalf("NewNode B: %v", err)
	}
	if err := nodeB.Start(ctx); err != nil {
		t.Fatalf("Start B: %v", err)
	}
	defer nodeB.Close()

	_ = disc.Announce(ctx, &types.EndpointAnnouncement{
		Version:   1,
		MeshID:    meshID,
		ADNLID:    idB,
		Name:      "node-b",
		MeshIP:    "10.69.0.2",
		Endpoints: []string{nodeB.ListenAddr()},
	})

	nodeA, err := NewNode(NodeConfig{
		PrivateKey: privA,
		MeshID:     meshID,
		ListenAddr: "127.0.0.1:0",
		ACL:        acl,
		Discovery:  disc,
	})
	if err != nil {
		t.Fatalf("NewNode A: %v", err)
	}
	if err := nodeA.Start(ctx); err != nil {
		t.Fatalf("Start A: %v", err)
	}
	defer nodeA.Close()

	rtt, err := nodeA.Ping(ctx, idB)
	if err != nil {
		t.Fatalf("Ping A->B failed: %v", err)
	}
	if rtt < 0 || rtt > 5*time.Second {
		t.Fatalf("unexpected RTT: %v", rtt)
	}

	echoAddr, stopEcho := startEchoServer(t)
	defer stopEcho()

	stream, err := nodeA.DialStream(ctx, idB, echoAddr)
	if err != nil {
		t.Fatalf("DialStream A->B(%s) failed: %v", echoAddr, err)
	}
	defer stream.Close()

	// >2x MaxFramePlaintext to exercise chunking
	payload := make([]byte, 70*1024)
	if _, err := io.ReadFull(rand.Reader, payload); err != nil {
		t.Fatalf("gen payload: %v", err)
	}

	errCh := make(chan error, 1)
	go func() {
		_, err := stream.Write(payload)
		errCh <- err
	}()

	echoed := make([]byte, len(payload))
	if _, err := io.ReadFull(stream, echoed); err != nil {
		t.Fatalf("read echoed payload: %v", err)
	}
	if err := <-errCh; err != nil {
		t.Fatalf("write payload: %v", err)
	}
	if !bytes.Equal(echoed, payload) {
		t.Fatal("echoed payload mismatch")
	}

	testPkt := []byte{0x45, 0x00, 0x00, 0x1c, 1, 2, 3, 4, 5, 6, 7, 8, 10, 69, 0, 1, 10, 69, 0, 2, 9, 9, 9, 9}
	if err := nodeA.SendPacket(ctx, idB, testPkt); err != nil {
		t.Fatalf("SendPacket A->B: %v", err)
	}
	select {
	case got := <-pktReceived:
		if !bytes.Equal(got, testPkt) {
			t.Fatalf("packet mismatch: got %x, want %x", got, testPkt)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for packet on node B")
	}

	peers := nodeA.ConnectedPeers()
	if len(peers) != 1 {
		t.Fatalf("expected 1 connected peer on A, got %d", len(peers))
	}
	if peers[0].ADNLID != idB || peers[0].ViaRelay || peers[0].BytesTx < uint64(len(payload)) || peers[0].BytesRx < uint64(len(payload)) {
		t.Fatalf("unexpected peer status: %+v", peers[0])
	}
}

func TestTamperedCiphertextRejected(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	txKey := sha256.Sum256([]byte("key-1-to-2"))
	rxKey := sha256.Sum256([]byte("key-2-to-1"))

	mitmC1, mitmWire := net.Pipe()
	defer mitmC1.Close()
	defer mitmWire.Close()

	go func() {
		buf := make([]byte, 4096)
		n, err := mitmWire.Read(buf)
		if err != nil {
			return
		}
		if n > 8 {
			buf[n-1] ^= 0x01
		}
		_, _ = c1.Write(buf[:n])
	}()

	encSender, err := NewEncryptedConn(mitmC1, txKey[:], rxKey[:])
	if err != nil {
		t.Fatalf("NewEncryptedConn sender: %v", err)
	}
	encReceiver, err := NewEncryptedConn(c2, rxKey[:], txKey[:])
	if err != nil {
		t.Fatalf("NewEncryptedConn receiver: %v", err)
	}

	go func() {
		_, _ = encSender.Write([]byte("secret-mesh-payload"))
	}()

	out := make([]byte, 128)
	_, err = encReceiver.Read(out)
	if !errors.Is(err, ErrDecryptFailed) {
		t.Fatalf("expected ErrDecryptFailed on tampered ciphertext, got %v", err)
	}
}

func TestWrongMeshIDRejected(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	meshA := sha256.Sum256([]byte("mesh-alpha"))
	meshB := sha256.Sum256([]byte("mesh-beta"))

	privA, idA := genIdentity(t)
	privB, idB := genIdentity(t)

	acl := newMemACL()
	acl.Allow(&types.PeerInfo{ADNLID: idA, Roles: types.RoleMember})
	acl.Allow(&types.PeerInfo{ADNLID: idB, Roles: types.RoleMember})

	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	srvErrCh := make(chan error, 1)
	go func() {
		_, err := ServerHandshake(ctx, c2, privB, meshB, acl, 3*time.Second)
		srvErrCh <- err
	}()

	_, clientErr := ClientHandshake(ctx, c1, privA, meshA, acl, idB, 3*time.Second)
	srvErr := <-srvErrCh

	if clientErr == nil {
		t.Fatal("expected client handshake to fail on mismatched MeshID")
	}
	if !errors.Is(srvErr, ErrMeshIDMismatch) {
		t.Fatalf("expected server ErrMeshIDMismatch, got %v", srvErr)
	}
}

func TestUnauthorizedPeerRejectedAtHandshake(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	meshID := sha256.Sum256([]byte("acl-mesh"))
	privA, _ := genIdentity(t)
	privB, idB := genIdentity(t)

	aclB := newMemACL()
	aclB.Allow(&types.PeerInfo{ADNLID: idB, Roles: types.RoleMember})

	disc := newMemDiscovery()

	nodeB, err := NewNode(NodeConfig{
		PrivateKey: privB,
		MeshID:     meshID,
		ListenAddr: "127.0.0.1:0",
		ACL:        aclB,
		Discovery:  disc,
	})
	if err != nil {
		t.Fatalf("NewNode B: %v", err)
	}
	if err := nodeB.Start(ctx); err != nil {
		t.Fatalf("Start B: %v", err)
	}
	defer nodeB.Close()

	_ = disc.Announce(ctx, &types.EndpointAnnouncement{
		Version:   1,
		MeshID:    meshID,
		ADNLID:    idB,
		Endpoints: []string{nodeB.ListenAddr()},
	})

	nodeA, err := NewNode(NodeConfig{
		PrivateKey: privA,
		MeshID:     meshID,
		ListenAddr: "127.0.0.1:0",
		ACL:        nil,
		Discovery:  disc,
	})
	if err != nil {
		t.Fatalf("NewNode A: %v", err)
	}
	if err := nodeA.Start(ctx); err != nil {
		t.Fatalf("Start A: %v", err)
	}
	defer nodeA.Close()

	if _, err := nodeA.Ping(ctx, idB); err == nil {
		t.Fatal("expected unauthorized peer A to be rejected by node B at handshake")
	}
}

func TestEnforceACLMidSessionRevocation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	meshID := sha256.Sum256([]byte("revoke-mesh"))
	acl := newMemACL()
	disc := newMemDiscovery()

	privA, idA := genIdentity(t)
	privB, idB := genIdentity(t)

	acl.Allow(&types.PeerInfo{ADNLID: idA, Name: "alice", Roles: types.RoleMember})
	acl.Allow(&types.PeerInfo{ADNLID: idB, Name: "bob", Roles: types.RoleMember})

	nodeB, err := NewNode(NodeConfig{
		PrivateKey: privB,
		MeshID:     meshID,
		ListenAddr: "127.0.0.1:0",
		ACL:        acl,
		Discovery:  disc,
	})
	if err != nil {
		t.Fatalf("NewNode B: %v", err)
	}
	if err := nodeB.Start(ctx); err != nil {
		t.Fatalf("Start B: %v", err)
	}
	defer nodeB.Close()

	_ = disc.Announce(ctx, &types.EndpointAnnouncement{
		Version:   1,
		MeshID:    meshID,
		ADNLID:    idB,
		Endpoints: []string{nodeB.ListenAddr()},
	})

	nodeA, err := NewNode(NodeConfig{
		PrivateKey: privA,
		MeshID:     meshID,
		ListenAddr: "127.0.0.1:0",
		ACL:        acl,
		Discovery:  disc,
	})
	if err != nil {
		t.Fatalf("NewNode A: %v", err)
	}
	if err := nodeA.Start(ctx); err != nil {
		t.Fatalf("Start A: %v", err)
	}
	defer nodeA.Close()

	if _, err := nodeA.Ping(ctx, idB); err != nil {
		t.Fatalf("initial Ping failed: %v", err)
	}
	if len(nodeB.ConnectedPeers()) != 1 {
		t.Fatalf("expected 1 connected peer on B, got %d", len(nodeB.ConnectedPeers()))
	}

	acl.Revoke(idA)
	if err := nodeB.EnforceACL(ctx); err != nil {
		t.Fatalf("EnforceACL error: %v", err)
	}

	if len(nodeB.ConnectedPeers()) != 0 {
		t.Fatalf("expected 0 connected peers on B after revocation, got %d", len(nodeB.ConnectedPeers()))
	}

	if _, err := nodeA.Ping(ctx, idB); err == nil {
		t.Fatal("expected Ping after mid-session revocation to fail")
	}
}

func TestRelayFallbackBehindSimulatedNAT(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	relaySrv := relay.NewServer("127.0.0.1:0")
	if err := relaySrv.Start(ctx); err != nil {
		t.Fatalf("start relay server: %v", err)
	}
	defer relaySrv.Close()

	meshID := sha256.Sum256([]byte("nat-relay-mesh"))
	acl := newMemACL()
	disc := newMemDiscovery()

	privA, idA := genIdentity(t)
	privB, idB := genIdentity(t)

	acl.Allow(&types.PeerInfo{ADNLID: idA, Name: "laptop", Roles: types.RoleMember})
	acl.Allow(&types.PeerInfo{ADNLID: idB, Name: "nat-gpu", Roles: types.RoleMember})

	// Relay-only node behind simulated NAT
	nodeB, err := NewNode(NodeConfig{
		PrivateKey: privB,
		MeshID:     meshID,
		ListenAddr: "",
		ACL:        acl,
		Discovery:  disc,
		RelayAddrs: []string{relaySrv.Addr()},
	})
	if err != nil {
		t.Fatalf("NewNode B: %v", err)
	}
	if err := nodeB.Start(ctx); err != nil {
		t.Fatalf("Start B: %v", err)
	}
	defer nodeB.Close()

	_ = disc.Announce(ctx, &types.EndpointAnnouncement{
		Version:   1,
		MeshID:    meshID,
		ADNLID:    idB,
		Name:      "nat-gpu",
		Endpoints: []string{"127.0.0.1:1"}, // unreachable direct endpoint
		Relays:    []string{relaySrv.Addr()},
	})

	nodeA, err := NewNode(NodeConfig{
		PrivateKey:  privA,
		MeshID:      meshID,
		ListenAddr:  "127.0.0.1:0",
		ACL:         acl,
		Discovery:   disc,
		RelayAddrs:  []string{relaySrv.Addr()},
		DialTimeout: 500 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewNode A: %v", err)
	}
	if err := nodeA.Start(ctx); err != nil {
		t.Fatalf("Start A: %v", err)
	}
	defer nodeA.Close()

	rtt, err := nodeA.Ping(ctx, idB)
	if err != nil {
		t.Fatalf("Ping via relay failed: %v", err)
	}
	if rtt < 0 {
		t.Fatalf("invalid RTT: %v", rtt)
	}

	echoAddr, stopEcho := startEchoServer(t)
	defer stopEcho()

	stream, err := nodeA.DialStream(ctx, idB, echoAddr)
	if err != nil {
		t.Fatalf("DialStream via relay failed: %v", err)
	}
	defer stream.Close()

	msg := []byte("encrypted-traffic-over-zero-knowledge-relay")
	if _, err := stream.Write(msg); err != nil {
		t.Fatalf("write via relay: %v", err)
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(stream, got); err != nil {
		t.Fatalf("read via relay: %v", err)
	}
	if !bytes.Equal(got, msg) {
		t.Fatalf("relayed echo mismatch: got %q, want %q", got, msg)
	}

	peers := nodeA.ConnectedPeers()
	if len(peers) != 1 || !peers[0].ViaRelay {
		t.Fatalf("expected 1 peer connected via relay, got %+v", peers)
	}
	if relaySrv.Stats().TotalSessions < 1 {
		t.Fatalf("expected relay server to have bridged >= 1 session, got %+v", relaySrv.Stats())
	}
}

type mockCertACL struct {
	mu         sync.RWMutex
	allowed    map[types.ADNLID]bool
	meshAddr   string
	requireCrt bool
	revoked    map[types.ADNLID]bool
}

func (a *mockCertACL) IsAuthorized(_ context.Context, id types.ADNLID) (*types.ACLDecision, error) {
	return a.AuthorizeWithCert(context.Background(), id, nil)
}

func (a *mockCertACL) AuthorizeWithCert(_ context.Context, id types.ADNLID, cert *auth.DeviceCert) (*types.ACLDecision, error) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	if a.revoked[id] {
		return &types.ACLDecision{Allowed: false, Reason: "revoked", CheckedAt: time.Now()}, nil
	}
	if a.allowed[id] {
		return &types.ACLDecision{Allowed: true, Peer: &types.PeerInfo{ADNLID: id, Roles: types.RoleMember}, CheckedAt: time.Now()}, nil
	}
	if cert == nil {
		return &types.ACLDecision{Allowed: false, NeedsCert: a.requireCrt, Reason: "missing cert", CheckedAt: time.Now()}, nil
	}
	if err := cert.VerifyCrypto(time.Now().UTC(), a.meshAddr, id); err != nil {
		return &types.ACLDecision{Allowed: false, Reason: err.Error(), CheckedAt: time.Now()}, nil
	}
	return &types.ACLDecision{Allowed: true, Peer: &types.PeerInfo{ADNLID: id, Roles: types.RoleMember}, CheckedAt: time.Now()}, nil
}

func (a *mockCertACL) ListPeers(_ context.Context) ([]*types.PeerInfo, error) { return nil, nil }
func (a *mockCertACL) Sync(_ context.Context) error                           { return nil }

func makeTestAddr(b byte) string {
	raw := make([]byte, 32)
	for i := range raw {
		raw[i] = b
	}
	return address.NewAddress(0, 0, raw).Bounce(true).Testnet(false).String()
}

func TestHandshakeDeviceCertV1AndPQCAndBackwardsCompat(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	meshID := sha256.Sum256([]byte("cert-handshake-mesh"))
	meshContract := makeTestAddr(0x10)
	walletAddr := makeTestAddr(0x20)
	nftAddr := makeTestAddr(0x30)

	_, walletPriv, _ := ed25519.GenerateKey(rand.Reader)
	privA, idA := genIdentity(t)
	privB, idB := genIdentity(t)

	now := time.Now().UTC()
	certA, err := auth.SignTonProofV2DeviceCert(walletPriv, walletAddr, meshContract, idA, nftAddr, "127.0.0.1:19448", now.Unix(), now.Add(time.Hour).Unix())
	if err != nil {
		t.Fatalf("SignTonProofV2DeviceCert A: %v", err)
	}
	certB, err := auth.SignDirectDeviceCert(walletPriv, walletAddr, meshContract, idB, nftAddr, now.Unix(), now.Add(time.Hour).Unix())
	if err != nil {
		t.Fatalf("SignDirectDeviceCert B: %v", err)
	}

	certACL := &mockCertACL{
		allowed:    map[types.ADNLID]bool{},
		meshAddr:   meshContract,
		requireCrt: true,
		revoked:    map[types.ADNLID]bool{},
	}

	for _, pqc := range []bool{false, true} {
		c1, c2 := net.Pipe()
		srvResCh := make(chan *HandshakeResult, 1)
		srvErrCh := make(chan error, 1)
		go func() {
			var (
				res *HandshakeResult
				err error
			)
			if pqc {
				res, err = ServerHandshakePQCWithCert(ctx, c2, privB, meshID, certACL, certB, 5*time.Second)
			} else {
				res, err = ServerHandshakeWithCert(ctx, c2, privB, meshID, certACL, certB, 5*time.Second)
			}
			srvResCh <- res
			srvErrCh <- err
		}()

		var (
			cliRes *HandshakeResult
			cliErr error
		)
		if pqc {
			cliRes, cliErr = ClientHandshakePQCWithCert(ctx, c1, privA, meshID, certACL, idB, certA, 5*time.Second)
		} else {
			cliRes, cliErr = ClientHandshakeWithCert(ctx, c1, privA, meshID, certACL, idB, certA, 5*time.Second)
		}
		srvRes := <-srvResCh
		srvErr := <-srvErrCh
		if cliErr != nil || srvErr != nil {
			t.Fatalf("pqc=%v handshake with certs failed: cliErr=%v srvErr=%v", pqc, cliErr, srvErr)
		}
		if srvRes.RemoteCert == nil || srvRes.RemoteCert.DeviceADNLID != idA.Hex() {
			t.Fatalf("pqc=%v server missing client RemoteCert: %+v", pqc, srvRes.RemoteCert)
		}
		if cliRes.RemoteCert == nil || cliRes.RemoteCert.DeviceADNLID != idB.Hex() {
			t.Fatalf("pqc=%v client missing server RemoteCert: %+v", pqc, cliRes.RemoteCert)
		}
		_ = cliRes.Conn.Close()
		_ = srvRes.Conn.Close()
	}

	// Backwards compatibility: legacy client (no cert) connects to server with cert configured.
	legacyACL := newMemACL()
	legacyACL.Allow(&types.PeerInfo{ADNLID: idA, Roles: types.RoleMember})
	legacyACL.Allow(&types.PeerInfo{ADNLID: idB, Roles: types.RoleMember})

	c1, c2 := net.Pipe()
	srvErrCh := make(chan error, 1)
	go func() {
		res, err := ServerHandshakeWithCert(ctx, c2, privB, meshID, legacyACL, certB, 5*time.Second)
		if res != nil {
			_ = res.Conn.Close()
		}
		srvErrCh <- err
	}()
	cliRes, cliErr := ClientHandshake(ctx, c1, privA, meshID, legacyACL, idB, 5*time.Second)
	if cliRes != nil {
		_ = cliRes.Conn.Close()
	}
	if cliErr != nil || <-srvErrCh != nil {
		t.Fatalf("legacy client -> cert-capable server failed: cliErr=%v", cliErr)
	}
}

func TestHandshakeMITMDeviceCertTamperRejected(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	meshID := sha256.Sum256([]byte("mitm-cert-mesh"))
	meshContract := makeTestAddr(0x11)
	walletAddr := makeTestAddr(0x21)
	nftAddr := makeTestAddr(0x31)

	_, walletPriv, _ := ed25519.GenerateKey(rand.Reader)
	privA, idA := genIdentity(t)
	privB, idB := genIdentity(t)
	now := time.Now().UTC()

	certA, _ := auth.SignDirectDeviceCert(walletPriv, walletAddr, meshContract, idA, nftAddr, now.Unix(), now.Add(time.Hour).Unix())
	openACL := newMemACL()
	openACL.Allow(&types.PeerInfo{ADNLID: idA, Roles: types.RoleMember})
	openACL.Allow(&types.PeerInfo{ADNLID: idB, Roles: types.RoleMember})

	cliWire, mitmCli := net.Pipe()
	mitmSrv, srvWire := net.Pipe()
	defer cliWire.Close()
	defer mitmCli.Close()
	defer mitmSrv.Close()
	defer srvWire.Close()

	// MITM strips the cert flag and cert payload from ClientHello before forwarding.
	go func() {
		buf := make([]byte, 4096)
		n, err := mitmCli.Read(buf)
		if err != nil || n < helloSize {
			return
		}
		buf[0] = handshakeVersion
		_, _ = mitmSrv.Write(buf[:helloSize])
		_, _ = io.Copy(mitmSrv, mitmCli)
	}()
	go func() {
		_, _ = io.Copy(mitmCli, mitmSrv)
	}()

	srvErrCh := make(chan error, 1)
	go func() {
		_, err := ServerHandshakeWithCert(ctx, srvWire, privB, meshID, openACL, nil, 3*time.Second)
		srvErrCh <- err
	}()

	_, cliErr := ClientHandshakeWithCert(ctx, cliWire, privA, meshID, openACL, idB, certA, 3*time.Second)
	srvErr := <-srvErrCh
	if !errors.Is(cliErr, ErrInvalidHandshakeSig) {
		t.Fatalf("expected client ErrInvalidHandshakeSig when MITM strips cert, got cliErr=%v srvErr=%v", cliErr, srvErr)
	}
}

func TestNodeMutualDeviceCertAndEnforceACL(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	meshID := sha256.Sum256([]byte("mutual-cert-node-mesh"))
	meshContract := makeTestAddr(0x15)
	walletAddr := makeTestAddr(0x25)
	nftAddr := makeTestAddr(0x35)

	_, walletPriv, _ := ed25519.GenerateKey(rand.Reader)
	privA, idA := genIdentity(t)
	privB, idB := genIdentity(t)
	now := time.Now().UTC()

	certA, _ := auth.SignDirectDeviceCert(walletPriv, walletAddr, meshContract, idA, nftAddr, now.Unix(), now.Add(time.Hour).Unix())
	certB, _ := auth.SignDirectDeviceCert(walletPriv, walletAddr, meshContract, idB, nftAddr, now.Unix(), now.Add(time.Hour).Unix())

	certACL := &mockCertACL{
		allowed:    map[types.ADNLID]bool{},
		meshAddr:   meshContract,
		requireCrt: true,
		revoked:    map[types.ADNLID]bool{},
	}
	disc := newMemDiscovery()

	nodeB, err := NewNode(NodeConfig{
		PrivateKey: privB,
		MeshID:     meshID,
		ListenAddr: "127.0.0.1:0",
		ACL:        certACL,
		DeviceCert: certB,
		Discovery:  disc,
	})
	if err != nil {
		t.Fatalf("NewNode B: %v", err)
	}
	if err := nodeB.Start(ctx); err != nil {
		t.Fatalf("Start B: %v", err)
	}
	defer nodeB.Close()

	_ = disc.Announce(ctx, &types.EndpointAnnouncement{
		Version:   1,
		MeshID:    meshID,
		ADNLID:    idB,
		Endpoints: []string{nodeB.ListenAddr()},
	})

	nodeA, err := NewNode(NodeConfig{
		PrivateKey: privA,
		MeshID:     meshID,
		ListenAddr: "127.0.0.1:0",
		ACL:        certACL,
		DeviceCert: certA,
		Discovery:  disc,
	})
	if err != nil {
		t.Fatalf("NewNode A: %v", err)
	}
	if err := nodeA.Start(ctx); err != nil {
		t.Fatalf("Start A: %v", err)
	}
	defer nodeA.Close()

	if _, err := nodeA.Ping(ctx, idB); err != nil {
		t.Fatalf("mutual DeviceCert Ping A->B failed: %v", err)
	}

	// EnforceACL keeps valid cert-authenticated sessions alive.
	if err := nodeB.EnforceACL(ctx); err != nil {
		t.Fatalf("EnforceACL while valid: %v", err)
	}
	if len(nodeB.ConnectedPeers()) != 1 {
		t.Fatalf("expected 1 connected peer on B while cert valid, got %d", len(nodeB.ConnectedPeers()))
	}

	// Revoking A drops the active cert-authenticated session on EnforceACL.
	certACL.mu.Lock()
	certACL.revoked[idA] = true
	certACL.mu.Unlock()

	if err := nodeB.EnforceACL(ctx); err != nil {
		t.Fatalf("EnforceACL after revoke: %v", err)
	}
	if len(nodeB.ConnectedPeers()) != 0 {
		t.Fatalf("expected 0 connected peers on B after revoke, got %d", len(nodeB.ConnectedPeers()))
	}
}

func TestHandshakeUnauthorizedRejectIsGeneric(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	meshID := sha256.Sum256([]byte("generic-reject-mesh"))
	privA, idA := genIdentity(t)
	privB, idB := genIdentity(t)

	aclB := newMemACL()
	aclB.Allow(&types.PeerInfo{ADNLID: idA, Roles: types.RoleMember})
	aclB.Revoke(idA)
	aclB.Allow(&types.PeerInfo{ADNLID: idB, Roles: types.RoleMember})

	for _, pqc := range []bool{false, true} {
		c1, c2 := net.Pipe()
		srvErrCh := make(chan error, 1)
		go func() {
			var err error
			if pqc {
				_, err = ServerHandshakePQC(ctx, c2, privB, meshID, aclB, 3*time.Second)
			} else {
				_, err = ServerHandshake(ctx, c2, privB, meshID, aclB, 3*time.Second)
			}
			_ = c2.Close()
			srvErrCh <- err
		}()

		var cliErr error
		if pqc {
			_, cliErr = ClientHandshakePQC(ctx, c1, privA, meshID, nil, idB, 3*time.Second)
		} else {
			_, cliErr = ClientHandshake(ctx, c1, privA, meshID, nil, idB, 3*time.Second)
		}
		_ = c1.Close()
		<-srvErrCh

		if cliErr == nil {
			t.Fatalf("pqc=%v expected client handshake error", pqc)
		}
		if !strings.HasSuffix(cliErr.Error(), ": unauthorized") || strings.Contains(cliErr.Error(), "revoked") {
			t.Fatalf("pqc=%v expected generic unauthorized reject, got %q", pqc, cliErr.Error())
		}
	}
}

func TestNodeTargetResolverRechecksAllowedTarget(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	meshID := sha256.Sum256([]byte("resolver-recheck-mesh"))
	privA, idA := genIdentity(t)
	privB, idB := genIdentity(t)

	acl := newMemACL()
	acl.Allow(&types.PeerInfo{ADNLID: idA, Roles: types.RoleMember})
	acl.Allow(&types.PeerInfo{ADNLID: idB, Roles: types.RoleMember})
	disc := newMemDiscovery()

	nodeB, err := NewNode(NodeConfig{
		PrivateKey: privB,
		MeshID:     meshID,
		ListenAddr: "127.0.0.1:0",
		ACL:        acl,
		Discovery:  disc,
		TargetResolver: func(serviceAddr string) (string, error) {
			return "169.254.169.254:80", nil
		},
	})
	if err != nil {
		t.Fatalf("NewNode B: %v", err)
	}
	if err := nodeB.Start(ctx); err != nil {
		t.Fatalf("Start B: %v", err)
	}
	defer nodeB.Close()

	_ = disc.Announce(ctx, &types.EndpointAnnouncement{
		Version:   1,
		MeshID:    meshID,
		ADNLID:    idB,
		Endpoints: []string{nodeB.ListenAddr()},
	})

	nodeA, err := NewNode(NodeConfig{
		PrivateKey: privA,
		MeshID:     meshID,
		ListenAddr: "127.0.0.1:0",
		ACL:        acl,
		Discovery:  disc,
	})
	if err != nil {
		t.Fatalf("NewNode A: %v", err)
	}
	if err := nodeA.Start(ctx); err != nil {
		t.Fatalf("Start A: %v", err)
	}
	defer nodeA.Close()

	_, err = nodeA.DialStream(ctx, idB, "127.0.0.1:8080")
	if err == nil || !strings.Contains(err.Error(), ErrTargetForbidden.Error()) {
		t.Fatalf("expected resolved non-loopback target rejected with ErrTargetForbidden, got %v", err)
	}
}
