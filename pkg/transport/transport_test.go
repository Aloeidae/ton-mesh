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
	"sync"
	"testing"
	"time"

	"github.com/Aloeidae/ton-mesh/pkg/relay"
	"github.com/Aloeidae/ton-mesh/pkg/types"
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
