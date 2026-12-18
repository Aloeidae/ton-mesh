package discovery

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Aloeidae/ton-mesh/pkg/identity"
	"github.com/Aloeidae/ton-mesh/pkg/types"
	adnladdr "github.com/xssnick/tonutils-go/adnl/address"
	"github.com/xssnick/tonutils-go/adnl/dht"
	"github.com/xssnick/tonutils-go/adnl/keys"
)

type mockDHTBackend struct {
	mu           sync.RWMutex
	values       map[string]*dht.Value
	addresses    map[string]adnladdr.List
	storeCalls   int
	addressCalls int
}

func newMockDHTBackend() *mockDHTBackend {
	return &mockDHTBackend{
		values:    make(map[string]*dht.Value),
		addresses: make(map[string]adnladdr.List),
	}
}

func mockCompositeKey(id []byte, name []byte, index int32) string {
	return hex.EncodeToString(id) + ":" + hex.EncodeToString(name)
}

func (m *mockDHTBackend) Store(ctx context.Context, id any, name []byte, index int32, value []byte, rule any, ttl time.Duration, ownerKey ed25519.PrivateKey, copies int) (int, []byte, error) {
	pub, ok := id.(keys.PublicKeyED25519)
	if !ok {
		return 0, nil, errors.New("expected keys.PublicKeyED25519")
	}
	if _, ok := rule.(dht.UpdateRuleSignature); !ok {
		return 0, nil, errors.New("expected dht.UpdateRuleSignature")
	}
	adnlID := identity.DeriveADNLID(pub.Key)

	m.mu.Lock()
	defer m.mu.Unlock()
	m.storeCalls++
	m.values[mockCompositeKey(adnlID[:], name, index)] = &dht.Value{
		KeyDescription: dht.KeyDescription{
			Key: dht.Key{
				ID:    adnlID[:],
				Name:  append([]byte(nil), name...),
				Index: index,
			},
			ID:         pub,
			UpdateRule: rule,
		},
		Data: append([]byte(nil), value...),
		TTL:  int32(ttl.Seconds()),
	}
	return 1, adnlID[:], nil
}

func (m *mockDHTBackend) StoreAddress(ctx context.Context, addresses adnladdr.List, ttl time.Duration, ownerKey ed25519.PrivateKey, copies int) (int, []byte, error) {
	pub := ownerKey.Public().(ed25519.PublicKey)
	adnlID := identity.DeriveADNLID(pub)
	m.mu.Lock()
	defer m.mu.Unlock()
	m.addressCalls++
	m.addresses[adnlID.Hex()] = addresses
	return 1, adnlID[:], nil
}

func (m *mockDHTBackend) FindValue(ctx context.Context, key *dht.Key, continuation ...*dht.Continuation) (*dht.Value, *dht.Continuation, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	v, ok := m.values[mockCompositeKey(key.ID, key.Name, key.Index)]
	if !ok {
		return nil, nil, dht.ErrDHTValueIsNotFound
	}
	return v, nil, nil
}

func (m *mockDHTBackend) FindAddresses(ctx context.Context, key []byte) (*adnladdr.List, ed25519.PublicKey, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	addr, ok := m.addresses[hex.EncodeToString(key)]
	if !ok {
		return nil, nil, dht.ErrDHTValueIsNotFound
	}
	return &addr, nil, nil
}

func TestDHTKeyForPeer(t *testing.T) {
	meshA := sha256.Sum256([]byte("team-a.ton"))
	meshB := sha256.Sum256([]byte("team-b.ton"))
	id, _ := identity.Generate()

	k1 := DHTKeyForPeer(meshA, id.ADNLID)
	k2 := DHTKeyForPeer(meshA, id.ADNLID)
	k3 := DHTKeyForPeer(meshB, id.ADNLID)

	if len(k1) != 32 {
		t.Fatalf("expected 32-byte key, got %d", len(k1))
	}
	if !bytes.Equal(k1, k2) {
		t.Fatalf("DHTKeyForPeer not deterministic")
	}
	if bytes.Equal(k1, k3) {
		t.Fatalf("different meshes produced same DHT key")
	}
}

func TestMemoryDiscoverySignatureAndTTL(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }

	mem := NewMemoryDiscovery(WithMemoryClock(clock))
	meshID := sha256.Sum256([]byte("myteam.ton"))

	alice, _ := identity.Generate()
	bob, _ := identity.Generate()

	recA, err := alice.SignAnnouncementAt(meshID, "alice.myteam.ton", []string{"203.0.113.1:51820"}, nil, now, 60)
	if err != nil {
		t.Fatalf("SignAnnouncementAt: %v", err)
	}
	recB, err := bob.SignAnnouncementAt(meshID, "bob.myteam.ton", []string{"203.0.113.2:51820"}, nil, now, 120)
	if err != nil {
		t.Fatalf("SignAnnouncementAt: %v", err)
	}

	tampered := *recA
	tampered.Endpoints = []string{"198.51.100.99:1234"}
	if err := mem.Announce(ctx, &tampered); !errors.Is(err, identity.ErrInvalidSignature) {
		t.Fatalf("expected ErrInvalidSignature for tampered record, got %v", err)
	}

	if err := mem.Announce(ctx, recA); err != nil {
		t.Fatalf("Announce(alice): %v", err)
	}
	if err := mem.Announce(ctx, recB); err != nil {
		t.Fatalf("Announce(bob): %v", err)
	}

	older, _ := alice.SignAnnouncementAt(meshID, "alice.myteam.ton", []string{"203.0.113.1:51820"}, nil, now.Add(-10*time.Second), 60)
	if err := mem.Announce(ctx, older); !errors.Is(err, ErrStaleAnnouncement) {
		t.Fatalf("expected ErrStaleAnnouncement, got %v", err)
	}

	gotA, err := mem.Lookup(ctx, meshID, alice.ADNLID)
	if err != nil || gotA.Name != "alice.myteam.ton" {
		t.Fatalf("Lookup(alice): got=%+v err=%v", gotA, err)
	}
	peers, err := mem.DiscoverPeers(ctx, meshID)
	if err != nil || len(peers) != 2 {
		t.Fatalf("DiscoverPeers: got %d peers err=%v", len(peers), err)
	}

	now = now.Add(65 * time.Second)
	if _, err := mem.Lookup(ctx, meshID, alice.ADNLID); !errors.Is(err, ErrPeerNotFound) {
		t.Fatalf("expected ErrPeerNotFound for expired alice, got %v", err)
	}
	peers, err = mem.DiscoverPeers(ctx, meshID)
	if err != nil || len(peers) != 1 || peers[0].ADNLID != bob.ADNLID {
		t.Fatalf("expected only bob live, got %+v err=%v", peers, err)
	}

	now = now.Add(65 * time.Second)
	if removed := mem.Prune(); removed != 1 {
		t.Fatalf("Prune removed %d, want 1", removed)
	}
}

func TestTONDHTDiscoveryWithMockBackend(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }

	backend := newMockDHTBackend()
	meshID := sha256.Sum256([]byte("tonmesh.ton"))

	alice, _ := identity.Generate()
	bob, _ := identity.Generate()

	discA, err := NewTONDHTDiscovery(TONDHTConfig{
		Backend:              backend,
		OwnerKey:             alice.PrivateKey,
		PublishADNLAddresses: true,
		Clock:                clock,
	})
	if err != nil {
		t.Fatalf("NewTONDHTDiscovery(alice): %v", err)
	}
	discB, err := NewTONDHTDiscovery(TONDHTConfig{
		Backend:    backend,
		OwnerKey:   bob.PrivateKey,
		KnownPeers: []types.ADNLID{alice.ADNLID, bob.ADNLID},
		Clock:      clock,
	})
	if err != nil {
		t.Fatalf("NewTONDHTDiscovery(bob): %v", err)
	}

	recA, _ := alice.SignAnnouncementAt(meshID, "alice.tonmesh.ton", []string{"203.0.113.10:51820"}, []string{"198.51.100.1:4433"}, now, 300)
	recB, _ := bob.SignAnnouncementAt(meshID, "bob.tonmesh.ton", []string{"203.0.113.11:51820"}, nil, now, 300)

	if err := discA.Announce(ctx, recB); !errors.Is(err, ErrOwnerKeyMismatch) {
		t.Fatalf("expected ErrOwnerKeyMismatch, got %v", err)
	}

	if err := discA.Announce(ctx, recA); err != nil {
		t.Fatalf("discA.Announce: %v", err)
	}
	if backend.addressCalls != 1 {
		t.Fatalf("expected StoreAddress to be called once, got %d", backend.addressCalls)
	}
	if err := discB.Announce(ctx, recB); err != nil {
		t.Fatalf("discB.Announce: %v", err)
	}

	gotA, err := discB.Lookup(ctx, meshID, alice.ADNLID)
	if err != nil {
		t.Fatalf("discB.Lookup(alice): %v", err)
	}
	if gotA.Name != "alice.tonmesh.ton" || len(gotA.Endpoints) != 1 || gotA.Endpoints[0] != "203.0.113.10:51820" {
		t.Fatalf("unexpected DHT lookup record: %+v", gotA)
	}

	peers, err := discB.DiscoverPeers(ctx, meshID)
	if err != nil || len(peers) != 2 {
		t.Fatalf("DiscoverPeers: got %d peers err=%v", len(peers), err)
	}

	key := mockCompositeKey(alice.ADNLID[:], DHTKeyForPeer(meshID, alice.ADNLID), 0)
	tampered := *recA
	tampered.Endpoints = []string{"192.0.2.99:1"}
	badBytes, _ := json.Marshal(&tampered)
	backend.mu.Lock()
	backend.values[key].Data = badBytes
	backend.mu.Unlock()

	if _, err := discB.Lookup(ctx, meshID, alice.ADNLID); !errors.Is(err, identity.ErrInvalidSignature) {
		t.Fatalf("expected ErrInvalidSignature for tampered DHT value, got %v", err)
	}

	ghost, _ := identity.Generate()
	if _, err := discB.Lookup(ctx, meshID, ghost.ADNLID); !errors.Is(err, ErrPeerNotFound) {
		t.Fatalf("expected ErrPeerNotFound, got %v", err)
	}
}

func TestHTTPBootstrapServerAndClient(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	srv := NewBootstrapServer(nil)
	if err := srv.Start(ctx, "127.0.0.1:0"); err != nil {
		t.Fatalf("BootstrapServer.Start: %v", err)
	}
	defer func() {
		shutCtx, shutCancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer shutCancel()
		_ = srv.Close(shutCtx)
	}()

	client := NewBootstrapClient([]string{srv.URL()}, nil)
	meshID := sha256.Sum256([]byte("lan-mesh.ton"))

	node1, _ := identity.Generate()
	node2, _ := identity.Generate()

	rec1, _ := node1.SignAnnouncement(meshID, "node1.lan-mesh.ton", []string{"192.168.1.10:51820"}, nil, 300)
	rec2, _ := node2.SignAnnouncement(meshID, "node2.lan-mesh.ton", []string{"192.168.1.11:51820"}, nil, 300)

	if err := client.Announce(ctx, rec1); err != nil {
		t.Fatalf("client.Announce(node1): %v", err)
	}
	if err := client.Announce(ctx, rec2); err != nil {
		t.Fatalf("client.Announce(node2): %v", err)
	}

	tampered := *rec1
	tampered.Name = "spoofed.lan-mesh.ton"
	rawTampered, _ := json.Marshal(&tampered)
	resp, err := http.Post(srv.URL()+"/v1/announce", "application/json", bytes.NewReader(rawTampered))
	if err != nil {
		t.Fatalf("raw tampered POST failed: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 Bad Request for tampered announce, got %d", resp.StatusCode)
	}

	got1, err := client.Lookup(ctx, meshID, node1.ADNLID)
	if err != nil || got1.ADNLID != node1.ADNLID || got1.Name != "node1.lan-mesh.ton" {
		t.Fatalf("client.Lookup(node1): got=%+v err=%v", got1, err)
	}

	peers, err := client.DiscoverPeers(ctx, meshID)
	if err != nil || len(peers) != 2 {
		t.Fatalf("client.DiscoverPeers: got %d peers err=%v", len(peers), err)
	}
}

func TestUDPBootstrapServerAndClient(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	srv := NewUDPBootstrapServer(nil)
	if err := srv.Start(ctx, "127.0.0.1:0"); err != nil {
		t.Fatalf("UDPBootstrapServer.Start: %v", err)
	}
	defer func() { _ = srv.Close() }()

	client := NewUDPBootstrapClient(srv.Addr(), 2*time.Second)
	meshID := sha256.Sum256([]byte("udp-mesh.ton"))

	node1, _ := identity.Generate()
	node2, _ := identity.Generate()

	rec1, _ := node1.SignAnnouncement(meshID, "u1.udp-mesh.ton", []string{"10.0.0.1:51820"}, nil, 300)
	rec2, _ := node2.SignAnnouncement(meshID, "u2.udp-mesh.ton", []string{"10.0.0.2:51820"}, nil, 300)

	if err := client.Announce(ctx, rec1); err != nil {
		t.Fatalf("udp Announce(node1): %v", err)
	}
	if err := client.Announce(ctx, rec2); err != nil {
		t.Fatalf("udp Announce(node2): %v", err)
	}

	got1, err := client.Lookup(ctx, meshID, node1.ADNLID)
	if err != nil || got1.Name != "u1.udp-mesh.ton" {
		t.Fatalf("udp Lookup(node1): got=%+v err=%v", got1, err)
	}

	peers, err := client.DiscoverPeers(ctx, meshID)
	if err != nil || len(peers) != 2 {
		t.Fatalf("udp DiscoverPeers: got %d err=%v", len(peers), err)
	}
}

func TestMemoryDiscoveryCapacityAndPruning(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC()
	cur := now
	store := NewMemoryDiscovery(
		WithMemoryClock(func() time.Time { return cur }),
		WithMemoryLimits(2, 3),
	)

	mesh1 := sha256.Sum256([]byte("mesh-cap-1"))
	mesh2 := sha256.Sum256([]byte("mesh-cap-2"))

	makeRec := func(mesh [32]byte, name string) *types.EndpointAnnouncement {
		id, _ := identity.Generate()
		rec, err := id.SignAnnouncement(mesh, name, []string{"10.0.0.1:51820"}, nil, 60)
		if err != nil {
			t.Fatalf("SignAnnouncement: %v", err)
		}
		return rec
	}

	if err := store.Announce(ctx, makeRec(mesh1, "p1")); err != nil {
		t.Fatalf("announce p1: %v", err)
	}
	if err := store.Announce(ctx, makeRec(mesh1, "p2")); err != nil {
		t.Fatalf("announce p2: %v", err)
	}
	if err := store.Announce(ctx, makeRec(mesh1, "p3")); !errors.Is(err, ErrDiscoveryCapacity) {
		t.Fatalf("expected ErrDiscoveryCapacity for per-mesh cap, got %v", err)
	}
	if err := store.Announce(ctx, makeRec(mesh2, "q1")); err != nil {
		t.Fatalf("announce q1: %v", err)
	}
	if err := store.Announce(ctx, makeRec(mesh2, "q2")); !errors.Is(err, ErrDiscoveryCapacity) {
		t.Fatalf("expected ErrDiscoveryCapacity for global cap, got %v", err)
	}

	cur = now.Add(120 * time.Second)
	idFresh, _ := identity.Generate()
	recFresh, _ := idFresh.SignAnnouncement(mesh1, "p4", []string{"10.0.0.2:51820"}, nil, 300)
	recFresh.Timestamp = cur.Unix()
	// Re-sign at current clock time using real clock-based helper not needed if TTL covers cur.
	if err := store.Prune(); err != 3 {
		t.Fatalf("expected Prune to remove 3 expired entries, got %d", err)
	}
}

func TestUDPBootstrapDiscoverCappedToMTU(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	store := NewMemoryDiscovery()
	meshID := sha256.Sum256([]byte("udp-mtu-mesh"))
	for i := 0; i < 15; i++ {
		node, _ := identity.Generate()
		rec, err := node.SignAnnouncement(meshID, "peer.udp.ton", []string{"10.0.0.1:51820"}, []string{"10.0.0.2:443"}, 300)
		if err != nil {
			t.Fatalf("sign: %v", err)
		}
		if err := store.Announce(ctx, rec); err != nil {
			t.Fatalf("announce: %v", err)
		}
	}

	srv := NewUDPBootstrapServer(store)
	if err := srv.Start(ctx, "127.0.0.1:0"); err != nil {
		t.Fatalf("start udp bootstrap: %v", err)
	}
	defer func() { _ = srv.Close() }()

	conn, err := net.DialTimeout("udp", srv.Addr(), 2*time.Second)
	if err != nil {
		t.Fatalf("dial udp: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))

	reqBytes, _ := json.Marshal(udpRequest{
		Op:        "discover",
		MeshIDHex: hex.EncodeToString(meshID[:]),
	})
	if _, err := conn.Write(reqBytes); err != nil {
		t.Fatalf("write udp discover: %v", err)
	}

	buf := make([]byte, maxUDPPacketBytes)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatalf("read udp discover: %v", err)
	}
	if n > maxUDPResponseBytes {
		t.Fatalf("UDP discover response %d bytes exceeds MTU cap %d", n, maxUDPResponseBytes)
	}
	var resp udpResponse
	if err := json.Unmarshal(buf[:n], &resp); err != nil || !resp.OK || len(resp.Peers) == 0 {
		t.Fatalf("unexpected UDP discover response: ok=%v peers=%d err=%v", resp.OK, len(resp.Peers), err)
	}
}

func TestHTTPBootstrapDoubleStartPaginationAndBodyCap(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	store := NewMemoryDiscovery()
	srv := NewBootstrapServer(store)
	if err := srv.Start(ctx, "127.0.0.1:0"); err != nil {
		t.Fatalf("Start 1: %v", err)
	}
	defer func() { _ = srv.Close(context.Background()) }()

	if err := srv.Start(ctx, "127.0.0.1:0"); err == nil {
		t.Fatal("expected second Start to fail")
	}

	meshID := sha256.Sum256([]byte("http-page-mesh"))
	for i := 0; i < 5; i++ {
		node, _ := identity.Generate()
		rec, _ := node.SignAnnouncement(meshID, "peer.http.ton", []string{"10.0.0.1:51820"}, nil, 300)
		if err := store.Announce(ctx, rec); err != nil {
			t.Fatalf("announce: %v", err)
		}
	}

	resp, err := http.Get(srv.URL() + "/v1/peers?mesh_id=" + hex.EncodeToString(meshID[:]) + "&limit=2&offset=1")
	if err != nil {
		t.Fatalf("GET /v1/peers: %v", err)
	}
	var page []*types.EndpointAnnouncement
	if err := json.NewDecoder(resp.Body).Decode(&page); err != nil {
		t.Fatalf("decode page: %v", err)
	}
	_ = resp.Body.Close()
	if len(page) != 2 {
		t.Fatalf("expected 2 paginated peers, got %d", len(page))
	}

	bigBody := strings.Repeat("a", maxAnnouncementBytes+100)
	respBig, err := http.Post(srv.URL()+"/v1/announce", "application/json", strings.NewReader(bigBody))
	if err != nil {
		t.Fatalf("POST oversized announce: %v", err)
	}
	_ = respBig.Body.Close()
	if respBig.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 for oversized announce, got %d", respBig.StatusCode)
	}
}

func TestTONDHTExpireAtClamp(t *testing.T) {
	now := time.Unix(1_700_000_000, 0).UTC()
	list := buildADNLAddressList([]string{"10.0.0.1:51820"}, now, 200*365*24*time.Hour)
	if list.ExpireAt != math.MaxInt32 {
		t.Fatalf("expected ExpireAt clamped to MaxInt32, got %d", list.ExpireAt)
	}
}
