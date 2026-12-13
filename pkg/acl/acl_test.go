package acl

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"math/big"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/Aloeidae/ton-mesh/pkg/identity"
	"github.com/Aloeidae/ton-mesh/pkg/types"
	"github.com/xssnick/tonutils-go/address"
	"github.com/xssnick/tonutils-go/ton"
)

type mockOnChainPeer struct {
	pubkey       ed25519.PublicKey
	meshIP       uint32
	roles        uint32
	expiresAt    int64
	revoked      bool
	denyOverride bool
}

type mockTONClient struct {
	mu           sync.Mutex
	peers        map[string]*mockOnChainPeer
	mcErr        error
	getPeerErr   error
	isAuthErr    error
	getPeerCalls int
	isAuthCalls  int
	mcCalls      int
	malformed    bool
	openMode     bool
}

func newMockTONClient() *mockTONClient {
	return &mockTONClient{
		peers: make(map[string]*mockOnChainPeer),
	}
}

func (m *mockTONClient) setPeer(id types.ADNLID, p *mockOnChainPeer) {
	m.mu.Lock()
	m.peers[id.Uint256BigInt().String()] = p
	m.mu.Unlock()
}

func (m *mockTONClient) CurrentMasterchainInfo(ctx context.Context) (*ton.BlockIDExt, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.mcCalls++
	if m.mcErr != nil {
		return nil, m.mcErr
	}
	return &ton.BlockIDExt{Workchain: -1, SeqNo: 42000000}, nil
}

func (m *mockTONClient) RunGetMethod(ctx context.Context, blockInfo *ton.BlockIDExt, addr *address.Address, method string, params ...interface{}) (*ton.ExecutionResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.malformed {
		return ton.NewExecutionResult([]any{"not-a-big-int"}), nil
	}

	switch method {
	case GetterGetPeer:
		m.getPeerCalls++
		if m.getPeerErr != nil {
			return nil, m.getPeerErr
		}
		key := params[0].(*big.Int).String()
		p, ok := m.peers[key]
		if !ok {
			return ton.NewExecutionResult([]any{
				big.NewInt(0),
				big.NewInt(0),
				big.NewInt(0),
				big.NewInt(0),
				big.NewInt(0),
				big.NewInt(0),
			}), nil
		}
		pubInt := new(big.Int).SetBytes(p.pubkey)
		revokedVal := int64(0)
		if p.revoked {
			revokedVal = -1 // TVM true
		}
		return ton.NewExecutionResult([]any{
			big.NewInt(-1),
			pubInt,
			big.NewInt(int64(p.meshIP)),
			big.NewInt(int64(p.roles)),
			big.NewInt(p.expiresAt),
			big.NewInt(revokedVal),
		}), nil

	case GetterIsAuthorized:
		m.isAuthCalls++
		if m.isAuthErr != nil {
			return nil, m.isAuthErr
		}
		key := params[0].(*big.Int).String()
		nowUnix := params[1].(*big.Int).Int64()
		p, ok := m.peers[key]
		if !ok {
			if m.openMode {
				return ton.NewExecutionResult([]any{big.NewInt(-1)}), nil
			}
			return ton.NewExecutionResult([]any{big.NewInt(0)}), nil
		}
		if p.revoked || p.denyOverride || (p.expiresAt > 0 && nowUnix > p.expiresAt) {
			return ton.NewExecutionResult([]any{big.NewInt(0)}), nil
		}
		return ton.NewExecutionResult([]any{big.NewInt(-1)}), nil

	default:
		return nil, errors.New("unexpected getter method: " + method)
	}
}

func TestStaticACL(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }

	alice, _ := identity.Generate()
	bob, _ := identity.Generate()
	charlie, _ := identity.Generate()

	acl := NewStaticACL(WithStaticClock(clock))

	dec, err := acl.IsAuthorized(ctx, alice.ADNLID)
	if err != nil || dec.Allowed {
		t.Fatalf("expected alice denied, got allowed=%v err=%v", dec.Allowed, err)
	}

	acl.AllowPeer(&types.PeerInfo{
		ADNLID:    alice.ADNLID,
		PublicKey: alice.PublicKey,
		Name:      "alice.mesh.ton",
		MeshIP:    alice.MeshIP,
		Roles:     types.RoleMember | types.RoleAdmin,
		ExpiresAt: now.Add(time.Hour),
	})

	dec, err = acl.IsAuthorized(ctx, alice.ADNLID)
	if err != nil || !dec.Allowed || !dec.Peer.HasRole(types.RoleAdmin) {
		t.Fatalf("expected alice allowed as admin, got %+v err=%v", dec, err)
	}

	now = now.Add(2 * time.Hour)
	dec, err = acl.IsAuthorized(ctx, alice.ADNLID)
	if err != nil || dec.Allowed {
		t.Fatalf("expected alice expired and denied, got %+v err=%v", dec, err)
	}

	acl.AllowPeer(&types.PeerInfo{ADNLID: bob.ADNLID, MeshIP: bob.MeshIP})
	dec, err = acl.IsAuthorized(ctx, bob.ADNLID)
	if err != nil || !dec.Allowed {
		t.Fatalf("expected bob allowed, got %+v err=%v", dec, err)
	}
	acl.RevokePeer(bob.ADNLID)
	dec, err = acl.IsAuthorized(ctx, bob.ADNLID)
	if err != nil || dec.Allowed || !dec.Peer.Revoked {
		t.Fatalf("expected bob revoked, got %+v err=%v", dec, err)
	}

	acl.SetOpenMode(true)
	if !acl.OpenMode() {
		t.Fatalf("expected OpenMode() == true")
	}
	dec, err = acl.IsAuthorized(ctx, charlie.ADNLID)
	if err != nil || !dec.Allowed {
		t.Fatalf("expected charlie allowed in open mode, got %+v err=%v", dec, err)
	}
	dec, err = acl.IsAuthorized(ctx, bob.ADNLID)
	if err != nil || dec.Allowed {
		t.Fatalf("expected revoked bob still denied in open mode, got %+v err=%v", dec, err)
	}

	acl.RemovePeer(bob.ADNLID)
	dec, err = acl.IsAuthorized(ctx, bob.ADNLID)
	if err != nil || !dec.Allowed {
		t.Fatalf("expected bob allowed after RemovePeer in open mode, got %+v err=%v", dec, err)
	}

	peers, err := acl.ListPeers(ctx)
	if err != nil || len(peers) != 1 || peers[0].ADNLID != alice.ADNLID {
		t.Fatalf("unexpected ListPeers result: %+v err=%v", peers, err)
	}

	dec, err = acl.IsAuthorized(ctx, types.ADNLID{})
	if err != nil || dec.Allowed {
		t.Fatalf("expected zero ADNLID denied")
	}
}

func TestTONContractACL(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }

	alice, _ := identity.Generate()
	revokedPeer, _ := identity.Generate()
	expiredPeer, _ := identity.Generate()
	unknownPeer, _ := identity.Generate()

	mock := newMockTONClient()
	mock.setPeer(alice.ADNLID, &mockOnChainPeer{
		pubkey:    alice.PublicKey,
		meshIP:    IPv4ToUint32(netip.MustParseAddr("10.69.4.20")),
		roles:     types.RoleMember | types.RoleRelay,
		expiresAt: now.Add(time.Hour).Unix(),
		revoked:   false,
	})
	mock.setPeer(revokedPeer.ADNLID, &mockOnChainPeer{
		pubkey:    revokedPeer.PublicKey,
		meshIP:    IPv4ToUint32(netip.MustParseAddr("10.69.4.21")),
		roles:     types.RoleMember,
		expiresAt: 0,
		revoked:   true,
	})
	mock.setPeer(expiredPeer.ADNLID, &mockOnChainPeer{
		pubkey:    expiredPeer.PublicKey,
		meshIP:    IPv4ToUint32(netip.MustParseAddr("10.69.4.22")),
		roles:     types.RoleMember,
		expiresAt: now.Add(-time.Minute).Unix(),
		revoked:   false,
	})

	contractAddr := address.NewAddress(0, 0, make([]byte, 32))
	tonACL, err := NewTONContractACL(TONContractACLConfig{
		ContractAddress: contractAddr,
		Client:          mock,
		CacheTTL:        30 * time.Second,
		Clock:           clock,
	})
	if err != nil {
		t.Fatalf("NewTONContractACL: %v", err)
	}

	dec, err := tonACL.IsAuthorized(ctx, alice.ADNLID)
	if err != nil {
		t.Fatalf("IsAuthorized(alice): %v", err)
	}
	if !dec.Allowed {
		t.Fatalf("expected alice allowed, reason=%q", dec.Reason)
	}
	if dec.Peer == nil || dec.Peer.MeshIP != netip.MustParseAddr("10.69.4.20") {
		t.Fatalf("unexpected alice MeshIP: %+v", dec.Peer)
	}
	if !dec.Peer.HasRole(types.RoleRelay) || !dec.Peer.HasRole(types.RoleMember) {
		t.Fatalf("unexpected alice roles: %d", dec.Peer.Roles)
	}
	if len(dec.Peer.PublicKey) != ed25519.PublicKeySize || !dec.Peer.PublicKey.Equal(alice.PublicKey) {
		t.Fatalf("unexpected alice public key")
	}

	callsBefore := mock.getPeerCalls
	now = now.Add(15 * time.Second)
	dec2, err := tonACL.IsAuthorized(ctx, alice.ADNLID)
	if err != nil || !dec2.Allowed {
		t.Fatalf("cached IsAuthorized(alice) failed: %v", err)
	}
	if mock.getPeerCalls != callsBefore {
		t.Fatalf("expected cache hit, got %d new get_peer calls", mock.getPeerCalls-callsBefore)
	}

	mock.setPeer(alice.ADNLID, &mockOnChainPeer{
		pubkey:    alice.PublicKey,
		meshIP:    IPv4ToUint32(netip.MustParseAddr("10.69.4.20")),
		roles:     types.RoleMember,
		expiresAt: now.Add(time.Hour).Unix(),
		revoked:   true,
	})
	now = now.Add(20 * time.Second)
	dec3, err := tonACL.IsAuthorized(ctx, alice.ADNLID)
	if err != nil || dec3.Allowed {
		t.Fatalf("expected alice denied after cache expiry + on-chain revoke, got %+v err=%v", dec3, err)
	}
	if mock.getPeerCalls != callsBefore+1 {
		t.Fatalf("expected exactly 1 fresh get_peer call after cache expiry")
	}

	decRev, err := tonACL.IsAuthorized(ctx, revokedPeer.ADNLID)
	if err != nil || decRev.Allowed || decRev.Peer == nil || !decRev.Peer.Revoked {
		t.Fatalf("expected revokedPeer denied, got %+v err=%v", decRev, err)
	}

	decExp, err := tonACL.IsAuthorized(ctx, expiredPeer.ADNLID)
	if err != nil || decExp.Allowed {
		t.Fatalf("expected expiredPeer denied, got %+v err=%v", decExp, err)
	}

	decUnk, err := tonACL.IsAuthorized(ctx, unknownPeer.ADNLID)
	if err != nil || decUnk.Allowed {
		t.Fatalf("expected unknownPeer denied, got %+v err=%v", decUnk, err)
	}

	mock.setPeer(alice.ADNLID, &mockOnChainPeer{
		pubkey:    alice.PublicKey,
		meshIP:    IPv4ToUint32(netip.MustParseAddr("10.69.4.20")),
		roles:     types.RoleMember,
		expiresAt: now.Add(time.Hour).Unix(),
		revoked:   false,
	})
	if err := tonACL.Sync(ctx); err != nil {
		t.Fatalf("Sync: %v", err)
	}
	decSynced, err := tonACL.IsAuthorized(ctx, alice.ADNLID)
	if err != nil || !decSynced.Allowed {
		t.Fatalf("expected alice re-allowed after Sync, got %+v err=%v", decSynced, err)
	}

	tonACL.Invalidate(alice.ADNLID)
	mock.getPeerErr = errors.New("liteserver timeout")
	decErr, err := tonACL.IsAuthorized(ctx, alice.ADNLID)
	if err == nil || decErr.Allowed {
		t.Fatalf("expected fail-closed denial on RPC error, got allowed=%v err=%v", decErr.Allowed, err)
	}
	mock.getPeerErr = nil

	mock.malformed = true
	decMal, err := tonACL.IsAuthorized(ctx, alice.ADNLID)
	if !errors.Is(err, ErrMalformedTVMResult) || decMal.Allowed {
		t.Fatalf("expected ErrMalformedTVMResult fail-closed, got allowed=%v err=%v", decMal.Allowed, err)
	}
	mock.malformed = false

	peers, err := tonACL.ListPeers(ctx)
	if err != nil || len(peers) < 2 {
		t.Fatalf("expected cached peers in ListPeers, got %d err=%v", len(peers), err)
	}
}

func TestCompositeACL(t *testing.T) {
	ctx := context.Background()
	alice, _ := identity.Generate()
	bob, _ := identity.Generate()
	mallory, _ := identity.Generate()

	local := NewStaticACL()
	remote := NewStaticACL()

	local.AllowPeer(&types.PeerInfo{ADNLID: alice.ADNLID, Name: "alice"})
	remote.AllowPeer(&types.PeerInfo{ADNLID: bob.ADNLID, Name: "bob"})

	remote.AllowPeer(&types.PeerInfo{ADNLID: mallory.ADNLID, Name: "mallory"})
	local.RevokePeer(mallory.ADNLID)

	comp := NewCompositeACL(local, remote)

	decA, err := comp.IsAuthorized(ctx, alice.ADNLID)
	if err != nil || !decA.Allowed {
		t.Fatalf("expected alice allowed via local override, got %+v err=%v", decA, err)
	}
	decB, err := comp.IsAuthorized(ctx, bob.ADNLID)
	if err != nil || !decB.Allowed {
		t.Fatalf("expected bob allowed via remote provider, got %+v err=%v", decB, err)
	}
	decM, err := comp.IsAuthorized(ctx, mallory.ADNLID)
	if err != nil || decM.Allowed {
		t.Fatalf("expected mallory denied by local revocation override, got %+v err=%v", decM, err)
	}

	strict := NewCompositeACLWithPolicy(PolicyRequireAll, local, remote)
	decStrict, err := strict.IsAuthorized(ctx, alice.ADNLID)
	if err != nil || decStrict.Allowed {
		t.Fatalf("expected alice denied under PolicyRequireAll when missing in remote")
	}
	remote.AllowPeer(&types.PeerInfo{ADNLID: alice.ADNLID, Name: "alice"})
	decStrict, err = strict.IsAuthorized(ctx, alice.ADNLID)
	if err != nil || !decStrict.Allowed {
		t.Fatalf("expected alice allowed under PolicyRequireAll when in both")
	}

	peers, err := comp.ListPeers(ctx)
	if err != nil || len(peers) != 3 {
		t.Fatalf("expected 3 merged peers, got %d err=%v", len(peers), err)
	}
}

func TestTONContractACLOpenMode(t *testing.T) {
	ctx := context.Background()
	mock := newMockTONClient()
	mock.openMode = true

	contractACL, err := NewTONContractACL(TONContractACLConfig{
		ContractAddr: "0:1111111111111111111111111111111111111111111111111111111111111111",
		Client:       mock,
	})
	if err != nil {
		t.Fatalf("NewTONContractACL: %v", err)
	}

	stranger, _ := identity.Generate()
	dec, err := contractACL.IsAuthorized(ctx, stranger.ADNLID)
	if err != nil || !dec.Allowed {
		t.Fatalf("expected unregistered peer allowed in open mode, got dec=%+v err=%v", dec, err)
	}
}

func TestBlindADNLIDDeterministicAndDomainSeparated(t *testing.T) {
	peer, _ := identity.Generate()
	saltA := []byte("mesh-secret-alpha")
	saltB := []byte("mesh-secret-beta")

	got := BlindADNLID(peer.ADNLID, saltA)
	h := sha256.New()
	h.Write([]byte("ton-mesh:acl:v1"))
	h.Write(saltA)
	h.Write(peer.ADNLID[:])
	var want types.ADNLID
	copy(want[:], h.Sum(nil))

	if got != want {
		t.Fatalf("BlindADNLID = %s, want %s", got.Hex(), want.Hex())
	}
	if got == peer.ADNLID {
		t.Fatalf("blinded ID must differ from raw ADNL ID")
	}
	if BlindADNLID(peer.ADNLID, saltB) == got {
		t.Fatalf("different salts must produce different blinded IDs")
	}
}

func TestTONContractACLBlindedMode(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }

	alice, _ := identity.Generate()
	bob, _ := identity.Generate()
	salt := []byte("team-private-salt-42")
	blindedAlice := BlindADNLID(alice.ADNLID, salt)

	mock := newMockTONClient()
	// Register alice on-chain solely under her blinded ID with pubkey=0 so no identity leaks.
	mock.setPeer(blindedAlice, &mockOnChainPeer{
		pubkey:    nil,
		meshIP:    0,
		roles:     types.RoleMember,
		expiresAt: now.Add(time.Hour).Unix(),
		revoked:   false,
	})
	// Register bob under his raw ADNL ID to verify blinded mode does not match raw keys.
	mock.setPeer(bob.ADNLID, &mockOnChainPeer{
		pubkey:    bob.PublicKey,
		meshIP:    IPv4ToUint32(bob.MeshIP),
		roles:     types.RoleMember,
		expiresAt: 0,
		revoked:   false,
	})

	contractAddr := address.NewAddress(0, 0, make([]byte, 32))
	blindedACL, err := NewTONContractACL(TONContractACLConfig{
		ContractAddress: contractAddr,
		Client:          mock,
		CacheTTL:        30 * time.Second,
		BlindSalt:       salt,
		Clock:           clock,
	})
	if err != nil {
		t.Fatalf("NewTONContractACL(blinded): %v", err)
	}
	if !blindedACL.Blinded() {
		t.Fatalf("expected Blinded() == true")
	}
	if blindedACL.LookupKey(alice.ADNLID) != blindedAlice {
		t.Fatalf("LookupKey mismatch: got %s, want %s", blindedACL.LookupKey(alice.ADNLID), blindedAlice)
	}

	dec, err := blindedACL.IsAuthorized(ctx, alice.ADNLID)
	if err != nil || !dec.Allowed {
		t.Fatalf("expected alice allowed via blinded lookup, got dec=%+v err=%v", dec, err)
	}
	if dec.Peer == nil || dec.Peer.ADNLID != alice.ADNLID {
		t.Fatalf("expected returned PeerInfo to retain real ADNLID, got %+v", dec.Peer)
	}
	if len(dec.Peer.PublicKey) != 0 {
		t.Fatalf("expected empty on-chain pubkey for privacy record, got %x", dec.Peer.PublicKey)
	}

	okOnChain, err := blindedACL.CheckAuthorizedOnChain(ctx, alice.ADNLID, now)
	if err != nil || !okOnChain {
		t.Fatalf("CheckAuthorizedOnChain(alice) = %v, err=%v", okOnChain, err)
	}
	peerOnChain, found, err := blindedACL.GetPeerOnChain(ctx, alice.ADNLID)
	if err != nil || !found || peerOnChain.ADNLID != alice.ADNLID {
		t.Fatalf("GetPeerOnChain(alice) = (%+v, %v, %v)", peerOnChain, found, err)
	}

	decBob, err := blindedACL.IsAuthorized(ctx, bob.ADNLID)
	if err != nil || decBob.Allowed {
		t.Fatalf("expected raw-registered bob denied in blinded mode, got dec=%+v err=%v", decBob, err)
	}

	// Wrong salt must deny alice.
	wrongSaltACL, err := NewTONContractACL(TONContractACLConfig{
		ContractAddress: contractAddr,
		Client:          mock,
		BlindSalt:       []byte("wrong-salt"),
		Clock:           clock,
	})
	if err != nil {
		t.Fatalf("NewTONContractACL(wrong salt): %v", err)
	}
	decWrong, err := wrongSaltACL.IsAuthorized(ctx, alice.ADNLID)
	if err != nil || decWrong.Allowed {
		t.Fatalf("expected alice denied with wrong salt, got dec=%+v err=%v", decWrong, err)
	}

	// Raw mode (no BlindSalt) still works unchanged for bob and denies blinded-only alice.
	rawACL, err := NewTONContractACL(TONContractACLConfig{
		ContractAddress: contractAddr,
		Client:          mock,
		Clock:           clock,
	})
	if err != nil {
		t.Fatalf("NewTONContractACL(raw): %v", err)
	}
	if rawACL.Blinded() {
		t.Fatalf("expected raw mode Blinded() == false")
	}
	decRawBob, err := rawACL.IsAuthorized(ctx, bob.ADNLID)
	if err != nil || !decRawBob.Allowed {
		t.Fatalf("expected bob allowed in raw mode, got dec=%+v err=%v", decRawBob, err)
	}
	decRawAlice, err := rawACL.IsAuthorized(ctx, alice.ADNLID)
	if err != nil || decRawAlice.Allowed {
		t.Fatalf("expected blinded-only alice denied in raw mode, got dec=%+v err=%v", decRawAlice, err)
	}

	// On-chain revocation of blinded ID is picked up after Sync.
	mock.setPeer(blindedAlice, &mockOnChainPeer{
		roles:   types.RoleMember,
		revoked: true,
	})
	if err := blindedACL.Sync(ctx); err != nil {
		t.Fatalf("Sync: %v", err)
	}
	decRevoked, err := blindedACL.IsAuthorized(ctx, alice.ADNLID)
	if err != nil || decRevoked.Allowed {
		t.Fatalf("expected alice denied after blinded revocation, got dec=%+v err=%v", decRevoked, err)
	}

	blindedACL.Close()
}
