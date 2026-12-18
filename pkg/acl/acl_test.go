package acl

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"math/big"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/Aloeidae/ton-mesh/pkg/auth"
	"github.com/Aloeidae/ton-mesh/pkg/identity"
	"github.com/Aloeidae/ton-mesh/pkg/types"
	"github.com/xssnick/tonutils-go/address"
	"github.com/xssnick/tonutils-go/ton"
	"github.com/xssnick/tonutils-go/tvm/cell"
)

type mockOnChainPeer struct {
	pubkey       ed25519.PublicKey
	meshIP       uint32
	roles        uint32
	expiresAt    int64
	revoked      bool
	denyOverride bool
}

type mockOnChainNFT struct {
	initialized bool
	index       int64
	collection  *address.Address
	owner       *address.Address
	content     *cell.Cell
}

type mockTONClient struct {
	mu              sync.Mutex
	peers           map[string]*mockOnChainPeer
	nfts            map[string]*mockOnChainNFT
	collectionItems map[string]*address.Address
	wallets         map[string]ed25519.PublicKey
	mcErr           error
	getPeerErr      error
	isAuthErr       error
	getMeshErr      error
	getNFTErr       error
	getNFTAddrErr   error
	getPubKeyErr    error
	getPeerCalls    int
	isAuthCalls     int
	getMeshCalls    int
	getNFTCalls     int
	getNFTAddrCalls int
	getPubKeyCalls  int
	mcCalls         int
	malformed       bool
	openMode        bool
	meshMode        uint8
	meshModeSet     bool
	nftCollection   *address.Address
}

func newMockTONClient() *mockTONClient {
	return &mockTONClient{
		peers:           make(map[string]*mockOnChainPeer),
		nfts:            make(map[string]*mockOnChainNFT),
		collectionItems: make(map[string]*address.Address),
		wallets:         make(map[string]ed25519.PublicKey),
	}
}

func (m *mockTONClient) setWalletPubKey(walletAddr *address.Address, pub ed25519.PublicKey) {
	m.mu.Lock()
	m.wallets[walletAddr.StringRaw()] = append(ed25519.PublicKey(nil), pub...)
	m.mu.Unlock()
}

func (m *mockTONClient) setPeer(id types.ADNLID, p *mockOnChainPeer) {
	m.mu.Lock()
	m.peers[id.Uint256BigInt().String()] = p
	m.mu.Unlock()
}

func (m *mockTONClient) setNFT(itemAddr *address.Address, nft *mockOnChainNFT) {
	m.mu.Lock()
	m.nfts[itemAddr.StringRaw()] = nft
	if nft != nil && nft.collection != nil {
		key := nft.collection.StringRaw() + ":" + big.NewInt(nft.index).String()
		if _, exists := m.collectionItems[key]; !exists {
			m.collectionItems[key] = itemAddr.Copy()
		}
	}
	m.mu.Unlock()
}

func (m *mockTONClient) setCollectionItem(collectionAddr *address.Address, index int64, itemAddr *address.Address) {
	m.mu.Lock()
	key := collectionAddr.StringRaw() + ":" + big.NewInt(index).String()
	m.collectionItems[key] = itemAddr.Copy()
	m.mu.Unlock()
}

func addrSlice(a *address.Address) *cell.Slice {
	if a == nil {
		a = address.NewAddressNone()
	}
	return cell.BeginCell().MustStoreAddr(a).EndCell().BeginParse()
}

func (m *mockTONClient) effectiveModeLocked() uint8 {
	if m.meshModeSet {
		return m.meshMode
	}
	if m.openMode {
		return MeshModeOpenWithRevocation
	}
	return MeshModeWhitelist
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
			mode := m.effectiveModeLocked()
			if mode == MeshModeOpenWithRevocation || mode == MeshModeNFTGated {
				return ton.NewExecutionResult([]any{big.NewInt(-1)}), nil
			}
			return ton.NewExecutionResult([]any{big.NewInt(0)}), nil
		}
		if p.revoked || p.denyOverride || (p.expiresAt > 0 && nowUnix > p.expiresAt) {
			return ton.NewExecutionResult([]any{big.NewInt(0)}), nil
		}
		return ton.NewExecutionResult([]any{big.NewInt(-1)}), nil

	case GetterGetMeshInfo:
		m.getMeshCalls++
		if m.getMeshErr != nil {
			return nil, m.getMeshErr
		}
		owner := address.NewAddress(0, 0, make([]byte, 32))
		mode := m.effectiveModeLocked()
		return ton.NewExecutionResult([]any{
			addrSlice(owner),
			big.NewInt(1),
			big.NewInt(int64(mode)),
			addrSlice(m.nftCollection),
		}), nil

	case GetterGetNFTData:
		m.getNFTCalls++
		if m.getNFTErr != nil {
			return nil, m.getNFTErr
		}
		nft, ok := m.nfts[addr.StringRaw()]
		if !ok {
			return nil, errors.New("nft contract not deployed")
		}
		initVal := int64(0)
		if nft.initialized {
			initVal = -1
		}
		content := nft.content
		if content == nil {
			content = cell.BeginCell().EndCell()
		}
		return ton.NewExecutionResult([]any{
			big.NewInt(initVal),
			big.NewInt(nft.index),
			addrSlice(nft.collection),
			addrSlice(nft.owner),
			content,
		}), nil

	case GetterGetNFTAddressByIndex:
		m.getNFTAddrCalls++
		if m.getNFTAddrErr != nil {
			return nil, m.getNFTAddrErr
		}
		idx := params[0].(*big.Int)
		key := addr.StringRaw() + ":" + idx.String()
		itemAddr, ok := m.collectionItems[key]
		if !ok {
			return ton.NewExecutionResult([]any{addrSlice(address.NewAddressNone())}), nil
		}
		return ton.NewExecutionResult([]any{addrSlice(itemAddr)}), nil

	case GetterGetPublicKey:
		m.getPubKeyCalls++
		if m.getPubKeyErr != nil {
			return nil, m.getPubKeyErr
		}
		pub, ok := m.wallets[addr.StringRaw()]
		if !ok {
			return nil, errors.New("wallet contract not deployed")
		}
		return ton.NewExecutionResult([]any{new(big.Int).SetBytes(pub)}), nil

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

func makeTestTONAddr(b byte) *address.Address {
	raw := make([]byte, 32)
	for i := range raw {
		raw[i] = b
	}
	return address.NewAddress(0, 0, raw)
}

func TestTONContractACLNFTGatedMode(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }

	collectionAddr := makeTestTONAddr(0x10)
	otherCollectionAddr := makeTestTONAddr(0x11)
	ownerAlice := makeTestTONAddr(0x21)
	ownerBob := makeTestTONAddr(0x22)
	itemAlice := makeTestTONAddr(0x31)
	itemWrongCol := makeTestTONAddr(0x32)
	itemUninit := makeTestTONAddr(0x33)
	itemWrongOwner := makeTestTONAddr(0x34)
	itemRevoked := makeTestTONAddr(0x35)

	alice, _ := identity.Generate()
	wrongColPeer, _ := identity.Generate()
	uninitPeer, _ := identity.Generate()
	wrongOwnerPeer, _ := identity.Generate()
	revokedPeer, _ := identity.Generate()
	unmappedPeer, _ := identity.Generate()

	mock := newMockTONClient()
	mock.meshMode = MeshModeNFTGated
	mock.meshModeSet = true
	mock.nftCollection = collectionAddr

	mock.setNFT(itemAlice, &mockOnChainNFT{
		initialized: true,
		index:       1,
		collection:  collectionAddr,
		owner:       ownerAlice,
	})
	mock.setNFT(itemWrongCol, &mockOnChainNFT{
		initialized: true,
		index:       2,
		collection:  otherCollectionAddr,
		owner:       ownerAlice,
	})
	mock.setNFT(itemUninit, &mockOnChainNFT{
		initialized: false,
		index:       3,
		collection:  collectionAddr,
		owner:       ownerAlice,
	})
	mock.setNFT(itemWrongOwner, &mockOnChainNFT{
		initialized: true,
		index:       4,
		collection:  collectionAddr,
		owner:       ownerBob,
	})
	mock.setNFT(itemRevoked, &mockOnChainNFT{
		initialized: true,
		index:       5,
		collection:  collectionAddr,
		owner:       ownerAlice,
	})
	// Blacklist revokedPeer on MeshACL despite holding a valid NFT.
	mock.setPeer(revokedPeer.ADNLID, &mockOnChainPeer{
		revoked: true,
	})

	contractAddr := makeTestTONAddr(0x01)
	nftACL, err := NewTONContractACL(TONContractACLConfig{
		ContractAddress: contractAddr,
		Client:          mock,
		CacheTTL:        30 * time.Second,
		Clock:           clock,
		PeerNFTs: map[types.ADNLID]PeerNFTBinding{
			alice.ADNLID:          {ItemAddress: itemAlice.String(), OwnerAddress: ownerAlice.String()},
			wrongColPeer.ADNLID:   {ItemAddress: itemWrongCol.String()},
			uninitPeer.ADNLID:     {ItemAddress: itemUninit.String()},
			wrongOwnerPeer.ADNLID: {ItemAddress: itemWrongOwner.String(), OwnerAddress: ownerAlice.String()},
			revokedPeer.ADNLID:    {ItemAddress: itemRevoked.String(), OwnerAddress: ownerAlice.String()},
		},
	})
	if err != nil {
		t.Fatalf("NewTONContractACL(nft): %v", err)
	}

	// Valid TEP-62 NFT holder is allowed.
	dec, err := nftACL.IsAuthorized(ctx, alice.ADNLID)
	if err != nil || !dec.Allowed {
		t.Fatalf("expected valid NFT holder alice allowed, got dec=%+v err=%v", dec, err)
	}

	// Subsequent call within CacheTTL hits cache without new get_nft_data RPC.
	nftCallsBefore := mock.getNFTCalls
	now = now.Add(10 * time.Second)
	decCached, err := nftACL.IsAuthorized(ctx, alice.ADNLID)
	if err != nil || !decCached.Allowed {
		t.Fatalf("expected cached NFT decision for alice, got dec=%+v err=%v", decCached, err)
	}
	if mock.getNFTCalls != nftCallsBefore {
		t.Fatalf("expected cache hit for NFT check, got %d new get_nft_data calls", mock.getNFTCalls-nftCallsBefore)
	}

	// Wrong collection is rejected.
	decWrongCol, err := nftACL.IsAuthorized(ctx, wrongColPeer.ADNLID)
	if err != nil || decWrongCol.Allowed {
		t.Fatalf("expected wrong collection rejected, got dec=%+v err=%v", decWrongCol, err)
	}

	// Uninitialized NFT item is rejected.
	decUninit, err := nftACL.IsAuthorized(ctx, uninitPeer.ADNLID)
	if err != nil || decUninit.Allowed {
		t.Fatalf("expected uninitialized NFT rejected, got dec=%+v err=%v", decUninit, err)
	}

	// Wrong owner is rejected.
	decWrongOwner, err := nftACL.IsAuthorized(ctx, wrongOwnerPeer.ADNLID)
	if err != nil || decWrongOwner.Allowed {
		t.Fatalf("expected wrong owner rejected, got dec=%+v err=%v", decWrongOwner, err)
	}

	// Peer without configured NFT item mapping is rejected.
	decUnmapped, err := nftACL.IsAuthorized(ctx, unmappedPeer.ADNLID)
	if err != nil || decUnmapped.Allowed {
		t.Fatalf("expected unmapped peer rejected in NFT-gated mode, got dec=%+v err=%v", decUnmapped, err)
	}

	// Revoked peer in NFT-gated mode is still rejected even with a valid NFT.
	decRevoked, err := nftACL.IsAuthorized(ctx, revokedPeer.ADNLID)
	if err != nil || decRevoked.Allowed {
		t.Fatalf("expected revoked peer rejected in NFT-gated mode, got dec=%+v err=%v", decRevoked, err)
	}

	// Direct VerifyNFTOwnership checks.
	data, err := nftACL.VerifyNFTOwnership(ctx, itemAlice.String(), collectionAddr.String(), ownerAlice.String())
	if err != nil || !data.Initialized || !data.Collection.Equals(collectionAddr) || !data.Owner.Equals(ownerAlice) {
		t.Fatalf("VerifyNFTOwnership valid failed: data=%+v err=%v", data, err)
	}
	if _, err := nftACL.VerifyNFTOwnership(ctx, itemWrongCol.String(), collectionAddr.String(), ""); !errors.Is(err, ErrNFTCollectionMismatch) {
		t.Fatalf("expected ErrNFTCollectionMismatch, got %v", err)
	}
	if _, err := nftACL.VerifyNFTOwnership(ctx, itemUninit.String(), collectionAddr.String(), ""); !errors.Is(err, ErrNFTNotInitialized) {
		t.Fatalf("expected ErrNFTNotInitialized, got %v", err)
	}
	if _, err := nftACL.VerifyNFTOwnership(ctx, itemWrongOwner.String(), collectionAddr.String(), ownerAlice.String()); !errors.Is(err, ErrNFTOwnerMismatch) {
		t.Fatalf("expected ErrNFTOwnerMismatch, got %v", err)
	}

	// Liteserver error during get_nft_data fails closed and is not cached.
	nftACL.Invalidate(alice.ADNLID)
	mock.getNFTErr = errors.New("liteserver timeout")
	decRPCErr, err := nftACL.IsAuthorized(ctx, alice.ADNLID)
	if err == nil || decRPCErr.Allowed {
		t.Fatalf("expected fail-closed on get_nft_data RPC error, got dec=%+v err=%v", decRPCErr, err)
	}
	mock.getNFTErr = nil

	// Ownership transfer away from ownerAlice is caught after cache expiry.
	mock.setNFT(itemAlice, &mockOnChainNFT{
		initialized: true,
		index:       1,
		collection:  collectionAddr,
		owner:       ownerBob,
	})
	decTransferred, err := nftACL.IsAuthorized(ctx, alice.ADNLID)
	if err != nil || decTransferred.Allowed {
		t.Fatalf("expected alice denied after NFT ownership transfer, got dec=%+v err=%v", decTransferred, err)
	}
}

func TestTONContractACLZeroYAMLDeviceCert(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }

	contractAddr := makeTestTONAddr(0x05)
	otherContractAddr := makeTestTONAddr(0x06)
	collectionAddr := makeTestTONAddr(0x15)
	bobWalletAddr := makeTestTONAddr(0x25)
	charlieWalletAddr := makeTestTONAddr(0x26)
	bobNFTItem := makeTestTONAddr(0x35)

	bobWalletPub, bobWalletPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey bob wallet: %v", err)
	}
	_, attackerWalletPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey attacker wallet: %v", err)
	}

	bobLaptop, _ := identity.Generate()
	bobServer, _ := identity.Generate()
	eveLaptop, _ := identity.Generate()
	revokedLaptop, _ := identity.Generate()

	mock := newMockTONClient()
	mock.meshMode = MeshModeNFTGated
	mock.meshModeSet = true
	mock.nftCollection = collectionAddr
	mock.setWalletPubKey(bobWalletAddr, bobWalletPub)
	mock.setNFT(bobNFTItem, &mockOnChainNFT{
		initialized: true,
		index:       7,
		collection:  collectionAddr,
		owner:       bobWalletAddr,
	})
	mock.setPeer(revokedLaptop.ADNLID, &mockOnChainPeer{revoked: true})

	// Zero static PeerNFTs configured on server.
	tonACL, err := NewTONContractACL(TONContractACLConfig{
		ContractAddress: contractAddr,
		Client:          mock,
		CacheTTL:        30 * time.Second,
		Clock:           clock,
	})
	if err != nil {
		t.Fatalf("NewTONContractACL: %v", err)
	}

	// Direct VerifyWalletPublicKey checks.
	if err := tonACL.VerifyWalletPublicKey(ctx, bobWalletAddr.String(), bobWalletPub); err != nil {
		t.Fatalf("VerifyWalletPublicKey valid failed: %v", err)
	}
	wrongPub := attackerWalletPriv.Public().(ed25519.PublicKey)
	if err := tonACL.VerifyWalletPublicKey(ctx, bobWalletAddr.String(), wrongPub); !errors.Is(err, ErrWalletPublicKeyMismatch) {
		t.Fatalf("expected ErrWalletPublicKeyMismatch, got %v", err)
	}

	// Peer without DeviceCert is denied fail-closed with NeedsCert=true.
	decNoCert, err := tonACL.AuthorizeWithCert(ctx, bobLaptop.ADNLID, nil)
	if err != nil || decNoCert.Allowed || !decNoCert.NeedsCert {
		t.Fatalf("expected nil cert denied with NeedsCert=true, got dec=%+v err=%v", decNoCert, err)
	}

	// Valid ton_proof_v2 DeviceCert is allowed with zero server peer YAML.
	tonProofCert, err := auth.SignTonProofV2DeviceCert(
		bobWalletPriv, bobWalletAddr.String(), contractAddr.String(),
		bobLaptop.ADNLID, bobNFTItem.String(), "127.0.0.1:19448",
		now.Unix(), now.Add(time.Hour).Unix(),
	)
	if err != nil {
		t.Fatalf("SignTonProofV2DeviceCert: %v", err)
	}
	decTonProof, err := tonACL.AuthorizeWithCert(ctx, bobLaptop.ADNLID, tonProofCert)
	if err != nil || !decTonProof.Allowed {
		t.Fatalf("expected valid ton_proof_v2 DeviceCert allowed, got dec=%+v err=%v", decTonProof, err)
	}

	// Cached decision within CacheTTL avoids redundant RPCs.
	pubCallsBefore := mock.getPubKeyCalls
	nftCallsBefore := mock.getNFTCalls
	now = now.Add(10 * time.Second)
	decCached, err := tonACL.AuthorizeWithCert(ctx, bobLaptop.ADNLID, tonProofCert)
	if err != nil || !decCached.Allowed {
		t.Fatalf("expected cached cert allow, got dec=%+v err=%v", decCached, err)
	}
	if mock.getPubKeyCalls != pubCallsBefore || mock.getNFTCalls != nftCallsBefore {
		t.Fatalf("expected cache hit with 0 extra RPCs, got pub=%d nft=%d", mock.getPubKeyCalls-pubCallsBefore, mock.getNFTCalls-nftCallsBefore)
	}

	// Valid direct_ed25519 DeviceCert is also allowed.
	directCert, err := auth.SignDirectDeviceCert(
		bobWalletPriv, bobWalletAddr.String(), contractAddr.String(),
		bobServer.ADNLID, bobNFTItem.String(),
		now.Unix(), now.Add(time.Hour).Unix(),
	)
	if err != nil {
		t.Fatalf("SignDirectDeviceCert: %v", err)
	}
	decDirect, err := tonACL.AuthorizeWithCert(ctx, bobServer.ADNLID, directCert)
	if err != nil || !decDirect.Allowed {
		t.Fatalf("expected valid direct_ed25519 DeviceCert allowed, got dec=%+v err=%v", decDirect, err)
	}

	// CompositeACL delegates AuthorizeWithCert cleanly.
	comp := NewCompositeACL(NewStaticACL(), tonACL)
	decComp, err := comp.AuthorizeWithCert(ctx, bobServer.ADNLID, directCert)
	if err != nil || !decComp.Allowed {
		t.Fatalf("expected CompositeACL to allow valid DeviceCert, got dec=%+v err=%v", decComp, err)
	}

	// Replay attack: Eve presents Bob's valid DeviceCert from Eve's device key.
	decReplay, err := tonACL.AuthorizeWithCert(ctx, eveLaptop.ADNLID, tonProofCert)
	if err != nil || decReplay.Allowed {
		t.Fatalf("expected stolen cert replay rejected, got dec=%+v err=%v", decReplay, err)
	}

	// Forged wallet key: attacker signs with random keypair claiming Bob's wallet address.
	forgedCert, err := auth.SignDirectDeviceCert(
		attackerWalletPriv, bobWalletAddr.String(), contractAddr.String(),
		eveLaptop.ADNLID, bobNFTItem.String(),
		now.Unix(), now.Add(time.Hour).Unix(),
	)
	if err != nil {
		t.Fatalf("SignDirectDeviceCert forged: %v", err)
	}
	decForged, err := tonACL.AuthorizeWithCert(ctx, eveLaptop.ADNLID, forgedCert)
	if err != nil || decForged.Allowed {
		t.Fatalf("expected forged wallet key rejected via get_public_key mismatch, got dec=%+v err=%v", decForged, err)
	}

	// Wrong mesh contract cert is rejected.
	wrongContractCert, err := auth.SignDirectDeviceCert(
		bobWalletPriv, bobWalletAddr.String(), otherContractAddr.String(),
		eveLaptop.ADNLID, bobNFTItem.String(),
		now.Unix(), now.Add(time.Hour).Unix(),
	)
	if err != nil {
		t.Fatalf("SignDirectDeviceCert wrong contract: %v", err)
	}
	decWrongMesh, err := tonACL.AuthorizeWithCert(ctx, eveLaptop.ADNLID, wrongContractCert)
	if err != nil || decWrongMesh.Allowed {
		t.Fatalf("expected wrong mesh contract cert rejected, got dec=%+v err=%v", decWrongMesh, err)
	}

	// Expired cert is rejected.
	expiredCert, err := auth.SignDirectDeviceCert(
		bobWalletPriv, bobWalletAddr.String(), contractAddr.String(),
		eveLaptop.ADNLID, bobNFTItem.String(),
		now.Add(-2*time.Hour).Unix(), now.Add(-time.Minute).Unix(),
	)
	if err != nil {
		t.Fatalf("SignDirectDeviceCert expired: %v", err)
	}
	decExpired, err := tonACL.AuthorizeWithCert(ctx, eveLaptop.ADNLID, expiredCert)
	if err != nil || decExpired.Allowed {
		t.Fatalf("expected expired cert rejected, got dec=%+v err=%v", decExpired, err)
	}

	// Revoked device in MeshACL is rejected even with a valid NFT + valid DeviceCert.
	revokedCert, err := auth.SignDirectDeviceCert(
		bobWalletPriv, bobWalletAddr.String(), contractAddr.String(),
		revokedLaptop.ADNLID, bobNFTItem.String(),
		now.Unix(), now.Add(time.Hour).Unix(),
	)
	if err != nil {
		t.Fatalf("SignDirectDeviceCert revoked: %v", err)
	}
	decRevoked, err := tonACL.AuthorizeWithCert(ctx, revokedLaptop.ADNLID, revokedCert)
	if err != nil || decRevoked.Allowed {
		t.Fatalf("expected revoked device rejected despite valid NFT cert, got dec=%+v err=%v", decRevoked, err)
	}

	// Transferred NFT: Bob transfers NFT to Charlie; after CacheTTL expiry Bob's laptop is rejected.
	mock.setNFT(bobNFTItem, &mockOnChainNFT{
		initialized: true,
		index:       7,
		collection:  collectionAddr,
		owner:       charlieWalletAddr,
	})
	now = now.Add(35 * time.Second)
	decTransferred, err := tonACL.AuthorizeWithCert(ctx, bobLaptop.ADNLID, tonProofCert)
	if err != nil || decTransferred.Allowed {
		t.Fatalf("expected Bob denied after NFT transfer + cache expiry, got dec=%+v err=%v", decTransferred, err)
	}
}

func TestTONContractACLNFTAddressSpoofingRejected(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }

	contractAddr := makeTestTONAddr(0x09)
	collectionAddr := makeTestTONAddr(0x19)
	realItem := makeTestTONAddr(0x39)
	fakeItem := makeTestTONAddr(0x3a)
	attackerWallet := makeTestTONAddr(0x29)
	attackerPub, attackerPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	attackerPeer, _ := identity.Generate()

	mock := newMockTONClient()
	mock.meshMode = MeshModeNFTGated
	mock.meshModeSet = true
	mock.nftCollection = collectionAddr
	mock.setWalletPubKey(attackerWallet, attackerPub)
	mock.setCollectionItem(collectionAddr, 42, realItem)
	mock.setNFT(fakeItem, &mockOnChainNFT{
		initialized: true,
		index:       42,
		collection:  collectionAddr,
		owner:       attackerWallet,
	})

	tonACL, err := NewTONContractACL(TONContractACLConfig{
		ContractAddress: contractAddr,
		Client:          mock,
		CacheTTL:        30 * time.Second,
		Clock:           clock,
	})
	if err != nil {
		t.Fatalf("NewTONContractACL: %v", err)
	}

	if _, err := tonACL.VerifyNFTOwnership(ctx, fakeItem.String(), collectionAddr.String(), attackerWallet.String()); !errors.Is(err, ErrNFTAddressMismatch) {
		t.Fatalf("expected ErrNFTAddressMismatch for spoofed NFT item, got %v", err)
	}

	spoofCert, err := auth.SignDirectDeviceCert(
		attackerPriv, attackerWallet.String(), contractAddr.String(),
		attackerPeer.ADNLID, fakeItem.String(), now.Unix(), now.Add(time.Hour).Unix(),
	)
	if err != nil {
		t.Fatalf("SignDirectDeviceCert: %v", err)
	}
	dec, err := tonACL.AuthorizeWithCert(ctx, attackerPeer.ADNLID, spoofCert)
	if err != nil || dec.Allowed {
		t.Fatalf("expected spoofed NFT cert denied, got dec=%+v err=%v", dec, err)
	}

	// RPC error on get_nft_address_by_index must fail closed.
	mock.setCollectionItem(collectionAddr, 42, fakeItem)
	mock.getNFTAddrErr = errors.New("liteserver timeout")
	if _, err := tonACL.VerifyNFTOwnership(ctx, fakeItem.String(), collectionAddr.String(), attackerWallet.String()); err == nil {
		t.Fatalf("expected RPC error from get_nft_address_by_index to fail closed")
	}
}

type stubErrACL struct {
	err error
}

func (s stubErrACL) IsAuthorized(_ context.Context, _ types.ADNLID) (*types.ACLDecision, error) {
	return &types.ACLDecision{Allowed: false, Reason: "rpc error"}, s.err
}
func (s stubErrACL) ListPeers(_ context.Context) ([]*types.PeerInfo, error) { return nil, s.err }
func (s stubErrACL) Sync(_ context.Context) error                           { return s.err }

type stubNeedsCertACL struct {
	needsCert bool
}

func (s stubNeedsCertACL) IsAuthorized(_ context.Context, _ types.ADNLID) (*types.ACLDecision, error) {
	return &types.ACLDecision{Allowed: false, NeedsCert: s.needsCert, Reason: "deny"}, nil
}
func (s stubNeedsCertACL) ListPeers(_ context.Context) ([]*types.PeerInfo, error) { return nil, nil }
func (s stubNeedsCertACL) Sync(_ context.Context) error                           { return nil }

func TestCompositeACLFailClosedAndNeedsCertPreserved(t *testing.T) {
	ctx := context.Background()
	alice, _ := identity.Generate()

	allowProv := NewStaticACL(WithPeers(&types.PeerInfo{ADNLID: alice.ADNLID, Name: "alice"}))
	compErr := NewCompositeACL(allowProv, stubErrACL{err: errors.New("liteserver down")})
	dec, err := compErr.IsAuthorized(ctx, alice.ADNLID)
	if err == nil || dec.Allowed {
		t.Fatalf("expected fail-closed on provider error in PolicyFirstAllow, got dec=%+v err=%v", dec, err)
	}

	compCert := NewCompositeACL(stubNeedsCertACL{needsCert: true}, stubNeedsCertACL{needsCert: false})
	decCert, err := compCert.IsAuthorized(ctx, alice.ADNLID)
	if err != nil || decCert.Allowed || !decCert.NeedsCert {
		t.Fatalf("expected NeedsCert=true preserved across denies, got dec=%+v err=%v", decCert, err)
	}
}

func TestTONContractACLSyncClearsCacheOnMasterchainErrorAndCloseFailsClosed(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	alice, _ := identity.Generate()

	mock := newMockTONClient()
	mock.setPeer(alice.ADNLID, &mockOnChainPeer{
		pubkey: alice.PublicKey,
		roles:  types.RoleMember,
	})
	tonACL, err := NewTONContractACL(TONContractACLConfig{
		ContractAddress: makeTestTONAddr(0x0a),
		Client:          mock,
		CacheTTL:        30 * time.Second,
		Clock:           func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewTONContractACL: %v", err)
	}

	dec, err := tonACL.IsAuthorized(ctx, alice.ADNLID)
	if err != nil || !dec.Allowed {
		t.Fatalf("expected alice allowed, got dec=%+v err=%v", dec, err)
	}

	// Masterchain error during Sync must clear cached entries so stale allows are not served.
	mock.mcErr = errors.New("mc unavailable")
	if err := tonACL.Sync(ctx); err == nil {
		t.Fatalf("expected Sync to return masterchain error")
	}
	decAfterSyncErr, err := tonACL.IsAuthorized(ctx, alice.ADNLID)
	if err == nil || decAfterSyncErr.Allowed {
		t.Fatalf("expected cache cleared and fail-closed after Sync error, got dec=%+v err=%v", decAfterSyncErr, err)
	}
	mock.mcErr = nil

	// Close must fail closed on all subsequent lookups.
	tonACL.Close()
	decClosed, err := tonACL.IsAuthorized(ctx, alice.ADNLID)
	if !errors.Is(err, ErrACLClosed) || decClosed.Allowed {
		t.Fatalf("expected ErrACLClosed after Close, got dec=%+v err=%v", decClosed, err)
	}
	if err := tonACL.Sync(ctx); !errors.Is(err, ErrACLClosed) {
		t.Fatalf("expected Sync to return ErrACLClosed after Close, got %v", err)
	}
}
