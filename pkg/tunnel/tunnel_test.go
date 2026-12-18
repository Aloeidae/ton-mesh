package tunnel

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Aloeidae/ton-mesh/pkg/acl"
	"github.com/Aloeidae/ton-mesh/pkg/auth"
	"github.com/Aloeidae/ton-mesh/pkg/identity"
	"github.com/Aloeidae/ton-mesh/pkg/transport"
	"github.com/Aloeidae/ton-mesh/pkg/types"
	"github.com/xssnick/tonutils-go/address"
	"github.com/xssnick/tonutils-go/ton"
	"github.com/xssnick/tonutils-go/tvm/cell"
)

func TestParsePeerSpec(t *testing.T) {
	id, err := identity.Generate()
	if err != nil {
		t.Fatalf("identity.Generate: %v", err)
	}
	pubHex := hex.EncodeToString(id.PublicKey)
	adnlHex := id.ADNLID.Hex()

	spec, err := ParsePeerSpec("adnl:" + adnlHex)
	if err != nil || spec.ExactID != id.ADNLID {
		t.Fatalf("adnl: prefix failed: spec=%+v err=%v", spec, err)
	}

	spec, err = ParsePeerSpec(adnlHex + ".adnl")
	if err != nil || spec.ExactID != id.ADNLID {
		t.Fatalf(".adnl suffix failed: spec=%+v err=%v", spec, err)
	}

	spec, err = ParsePeerSpec("pubkey:" + pubHex)
	if err != nil || spec.ExactID != id.ADNLID {
		t.Fatalf("pubkey: prefix failed: spec=%+v err=%v", spec, err)
	}

	spec, err = ParsePeerSpec("ed25519:" + pubHex)
	if err != nil || spec.ExactID != id.ADNLID {
		t.Fatalf("ed25519: prefix failed: spec=%+v err=%v", spec, err)
	}

	spec, err = ParsePeerSpec(pubHex)
	if err != nil || len(spec.AllowedIDs) != 2 {
		t.Fatalf("bare 64-hex failed: spec=%+v err=%v", spec, err)
	}
	dec, err := spec.ACLProvider().IsAuthorized(context.Background(), id.ADNLID)
	if err != nil || !dec.Allowed {
		t.Fatalf("expected bare pubkey spec to authorize derived ADNL ID, dec=%+v err=%v", dec, err)
	}

	if _, err := ParsePeerSpec("not-hex"); err == nil {
		t.Fatalf("expected error on invalid peer spec")
	}
}

func TestLoadStaticACLFileFormats(t *testing.T) {
	ctx := context.Background()
	alice, _ := identity.Generate()
	bob, _ := identity.Generate()
	charlie, _ := identity.Generate()

	dir := t.TempDir()

	standalonePath := filepath.Join(dir, "static.yaml")
	standaloneYAML := fmt.Sprintf(`
allowed_peers:
  - adnl_id: %s
    name: alice
  - pubkey: %s
    name: bob
`, alice.ADNLID.Hex(), hex.EncodeToString(bob.PublicKey))
	if err := os.WriteFile(standalonePath, []byte(standaloneYAML), 0o600); err != nil {
		t.Fatalf("write standalone acl: %v", err)
	}

	stACL, count, err := LoadStaticACLFile(standalonePath)
	if err != nil || count != 2 {
		t.Fatalf("LoadStaticACLFile(standalone): count=%d err=%v", count, err)
	}
	if dec, _ := stACL.IsAuthorized(ctx, alice.ADNLID); !dec.Allowed {
		t.Fatalf("expected alice allowed")
	}
	if dec, _ := stACL.IsAuthorized(ctx, bob.ADNLID); !dec.Allowed {
		t.Fatalf("expected bob allowed by pubkey")
	}
	if dec, _ := stACL.IsAuthorized(ctx, charlie.ADNLID); dec.Allowed {
		t.Fatalf("expected charlie denied")
	}

	listPath := filepath.Join(dir, "list.yaml")
	listYAML := fmt.Sprintf("peers:\n  - %s\n", alice.ADNLID.Hex())
	if err := os.WriteFile(listPath, []byte(listYAML), 0o600); err != nil {
		t.Fatalf("write list acl: %v", err)
	}
	listACL, count, err := LoadStaticACLFile(listPath)
	if err != nil || count != 1 {
		t.Fatalf("LoadStaticACLFile(list): count=%d err=%v", count, err)
	}
	if dec, _ := listACL.IsAuthorized(ctx, alice.ADNLID); !dec.Allowed {
		t.Fatalf("expected alice allowed in list acl")
	}

	fullCfgPath := filepath.Join(dir, "ton-mesh.yaml")
	fullYAML := fmt.Sprintf(`
mesh_name: team.ton
acl:
  mode: static
  allowed_peers:
    - adnl_id: %s
      name: bob
`, bob.ADNLID.Hex())
	if err := os.WriteFile(fullCfgPath, []byte(fullYAML), 0o600); err != nil {
		t.Fatalf("write full config: %v", err)
	}
	fullACL, count, err := LoadStaticACLFile(fullCfgPath)
	if err != nil || count != 1 {
		t.Fatalf("LoadStaticACLFile(full): count=%d err=%v", count, err)
	}
	if dec, _ := fullACL.IsAuthorized(ctx, bob.ADNLID); !dec.Allowed {
		t.Fatalf("expected bob allowed from full config")
	}
}

func TestExposeAndConnectAuthorizedAndUnauthorized(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprintf(w, "hello:%s", r.URL.Path)
	}))
	defer backend.Close()
	targetAddr := strings.TrimPrefix(backend.URL, "http://")

	srvID, _ := identity.Generate()
	clientID, _ := identity.Generate()
	intruderID, _ := identity.Generate()
	wrongPeerID, _ := identity.Generate()

	staticACL := acl.NewStaticACL()
	staticACL.AllowPeer(&types.PeerInfo{
		ADNLID: clientID.ADNLID,
		Name:   "authorized-client",
		Roles:  types.RoleMember,
	})

	exposer, err := NewExposer(ExposeConfig{
		Identity:        srvID,
		TargetAddr:      targetAddr,
		ListenAddr:      "127.0.0.1:0",
		ACL:             staticACL,
		Domain:          "api.myteam.ton",
		EnforceInterval: 50 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewExposer: %v", err)
	}
	if err := exposer.Start(ctx); err != nil {
		t.Fatalf("Exposer.Start: %v", err)
	}
	defer func() { _ = exposer.Close() }()

	// 1. Authorized client connecting by server ADNL ID succeeds.
	connByADNL, err := NewConnector(ConnectConfig{
		Identity:   clientID,
		RemoteAddr: exposer.ListenAddr(),
		Peer:       srvID.ADNLID.Hex(),
		ListenAddr: "127.0.0.1:0",
	})
	if err != nil {
		t.Fatalf("NewConnector(adnl): %v", err)
	}
	if err := connByADNL.Start(ctx); err != nil {
		t.Fatalf("Connector.Start: %v", err)
	}
	defer func() { _ = connByADNL.Close() }()

	httpClient := &http.Client{Timeout: 3 * time.Second}
	resp, err := httpClient.Get("http://" + connByADNL.ListenAddr() + "/v1/ping")
	if err != nil {
		t.Fatalf("HTTP GET via tunnel (ADNL): %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if string(body) != "hello:/v1/ping" {
		t.Fatalf("unexpected tunnel response: %q", string(body))
	}

	// 2. Authorized client connecting by raw server Ed25519 public key succeeds.
	connByPub, err := NewConnector(ConnectConfig{
		Identity:   clientID,
		RemoteAddr: exposer.ListenAddr(),
		Peer:       hex.EncodeToString(srvID.PublicKey),
		ListenAddr: "127.0.0.1:0",
	})
	if err != nil {
		t.Fatalf("NewConnector(pubkey): %v", err)
	}
	if err := connByPub.Start(ctx); err != nil {
		t.Fatalf("Connector(pubkey).Start: %v", err)
	}
	defer func() { _ = connByPub.Close() }()

	resp2, err := httpClient.Get("http://" + connByPub.ListenAddr() + "/v1/pubkey")
	if err != nil {
		t.Fatalf("HTTP GET via tunnel (pubkey): %v", err)
	}
	body2, _ := io.ReadAll(resp2.Body)
	_ = resp2.Body.Close()
	if string(body2) != "hello:/v1/pubkey" {
		t.Fatalf("unexpected pubkey tunnel response: %q", string(body2))
	}

	// 3. Unauthorized client is rejected by server ACL.
	intruderConn, err := NewConnector(ConnectConfig{
		Identity:   intruderID,
		RemoteAddr: exposer.ListenAddr(),
		Peer:       srvID.ADNLID.Hex(),
		ListenAddr: "127.0.0.1:0",
	})
	if err != nil {
		t.Fatalf("NewConnector(intruder): %v", err)
	}
	if err := intruderConn.VerifyConnection(ctx); err == nil {
		t.Fatalf("expected unauthorized intruder to be rejected by expose ACL")
	}

	// 4. Client with mismatched --peer rejects the server.
	wrongPinConn, err := NewConnector(ConnectConfig{
		Identity:   clientID,
		RemoteAddr: exposer.ListenAddr(),
		Peer:       wrongPeerID.ADNLID.Hex(),
		ListenAddr: "127.0.0.1:0",
	})
	if err != nil {
		t.Fatalf("NewConnector(wrong pin): %v", err)
	}
	if err := wrongPinConn.VerifyConnection(ctx); err == nil {
		t.Fatalf("expected client to reject server whose identity does not match --peer")
	}

	// 5. Revoking client mid-session severs active sessions and blocks new requests.
	staticACL.RevokePeer(clientID.ADNLID)
	if err := exposer.EnforceACLNow(ctx); err != nil {
		t.Fatalf("EnforceACLNow: %v", err)
	}
	if err := connByADNL.VerifyConnection(ctx); err == nil {
		// Session might still be closing; dial fresh connector to verify rejection.
		freshConn, _ := NewConnector(ConnectConfig{
			Identity:   clientID,
			RemoteAddr: exposer.ListenAddr(),
			Peer:       srvID.ADNLID.Hex(),
			ListenAddr: "127.0.0.1:0",
		})
		if err := freshConn.VerifyConnection(ctx); err == nil {
			t.Fatalf("expected revoked client to be rejected")
		}
	}
}

func TestExposeAndConnectHybridPQC(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen echo: %v", err)
	}
	defer ln.Close()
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

	srvID, _ := identity.Generate()
	cliID, _ := identity.Generate()
	staticACL := acl.NewStaticACL(acl.WithPeers(&types.PeerInfo{
		ADNLID: cliID.ADNLID,
		Roles:  types.RoleMember,
	}))

	exposer, err := NewExposer(ExposeConfig{
		Identity:   srvID,
		TargetAddr: ln.Addr().String(),
		ListenAddr: "127.0.0.1:0",
		ACL:        staticACL,
		EnablePQC:  true,
	})
	if err != nil {
		t.Fatalf("NewExposer(pqc): %v", err)
	}
	if err := exposer.Start(ctx); err != nil {
		t.Fatalf("Exposer(pqc).Start: %v", err)
	}
	defer func() { _ = exposer.Close() }()

	// Classical client must fail against PQC-only exposer.
	classicConn, err := NewConnector(ConnectConfig{
		Identity:         cliID,
		RemoteAddr:       exposer.ListenAddr(),
		Peer:             srvID.ADNLID.Hex(),
		ListenAddr:       "127.0.0.1:0",
		EnablePQC:        false,
		HandshakeTimeout: 2 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewConnector(classic): %v", err)
	}
	if err := classicConn.VerifyConnection(ctx); err == nil {
		t.Fatalf("expected classical client to fail against --pqc exposer")
	}

	// PQC client succeeds end-to-end.
	pqcConn, err := NewConnector(ConnectConfig{
		Identity:   cliID,
		RemoteAddr: exposer.ListenAddr(),
		Peer:       srvID.ADNLID.Hex(),
		ListenAddr: "127.0.0.1:0",
		EnablePQC:  true,
	})
	if err != nil {
		t.Fatalf("NewConnector(pqc): %v", err)
	}
	if err := pqcConn.Start(ctx); err != nil {
		t.Fatalf("Connector(pqc).Start: %v", err)
	}
	defer func() { _ = pqcConn.Close() }()

	c, err := net.DialTimeout("tcp", pqcConn.ListenAddr(), 3*time.Second)
	if err != nil {
		t.Fatalf("dial local pqc tunnel: %v", err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))

	want := "hybrid-ml-kem-768-tunnel-ok"
	if _, err := c.Write([]byte(want)); err != nil {
		t.Fatalf("write: %v", err)
	}
	buf := make([]byte, len(want))
	if _, err := io.ReadFull(c, buf); err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(buf) != want {
		t.Fatalf("echo = %q, want %q", string(buf), want)
	}
}

type mockBlindedTONGetter struct {
	mu      sync.Mutex
	allowed map[string]bool
}

func (m *mockBlindedTONGetter) CurrentMasterchainInfo(ctx context.Context) (*ton.BlockIDExt, error) {
	return &ton.BlockIDExt{Workchain: -1, SeqNo: 100}, nil
}

func (m *mockBlindedTONGetter) RunGetMethod(ctx context.Context, blockInfo *ton.BlockIDExt, addr *address.Address, method string, params ...interface{}) (*ton.ExecutionResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if method == acl.GetterGetMeshInfo {
		ownerSlice := cell.BeginCell().MustStoreAddr(address.NewAddress(0, 0, make([]byte, 32))).EndCell().BeginParse()
		noneSlice := cell.BeginCell().MustStoreAddr(address.NewAddressNone()).EndCell().BeginParse()
		return ton.NewExecutionResult([]any{
			ownerSlice,
			big.NewInt(1),
			big.NewInt(int64(acl.MeshModeWhitelist)),
			noneSlice,
		}), nil
	}
	key := params[0].(*big.Int).String()
	ok := m.allowed[key]
	switch method {
	case acl.GetterGetPeer:
		if !ok {
			return ton.NewExecutionResult([]any{
				big.NewInt(0), big.NewInt(0), big.NewInt(0), big.NewInt(0), big.NewInt(0), big.NewInt(0),
			}), nil
		}
		return ton.NewExecutionResult([]any{
			big.NewInt(-1), big.NewInt(0), big.NewInt(0), big.NewInt(int64(types.RoleMember)), big.NewInt(0), big.NewInt(0),
		}), nil
	case acl.GetterIsAuthorized:
		if ok {
			return ton.NewExecutionResult([]any{big.NewInt(-1)}), nil
		}
		return ton.NewExecutionResult([]any{big.NewInt(0)}), nil
	default:
		return nil, fmt.Errorf("unexpected method %s", method)
	}
}

func TestExposeAndConnectWithBlindedTONContractACL(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("blinded-ok"))
	}))
	defer backend.Close()
	targetAddr := strings.TrimPrefix(backend.URL, "http://")

	srvID, _ := identity.Generate()
	cliID, _ := identity.Generate()
	intruderID, _ := identity.Generate()
	salt := []byte("super-secret-mesh-salt")

	blindedCli := acl.BlindADNLID(cliID.ADNLID, salt)
	mockGetter := &mockBlindedTONGetter{
		allowed: map[string]bool{
			blindedCli.Uint256BigInt().String(): true,
		},
	}

	contractACL, err := acl.NewTONContractACL(acl.TONContractACLConfig{
		ContractAddress: address.NewAddress(0, 0, make([]byte, 32)),
		Client:          mockGetter,
		BlindSalt:       salt,
	})
	if err != nil {
		t.Fatalf("NewTONContractACL: %v", err)
	}

	exposer, err := NewExposer(ExposeConfig{
		Identity:   srvID,
		TargetAddr: targetAddr,
		ListenAddr: "127.0.0.1:0",
		ACL:        contractACL,
	})
	if err != nil {
		t.Fatalf("NewExposer: %v", err)
	}
	if err := exposer.Start(ctx); err != nil {
		t.Fatalf("Exposer.Start: %v", err)
	}
	defer func() { _ = exposer.Close() }()

	cliConn, err := NewConnector(ConnectConfig{
		Identity:   cliID,
		RemoteAddr: exposer.ListenAddr(),
		Peer:       srvID.ADNLID.Hex(),
		ListenAddr: "127.0.0.1:0",
	})
	if err != nil {
		t.Fatalf("NewConnector: %v", err)
	}
	if err := cliConn.Start(ctx); err != nil {
		t.Fatalf("Connector.Start: %v", err)
	}
	defer func() { _ = cliConn.Close() }()

	resp, err := (&http.Client{Timeout: 3 * time.Second}).Get("http://" + cliConn.ListenAddr())
	if err != nil {
		t.Fatalf("GET via blinded ACL tunnel: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if string(body) != "blinded-ok" {
		t.Fatalf("got %q, want blinded-ok", string(body))
	}

	intruderConn, _ := NewConnector(ConnectConfig{
		Identity:   intruderID,
		RemoteAddr: exposer.ListenAddr(),
		Peer:       srvID.ADNLID.Hex(),
		ListenAddr: "127.0.0.1:0",
	})
	if err := intruderConn.VerifyConnection(ctx); err == nil {
		t.Fatalf("expected intruder rejected by blinded on-chain ACL")
	}
}

func TestExposeAndConnectQUICWithPQCAndACL(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprintf(w, "quic-ok:%s", r.URL.Path)
	}))
	defer backend.Close()
	targetAddr := strings.TrimPrefix(backend.URL, "http://")

	srvID, _ := identity.Generate()
	cliID, _ := identity.Generate()
	intruderID, _ := identity.Generate()

	staticACL := acl.NewStaticACL(acl.WithPeers(&types.PeerInfo{
		ADNLID: cliID.ADNLID,
		Name:   "quic-client",
		Roles:  types.RoleMember,
	}))

	exposer, err := NewExposer(ExposeConfig{
		Identity:   srvID,
		TargetAddr: targetAddr,
		ListenAddr: "127.0.0.1:0",
		Transport:  transport.TransportQUIC,
		ACL:        staticACL,
		EnablePQC:  true,
	})
	if err != nil {
		t.Fatalf("NewExposer(quic): %v", err)
	}
	if err := exposer.Start(ctx); err != nil {
		t.Fatalf("Exposer(quic).Start: %v", err)
	}
	defer func() { _ = exposer.Close() }()

	connector, err := NewConnector(ConnectConfig{
		Identity:   cliID,
		RemoteAddr: exposer.ListenAddr(),
		Peer:       srvID.ADNLID.Hex(),
		ListenAddr: "127.0.0.1:0",
		Transport:  transport.TransportQUIC,
		EnablePQC:  true,
	})
	if err != nil {
		t.Fatalf("NewConnector(quic): %v", err)
	}
	if err := connector.Start(ctx); err != nil {
		t.Fatalf("Connector(quic).Start: %v", err)
	}
	defer func() { _ = connector.Close() }()

	httpClient := &http.Client{Timeout: 4 * time.Second}
	resp, err := httpClient.Get("http://" + connector.ListenAddr() + "/v1/quic")
	if err != nil {
		t.Fatalf("HTTP GET via QUIC tunnel: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if string(body) != "quic-ok:/v1/quic" {
		t.Fatalf("got %q, want quic-ok:/v1/quic", string(body))
	}

	// Unauthorized peer must be rejected over QUIC.
	intruderConn, err := NewConnector(ConnectConfig{
		Identity:         intruderID,
		RemoteAddr:       exposer.ListenAddr(),
		Peer:             srvID.ADNLID.Hex(),
		ListenAddr:       "127.0.0.1:0",
		Transport:        transport.TransportQUIC,
		EnablePQC:        true,
		HandshakeTimeout: 2 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewConnector(quic intruder): %v", err)
	}
	if err := intruderConn.VerifyConnection(ctx); err == nil {
		t.Fatalf("expected unauthorized peer rejected over QUIC")
	}
}

type mockZeroYAMLTONGetter struct {
	mu            sync.Mutex
	nftCollection *address.Address
	wallets       map[string]ed25519.PublicKey
	nftOwners     map[string]*address.Address
	revoked       map[string]bool
}

func (m *mockZeroYAMLTONGetter) CurrentMasterchainInfo(ctx context.Context) (*ton.BlockIDExt, error) {
	return &ton.BlockIDExt{Workchain: -1, SeqNo: 200}, nil
}

func (m *mockZeroYAMLTONGetter) RunGetMethod(ctx context.Context, blockInfo *ton.BlockIDExt, addr *address.Address, method string, params ...interface{}) (*ton.ExecutionResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	switch method {
	case acl.GetterGetMeshInfo:
		ownerSlice := cell.BeginCell().MustStoreAddr(address.NewAddress(0, 0, make([]byte, 32))).EndCell().BeginParse()
		colSlice := cell.BeginCell().MustStoreAddr(m.nftCollection).EndCell().BeginParse()
		return ton.NewExecutionResult([]any{
			ownerSlice,
			big.NewInt(1),
			big.NewInt(int64(acl.MeshModeNFTGated)),
			colSlice,
		}), nil
	case acl.GetterGetPeer:
		key := params[0].(*big.Int).String()
		if m.revoked[key] {
			return ton.NewExecutionResult([]any{
				big.NewInt(-1), big.NewInt(0), big.NewInt(0), big.NewInt(0), big.NewInt(0), big.NewInt(-1),
			}), nil
		}
		return ton.NewExecutionResult([]any{
			big.NewInt(0), big.NewInt(0), big.NewInt(0), big.NewInt(0), big.NewInt(0), big.NewInt(0),
		}), nil
	case acl.GetterIsAuthorized:
		key := params[0].(*big.Int).String()
		if m.revoked[key] {
			return ton.NewExecutionResult([]any{big.NewInt(0)}), nil
		}
		return ton.NewExecutionResult([]any{big.NewInt(-1)}), nil
	case acl.GetterGetPublicKey:
		pub, ok := m.wallets[addr.StringRaw()]
		if !ok {
			return nil, fmt.Errorf("wallet %s not found", addr.String())
		}
		return ton.NewExecutionResult([]any{new(big.Int).SetBytes(pub)}), nil
	case acl.GetterGetNFTData:
		owner, ok := m.nftOwners[addr.StringRaw()]
		if !ok {
			return nil, fmt.Errorf("nft %s not found", addr.String())
		}
		colSlice := cell.BeginCell().MustStoreAddr(m.nftCollection).EndCell().BeginParse()
		ownerSlice := cell.BeginCell().MustStoreAddr(owner).EndCell().BeginParse()
		return ton.NewExecutionResult([]any{
			big.NewInt(-1),
			big.NewInt(1),
			colSlice,
			ownerSlice,
			cell.BeginCell().EndCell(),
		}), nil
	case acl.GetterGetNFTAddressByIndex:
		for raw := range m.nftOwners {
			itemAddr, err := address.ParseRawAddr(raw)
			if err != nil {
				continue
			}
			itemSlice := cell.BeginCell().MustStoreAddr(itemAddr).EndCell().BeginParse()
			return ton.NewExecutionResult([]any{itemSlice}), nil
		}
		return nil, fmt.Errorf("no nft address registered")
	default:
		return nil, fmt.Errorf("unexpected getter %s", method)
	}
}

func makeTunnelTONAddr(b byte) *address.Address {
	raw := make([]byte, 32)
	for i := range raw {
		raw[i] = b
	}
	return address.NewAddress(0, 0, raw).Bounce(true).Testnet(false)
}

func TestExposeAndConnectZeroYAMLNFTDeviceCert(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprintf(w, "zero-yaml-ok:%s", r.URL.Path)
	}))
	defer backend.Close()
	targetAddr := strings.TrimPrefix(backend.URL, "http://")

	contractAddr := makeTunnelTONAddr(0x01)
	otherContractAddr := makeTunnelTONAddr(0x02)
	collectionAddr := makeTunnelTONAddr(0x10)
	bobWalletAddr := makeTunnelTONAddr(0x20)
	charlieWalletAddr := makeTunnelTONAddr(0x21)
	bobNFTAddr := makeTunnelTONAddr(0x30)

	bobWalletPub, bobWalletPriv, _ := ed25519.GenerateKey(rand.Reader)
	_, eveWalletPriv, _ := ed25519.GenerateKey(rand.Reader)

	srvID, _ := identity.Generate()
	bobTonProofID, _ := identity.Generate()
	bobDirectID, _ := identity.Generate()
	eveID, _ := identity.Generate()
	revokedID, _ := identity.Generate()

	now := time.Now().UTC()
	var clockMu sync.Mutex
	curTime := now
	clock := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return curTime
	}

	mockGetter := &mockZeroYAMLTONGetter{
		nftCollection: collectionAddr,
		wallets: map[string]ed25519.PublicKey{
			bobWalletAddr.StringRaw(): bobWalletPub,
		},
		nftOwners: map[string]*address.Address{
			bobNFTAddr.StringRaw(): bobWalletAddr,
		},
		revoked: map[string]bool{
			revokedID.ADNLID.Uint256BigInt().String(): true,
		},
	}

	// Server configured ONLY with MeshACL contract (ZERO allowed_peers / PeerNFTs).
	contractACL, err := acl.NewTONContractACL(acl.TONContractACLConfig{
		ContractAddress: contractAddr,
		Client:          mockGetter,
		CacheTTL:        30 * time.Second,
		Clock:           clock,
	})
	if err != nil {
		t.Fatalf("NewTONContractACL: %v", err)
	}

	exposer, err := NewExposer(ExposeConfig{
		Identity:        srvID,
		TargetAddr:      targetAddr,
		ListenAddr:      "127.0.0.1:0",
		ACL:             contractACL,
		EnablePQC:       true,
		EnforceInterval: 10 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewExposer: %v", err)
	}
	if err := exposer.Start(ctx); err != nil {
		t.Fatalf("Exposer.Start: %v", err)
	}
	defer func() { _ = exposer.Close() }()

	// 1. Valid ton_proof_v2 DeviceCert connects and proxies HTTP.
	bobTonProofCert, err := auth.SignTonProofV2DeviceCert(
		bobWalletPriv, bobWalletAddr.String(), contractAddr.String(),
		bobTonProofID.ADNLID, bobNFTAddr.String(), "127.0.0.1:19448",
		now.Unix(), now.Add(time.Hour).Unix(),
	)
	if err != nil {
		t.Fatalf("SignTonProofV2DeviceCert: %v", err)
	}
	connTonProof, err := NewConnector(ConnectConfig{
		Identity:   bobTonProofID,
		DeviceCert: bobTonProofCert,
		RemoteAddr: exposer.ListenAddr(),
		Peer:       srvID.ADNLID.Hex(),
		ListenAddr: "127.0.0.1:0",
		EnablePQC:  true,
	})
	if err != nil {
		t.Fatalf("NewConnector(ton_proof): %v", err)
	}
	if err := connTonProof.Start(ctx); err != nil {
		t.Fatalf("Connector(ton_proof).Start: %v", err)
	}
	defer func() { _ = connTonProof.Close() }()

	httpClient := &http.Client{Timeout: 3 * time.Second}
	resp, err := httpClient.Get("http://" + connTonProof.ListenAddr() + "/ton-proof")
	if err != nil {
		t.Fatalf("HTTP GET via ton_proof_v2 DeviceCert: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if string(body) != "zero-yaml-ok:/ton-proof" {
		t.Fatalf("got %q, want zero-yaml-ok:/ton-proof", string(body))
	}

	// 2. Valid direct_ed25519 DeviceCert also connects and proxies HTTP.
	bobDirectCert, err := auth.SignDirectDeviceCert(
		bobWalletPriv, bobWalletAddr.String(), contractAddr.String(),
		bobDirectID.ADNLID, bobNFTAddr.String(),
		now.Unix(), now.Add(time.Hour).Unix(),
	)
	if err != nil {
		t.Fatalf("SignDirectDeviceCert: %v", err)
	}
	connDirect, err := NewConnector(ConnectConfig{
		Identity:   bobDirectID,
		DeviceCert: bobDirectCert,
		RemoteAddr: exposer.ListenAddr(),
		Peer:       srvID.ADNLID.Hex(),
		ListenAddr: "127.0.0.1:0",
		EnablePQC:  true,
	})
	if err != nil {
		t.Fatalf("NewConnector(direct): %v", err)
	}
	if err := connDirect.Start(ctx); err != nil {
		t.Fatalf("Connector(direct).Start: %v", err)
	}
	defer func() { _ = connDirect.Close() }()

	resp2, err := httpClient.Get("http://" + connDirect.ListenAddr() + "/direct")
	if err != nil {
		t.Fatalf("HTTP GET via direct_ed25519 DeviceCert: %v", err)
	}
	body2, _ := io.ReadAll(resp2.Body)
	_ = resp2.Body.Close()
	if string(body2) != "zero-yaml-ok:/direct" {
		t.Fatalf("got %q, want zero-yaml-ok:/direct", string(body2))
	}

	// 3. Replay attack: Eve steals Bob's valid DeviceCert and connects with Eve's device key.
	replayConn, _ := NewConnector(ConnectConfig{
		Identity:   eveID,
		DeviceCert: bobTonProofCert,
		RemoteAddr: exposer.ListenAddr(),
		Peer:       srvID.ADNLID.Hex(),
		ListenAddr: "127.0.0.1:0",
		EnablePQC:  true,
	})
	if err := replayConn.VerifyConnection(ctx); err == nil {
		t.Fatalf("expected stolen cert replay from Eve to be rejected")
	}

	// 4. Forged wallet key: Eve signs with random keypair claiming Bob's wallet address.
	forgedCert, _ := auth.SignDirectDeviceCert(
		eveWalletPriv, bobWalletAddr.String(), contractAddr.String(),
		eveID.ADNLID, bobNFTAddr.String(),
		now.Unix(), now.Add(time.Hour).Unix(),
	)
	forgedConn, _ := NewConnector(ConnectConfig{
		Identity:   eveID,
		DeviceCert: forgedCert,
		RemoteAddr: exposer.ListenAddr(),
		Peer:       srvID.ADNLID.Hex(),
		ListenAddr: "127.0.0.1:0",
		EnablePQC:  true,
	})
	if err := forgedConn.VerifyConnection(ctx); err == nil {
		t.Fatalf("expected forged wallet key cert to be rejected")
	}

	// 5. Expired cert and wrong mesh contract cert are rejected.
	expiredCert, _ := auth.SignDirectDeviceCert(
		bobWalletPriv, bobWalletAddr.String(), contractAddr.String(),
		eveID.ADNLID, bobNFTAddr.String(),
		now.Add(-2*time.Hour).Unix(), now.Add(-time.Minute).Unix(),
	)
	expiredConn, _ := NewConnector(ConnectConfig{
		Identity:   eveID,
		DeviceCert: expiredCert,
		RemoteAddr: exposer.ListenAddr(),
		Peer:       srvID.ADNLID.Hex(),
		ListenAddr: "127.0.0.1:0",
		EnablePQC:  true,
	})
	if err := expiredConn.VerifyConnection(ctx); err == nil {
		t.Fatalf("expected expired cert to be rejected")
	}

	wrongMeshCert, _ := auth.SignDirectDeviceCert(
		bobWalletPriv, bobWalletAddr.String(), otherContractAddr.String(),
		eveID.ADNLID, bobNFTAddr.String(),
		now.Unix(), now.Add(time.Hour).Unix(),
	)
	wrongMeshConn, _ := NewConnector(ConnectConfig{
		Identity:   eveID,
		DeviceCert: wrongMeshCert,
		RemoteAddr: exposer.ListenAddr(),
		Peer:       srvID.ADNLID.Hex(),
		ListenAddr: "127.0.0.1:0",
		EnablePQC:  true,
	})
	if err := wrongMeshConn.VerifyConnection(ctx); err == nil {
		t.Fatalf("expected wrong mesh contract cert to be rejected")
	}

	// 6. Revoked device in MeshACL is rejected even with valid NFT + valid DeviceCert.
	revokedCert, _ := auth.SignDirectDeviceCert(
		bobWalletPriv, bobWalletAddr.String(), contractAddr.String(),
		revokedID.ADNLID, bobNFTAddr.String(),
		now.Unix(), now.Add(time.Hour).Unix(),
	)
	revokedConn, _ := NewConnector(ConnectConfig{
		Identity:   revokedID,
		DeviceCert: revokedCert,
		RemoteAddr: exposer.ListenAddr(),
		Peer:       srvID.ADNLID.Hex(),
		ListenAddr: "127.0.0.1:0",
		EnablePQC:  true,
	})
	if err := revokedConn.VerifyConnection(ctx); err == nil {
		t.Fatalf("expected revoked device to be rejected despite valid NFT cert")
	}

	// 7. NFT transfer away from Bob severs active session on EnforceACLNow and blocks reconnects.
	mockGetter.mu.Lock()
	mockGetter.nftOwners[bobNFTAddr.StringRaw()] = charlieWalletAddr
	mockGetter.mu.Unlock()
	clockMu.Lock()
	curTime = curTime.Add(45 * time.Second)
	clockMu.Unlock()

	if err := exposer.EnforceACLNow(ctx); err != nil {
		t.Fatalf("EnforceACLNow: %v", err)
	}
	if len(exposer.ConnectedPeers()) != 0 {
		t.Fatalf("expected active sessions dropped after NFT transfer, still connected: %d", len(exposer.ConnectedPeers()))
	}

	afterTransferConn, _ := NewConnector(ConnectConfig{
		Identity:   bobTonProofID,
		DeviceCert: bobTonProofCert,
		RemoteAddr: exposer.ListenAddr(),
		Peer:       srvID.ADNLID.Hex(),
		ListenAddr: "127.0.0.1:0",
		EnablePQC:  true,
	})
	if err := afterTransferConn.VerifyConnection(ctx); err == nil {
		t.Fatalf("expected Bob rejected after NFT transfer to Charlie")
	}
}

func TestExposerStartFailureResetsStarted(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	occupiedLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen occupied port: %v", err)
	}
	defer occupiedLn.Close()

	srvID, _ := identity.Generate()
	exposer, err := NewExposer(ExposeConfig{
		Identity:   srvID,
		TargetAddr: "127.0.0.1:8080",
		ListenAddr: occupiedLn.Addr().String(),
		ACL:        acl.NewStaticACL(acl.WithOpenMode(true)),
	})
	if err != nil {
		t.Fatalf("NewExposer: %v", err)
	}
	if err := exposer.Start(ctx); err == nil {
		_ = exposer.Close()
		t.Fatal("expected Exposer.Start on occupied address to fail")
	}
	exposer.mu.Lock()
	started := exposer.started
	exposer.mu.Unlock()
	if started {
		t.Fatal("expected Exposer.started to be reset to false after failed Start")
	}
}
