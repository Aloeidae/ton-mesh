package acl

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
	"net/netip"
	"sort"
	"sync"
	"time"

	"github.com/Aloeidae/ton-mesh/pkg/types"
	"github.com/xssnick/tonutils-go/address"
	"github.com/xssnick/tonutils-go/liteclient"
	"github.com/xssnick/tonutils-go/ton"
)

const (
	MainnetGlobalConfigURL = "https://ton.org/global.config.json"
	TestnetGlobalConfigURL = "https://ton.org/testnet-global.config.json"
	DefaultCacheTTL        = 30 * time.Second
	GetterGetPeer          = "get_peer"
	GetterIsAuthorized     = "is_authorized"
	BlindedIDDomain        = "ton-mesh:acl:v1"
)

// BlindADNLID computes sha256("ton-mesh:acl:v1" || salt || adnlID) so raw node IDs stay off-chain.
func BlindADNLID(id types.ADNLID, salt []byte) types.ADNLID {
	h := sha256.New()
	_, _ = h.Write([]byte(BlindedIDDomain))
	_, _ = h.Write(salt)
	_, _ = h.Write(id[:])
	var out types.ADNLID
	copy(out[:], h.Sum(nil))
	return out
}

type TONContractOption func(*TONContractACLConfig)

func WithBlindSalt(salt []byte) TONContractOption {
	return func(c *TONContractACLConfig) {
		if len(salt) > 0 {
			c.BlindSalt = append([]byte(nil), salt...)
		}
	}
}

var (
	ErrInvalidContractAddress = errors.New("invalid MeshACL contract address")
	ErrMissingTONClient       = errors.New("missing TON getter client")
	ErrMalformedTVMResult     = errors.New("malformed TVM getter result")
)

type TONGetterClient interface {
	CurrentMasterchainInfo(ctx context.Context) (*ton.BlockIDExt, error)
	RunGetMethod(ctx context.Context, blockInfo *ton.BlockIDExt, addr *address.Address, method string, params ...interface{}) (*ton.ExecutionResult, error)
}

type TONContractACLConfig struct {
	ContractAddress *address.Address
	ContractAddr    string
	Client          TONGetterClient
	CacheTTL        time.Duration
	BlindSalt       []byte
	Clock           func() time.Time
	CloseFunc       func()
}

type aclCacheEntry struct {
	decision  *types.ACLDecision
	expiresAt time.Time
}

type TONContractACL struct {
	client    TONGetterClient
	contract  *address.Address
	cacheTTL  time.Duration
	blindSalt []byte
	clock     func() time.Time
	closeFn   func()

	mu    sync.RWMutex
	cache map[types.ADNLID]aclCacheEntry
}

var _ types.ACLProvider = (*TONContractACL)(nil)

func NewTONContractACL(cfg TONContractACLConfig) (*TONContractACL, error) {
	if cfg.Client == nil {
		return nil, ErrMissingTONClient
	}

	contract := cfg.ContractAddress
	if contract == nil {
		if cfg.ContractAddr == "" {
			return nil, ErrInvalidContractAddress
		}
		var err error
		contract, err = parseTONAddress(cfg.ContractAddr)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidContractAddress, err)
		}
	}

	ttl := cfg.CacheTTL
	if ttl <= 0 {
		ttl = DefaultCacheTTL
	}
	clock := cfg.Clock
	if clock == nil {
		clock = time.Now
	}

	var saltCopy []byte
	if len(cfg.BlindSalt) > 0 {
		saltCopy = append([]byte(nil), cfg.BlindSalt...)
	}

	return &TONContractACL{
		client:    cfg.Client,
		contract:  contract,
		cacheTTL:  ttl,
		blindSalt: saltCopy,
		clock:     clock,
		closeFn:   cfg.CloseFunc,
		cache:     make(map[types.ADNLID]aclCacheEntry),
	}, nil
}

func ConnectTONContractACL(ctx context.Context, contractAddr string, globalConfigURL string, cacheTTL time.Duration, opts ...TONContractOption) (*TONContractACL, error) {
	if globalConfigURL == "" {
		globalConfigURL = MainnetGlobalConfigURL
	}
	cfg, err := liteclient.GetConfigFromUrl(ctx, globalConfigURL)
	if err != nil {
		return nil, fmt.Errorf("fetch TON global config %q: %w", globalConfigURL, err)
	}
	return connectTONContractACLWithConfig(ctx, contractAddr, cfg, cacheTTL, opts...)
}

func ConnectTONContractACLFromFile(ctx context.Context, contractAddr string, configPath string, cacheTTL time.Duration, opts ...TONContractOption) (*TONContractACL, error) {
	cfg, err := liteclient.GetConfigFromFile(configPath)
	if err != nil {
		return nil, fmt.Errorf("load TON global config %q: %w", configPath, err)
	}
	return connectTONContractACLWithConfig(ctx, contractAddr, cfg, cacheTTL, opts...)
}

func connectTONContractACLWithConfig(ctx context.Context, contractAddr string, cfg *liteclient.GlobalConfig, cacheTTL time.Duration, opts ...TONContractOption) (*TONContractACL, error) {
	contract, err := parseTONAddress(contractAddr)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidContractAddress, err)
	}

	pool := liteclient.NewConnectionPool()
	if err := pool.AddConnectionsFromConfig(ctx, cfg); err != nil {
		pool.Stop()
		return nil, fmt.Errorf("connect TON liteserver pool: %w", err)
	}

	api := ton.NewAPIClient(pool, ton.ProofCheckPolicyFast).WithRetry(3).WithTimeout(5 * time.Second)
	api.SetTrustedBlockFromConfig(cfg)

	aclCfg := TONContractACLConfig{
		ContractAddress: contract,
		Client:          api,
		CacheTTL:        cacheTTL,
		CloseFunc:       pool.Stop,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&aclCfg)
		}
	}
	return NewTONContractACL(aclCfg)
}

func (a *TONContractACL) Close() {
	if a == nil {
		return
	}
	a.mu.Lock()
	if len(a.blindSalt) > 0 {
		clear(a.blindSalt)
		a.blindSalt = nil
	}
	a.mu.Unlock()
	if a.closeFn != nil {
		a.closeFn()
	}
}

func (a *TONContractACL) Blinded() bool {
	if a == nil {
		return false
	}
	a.mu.RLock()
	blinded := len(a.blindSalt) > 0
	a.mu.RUnlock()
	return blinded
}

func (a *TONContractACL) LookupKey(id types.ADNLID) types.ADNLID {
	if a == nil {
		return id
	}
	a.mu.RLock()
	if len(a.blindSalt) == 0 {
		a.mu.RUnlock()
		return id
	}
	blinded := BlindADNLID(id, a.blindSalt)
	a.mu.RUnlock()
	return blinded
}

func (a *TONContractACL) ContractAddress() *address.Address {
	return a.contract
}

// IsAuthorized fails closed (Allowed=false) on any RPC or TVM error.
func (a *TONContractACL) IsAuthorized(ctx context.Context, id types.ADNLID) (*types.ACLDecision, error) {
	now := a.now()
	if err := ctx.Err(); err != nil {
		return &types.ACLDecision{
			Allowed:   false,
			Reason:    "context cancelled",
			CheckedAt: now,
		}, err
	}
	if id.IsZero() {
		return &types.ACLDecision{
			Allowed:   false,
			Reason:    "zero ADNL ID",
			CheckedAt: now,
		}, nil
	}

	if cached, ok := a.getCached(id, now); ok {
		return cached, nil
	}

	block, err := a.client.CurrentMasterchainInfo(ctx)
	if err != nil {
		return &types.ACLDecision{
			Allowed:   false,
			Reason:    fmt.Sprintf("masterchain info query failed: %v", err),
			CheckedAt: now,
		}, fmt.Errorf("ton masterchain info: %w", err)
	}

	return a.evaluateAtBlock(ctx, block, id, now)
}

func (a *TONContractACL) GetPeerOnChain(ctx context.Context, id types.ADNLID) (*types.PeerInfo, bool, error) {
	if err := ctx.Err(); err != nil {
		return nil, false, err
	}
	block, err := a.client.CurrentMasterchainInfo(ctx)
	if err != nil {
		return nil, false, fmt.Errorf("ton masterchain info: %w", err)
	}
	return a.getPeerAtBlock(ctx, block, id)
}

func (a *TONContractACL) CheckAuthorizedOnChain(ctx context.Context, id types.ADNLID, now time.Time) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	block, err := a.client.CurrentMasterchainInfo(ctx)
	if err != nil {
		return false, fmt.Errorf("ton masterchain info: %w", err)
	}
	if now.IsZero() {
		now = a.now()
	}
	return a.isAuthorizedAtBlock(ctx, block, id, now)
}

func (a *TONContractACL) ListPeers(ctx context.Context) ([]*types.PeerInfo, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	a.mu.RLock()
	out := make([]*types.PeerInfo, 0, len(a.cache))
	for _, entry := range a.cache {
		if entry.decision != nil && entry.decision.Peer != nil {
			out = append(out, clonePeer(entry.decision.Peer))
		}
	}
	a.mu.RUnlock()

	sort.Slice(out, func(i, j int) bool {
		return out[i].ADNLID.Hex() < out[j].ADNLID.Hex()
	})
	return out, nil
}

func (a *TONContractACL) Invalidate(id types.ADNLID) {
	a.mu.Lock()
	delete(a.cache, id)
	a.mu.Unlock()
}

func (a *TONContractACL) InvalidateAll() {
	a.mu.Lock()
	clear(a.cache)
	a.mu.Unlock()
}

func (a *TONContractACL) Sync(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	block, err := a.client.CurrentMasterchainInfo(ctx)
	if err != nil {
		return fmt.Errorf("sync masterchain info: %w", err)
	}

	a.mu.RLock()
	ids := make([]types.ADNLID, 0, len(a.cache))
	for id := range a.cache {
		ids = append(ids, id)
	}
	a.mu.RUnlock()

	now := a.now()
	var errs []error
	for _, id := range ids {
		if _, err := a.evaluateAtBlock(ctx, block, id, now); err != nil {
			// Evict stale entry on refresh error (fail-closed).
			a.Invalidate(id)
			errs = append(errs, fmt.Errorf("refresh peer %s: %w", id.ShortHex(), err))
		}
	}
	return errors.Join(errs...)
}

func (a *TONContractACL) evaluateAtBlock(ctx context.Context, block *ton.BlockIDExt, id types.ADNLID, now time.Time) (*types.ACLDecision, error) {
	peer, found, err := a.getPeerAtBlock(ctx, block, id)
	if err != nil {
		return &types.ACLDecision{
			Allowed:   false,
			Reason:    fmt.Sprintf("get_peer failed: %v", err),
			CheckedAt: now,
		}, err
	}

	if !found {
		allowedOnChain, err := a.isAuthorizedAtBlock(ctx, block, id, now)
		if err != nil {
			return &types.ACLDecision{
				Allowed:   false,
				Reason:    fmt.Sprintf("is_authorized failed: %v", err),
				CheckedAt: now,
			}, err
		}
		if !allowedOnChain {
			dec := &types.ACLDecision{
				Allowed:   false,
				Reason:    "peer not registered on-chain",
				CheckedAt: now,
			}
			a.putCached(id, dec, now)
			return cloneDecision(dec), nil
		}
		dec := &types.ACLDecision{
			Allowed:   true,
			Reason:    "authorized by on-chain open/nft mode",
			CheckedAt: now,
		}
		a.putCached(id, dec, now)
		return cloneDecision(dec), nil
	}

	if peer.Revoked {
		dec := &types.ACLDecision{
			Allowed:   false,
			Peer:      peer,
			Reason:    "peer revoked on-chain",
			CheckedAt: now,
		}
		a.putCached(id, dec, now)
		return cloneDecision(dec), nil
	}

	if !peer.ExpiresAt.IsZero() && now.After(peer.ExpiresAt) {
		dec := &types.ACLDecision{
			Allowed:   false,
			Peer:      peer,
			Reason:    "peer authorization expired on-chain",
			CheckedAt: now,
		}
		a.putCached(id, dec, now)
		return cloneDecision(dec), nil
	}

	allowedOnChain, err := a.isAuthorizedAtBlock(ctx, block, id, now)
	if err != nil {
		return &types.ACLDecision{
			Allowed:   false,
			Peer:      clonePeer(peer),
			Reason:    fmt.Sprintf("is_authorized failed: %v", err),
			CheckedAt: now,
		}, err
	}

	if !allowedOnChain {
		dec := &types.ACLDecision{
			Allowed:   false,
			Peer:      peer,
			Reason:    "denied by on-chain is_authorized getter",
			CheckedAt: now,
		}
		a.putCached(id, dec, now)
		return cloneDecision(dec), nil
	}

	dec := &types.ACLDecision{
		Allowed:   true,
		Peer:      peer,
		Reason:    "authorized on-chain",
		CheckedAt: now,
	}
	a.putCached(id, dec, now)
	return cloneDecision(dec), nil
}

func (a *TONContractACL) getPeerAtBlock(ctx context.Context, block *ton.BlockIDExt, id types.ADNLID) (*types.PeerInfo, bool, error) {
	res, err := a.client.RunGetMethod(ctx, block, a.contract, GetterGetPeer, a.LookupKey(id).Uint256BigInt())
	if err != nil {
		return nil, false, fmt.Errorf("run %s: %w", GetterGetPeer, err)
	}
	if res == nil {
		return nil, false, fmt.Errorf("%w: nil execution result for %s", ErrMalformedTVMResult, GetterGetPeer)
	}
	return parseGetPeerResult(id, res)
}

func (a *TONContractACL) isAuthorizedAtBlock(ctx context.Context, block *ton.BlockIDExt, id types.ADNLID, now time.Time) (bool, error) {
	res, err := a.client.RunGetMethod(ctx, block, a.contract, GetterIsAuthorized, a.LookupKey(id).Uint256BigInt(), big.NewInt(now.Unix()))
	if err != nil {
		return false, fmt.Errorf("run %s: %w", GetterIsAuthorized, err)
	}
	if res == nil {
		return false, fmt.Errorf("%w: nil execution result for %s", ErrMalformedTVMResult, GetterIsAuthorized)
	}
	flag, err := res.Int(0)
	if err != nil {
		return false, fmt.Errorf("%w: %s[0]: %v", ErrMalformedTVMResult, GetterIsAuthorized, err)
	}
	return flag.Sign() != 0, nil
}

func parseGetPeerResult(id types.ADNLID, res *ton.ExecutionResult) (*types.PeerInfo, bool, error) {
	foundInt, err := res.Int(0)
	if err != nil {
		return nil, false, fmt.Errorf("%w: get_peer[0] (found): %v", ErrMalformedTVMResult, err)
	}
	if foundInt.Sign() == 0 {
		return nil, false, nil
	}

	pubkeyInt, err := res.Int(1)
	if err != nil {
		return nil, false, fmt.Errorf("%w: get_peer[1] (pubkey): %v", ErrMalformedTVMResult, err)
	}
	meshIPInt, err := res.Int(2)
	if err != nil {
		return nil, false, fmt.Errorf("%w: get_peer[2] (mesh_ip): %v", ErrMalformedTVMResult, err)
	}
	rolesInt, err := res.Int(3)
	if err != nil {
		return nil, false, fmt.Errorf("%w: get_peer[3] (roles): %v", ErrMalformedTVMResult, err)
	}
	expiresAtInt, err := res.Int(4)
	if err != nil {
		return nil, false, fmt.Errorf("%w: get_peer[4] (expires_at): %v", ErrMalformedTVMResult, err)
	}
	revokedInt, err := res.Int(5)
	if err != nil {
		return nil, false, fmt.Errorf("%w: get_peer[5] (revoked): %v", ErrMalformedTVMResult, err)
	}

	var pubkey ed25519.PublicKey
	if pubkeyInt.Sign() < 0 || pubkeyInt.BitLen() > 256 {
		return nil, false, fmt.Errorf("%w: invalid uint256 pubkey", ErrMalformedTVMResult)
	}
	if pubkeyInt.Sign() > 0 {
		pubkey = make(ed25519.PublicKey, ed25519.PublicKeySize)
		pubkeyInt.FillBytes(pubkey)
	}

	if meshIPInt.Sign() < 0 || !meshIPInt.IsUint64() || meshIPInt.Uint64() > 0xffffffff {
		return nil, false, fmt.Errorf("%w: invalid uint32 mesh_ip", ErrMalformedTVMResult)
	}
	var meshIP netip.Addr
	if ip32 := uint32(meshIPInt.Uint64()); ip32 != 0 {
		meshIP = Uint32ToIPv4(ip32)
	}

	if rolesInt.Sign() < 0 || !rolesInt.IsUint64() || rolesInt.Uint64() > 0xffffffff {
		return nil, false, fmt.Errorf("%w: invalid uint32 roles", ErrMalformedTVMResult)
	}

	var expiresAt time.Time
	if expiresAtInt.Sign() < 0 || !expiresAtInt.IsInt64() {
		return nil, false, fmt.Errorf("%w: invalid expires_at timestamp", ErrMalformedTVMResult)
	}
	if exp := expiresAtInt.Int64(); exp > 0 {
		expiresAt = time.Unix(exp, 0).UTC()
	}

	peer := &types.PeerInfo{
		ADNLID:    id,
		PublicKey: pubkey,
		MeshIP:    meshIP,
		Roles:     uint32(rolesInt.Uint64()),
		ExpiresAt: expiresAt,
		Revoked:   revokedInt.Sign() != 0,
	}
	return peer, true, nil
}

func (a *TONContractACL) getCached(id types.ADNLID, now time.Time) (*types.ACLDecision, bool) {
	a.mu.RLock()
	entry, ok := a.cache[id]
	a.mu.RUnlock()
	if !ok || !now.Before(entry.expiresAt) {
		return nil, false
	}
	return cloneDecision(entry.decision), true
}

func (a *TONContractACL) putCached(id types.ADNLID, dec *types.ACLDecision, now time.Time) {
	exp := now.Add(a.cacheTTL)
	// Never cache an allow past the peer's ExpiresAt.
	if dec.Allowed && dec.Peer != nil && !dec.Peer.ExpiresAt.IsZero() && dec.Peer.ExpiresAt.Before(exp) {
		exp = dec.Peer.ExpiresAt
	}
	a.mu.Lock()
	a.cache[id] = aclCacheEntry{
		decision:  cloneDecision(dec),
		expiresAt: exp,
	}
	a.mu.Unlock()
}

func (a *TONContractACL) now() time.Time {
	if a.clock != nil {
		return a.clock().UTC()
	}
	return time.Now().UTC()
}

func Uint32ToIPv4(v uint32) netip.Addr {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], v)
	return netip.AddrFrom4(b)
}

func IPv4ToUint32(addr netip.Addr) uint32 {
	if !addr.IsValid() {
		return 0
	}
	v4 := addr.Unmap()
	if !v4.Is4() {
		return 0
	}
	b := v4.As4()
	return binary.BigEndian.Uint32(b[:])
}

func parseTONAddress(s string) (*address.Address, error) {
	if addr, err := address.ParseAddr(s); err == nil {
		return addr, nil
	}
	return address.ParseRawAddr(s)
}
