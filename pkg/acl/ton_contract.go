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
	"strings"
	"sync"
	"time"

	"github.com/Aloeidae/ton-mesh/pkg/types"
	"github.com/xssnick/tonutils-go/address"
	"github.com/xssnick/tonutils-go/liteclient"
	"github.com/xssnick/tonutils-go/ton"
	"github.com/xssnick/tonutils-go/tvm/cell"
)

const (
	MainnetGlobalConfigURL = "https://ton.org/global.config.json"
	TestnetGlobalConfigURL = "https://ton.org/testnet-global.config.json"
	DefaultCacheTTL        = 30 * time.Second
	GetterGetMeshInfo      = "get_mesh_info"
	GetterGetPeer          = "get_peer"
	GetterIsAuthorized     = "is_authorized"
	GetterGetNFTData       = "get_nft_data"
	BlindedIDDomain        = "ton-mesh:acl:v1"

	MeshModeWhitelist          uint8 = 0
	MeshModeOpenWithRevocation uint8 = 1
	MeshModeNFTGated           uint8 = 2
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

func WithNFTCollection(collectionAddr string) TONContractOption {
	return func(c *TONContractACLConfig) {
		if s := strings.TrimSpace(collectionAddr); s != "" {
			c.NFTCollection = s
		}
	}
}

func WithPeerNFTs(bindings map[types.ADNLID]PeerNFTBinding) TONContractOption {
	return func(c *TONContractACLConfig) {
		if len(bindings) == 0 {
			return
		}
		if c.PeerNFTs == nil {
			c.PeerNFTs = make(map[types.ADNLID]PeerNFTBinding, len(bindings))
		}
		for id, b := range bindings {
			c.PeerNFTs[id] = b
		}
	}
}

var (
	ErrInvalidContractAddress = errors.New("invalid MeshACL contract address")
	ErrInvalidTONAddress      = errors.New("invalid TON address")
	ErrMissingTONClient       = errors.New("missing TON getter client")
	ErrMalformedTVMResult     = errors.New("malformed TVM getter result")
	ErrNFTNotInitialized      = errors.New("TEP-62 NFT item is not initialized")
	ErrNFTCollectionMismatch  = errors.New("TEP-62 NFT collection mismatch")
	ErrNFTOwnerMismatch       = errors.New("TEP-62 NFT owner mismatch")
	ErrNFTMissingBinding      = errors.New("peer missing TEP-62 NFT item mapping")
	ErrNFTMissingCollection   = errors.New("NFT-gated mesh missing nft_collection address")
)

type MeshInfo struct {
	Owner         *address.Address
	MeshID        [32]byte
	Mode          uint8
	NFTCollection *address.Address
}

type NFTItemData struct {
	Initialized bool
	Index       *big.Int
	Collection  *address.Address
	Owner       *address.Address
	Content     *cell.Cell
}

type PeerNFTBinding struct {
	ItemAddress  string
	OwnerAddress string
}

type parsedNFTBinding struct {
	itemAddr  *address.Address
	ownerAddr *address.Address
}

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
	NFTCollection   string
	PeerNFTs        map[types.ADNLID]PeerNFTBinding
	Clock           func() time.Time
	CloseFunc       func()
}

type aclCacheEntry struct {
	decision  *types.ACLDecision
	expiresAt time.Time
}

type meshInfoCacheEntry struct {
	info      *MeshInfo
	expiresAt time.Time
}

type TONContractACL struct {
	client        TONGetterClient
	contract      *address.Address
	cacheTTL      time.Duration
	blindSalt     []byte
	nftCollection *address.Address
	clock         func() time.Time
	closeFn       func()

	mu            sync.RWMutex
	cache         map[types.ADNLID]aclCacheEntry
	meshInfoCache *meshInfoCacheEntry
	peerNFTs      map[types.ADNLID]parsedNFTBinding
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

	var nftCollection *address.Address
	if rawCol := strings.TrimSpace(cfg.NFTCollection); rawCol != "" {
		col, err := parseTONAddress(rawCol)
		if err != nil {
			return nil, fmt.Errorf("%w: nft_collection %q: %v", ErrInvalidTONAddress, rawCol, err)
		}
		nftCollection = col
	}

	peerNFTs := make(map[types.ADNLID]parsedNFTBinding, len(cfg.PeerNFTs))
	for id, binding := range cfg.PeerNFTs {
		parsed, err := parsePeerNFTBinding(binding)
		if err != nil {
			return nil, fmt.Errorf("peer %s NFT binding: %w", id.ShortHex(), err)
		}
		peerNFTs[id] = parsed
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
		client:        cfg.Client,
		contract:      contract,
		cacheTTL:      ttl,
		blindSalt:     saltCopy,
		nftCollection: nftCollection,
		clock:         clock,
		closeFn:       cfg.CloseFunc,
		cache:         make(map[types.ADNLID]aclCacheEntry),
		peerNFTs:      peerNFTs,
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

func (a *TONContractACL) SetPeerNFT(id types.ADNLID, binding PeerNFTBinding) error {
	parsed, err := parsePeerNFTBinding(binding)
	if err != nil {
		return err
	}
	a.mu.Lock()
	if a.peerNFTs == nil {
		a.peerNFTs = make(map[types.ADNLID]parsedNFTBinding)
	}
	a.peerNFTs[id] = parsed
	delete(a.cache, id)
	a.mu.Unlock()
	return nil
}

func (a *TONContractACL) GetMeshInfo(ctx context.Context) (*MeshInfo, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	now := a.now()
	if cached, ok := a.getCachedMeshInfo(now); ok {
		return cached, nil
	}
	block, err := a.client.CurrentMasterchainInfo(ctx)
	if err != nil {
		return nil, fmt.Errorf("ton masterchain info: %w", err)
	}
	return a.getMeshInfoAtBlock(ctx, block, now)
}

// VerifyNFTOwnership calls TEP-62 get_nft_data on nftItemAddr and checks initialization,
// collection binding, and optional expected owner.
func (a *TONContractACL) VerifyNFTOwnership(ctx context.Context, nftItemAddr, expectedCollectionAddr, expectedOwnerAddr string) (*NFTItemData, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	itemAddr, err := parseTONAddress(strings.TrimSpace(nftItemAddr))
	if err != nil {
		return nil, fmt.Errorf("%w: nft_item %q: %v", ErrInvalidTONAddress, nftItemAddr, err)
	}
	expectedCol, err := parseTONAddress(strings.TrimSpace(expectedCollectionAddr))
	if err != nil {
		return nil, fmt.Errorf("%w: nft_collection %q: %v", ErrInvalidTONAddress, expectedCollectionAddr, err)
	}
	var expectedOwner *address.Address
	if rawOwner := strings.TrimSpace(expectedOwnerAddr); rawOwner != "" {
		expectedOwner, err = parseTONAddress(rawOwner)
		if err != nil {
			return nil, fmt.Errorf("%w: nft_owner %q: %v", ErrInvalidTONAddress, rawOwner, err)
		}
	}

	block, err := a.client.CurrentMasterchainInfo(ctx)
	if err != nil {
		return nil, fmt.Errorf("ton masterchain info: %w", err)
	}
	return a.verifyNFTOwnershipAtBlock(ctx, block, itemAddr, expectedCol, expectedOwner)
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
	a.meshInfoCache = nil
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

	a.mu.Lock()
	a.meshInfoCache = nil
	ids := make([]types.ADNLID, 0, len(a.cache))
	for id := range a.cache {
		ids = append(ids, id)
	}
	a.mu.Unlock()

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

	if found && peer.Revoked {
		dec := &types.ACLDecision{
			Allowed:   false,
			Peer:      peer,
			Reason:    "peer revoked on-chain",
			CheckedAt: now,
		}
		a.putCached(id, dec, now)
		return cloneDecision(dec), nil
	}

	if found && !peer.ExpiresAt.IsZero() && now.After(peer.ExpiresAt) {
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
		reason := "denied by on-chain is_authorized getter"
		if !found {
			reason = "peer not registered on-chain"
		}
		dec := &types.ACLDecision{
			Allowed:   false,
			Peer:      peer,
			Reason:    reason,
			CheckedAt: now,
		}
		a.putCached(id, dec, now)
		return cloneDecision(dec), nil
	}

	meshInfo, err := a.getMeshInfoAtBlock(ctx, block, now)
	if err != nil {
		return &types.ACLDecision{
			Allowed:   false,
			Peer:      clonePeer(peer),
			Reason:    fmt.Sprintf("get_mesh_info failed: %v", err),
			CheckedAt: now,
		}, err
	}

	if meshInfo.Mode == MeshModeNFTGated || a.nftCollection != nil {
		if err := a.verifyPeerNFTAtBlock(ctx, block, id, meshInfo); err != nil {
			dec := &types.ACLDecision{
				Allowed:   false,
				Peer:      peer,
				Reason:    err.Error(),
				CheckedAt: now,
			}
			if isNFTVerificationDenial(err) {
				a.putCached(id, dec, now)
				return cloneDecision(dec), nil
			}
			return dec, err
		}
		dec := &types.ACLDecision{
			Allowed:   true,
			Peer:      peer,
			Reason:    "authorized on-chain via TEP-62 NFT ownership",
			CheckedAt: now,
		}
		a.putCached(id, dec, now)
		return cloneDecision(dec), nil
	}

	reason := "authorized on-chain"
	if !found {
		reason = "authorized by on-chain open mode"
	}
	dec := &types.ACLDecision{
		Allowed:   true,
		Peer:      peer,
		Reason:    reason,
		CheckedAt: now,
	}
	a.putCached(id, dec, now)
	return cloneDecision(dec), nil
}

func (a *TONContractACL) getMeshInfoAtBlock(ctx context.Context, block *ton.BlockIDExt, now time.Time) (*MeshInfo, error) {
	if cached, ok := a.getCachedMeshInfo(now); ok {
		return cached, nil
	}
	res, err := a.client.RunGetMethod(ctx, block, a.contract, GetterGetMeshInfo)
	if err != nil {
		return nil, fmt.Errorf("run %s: %w", GetterGetMeshInfo, err)
	}
	if res == nil {
		return nil, fmt.Errorf("%w: nil execution result for %s", ErrMalformedTVMResult, GetterGetMeshInfo)
	}
	info, err := parseMeshInfoResult(res)
	if err != nil {
		return nil, err
	}
	a.mu.Lock()
	a.meshInfoCache = &meshInfoCacheEntry{
		info:      cloneMeshInfo(info),
		expiresAt: now.Add(a.cacheTTL),
	}
	a.mu.Unlock()
	return info, nil
}

func (a *TONContractACL) verifyPeerNFTAtBlock(ctx context.Context, block *ton.BlockIDExt, id types.ADNLID, meshInfo *MeshInfo) error {
	var onChainCol *address.Address
	if meshInfo != nil && meshInfo.NFTCollection != nil && !meshInfo.NFTCollection.IsAddrNone() {
		onChainCol = meshInfo.NFTCollection
	}
	cfgCol := a.nftCollection
	if onChainCol != nil && cfgCol != nil && !onChainCol.Equals(cfgCol) {
		return fmt.Errorf("%w: configured nft_collection does not match on-chain MeshACL", ErrNFTCollectionMismatch)
	}
	expectedCol := onChainCol
	if expectedCol == nil {
		expectedCol = cfgCol
	}
	if expectedCol == nil || expectedCol.IsAddrNone() {
		return ErrNFTMissingCollection
	}

	binding, ok := a.lookupPeerNFT(id)
	if !ok {
		return ErrNFTMissingBinding
	}

	_, err := a.verifyNFTOwnershipAtBlock(ctx, block, binding.itemAddr, expectedCol, binding.ownerAddr)
	return err
}

func (a *TONContractACL) verifyNFTOwnershipAtBlock(
	ctx context.Context,
	block *ton.BlockIDExt,
	itemAddr *address.Address,
	expectedCollection *address.Address,
	expectedOwner *address.Address,
) (*NFTItemData, error) {
	res, err := a.client.RunGetMethod(ctx, block, itemAddr, GetterGetNFTData)
	if err != nil {
		return nil, fmt.Errorf("run %s on %s: %w", GetterGetNFTData, itemAddr.String(), err)
	}
	if res == nil {
		return nil, fmt.Errorf("%w: nil execution result for %s", ErrMalformedTVMResult, GetterGetNFTData)
	}
	data, err := parseNFTDataResult(res)
	if err != nil {
		return nil, err
	}
	if !data.Initialized {
		return data, ErrNFTNotInitialized
	}
	if data.Collection == nil || data.Collection.IsAddrNone() || !data.Collection.Equals(expectedCollection) {
		return data, ErrNFTCollectionMismatch
	}
	if data.Owner == nil || data.Owner.IsAddrNone() {
		return data, ErrNFTOwnerMismatch
	}
	if expectedOwner != nil && !expectedOwner.IsAddrNone() && !data.Owner.Equals(expectedOwner) {
		return data, ErrNFTOwnerMismatch
	}
	return data, nil
}

func (a *TONContractACL) lookupPeerNFT(id types.ADNLID) (parsedNFTBinding, bool) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	if b, ok := a.peerNFTs[id]; ok {
		return b, true
	}
	if len(a.blindSalt) > 0 {
		blinded := BlindADNLID(id, a.blindSalt)
		if b, ok := a.peerNFTs[blinded]; ok {
			return b, true
		}
	}
	return parsedNFTBinding{}, false
}

func (a *TONContractACL) getCachedMeshInfo(now time.Time) (*MeshInfo, bool) {
	a.mu.RLock()
	entry := a.meshInfoCache
	a.mu.RUnlock()
	if entry == nil || !now.Before(entry.expiresAt) {
		return nil, false
	}
	return cloneMeshInfo(entry.info), true
}

func cloneMeshInfo(in *MeshInfo) *MeshInfo {
	if in == nil {
		return nil
	}
	cp := *in
	if in.Owner != nil {
		cp.Owner = in.Owner.Copy()
	}
	if in.NFTCollection != nil {
		cp.NFTCollection = in.NFTCollection.Copy()
	}
	return &cp
}

func isNFTVerificationDenial(err error) bool {
	return errors.Is(err, ErrNFTNotInitialized) ||
		errors.Is(err, ErrNFTCollectionMismatch) ||
		errors.Is(err, ErrNFTOwnerMismatch) ||
		errors.Is(err, ErrNFTMissingBinding) ||
		errors.Is(err, ErrNFTMissingCollection)
}

func parsePeerNFTBinding(b PeerNFTBinding) (parsedNFTBinding, error) {
	rawItem := strings.TrimSpace(b.ItemAddress)
	if rawItem == "" {
		return parsedNFTBinding{}, fmt.Errorf("%w: empty nft_item address", ErrInvalidTONAddress)
	}
	itemAddr, err := parseTONAddress(rawItem)
	if err != nil {
		return parsedNFTBinding{}, fmt.Errorf("%w: nft_item %q: %v", ErrInvalidTONAddress, rawItem, err)
	}
	var ownerAddr *address.Address
	if rawOwner := strings.TrimSpace(b.OwnerAddress); rawOwner != "" {
		ownerAddr, err = parseTONAddress(rawOwner)
		if err != nil {
			return parsedNFTBinding{}, fmt.Errorf("%w: nft_owner %q: %v", ErrInvalidTONAddress, rawOwner, err)
		}
	}
	return parsedNFTBinding{
		itemAddr:  itemAddr,
		ownerAddr: ownerAddr,
	}, nil
}

func parseMeshInfoResult(res *ton.ExecutionResult) (*MeshInfo, error) {
	owner, err := parseStackAddress(res, 0)
	if err != nil {
		return nil, fmt.Errorf("%w: get_mesh_info[0] (owner): %v", ErrMalformedTVMResult, err)
	}
	meshIDInt, err := res.Int(1)
	if err != nil {
		return nil, fmt.Errorf("%w: get_mesh_info[1] (mesh_id): %v", ErrMalformedTVMResult, err)
	}
	if meshIDInt.Sign() < 0 || meshIDInt.BitLen() > 256 {
		return nil, fmt.Errorf("%w: invalid uint256 mesh_id", ErrMalformedTVMResult)
	}
	modeInt, err := res.Int(2)
	if err != nil {
		return nil, fmt.Errorf("%w: get_mesh_info[2] (mode): %v", ErrMalformedTVMResult, err)
	}
	if modeInt.Sign() < 0 || !modeInt.IsUint64() || modeInt.Uint64() > 255 {
		return nil, fmt.Errorf("%w: invalid uint8 mode", ErrMalformedTVMResult)
	}
	nftCol, err := parseStackAddress(res, 3)
	if err != nil {
		return nil, fmt.Errorf("%w: get_mesh_info[3] (nft_collection): %v", ErrMalformedTVMResult, err)
	}

	var meshID [32]byte
	meshIDInt.FillBytes(meshID[:])
	return &MeshInfo{
		Owner:         owner,
		MeshID:        meshID,
		Mode:          uint8(modeInt.Uint64()),
		NFTCollection: nftCol,
	}, nil
}

func parseNFTDataResult(res *ton.ExecutionResult) (*NFTItemData, error) {
	initInt, err := res.Int(0)
	if err != nil {
		return nil, fmt.Errorf("%w: get_nft_data[0] (init): %v", ErrMalformedTVMResult, err)
	}
	indexInt, err := res.Int(1)
	if err != nil {
		return nil, fmt.Errorf("%w: get_nft_data[1] (index): %v", ErrMalformedTVMResult, err)
	}
	if indexInt.Sign() < 0 || indexInt.BitLen() > 256 {
		return nil, fmt.Errorf("%w: invalid uint256 index", ErrMalformedTVMResult)
	}
	collection, err := parseStackAddress(res, 2)
	if err != nil {
		return nil, fmt.Errorf("%w: get_nft_data[2] (collection): %v", ErrMalformedTVMResult, err)
	}
	owner, err := parseStackAddress(res, 3)
	if err != nil {
		return nil, fmt.Errorf("%w: get_nft_data[3] (owner): %v", ErrMalformedTVMResult, err)
	}
	var content *cell.Cell
	if isNil, err := res.IsNil(4); err == nil && !isNil {
		content, err = res.Cell(4)
		if err != nil {
			return nil, fmt.Errorf("%w: get_nft_data[4] (content): %v", ErrMalformedTVMResult, err)
		}
	}

	return &NFTItemData{
		Initialized: initInt.Sign() != 0,
		Index:       new(big.Int).Set(indexInt),
		Collection:  collection,
		Owner:       owner,
		Content:     content,
	}, nil
}

func parseStackAddress(res *ton.ExecutionResult, idx uint) (*address.Address, error) {
	if isNil, err := res.IsNil(idx); err == nil && isNil {
		return address.NewAddressNone(), nil
	}
	sl, err := res.Slice(idx)
	if err != nil {
		c, cErr := res.Cell(idx)
		if cErr != nil {
			return nil, err
		}
		sl = c.BeginParse()
	}
	return sl.Copy().LoadAddr()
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

func ValidateTONAddress(s string) error {
	_, err := parseTONAddress(strings.TrimSpace(s))
	if err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidTONAddress, err)
	}
	return nil
}

func parseTONAddress(s string) (*address.Address, error) {
	if addr, err := address.ParseAddr(s); err == nil {
		return addr, nil
	}
	return address.ParseRawAddr(s)
}
