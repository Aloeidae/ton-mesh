package acl

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Aloeidae/ton-mesh/pkg/auth"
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
	GetterGetNFTData           = "get_nft_data"
	GetterGetNFTAddressByIndex = "get_nft_address_by_index"
	GetterGetPublicKey         = "get_public_key"
	BlindedIDDomain        = "ton-mesh:acl:v1"

	maxAuxCacheEntries = 4096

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
	ErrNFTNotInitialized       = errors.New("TEP-62 NFT item is not initialized")
	ErrNFTCollectionMismatch   = errors.New("TEP-62 NFT collection mismatch")
	ErrNFTAddressMismatch      = errors.New("TEP-62 NFT item address does not match collection index")
	ErrNFTOwnerMismatch        = errors.New("TEP-62 NFT owner mismatch")
	ErrNFTMissingBinding       = errors.New("peer missing TEP-62 NFT item mapping")
	ErrNFTMissingCollection    = errors.New("NFT-gated mesh missing nft_collection address")
	ErrWalletPublicKeyMismatch = errors.New("on-chain wallet get_public_key mismatch")
	ErrDeviceCertInvalid       = errors.New("invalid device certificate")
	ErrACLClosed               = errors.New("TON contract ACL is closed")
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

type certCacheKey struct {
	id         types.ADNLID
	certDigest [32]byte
}

type walletPubKeyCacheEntry struct {
	pubKey    [ed25519.PublicKeySize]byte
	expiresAt time.Time
}

type nftDataCacheEntry struct {
	data      *NFTItemData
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

	mu                sync.RWMutex
	closed            bool
	cache             map[types.ADNLID]aclCacheEntry
	certCache         map[certCacheKey]aclCacheEntry
	walletPubKeyCache map[string]walletPubKeyCacheEntry
	nftCache          map[string]nftDataCacheEntry
	meshInfoCache     *meshInfoCacheEntry
	peerNFTs          map[types.ADNLID]parsedNFTBinding
}

var (
	_ types.ACLProvider    = (*TONContractACL)(nil)
	_ auth.CertACLProvider = (*TONContractACL)(nil)
)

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
		client:            cfg.Client,
		contract:          contract,
		cacheTTL:          ttl,
		blindSalt:         saltCopy,
		nftCollection:     nftCollection,
		clock:             clock,
		closeFn:           cfg.CloseFunc,
		cache:             make(map[types.ADNLID]aclCacheEntry),
		certCache:         make(map[certCacheKey]aclCacheEntry),
		walletPubKeyCache: make(map[string]walletPubKeyCacheEntry),
		nftCache:          make(map[string]nftDataCacheEntry),
		peerNFTs:          peerNFTs,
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
	if a.closed {
		a.mu.Unlock()
		return
	}
	a.closed = true
	if len(a.blindSalt) > 0 {
		clear(a.blindSalt)
		a.blindSalt = nil
	}
	clear(a.cache)
	clear(a.certCache)
	clear(a.walletPubKeyCache)
	clear(a.nftCache)
	a.meshInfoCache = nil
	a.mu.Unlock()
	if a.closeFn != nil {
		a.closeFn()
	}
}

func (a *TONContractACL) isClosed() bool {
	if a == nil {
		return true
	}
	a.mu.RLock()
	closed := a.closed
	a.mu.RUnlock()
	return closed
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
	if a.isClosed() {
		return nil, ErrACLClosed
	}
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
	if a.isClosed() {
		return nil, ErrACLClosed
	}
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

// VerifyWalletPublicKey calls standard TON wallet get_public_key and compares it against expectedPubKey.
func (a *TONContractACL) VerifyWalletPublicKey(ctx context.Context, walletAddr string, expectedPubKey ed25519.PublicKey) error {
	if a.isClosed() {
		return ErrACLClosed
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if len(expectedPubKey) != ed25519.PublicKeySize {
		return fmt.Errorf("%w: invalid expected public key length %d", ErrWalletPublicKeyMismatch, len(expectedPubKey))
	}
	parsedWallet, err := parseTONAddress(strings.TrimSpace(walletAddr))
	if err != nil {
		return fmt.Errorf("%w: wallet %q: %v", ErrInvalidTONAddress, walletAddr, err)
	}

	now := a.now()
	if cachedPub, ok := a.getCachedWalletPubKey(parsedWallet.StringRaw(), now); ok {
		if subtle.ConstantTimeCompare(cachedPub[:], expectedPubKey) != 1 {
			return ErrWalletPublicKeyMismatch
		}
		return nil
	}

	block, err := a.client.CurrentMasterchainInfo(ctx)
	if err != nil {
		return fmt.Errorf("ton masterchain info: %w", err)
	}
	return a.verifyWalletPublicKeyAtBlock(ctx, block, parsedWallet, expectedPubKey, "", now)
}

// AuthorizeWithCert verifies a peer using local DeviceCert crypto checks first, then on-chain MeshACL + NFT checks.
func (a *TONContractACL) AuthorizeWithCert(ctx context.Context, id types.ADNLID, cert *auth.DeviceCert) (*types.ACLDecision, error) {
	if cert == nil {
		return a.IsAuthorized(ctx, id)
	}

	now := a.now()
	if a.isClosed() {
		return &types.ACLDecision{
			Allowed:   false,
			Reason:    ErrACLClosed.Error(),
			CheckedAt: now,
		}, ErrACLClosed
	}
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

	// Reject malformed, forged, wrong-device, wrong-contract, or expired certs before any liteserver RPC.
	if err := cert.VerifyCrypto(now, a.contract.String(), id); err != nil {
		return &types.ACLDecision{
			Allowed:   false,
			Reason:    fmt.Sprintf("%v: %v", ErrDeviceCertInvalid, err),
			CheckedAt: now,
		}, nil
	}

	cacheKey := certCacheKey{id: id, certDigest: cert.Digest()}
	if cached, ok := a.getCachedCert(cacheKey, now); ok {
		if !cached.Allowed || now.Unix() <= cert.ExpiresAt {
			return cached, nil
		}
	}

	block, err := a.client.CurrentMasterchainInfo(ctx)
	if err != nil {
		return &types.ACLDecision{
			Allowed:   false,
			Reason:    fmt.Sprintf("masterchain info query failed: %v", err),
			CheckedAt: now,
		}, fmt.Errorf("ton masterchain info: %w", err)
	}

	return a.evaluateWithCertAtBlock(ctx, block, id, cert, cacheKey, now)
}

// IsAuthorized fails closed (Allowed=false) on any RPC or TVM error.
func (a *TONContractACL) IsAuthorized(ctx context.Context, id types.ADNLID) (*types.ACLDecision, error) {
	now := a.now()
	if a.isClosed() {
		return &types.ACLDecision{
			Allowed:   false,
			Reason:    ErrACLClosed.Error(),
			CheckedAt: now,
		}, ErrACLClosed
	}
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
	if a.isClosed() {
		return nil, false, ErrACLClosed
	}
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
	if a.isClosed() {
		return false, ErrACLClosed
	}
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
	if a.isClosed() {
		return nil, ErrACLClosed
	}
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
	for k := range a.certCache {
		if k.id == id {
			delete(a.certCache, k)
		}
	}
	clear(a.walletPubKeyCache)
	clear(a.nftCache)
	a.mu.Unlock()
}

func (a *TONContractACL) InvalidateAll() {
	a.mu.Lock()
	clear(a.cache)
	clear(a.certCache)
	clear(a.walletPubKeyCache)
	clear(a.nftCache)
	a.meshInfoCache = nil
	a.mu.Unlock()
}

func (a *TONContractACL) Sync(ctx context.Context) error {
	if a.isClosed() {
		return ErrACLClosed
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	now := a.now()
	a.mu.Lock()
	a.meshInfoCache = nil
	clear(a.certCache)
	clear(a.walletPubKeyCache)
	clear(a.nftCache)
	ids := make([]types.ADNLID, 0, len(a.cache))
	for id, entry := range a.cache {
		if !now.Before(entry.expiresAt) {
			delete(a.cache, id)
			continue
		}
		if entry.decision == nil || (!entry.decision.Allowed && entry.decision.Peer == nil) {
			delete(a.cache, id)
			continue
		}
		ids = append(ids, id)
	}
	a.mu.Unlock()

	if len(ids) == 0 {
		return nil
	}

	block, err := a.client.CurrentMasterchainInfo(ctx)
	if err != nil {
		a.InvalidateAll()
		return fmt.Errorf("sync masterchain info: %w", err)
	}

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
				NeedsCert: errors.Is(err, ErrNFTMissingBinding),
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

func (a *TONContractACL) evaluateWithCertAtBlock(
	ctx context.Context,
	block *ton.BlockIDExt,
	id types.ADNLID,
	cert *auth.DeviceCert,
	cacheKey certCacheKey,
	now time.Time,
) (*types.ACLDecision, error) {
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
		a.putCachedCert(cacheKey, dec, now, time.Time{})
		return cloneDecision(dec), nil
	}

	if found && !peer.ExpiresAt.IsZero() && now.After(peer.ExpiresAt) {
		dec := &types.ACLDecision{
			Allowed:   false,
			Peer:      peer,
			Reason:    "peer authorization expired on-chain",
			CheckedAt: now,
		}
		a.putCachedCert(cacheKey, dec, now, time.Time{})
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
		a.putCachedCert(cacheKey, dec, now, time.Time{})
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
		expectedCol, err := a.resolveNFTCollection(meshInfo)
		if err != nil {
			return &types.ACLDecision{
				Allowed:   false,
				Peer:      peer,
				Reason:    err.Error(),
				CheckedAt: now,
			}, nil
		}

		if err := cert.VerifyCrypto(now, a.contract.String(), id); err != nil {
			return &types.ACLDecision{
				Allowed:   false,
				Peer:      peer,
				Reason:    fmt.Sprintf("%v: %v", ErrDeviceCertInvalid, err),
				CheckedAt: now,
			}, nil
		}

		walletAddr, err := cert.ParsedWalletAddress()
		if err != nil {
			return &types.ACLDecision{
				Allowed:   false,
				Peer:      peer,
				Reason:    err.Error(),
				CheckedAt: now,
			}, nil
		}
		walletPub, err := cert.WalletPublicKeyBytes()
		if err != nil {
			return &types.ACLDecision{
				Allowed:   false,
				Peer:      peer,
				Reason:    err.Error(),
				CheckedAt: now,
			}, nil
		}
		nftItemAddr, err := cert.ParsedNFTItemAddress()
		if err != nil {
			return &types.ACLDecision{
				Allowed:   false,
				Peer:      peer,
				Reason:    err.Error(),
				CheckedAt: now,
			}, nil
		}

		if err := a.verifyWalletPublicKeyAtBlock(ctx, block, walletAddr, walletPub, cert.WalletStateInit, now); err != nil {
			dec := &types.ACLDecision{
				Allowed:   false,
				Peer:      peer,
				Reason:    err.Error(),
				CheckedAt: now,
			}
			if errors.Is(err, ErrWalletPublicKeyMismatch) {
				return dec, nil
			}
			return dec, err
		}

		if _, err := a.verifyNFTOwnershipAtBlockCached(ctx, block, nftItemAddr, expectedCol, walletAddr, now); err != nil {
			dec := &types.ACLDecision{
				Allowed:   false,
				Peer:      peer,
				Reason:    err.Error(),
				CheckedAt: now,
			}
			if isNFTVerificationDenial(err) {
				a.putCachedCert(cacheKey, dec, now, time.Time{})
				return cloneDecision(dec), nil
			}
			return dec, err
		}

		certExp := time.Unix(cert.ExpiresAt, 0).UTC()
		if peer == nil {
			peer = &types.PeerInfo{
				ADNLID:    id,
				Roles:     types.RoleMember,
				ExpiresAt: certExp,
			}
		}
		dec := &types.ACLDecision{
			Allowed:   true,
			Peer:      peer,
			Reason:    "authorized via DeviceCert + wallet get_public_key + TEP-62 NFT",
			CheckedAt: now,
		}
		a.putCachedCert(cacheKey, dec, now, certExp)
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
	a.putCachedCert(cacheKey, dec, now, time.Time{})
	return cloneDecision(dec), nil
}

func (a *TONContractACL) resolveNFTCollection(meshInfo *MeshInfo) (*address.Address, error) {
	var onChainCol *address.Address
	if meshInfo != nil && meshInfo.NFTCollection != nil && !meshInfo.NFTCollection.IsAddrNone() {
		onChainCol = meshInfo.NFTCollection
	}
	cfgCol := a.nftCollection
	if onChainCol != nil && cfgCol != nil && !onChainCol.Equals(cfgCol) {
		return nil, fmt.Errorf("%w: configured nft_collection does not match on-chain MeshACL", ErrNFTCollectionMismatch)
	}
	expectedCol := onChainCol
	if expectedCol == nil {
		expectedCol = cfgCol
	}
	if expectedCol == nil || expectedCol.IsAddrNone() {
		return nil, ErrNFTMissingCollection
	}
	return expectedCol, nil
}

func (a *TONContractACL) verifyPeerNFTAtBlock(ctx context.Context, block *ton.BlockIDExt, id types.ADNLID, meshInfo *MeshInfo) error {
	expectedCol, err := a.resolveNFTCollection(meshInfo)
	if err != nil {
		return err
	}

	binding, ok := a.lookupPeerNFT(id)
	if !ok {
		return ErrNFTMissingBinding
	}

	_, err = a.verifyNFTOwnershipAtBlock(ctx, block, binding.itemAddr, expectedCol, binding.ownerAddr)
	return err
}

func (a *TONContractACL) verifyWalletPublicKeyAtBlock(
	ctx context.Context,
	block *ton.BlockIDExt,
	walletAddr *address.Address,
	expectedPubKey ed25519.PublicKey,
	walletStateInit string,
	now time.Time,
) error {
	rawKey := walletAddr.StringRaw()
	if cachedPub, ok := a.getCachedWalletPubKey(rawKey, now); ok {
		if subtle.ConstantTimeCompare(cachedPub[:], expectedPubKey) != 1 {
			return ErrWalletPublicKeyMismatch
		}
		return nil
	}

	res, err := a.client.RunGetMethod(ctx, block, walletAddr, GetterGetPublicKey)
	if err == nil && res != nil {
		if pubInt, intErr := res.Int(0); intErr == nil {
			if pubInt.Sign() <= 0 || pubInt.BitLen() > 256 {
				return fmt.Errorf("%w: invalid uint256 wallet public key", ErrMalformedTVMResult)
			}
			var onChainPub [ed25519.PublicKeySize]byte
			pubInt.FillBytes(onChainPub[:])
			a.putCachedWalletPubKey(rawKey, onChainPub, now)

			expectedInt := new(big.Int).SetBytes(expectedPubKey)
			if pubInt.Cmp(expectedInt) != 0 || subtle.ConstantTimeCompare(onChainPub[:], expectedPubKey) != 1 {
				return ErrWalletPublicKeyMismatch
			}
			return nil
		} else {
			err = fmt.Errorf("%w: %s[0]: %v", ErrMalformedTVMResult, GetterGetPublicKey, intErr)
		}
	} else if err == nil {
		err = fmt.Errorf("%w: nil execution result for %s", ErrMalformedTVMResult, GetterGetPublicKey)
	} else {
		err = fmt.Errorf("run %s on %s: %w", GetterGetPublicKey, walletAddr.String(), err)
	}

	if ctx.Err() != nil {
		return ctx.Err()
	}

	// Fallback for uninitialized wallets or V1-V3 wallets lacking get_public_key.
	if strings.TrimSpace(walletStateInit) != "" {
		statePub, _, stateErr := auth.VerifyWalletStateInit(walletAddr, walletStateInit)
		if stateErr != nil {
			return fmt.Errorf("%w: %v", ErrWalletPublicKeyMismatch, stateErr)
		}
		if subtle.ConstantTimeCompare(statePub, expectedPubKey) != 1 {
			return ErrWalletPublicKeyMismatch
		}
		var cached [ed25519.PublicKeySize]byte
		copy(cached[:], statePub)
		a.putCachedWalletPubKey(rawKey, cached, now)
		return nil
	}

	return err
}

func (a *TONContractACL) verifyNFTOwnershipAtBlockCached(
	ctx context.Context,
	block *ton.BlockIDExt,
	itemAddr *address.Address,
	expectedCollection *address.Address,
	expectedOwner *address.Address,
	now time.Time,
) (*NFTItemData, error) {
	rawItem := itemAddr.StringRaw()
	if cached, ok := a.getCachedNFTData(rawItem, now); ok {
		return checkNFTItemData(cached, expectedCollection, expectedOwner)
	}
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
	if _, err := checkNFTItemData(data, expectedCollection, expectedOwner); err != nil {
		return data, err
	}
	if err := a.verifyNFTCollectionBindingAtBlock(ctx, block, itemAddr, expectedCollection, data.Index); err != nil {
		return data, err
	}
	a.putCachedNFTData(rawItem, data, now)
	return data, nil
}

func checkNFTItemData(data *NFTItemData, expectedCollection, expectedOwner *address.Address) (*NFTItemData, error) {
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

func (a *TONContractACL) verifyNFTCollectionBindingAtBlock(
	ctx context.Context,
	block *ton.BlockIDExt,
	itemAddr *address.Address,
	expectedCollection *address.Address,
	index *big.Int,
) error {
	if index == nil || index.Sign() < 0 || index.BitLen() > 256 {
		return fmt.Errorf("%w: invalid NFT index", ErrMalformedTVMResult)
	}
	res, err := a.client.RunGetMethod(ctx, block, expectedCollection, GetterGetNFTAddressByIndex, new(big.Int).Set(index))
	if err != nil {
		return fmt.Errorf("run %s on %s: %w", GetterGetNFTAddressByIndex, expectedCollection.String(), err)
	}
	if res == nil {
		return fmt.Errorf("%w: nil execution result for %s", ErrMalformedTVMResult, GetterGetNFTAddressByIndex)
	}
	canonicalItem, err := parseStackAddress(res, 0)
	if err != nil {
		return fmt.Errorf("%w: %s[0] (address): %v", ErrMalformedTVMResult, GetterGetNFTAddressByIndex, err)
	}
	if canonicalItem == nil || canonicalItem.IsAddrNone() || !canonicalItem.Equals(itemAddr) {
		return ErrNFTAddressMismatch
	}
	return nil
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
	if _, err := checkNFTItemData(data, expectedCollection, expectedOwner); err != nil {
		return data, err
	}
	if err := a.verifyNFTCollectionBindingAtBlock(ctx, block, itemAddr, expectedCollection, data.Index); err != nil {
		return data, err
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
		errors.Is(err, ErrNFTAddressMismatch) ||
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
	if _, exists := a.cache[id]; !exists && len(a.cache) >= maxAuxCacheEntries {
		for k, entry := range a.cache {
			if !now.Before(entry.expiresAt) {
				delete(a.cache, k)
			}
		}
		if len(a.cache) >= maxAuxCacheEntries {
			for k, entry := range a.cache {
				if entry.decision == nil || (!entry.decision.Allowed && entry.decision.Peer == nil) {
					delete(a.cache, k)
				}
			}
		}
		if len(a.cache) >= maxAuxCacheEntries {
			var oldestKey types.ADNLID
			var oldestExp time.Time
			first := true
			for k, entry := range a.cache {
				if first || entry.expiresAt.Before(oldestExp) {
					oldestKey = k
					oldestExp = entry.expiresAt
					first = false
				}
			}
			if !first {
				delete(a.cache, oldestKey)
			}
		}
	}
	a.cache[id] = aclCacheEntry{
		decision:  cloneDecision(dec),
		expiresAt: exp,
	}
	a.mu.Unlock()
}

func (a *TONContractACL) getCachedCert(key certCacheKey, now time.Time) (*types.ACLDecision, bool) {
	a.mu.RLock()
	entry, ok := a.certCache[key]
	a.mu.RUnlock()
	if !ok || !now.Before(entry.expiresAt) {
		return nil, false
	}
	return cloneDecision(entry.decision), true
}

func (a *TONContractACL) putCachedCert(key certCacheKey, dec *types.ACLDecision, now time.Time, certExp time.Time) {
	exp := now.Add(a.cacheTTL)
	if dec.Allowed {
		if dec.Peer != nil && !dec.Peer.ExpiresAt.IsZero() && dec.Peer.ExpiresAt.Before(exp) {
			exp = dec.Peer.ExpiresAt
		}
		if !certExp.IsZero() && certExp.Before(exp) {
			exp = certExp
		}
	}
	a.mu.Lock()
	if len(a.certCache) >= maxAuxCacheEntries {
		clear(a.certCache)
	}
	a.certCache[key] = aclCacheEntry{
		decision:  cloneDecision(dec),
		expiresAt: exp,
	}
	a.mu.Unlock()
}

func (a *TONContractACL) getCachedWalletPubKey(rawAddr string, now time.Time) ([ed25519.PublicKeySize]byte, bool) {
	a.mu.RLock()
	entry, ok := a.walletPubKeyCache[rawAddr]
	a.mu.RUnlock()
	if !ok || !now.Before(entry.expiresAt) {
		return [ed25519.PublicKeySize]byte{}, false
	}
	return entry.pubKey, true
}

func (a *TONContractACL) putCachedWalletPubKey(rawAddr string, pub [ed25519.PublicKeySize]byte, now time.Time) {
	a.mu.Lock()
	if len(a.walletPubKeyCache) >= maxAuxCacheEntries {
		clear(a.walletPubKeyCache)
	}
	a.walletPubKeyCache[rawAddr] = walletPubKeyCacheEntry{
		pubKey:    pub,
		expiresAt: now.Add(a.cacheTTL),
	}
	a.mu.Unlock()
}

func (a *TONContractACL) getCachedNFTData(rawItem string, now time.Time) (*NFTItemData, bool) {
	a.mu.RLock()
	entry, ok := a.nftCache[rawItem]
	a.mu.RUnlock()
	if !ok || !now.Before(entry.expiresAt) {
		return nil, false
	}
	return cloneNFTItemData(entry.data), true
}

func (a *TONContractACL) putCachedNFTData(rawItem string, data *NFTItemData, now time.Time) {
	a.mu.Lock()
	if len(a.nftCache) >= maxAuxCacheEntries {
		clear(a.nftCache)
	}
	a.nftCache[rawItem] = nftDataCacheEntry{
		data:      cloneNFTItemData(data),
		expiresAt: now.Add(a.cacheTTL),
	}
	a.mu.Unlock()
}

func cloneNFTItemData(in *NFTItemData) *NFTItemData {
	if in == nil {
		return nil
	}
	cp := *in
	if in.Index != nil {
		cp.Index = new(big.Int).Set(in.Index)
	}
	if in.Collection != nil {
		cp.Collection = in.Collection.Copy()
	}
	if in.Owner != nil {
		cp.Owner = in.Owner.Copy()
	}
	return &cp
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
