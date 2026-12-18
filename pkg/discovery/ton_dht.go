package discovery

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net"
	"net/netip"
	"sort"
	"sync"
	"time"

	"github.com/Aloeidae/ton-mesh/pkg/identity"
	"github.com/Aloeidae/ton-mesh/pkg/types"
	"github.com/xssnick/tonutils-go/adnl"
	adnladdr "github.com/xssnick/tonutils-go/adnl/address"
	"github.com/xssnick/tonutils-go/adnl/dht"
	"github.com/xssnick/tonutils-go/adnl/keys"
)

const defaultMaxKnownPeers = 4096

var (
	ErrMissingDHTBackend = errors.New("missing TON DHT backend")
	ErrMissingOwnerKey   = errors.New("missing owner private key for TON DHT announce")
	ErrOwnerKeyMismatch  = errors.New("owner private key does not match announcement public key")
)

type DHTBackend interface {
	Store(ctx context.Context, id any, name []byte, index int32, value []byte, rule any, ttl time.Duration, ownerKey ed25519.PrivateKey, copies int) (storedCount int, idKey []byte, err error)
	StoreAddress(ctx context.Context, addresses adnladdr.List, ttl time.Duration, ownerKey ed25519.PrivateKey, copies int) (storedCount int, adnlID []byte, err error)
	FindValue(ctx context.Context, key *dht.Key, continuation ...*dht.Continuation) (*dht.Value, *dht.Continuation, error)
	FindAddresses(ctx context.Context, key []byte) (*adnladdr.List, ed25519.PublicKey, error)
}

var _ DHTBackend = (*dht.Client)(nil)

type TONDHTConfig struct {
	Backend              DHTBackend
	OwnerKey             ed25519.PrivateKey
	KnownPeers           []types.ADNLID
	PublishADNLAddresses bool
	Clock                func() time.Time
}

type TONDHTDiscovery struct {
	backend     DHTBackend
	ownerKey    ed25519.PrivateKey
	publishAddr bool
	clock       func() time.Time

	mu         sync.RWMutex
	knownPeers map[types.ADNLID]struct{}
}

var _ types.DiscoveryProvider = (*TONDHTDiscovery)(nil)

func NewTONDHTDiscovery(cfg TONDHTConfig) (*TONDHTDiscovery, error) {
	if cfg.Backend == nil {
		return nil, ErrMissingDHTBackend
	}
	clock := cfg.Clock
	if clock == nil {
		clock = time.Now
	}

	var ownerCopy ed25519.PrivateKey
	if len(cfg.OwnerKey) == ed25519.PrivateKeySize {
		ownerCopy = make(ed25519.PrivateKey, ed25519.PrivateKeySize)
		copy(ownerCopy, cfg.OwnerKey)
	} else if len(cfg.OwnerKey) == ed25519.SeedSize {
		ownerCopy = ed25519.NewKeyFromSeed(cfg.OwnerKey)
	}

	known := make(map[types.ADNLID]struct{}, min(len(cfg.KnownPeers), defaultMaxKnownPeers))
	for _, id := range cfg.KnownPeers {
		if !id.IsZero() {
			if _, exists := known[id]; !exists && len(known) >= defaultMaxKnownPeers {
				break
			}
			known[id] = struct{}{}
		}
	}

	return &TONDHTDiscovery{
		backend:     cfg.Backend,
		ownerKey:    ownerCopy,
		publishAddr: cfg.PublishADNLAddresses,
		clock:       clock,
		knownPeers:  known,
	}, nil
}

func ConnectTONDHT(ctx context.Context, ownerKey ed25519.PrivateKey, globalConfigURL string, listenAddr string) (*TONDHTDiscovery, func(), error) {
	if len(ownerKey) != ed25519.PrivateKeySize {
		return nil, nil, ErrMissingOwnerKey
	}
	if globalConfigURL == "" {
		globalConfigURL = "https://ton.org/global.config.json"
	}

	gateway := adnl.NewGateway(ownerKey)
	if listenAddr != "" {
		if err := gateway.StartServer(listenAddr); err != nil {
			return nil, nil, fmt.Errorf("start ADNL gateway on %q: %w", listenAddr, err)
		}
	} else {
		if err := gateway.StartClient(); err != nil {
			return nil, nil, fmt.Errorf("start ADNL client gateway: %w", err)
		}
	}

	dhtClient, err := dht.NewClientFromConfigUrl(ctx, gateway, globalConfigURL)
	if err != nil {
		_ = gateway.Close()
		return nil, nil, fmt.Errorf("init TON DHT client: %w", err)
	}

	disc, err := NewTONDHTDiscovery(TONDHTConfig{
		Backend:              dhtClient,
		OwnerKey:             ownerKey,
		PublishADNLAddresses: true,
	})
	if err != nil {
		dhtClient.Close()
		_ = gateway.Close()
		return nil, nil, err
	}

	closeFn := func() {
		dhtClient.Close()
		_ = gateway.Close()
	}
	return disc, closeFn, nil
}

func (d *TONDHTDiscovery) TrackPeer(id types.ADNLID) {
	if id.IsZero() {
		return
	}
	d.mu.Lock()
	if _, exists := d.knownPeers[id]; !exists && len(d.knownPeers) >= defaultMaxKnownPeers {
		d.mu.Unlock()
		return
	}
	d.knownPeers[id] = struct{}{}
	d.mu.Unlock()
}

func (d *TONDHTDiscovery) UntrackPeer(id types.ADNLID) {
	d.mu.Lock()
	delete(d.knownPeers, id)
	d.mu.Unlock()
}

func (d *TONDHTDiscovery) SetKnownPeers(ids []types.ADNLID) {
	next := make(map[types.ADNLID]struct{}, min(len(ids), defaultMaxKnownPeers))
	for _, id := range ids {
		if !id.IsZero() {
			if _, exists := next[id]; !exists && len(next) >= defaultMaxKnownPeers {
				break
			}
			next[id] = struct{}{}
		}
	}
	d.mu.Lock()
	d.knownPeers = next
	d.mu.Unlock()
}

func (d *TONDHTDiscovery) Announce(ctx context.Context, rec *types.EndpointAnnouncement) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	now := d.now()
	if err := identity.VerifyAnnouncement(rec, now); err != nil {
		return err
	}
	if len(d.ownerKey) != ed25519.PrivateKeySize {
		return ErrMissingOwnerKey
	}

	ownerPub := d.ownerKey.Public().(ed25519.PublicKey)
	if !bytes.Equal(ownerPub, rec.PublicKey) {
		return ErrOwnerKeyMismatch
	}

	payload, err := json.Marshal(rec)
	if err != nil {
		return fmt.Errorf("marshal announcement: %w", err)
	}

	ttl := time.Duration(rec.TTL) * time.Second
	keyName := DHTKeyForPeer(rec.MeshID, rec.ADNLID)
	pubTL := keys.PublicKeyED25519{Key: ownerPub}

	if _, _, err := d.backend.Store(ctx, pubTL, keyName, 0, payload, dht.UpdateRuleSignature{}, ttl, d.ownerKey, 0); err != nil {
		return fmt.Errorf("ton dht store announcement: %w", err)
	}

	if d.publishAddr {
		if addrList := buildADNLAddressList(rec.Endpoints, now, ttl); len(addrList.Addresses) > 0 {
			if _, _, err := d.backend.StoreAddress(ctx, addrList, ttl, d.ownerKey, 0); err != nil {
				return fmt.Errorf("ton dht store address: %w", err)
			}
		}
	}

	d.TrackPeer(rec.ADNLID)
	return nil
}

func (d *TONDHTDiscovery) Lookup(ctx context.Context, meshID [32]byte, id types.ADNLID) (*types.EndpointAnnouncement, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if id.IsZero() {
		return nil, ErrPeerNotFound
	}

	key := &dht.Key{
		ID:    append([]byte(nil), id[:]...),
		Name:  DHTKeyForPeer(meshID, id),
		Index: 0,
	}

	val, _, err := d.backend.FindValue(ctx, key)
	if err != nil {
		if errors.Is(err, dht.ErrDHTValueIsNotFound) {
			return nil, ErrPeerNotFound
		}
		return nil, fmt.Errorf("ton dht find value: %w", err)
	}
	if val == nil || len(val.Data) == 0 {
		return nil, ErrPeerNotFound
	}

	var rec types.EndpointAnnouncement
	if err := json.Unmarshal(val.Data, &rec); err != nil {
		return nil, fmt.Errorf("unmarshal dht announcement: %w", err)
	}
	if rec.MeshID != meshID {
		return nil, ErrAnnouncementMeshMismatch
	}
	if rec.ADNLID != id {
		return nil, identity.ErrADNLIDMismatch
	}
	if err := identity.VerifyAnnouncement(&rec, d.now()); err != nil {
		return nil, err
	}
	return &rec, nil
}

func (d *TONDHTDiscovery) DiscoverPeers(ctx context.Context, meshID [32]byte) ([]*types.EndpointAnnouncement, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	d.mu.RLock()
	ids := make([]types.ADNLID, 0, len(d.knownPeers))
	for id := range d.knownPeers {
		ids = append(ids, id)
	}
	d.mu.RUnlock()

	if len(ids) == 0 {
		return nil, nil
	}

	var (
		wg  sync.WaitGroup
		mu  sync.Mutex
		out []*types.EndpointAnnouncement
	)
	sem := make(chan struct{}, 8)

	for _, id := range ids {
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
			goto wait
		}
		wg.Add(1)
		go func(peerID types.ADNLID) {
			defer wg.Done()
			defer func() { <-sem }()

			rec, err := d.Lookup(ctx, meshID, peerID)
			if err != nil || rec == nil {
				return
			}
			mu.Lock()
			out = append(out, rec)
			mu.Unlock()
		}(id)
	}
wait:
	wg.Wait()

	sort.Slice(out, func(i, j int) bool {
		return out[i].ADNLID.Hex() < out[j].ADNLID.Hex()
	})
	return out, ctx.Err()
}

func (d *TONDHTDiscovery) now() time.Time {
	if d.clock != nil {
		return d.clock().UTC()
	}
	return time.Now().UTC()
}

func buildADNLAddressList(endpoints []string, now time.Time, ttl time.Duration) adnladdr.List {
	var addrs []*adnladdr.UDP
	for _, ep := range endpoints {
		ap, err := netip.ParseAddrPort(ep)
		if err != nil {
			continue
		}
		addr := ap.Addr().Unmap()
		if !addr.Is4() {
			continue
		}
		ip4 := addr.As4()
		addrs = append(addrs, &adnladdr.UDP{
			IP:   net.IPv4(ip4[0], ip4[1], ip4[2], ip4[3]).To4(),
			Port: int32(ap.Port()),
		})
	}
	ts := clampUnixInt32(now.Unix())
	if ttl < 0 {
		ttl = 0
	}
	expireAt := clampUnixInt32(now.Add(ttl).Unix())
	return adnladdr.List{
		Addresses:  addrs,
		Version:    ts,
		ReinitDate: ts,
		Priority:   0,
		ExpireAt:   expireAt,
	}
}

func clampUnixInt32(sec int64) int32 {
	if sec < 0 {
		return 0
	}
	if sec > math.MaxInt32 {
		return math.MaxInt32
	}
	return int32(sec)
}
