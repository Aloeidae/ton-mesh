package dns

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Aloeidae/ton-mesh/pkg/identity"
	"github.com/Aloeidae/ton-mesh/pkg/types"
	tondns "github.com/xssnick/tonutils-go/ton/dns"
	"github.com/xssnick/tonutils-go/tvm/cell"
)

const (
	DefaultTONDNSCacheTTL   = 60 * time.Second
	defaultNegativeCacheTTL = 5 * time.Second
	defaultMaxTONDNSCache   = 2048

	// TEP-81 ADNL site category prefix.
	categoryADNLSite uint64 = 0xad01
)

var (
	ErrNotFound     = errors.New("dns record not found")
	ErrInvalidName  = errors.New("invalid dns name")
	ErrNoADNLRecord = errors.New("ton domain has no ADNL record")
	ErrConflict     = errors.New("dns record owned by another ADNL ID")
)

func NormalizeFQDN(name string) string {
	s := strings.TrimSpace(strings.ToLower(name))
	s = strings.TrimSuffix(s, ".")
	return s
}

type Record struct {
	FQDN   string
	ADNLID types.ADNLID
	MeshIP netip.Addr
}

type TONDNSBackend interface {
	ResolveADNL(ctx context.Context, domain string) (types.ADNLID, error)
}

type TONDNSClient struct {
	client *tondns.Client
}

var _ TONDNSBackend = (*TONDNSClient)(nil)

func NewTONDNSClient(client *tondns.Client) *TONDNSClient {
	return &TONDNSClient{client: client}
}

func NewTONDNSClientFromAPI(ctx context.Context, api tondns.TonApi) (*TONDNSClient, error) {
	if api == nil {
		return nil, errors.New("nil TON API client")
	}
	rootAddr, err := tondns.GetRootContractAddr(ctx, api)
	if err != nil {
		return nil, fmt.Errorf("get TON DNS root contract address: %w", err)
	}
	return NewTONDNSClient(tondns.NewDNSClient(api, rootAddr)), nil
}

func (c *TONDNSClient) ResolveADNL(ctx context.Context, domain string) (types.ADNLID, error) {
	var zero types.ADNLID
	if c == nil || c.client == nil {
		return zero, errors.New("TON DNS client not initialized")
	}
	norm := NormalizeFQDN(domain)
	if norm == "" {
		return zero, ErrInvalidName
	}

	dom, err := c.client.Resolve(ctx, norm)
	if err != nil {
		if errors.Is(err, tondns.ErrNoSuchRecord) {
			return zero, ErrNotFound
		}
		return zero, fmt.Errorf("resolve TON DNS %q: %w", norm, err)
	}
	if dom == nil {
		return zero, ErrNotFound
	}

	// TEP-81 "site" record (inStorage == false holds an ADNL address).
	if addr, inStorage := dom.GetSiteRecord(); !inStorage && len(addr) == 32 {
		var id types.ADNLID
		copy(id[:], addr)
		return id, nil
	}

	if rec := dom.GetRecord("adnl"); rec != nil {
		if id, ok := parseADNLRecordCell(rec); ok {
			return id, nil
		}
	}

	return zero, fmt.Errorf("%w: %s", ErrNoADNLRecord, norm)
}

func parseADNLRecordCell(rec *cell.Cell) (types.ADNLID, bool) {
	var id types.ADNLID
	if rec == nil {
		return id, false
	}
	loader := rec.BeginParse()
	if loader.RefsNum() > 0 {
		ref, err := loader.LoadRef()
		if err == nil {
			loader = ref
		}
	}
	cat, err := loader.LoadUInt(16)
	if err != nil || cat != categoryADNLSite {
		return id, false
	}
	raw, err := loader.LoadSlice(256)
	if err != nil || len(raw) != 32 {
		return id, false
	}
	copy(id[:], raw)
	return id, true
}

type ResolverOption func(*MeshResolver)

func WithTONDNS(backend TONDNSBackend) ResolverOption {
	return func(r *MeshResolver) {
		r.tonDNS = backend
	}
}

func WithDefaultDomain(domain string) ResolverOption {
	return func(r *MeshResolver) {
		r.defaultDomain = NormalizeFQDN(domain)
	}
}

func WithCacheTTL(ttl time.Duration) ResolverOption {
	return func(r *MeshResolver) {
		if ttl > 0 {
			r.cacheTTL = ttl
		}
	}
}

func WithClock(fn func() time.Time) ResolverOption {
	return func(r *MeshResolver) {
		if fn != nil {
			r.clock = fn
		}
	}
}

type cachedDNSRecord struct {
	record    Record
	negative  bool
	expiresAt time.Time
}

type MeshResolver struct {
	tonDNS          TONDNSBackend
	defaultDomain   string
	cacheTTL        time.Duration
	maxCacheEntries int
	clock           func() time.Time

	mu      sync.RWMutex
	byName  map[string]Record
	byIP    map[netip.Addr]Record
	byADNL  map[types.ADNLID]Record
	tonByNm map[string]cachedDNSRecord
	tonByIP map[netip.Addr]cachedDNSRecord
}

var _ types.DNSResolver = (*MeshResolver)(nil)

func NewMeshResolver(opts ...ResolverOption) *MeshResolver {
	r := &MeshResolver{
		cacheTTL:        DefaultTONDNSCacheTTL,
		maxCacheEntries: defaultMaxTONDNSCache,
		clock:           time.Now,
		byName:          make(map[string]Record),
		byIP:            make(map[netip.Addr]Record),
		byADNL:          make(map[types.ADNLID]Record),
		tonByNm:         make(map[string]cachedDNSRecord),
		tonByIP:         make(map[netip.Addr]cachedDNSRecord),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(r)
		}
	}
	return r
}

func (r *MeshResolver) Register(fqdn string, id types.ADNLID, ip netip.Addr) error {
	norm := NormalizeFQDN(fqdn)
	if norm == "" {
		return ErrInvalidName
	}
	if id.IsZero() {
		return errors.New("cannot register zero ADNL ID")
	}
	if !ip.IsValid() {
		ip = identity.DeriveMeshIP(id)
	}
	ip = ip.Unmap()

	rec := Record{
		FQDN:   norm,
		ADNLID: id,
		MeshIP: ip,
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	if prev, ok := r.byName[norm]; ok && prev.ADNLID != id {
		return fmt.Errorf("%w: %s", ErrConflict, norm)
	}
	if prev, ok := r.byIP[ip]; ok && prev.ADNLID != id {
		return fmt.Errorf("%w: %s", ErrConflict, ip)
	}

	if prev, ok := r.byADNL[id]; ok {
		if prev.FQDN != norm {
			if cur, exists := r.byName[prev.FQDN]; exists && cur.ADNLID == id {
				delete(r.byName, prev.FQDN)
			}
		}
		if prev.MeshIP != ip {
			if cur, exists := r.byIP[prev.MeshIP]; exists && cur.ADNLID == id {
				delete(r.byIP, prev.MeshIP)
			}
		}
	}
	if prev, ok := r.byName[norm]; ok && prev.MeshIP != ip {
		if cur, exists := r.byIP[prev.MeshIP]; exists && cur.FQDN == norm {
			delete(r.byIP, prev.MeshIP)
		}
	}
	if prev, ok := r.byIP[ip]; ok && prev.FQDN != norm {
		delete(r.byName, prev.FQDN)
	}

	r.byName[norm] = rec
	r.byIP[ip] = rec
	r.byADNL[id] = rec
	return nil
}

func (r *MeshResolver) Unregister(fqdn string) {
	norm := NormalizeFQDN(fqdn)
	if norm == "" {
		return
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	if prev, ok := r.byName[norm]; ok {
		delete(r.byName, norm)
		if cur, exists := r.byIP[prev.MeshIP]; exists && cur.FQDN == norm {
			delete(r.byIP, prev.MeshIP)
		}
		if cur, exists := r.byADNL[prev.ADNLID]; exists && cur.FQDN == norm {
			delete(r.byADNL, prev.ADNLID)
		}
	}
}

func (r *MeshResolver) UnregisterByADNL(id types.ADNLID) {
	r.mu.Lock()
	defer r.mu.Unlock()

	for name, rec := range r.byName {
		if rec.ADNLID == id {
			delete(r.byName, name)
			if cur, exists := r.byIP[rec.MeshIP]; exists && cur.ADNLID == id {
				delete(r.byIP, rec.MeshIP)
			}
		}
	}
	delete(r.byADNL, id)
}

func (r *MeshResolver) ListRecords() []Record {
	r.mu.RLock()
	out := make([]Record, 0, len(r.byName))
	for _, rec := range r.byName {
		out = append(out, rec)
	}
	r.mu.RUnlock()

	sort.Slice(out, func(i, j int) bool {
		return out[i].FQDN < out[j].FQDN
	})
	return out
}

func (r *MeshResolver) ResolveName(ctx context.Context, fqdn string) (types.ADNLID, netip.Addr, error) {
	var zero types.ADNLID
	if err := ctx.Err(); err != nil {
		return zero, netip.Addr{}, err
	}

	norm := NormalizeFQDN(fqdn)
	if norm == "" {
		return zero, netip.Addr{}, ErrInvalidName
	}

	r.mu.RLock()
	if rec, ok := r.byName[norm]; ok {
		r.mu.RUnlock()
		return rec.ADNLID, rec.MeshIP, nil
	}
	qualified := ""
	if !strings.Contains(norm, ".") && r.defaultDomain != "" {
		qualified = norm + "." + r.defaultDomain
		if rec, ok := r.byName[qualified]; ok {
			r.mu.RUnlock()
			return rec.ADNLID, rec.MeshIP, nil
		}
	}

	now := r.now()
	targetDomain := norm
	if qualified != "" && strings.HasSuffix(qualified, ".ton") {
		targetDomain = qualified
	}
	if cached, ok := r.tonByNm[targetDomain]; ok && now.Before(cached.expiresAt) {
		r.mu.RUnlock()
		if cached.negative {
			return zero, netip.Addr{}, fmt.Errorf("%w: %s", ErrNotFound, targetDomain)
		}
		return cached.record.ADNLID, cached.record.MeshIP, nil
	}
	r.mu.RUnlock()

	if r.tonDNS != nil && strings.HasSuffix(targetDomain, ".ton") {
		id, err := r.tonDNS.ResolveADNL(ctx, targetDomain)
		if err != nil {
			if errors.Is(err, ErrNotFound) || errors.Is(err, ErrNoADNLRecord) {
				negTTL := defaultNegativeCacheTTL
				if r.cacheTTL < negTTL {
					negTTL = r.cacheTTL
				}
				r.mu.Lock()
				r.evictTONCacheLocked(now)
				r.tonByNm[targetDomain] = cachedDNSRecord{
					negative:  true,
					expiresAt: now.Add(negTTL),
				}
				r.mu.Unlock()
			}
			return zero, netip.Addr{}, err
		}

		// Prefer locally registered MeshIP over derived one.
		r.mu.RLock()
		existing, hasExisting := r.byADNL[id]
		r.mu.RUnlock()

		ip := identity.DeriveMeshIP(id)
		if hasExisting && existing.MeshIP.IsValid() {
			ip = existing.MeshIP
		}

		rec := Record{
			FQDN:   targetDomain,
			ADNLID: id,
			MeshIP: ip,
		}
		entry := cachedDNSRecord{
			record:    rec,
			expiresAt: now.Add(r.cacheTTL),
		}
		r.mu.Lock()
		r.evictTONCacheLocked(now)
		r.tonByNm[targetDomain] = entry
		r.tonByIP[ip] = entry
		r.mu.Unlock()

		return id, ip, nil
	}

	return zero, netip.Addr{}, fmt.Errorf("%w: %s", ErrNotFound, norm)
}

func (r *MeshResolver) evictTONCacheLocked(now time.Time) {
	if len(r.tonByNm) >= r.maxCacheEntries {
		for k, v := range r.tonByNm {
			if !now.Before(v.expiresAt) {
				delete(r.tonByNm, k)
			}
		}
		for len(r.tonByNm) >= r.maxCacheEntries {
			var oldestKey string
			var oldestExp time.Time
			first := true
			for k, v := range r.tonByNm {
				if first || v.expiresAt.Before(oldestExp) {
					oldestKey = k
					oldestExp = v.expiresAt
					first = false
				}
			}
			delete(r.tonByNm, oldestKey)
		}
	}
	if len(r.tonByIP) >= r.maxCacheEntries {
		for k, v := range r.tonByIP {
			if !now.Before(v.expiresAt) {
				delete(r.tonByIP, k)
			}
		}
		for len(r.tonByIP) >= r.maxCacheEntries {
			var oldestIP netip.Addr
			var oldestExp time.Time
			first := true
			for k, v := range r.tonByIP {
				if first || v.expiresAt.Before(oldestExp) {
					oldestIP = k
					oldestExp = v.expiresAt
					first = false
				}
			}
			delete(r.tonByIP, oldestIP)
		}
	}
}

func (r *MeshResolver) ResolveIP(ctx context.Context, ip netip.Addr) (types.ADNLID, string, error) {
	var zero types.ADNLID
	if err := ctx.Err(); err != nil {
		return zero, "", err
	}
	if !ip.IsValid() {
		return zero, "", ErrNotFound
	}
	ip = ip.Unmap()

	r.mu.RLock()
	if rec, ok := r.byIP[ip]; ok {
		r.mu.RUnlock()
		return rec.ADNLID, rec.FQDN, nil
	}
	now := r.now()
	if cached, ok := r.tonByIP[ip]; ok && now.Before(cached.expiresAt) {
		r.mu.RUnlock()
		return cached.record.ADNLID, cached.record.FQDN, nil
	}
	r.mu.RUnlock()

	return zero, "", fmt.Errorf("%w: %s", ErrNotFound, ip)
}

func (r *MeshResolver) now() time.Time {
	if r.clock != nil {
		return r.clock().UTC()
	}
	return time.Now().UTC()
}
