package discovery

import (
	"context"
	"crypto/sha256"
	"errors"
	"sort"
	"sync"
	"time"

	"github.com/Aloeidae/ton-mesh/pkg/identity"
	"github.com/Aloeidae/ton-mesh/pkg/types"
)

const (
	dhtPeerKeyPrefix       = "ton-mesh:peer:v1:"
	defaultMaxPeersPerMesh = 512
	defaultMaxTotalPeers   = 4096
)

var (
	ErrPeerNotFound             = errors.New("peer announcement not found")
	ErrStaleAnnouncement        = errors.New("announcement timestamp older than existing record")
	ErrAnnouncementMeshMismatch = errors.New("announcement mesh ID mismatch")
	ErrDiscoveryCapacity        = errors.New("discovery peer table capacity reached")
)

func DHTKeyForPeer(meshID [32]byte, id types.ADNLID) []byte {
	h := sha256.New()
	_, _ = h.Write([]byte(dhtPeerKeyPrefix))
	_, _ = h.Write(meshID[:])
	_, _ = h.Write(id[:])
	return h.Sum(nil)
}

type MemoryOption func(*MemoryDiscovery)

func WithMemoryClock(fn func() time.Time) MemoryOption {
	return func(m *MemoryDiscovery) {
		if fn != nil {
			m.clock = fn
		}
	}
}

func WithMemoryLimits(perMesh, total int) MemoryOption {
	return func(m *MemoryDiscovery) {
		if perMesh > 0 {
			m.maxPerMesh = perMesh
		}
		if total > 0 {
			m.maxTotal = total
		}
	}
}

type peerKey struct {
	meshID [32]byte
	adnlID types.ADNLID
}

type MemoryDiscovery struct {
	mu         sync.RWMutex
	records    map[peerKey]*types.EndpointAnnouncement
	clock      func() time.Time
	maxPerMesh int
	maxTotal   int
}

var _ types.DiscoveryProvider = (*MemoryDiscovery)(nil)

func NewMemoryDiscovery(opts ...MemoryOption) *MemoryDiscovery {
	m := &MemoryDiscovery{
		records:    make(map[peerKey]*types.EndpointAnnouncement),
		clock:      time.Now,
		maxPerMesh: defaultMaxPeersPerMesh,
		maxTotal:   defaultMaxTotalPeers,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(m)
		}
	}
	return m
}

func (m *MemoryDiscovery) Announce(ctx context.Context, rec *types.EndpointAnnouncement) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	now := m.now()
	if err := identity.VerifyAnnouncement(rec, now); err != nil {
		return err
	}

	k := peerKey{meshID: rec.MeshID, adnlID: rec.ADNLID}
	cp := cloneAnnouncement(rec)

	m.mu.Lock()
	defer m.mu.Unlock()

	if existing, ok := m.records[k]; ok && !existing.IsExpired(now) {
		if cp.Timestamp < existing.Timestamp {
			return ErrStaleAnnouncement
		}
		m.records[k] = cp
		return nil
	}

	pruned := false
	if len(m.records) >= m.maxTotal {
		m.pruneLocked(now)
		pruned = true
		if len(m.records) >= m.maxTotal {
			return ErrDiscoveryCapacity
		}
	}

	meshCount := m.countMeshLocked(rec.MeshID, now)
	if meshCount >= m.maxPerMesh {
		if !pruned {
			m.pruneLocked(now)
			meshCount = m.countMeshLocked(rec.MeshID, now)
		}
		if meshCount >= m.maxPerMesh {
			return ErrDiscoveryCapacity
		}
	}

	m.records[k] = cp
	return nil
}

func (m *MemoryDiscovery) pruneLocked(now time.Time) int {
	removed := 0
	for k, rec := range m.records {
		if rec.IsExpired(now) {
			delete(m.records, k)
			removed++
		}
	}
	return removed
}

func (m *MemoryDiscovery) countMeshLocked(meshID [32]byte, now time.Time) int {
	count := 0
	for k, rec := range m.records {
		if k.meshID == meshID && !rec.IsExpired(now) {
			count++
		}
	}
	return count
}

func (m *MemoryDiscovery) Lookup(ctx context.Context, meshID [32]byte, id types.ADNLID) (*types.EndpointAnnouncement, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	now := m.now()
	k := peerKey{meshID: meshID, adnlID: id}

	m.mu.RLock()
	rec, ok := m.records[k]
	var cp *types.EndpointAnnouncement
	if ok {
		cp = cloneAnnouncement(rec)
	}
	m.mu.RUnlock()

	if !ok {
		return nil, ErrPeerNotFound
	}
	if cp.IsExpired(now) {
		m.mu.Lock()
		if cur, exists := m.records[k]; exists && cur.IsExpired(now) {
			delete(m.records, k)
		}
		m.mu.Unlock()
		return nil, ErrPeerNotFound
	}
	return cp, nil
}

func (m *MemoryDiscovery) DiscoverPeers(ctx context.Context, meshID [32]byte) ([]*types.EndpointAnnouncement, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	now := m.now()

	m.mu.RLock()
	var (
		out     []*types.EndpointAnnouncement
		expired []peerKey
	)
	for k, rec := range m.records {
		if rec.IsExpired(now) {
			expired = append(expired, k)
			continue
		}
		if k.meshID == meshID {
			out = append(out, cloneAnnouncement(rec))
		}
	}
	m.mu.RUnlock()

	if len(expired) > 0 {
		m.mu.Lock()
		for _, k := range expired {
			if cur, ok := m.records[k]; ok && cur.IsExpired(now) {
				delete(m.records, k)
			}
		}
		m.mu.Unlock()
	}

	sort.Slice(out, func(i, j int) bool {
		return out[i].ADNLID.Hex() < out[j].ADNLID.Hex()
	})
	return out, nil
}

func (m *MemoryDiscovery) Prune() int {
	now := m.now()
	m.mu.Lock()
	defer m.mu.Unlock()

	removed := 0
	for k, rec := range m.records {
		if rec.IsExpired(now) {
			delete(m.records, k)
			removed++
		}
	}
	return removed
}

func (m *MemoryDiscovery) now() time.Time {
	if m.clock != nil {
		return m.clock().UTC()
	}
	return time.Now().UTC()
}

func cloneAnnouncement(a *types.EndpointAnnouncement) *types.EndpointAnnouncement {
	if a == nil {
		return nil
	}
	cp := *a
	if len(a.PublicKey) > 0 {
		cp.PublicKey = append([]byte(nil), a.PublicKey...)
	}
	if len(a.Endpoints) > 0 {
		cp.Endpoints = append([]string(nil), a.Endpoints...)
	}
	if len(a.Relays) > 0 {
		cp.Relays = append([]string(nil), a.Relays...)
	}
	if len(a.Signature) > 0 {
		cp.Signature = append([]byte(nil), a.Signature...)
	}
	return &cp
}
