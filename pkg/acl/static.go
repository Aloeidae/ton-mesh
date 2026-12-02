package acl

import (
	"context"
	"crypto/ed25519"
	"sort"
	"sync"
	"time"

	"github.com/Aloeidae/ton-mesh/pkg/types"
)

type StaticACLOption func(*StaticACL)

func WithOpenMode(open bool) StaticACLOption {
	return func(s *StaticACL) {
		s.openMode = open
	}
}

func WithPeers(peers ...*types.PeerInfo) StaticACLOption {
	return func(s *StaticACL) {
		for _, p := range peers {
			if p == nil || p.ADNLID.IsZero() {
				continue
			}
			s.peers[p.ADNLID] = clonePeer(p)
		}
	}
}

func WithStaticClock(fn func() time.Time) StaticACLOption {
	return func(s *StaticACL) {
		if fn != nil {
			s.clock = fn
		}
	}
}

type StaticACL struct {
	mu       sync.RWMutex
	peers    map[types.ADNLID]*types.PeerInfo
	openMode bool
	clock    func() time.Time
}

var _ types.ACLProvider = (*StaticACL)(nil)

func NewStaticACL(opts ...StaticACLOption) *StaticACL {
	s := &StaticACL{
		peers: make(map[types.ADNLID]*types.PeerInfo),
		clock: time.Now,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(s)
		}
	}
	return s
}

func (s *StaticACL) AllowPeer(peer *types.PeerInfo) {
	if peer == nil || peer.ADNLID.IsZero() {
		return
	}
	cp := clonePeer(peer)
	cp.Revoked = false
	if cp.Roles == 0 {
		cp.Roles = types.RoleMember
	}

	s.mu.Lock()
	s.peers[cp.ADNLID] = cp
	s.mu.Unlock()
}

func (s *StaticACL) RevokePeer(id types.ADNLID) {
	if id.IsZero() {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	if existing, ok := s.peers[id]; ok {
		existing.Revoked = true
		return
	}
	// Tombstone so OpenMode still denies unknown revoked peers.
	s.peers[id] = &types.PeerInfo{
		ADNLID:  id,
		Revoked: true,
	}
}

func (s *StaticACL) RemovePeer(id types.ADNLID) {
	s.mu.Lock()
	delete(s.peers, id)
	s.mu.Unlock()
}

func (s *StaticACL) SetOpenMode(open bool) {
	s.mu.Lock()
	s.openMode = open
	s.mu.Unlock()
}

func (s *StaticACL) OpenMode() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.openMode
}

func (s *StaticACL) IsAuthorized(ctx context.Context, id types.ADNLID) (*types.ACLDecision, error) {
	if err := ctx.Err(); err != nil {
		return &types.ACLDecision{
			Allowed:   false,
			Reason:    "context cancelled",
			CheckedAt: s.now(),
		}, err
	}
	now := s.now()
	if id.IsZero() {
		return &types.ACLDecision{
			Allowed:   false,
			Reason:    "zero ADNL ID",
			CheckedAt: now,
		}, nil
	}

	s.mu.RLock()
	peer, found := s.peers[id]
	openMode := s.openMode
	var cp *types.PeerInfo
	if found {
		cp = clonePeer(peer)
	}
	s.mu.RUnlock()

	if found {
		if cp.Revoked {
			return &types.ACLDecision{
				Allowed:   false,
				Peer:      cp,
				Reason:    "peer revoked",
				CheckedAt: now,
			}, nil
		}
		if !cp.ExpiresAt.IsZero() && now.After(cp.ExpiresAt) {
			return &types.ACLDecision{
				Allowed:   false,
				Peer:      cp,
				Reason:    "peer authorization expired",
				CheckedAt: now,
			}, nil
		}
		return &types.ACLDecision{
			Allowed:   true,
			Peer:      cp,
			Reason:    "static allow",
			CheckedAt: now,
		}, nil
	}

	if openMode {
		return &types.ACLDecision{
			Allowed: true,
			Peer: &types.PeerInfo{
				ADNLID: id,
				Roles:  types.RoleMember,
			},
			Reason:    "open mode",
			CheckedAt: now,
		}, nil
	}

	return &types.ACLDecision{
		Allowed:   false,
		Reason:    "peer not in static ACL",
		CheckedAt: now,
	}, nil
}

func (s *StaticACL) ListPeers(ctx context.Context) ([]*types.PeerInfo, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.RLock()
	out := make([]*types.PeerInfo, 0, len(s.peers))
	for _, p := range s.peers {
		out = append(out, clonePeer(p))
	}
	s.mu.RUnlock()

	sort.Slice(out, func(i, j int) bool {
		return out[i].ADNLID.Hex() < out[j].ADNLID.Hex()
	})
	return out, nil
}

func (s *StaticACL) Sync(ctx context.Context) error {
	return ctx.Err()
}

func (s *StaticACL) now() time.Time {
	if s.clock != nil {
		return s.clock().UTC()
	}
	return time.Now().UTC()
}

func clonePeer(p *types.PeerInfo) *types.PeerInfo {
	if p == nil {
		return nil
	}
	cp := *p
	if len(p.PublicKey) > 0 {
		cp.PublicKey = make(ed25519.PublicKey, len(p.PublicKey))
		copy(cp.PublicKey, p.PublicKey)
	}
	if len(p.Endpoints) > 0 {
		cp.Endpoints = append([]string(nil), p.Endpoints...)
	}
	if len(p.RelayEndpoints) > 0 {
		cp.RelayEndpoints = append([]string(nil), p.RelayEndpoints...)
	}
	return &cp
}

func cloneDecision(d *types.ACLDecision) *types.ACLDecision {
	if d == nil {
		return nil
	}
	cp := *d
	cp.Peer = clonePeer(d.Peer)
	return &cp
}
