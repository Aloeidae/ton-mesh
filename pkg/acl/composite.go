package acl

import (
	"context"
	"errors"
	"sort"
	"time"

	"github.com/Aloeidae/ton-mesh/pkg/auth"
	"github.com/Aloeidae/ton-mesh/pkg/types"
)

type CompositePolicy int

const (
	PolicyFirstAllow CompositePolicy = iota
	PolicyRequireAll
)

type CompositeACL struct {
	providers []types.ACLProvider
	policy    CompositePolicy
}

var (
	_ types.ACLProvider    = (*CompositeACL)(nil)
	_ auth.CertACLProvider = (*CompositeACL)(nil)
)

func NewCompositeACL(providers ...types.ACLProvider) *CompositeACL {
	return NewCompositeACLWithPolicy(PolicyFirstAllow, providers...)
}

func NewCompositeACLWithPolicy(policy CompositePolicy, providers ...types.ACLProvider) *CompositeACL {
	filtered := make([]types.ACLProvider, 0, len(providers))
	for _, p := range providers {
		if p != nil {
			filtered = append(filtered, p)
		}
	}
	return &CompositeACL{
		providers: filtered,
		policy:    policy,
	}
}

func (c *CompositeACL) IsAuthorized(ctx context.Context, id types.ADNLID) (*types.ACLDecision, error) {
	return c.AuthorizeWithCert(ctx, id, nil)
}

func (c *CompositeACL) AuthorizeWithCert(ctx context.Context, id types.ADNLID, cert *auth.DeviceCert) (*types.ACLDecision, error) {
	now := time.Now().UTC()
	if err := ctx.Err(); err != nil {
		return &types.ACLDecision{
			Allowed:   false,
			Reason:    "context cancelled",
			CheckedAt: now,
		}, err
	}
	if len(c.providers) == 0 {
		return &types.ACLDecision{
			Allowed:   false,
			Reason:    "no ACL providers configured",
			CheckedAt: now,
		}, nil
	}

	switch c.policy {
	case PolicyRequireAll:
		return c.evalRequireAll(ctx, id, cert, now)
	default:
		return c.evalFirstAllow(ctx, id, cert, now)
	}
}

func evalProviderWithCert(ctx context.Context, p types.ACLProvider, id types.ADNLID, cert *auth.DeviceCert) (*types.ACLDecision, error) {
	if cert != nil {
		if certProv, ok := p.(auth.CertACLProvider); ok {
			return certProv.AuthorizeWithCert(ctx, id, cert)
		}
	}
	return p.IsAuthorized(ctx, id)
}

func (c *CompositeACL) evalFirstAllow(ctx context.Context, id types.ADNLID, cert *auth.DeviceCert, now time.Time) (*types.ACLDecision, error) {
	var (
		firstAllow *types.ACLDecision
		lastDeny   *types.ACLDecision
		needsCert  bool
		errs       []error
	)

	for _, p := range c.providers {
		dec, err := evalProviderWithCert(ctx, p, id, cert)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if dec == nil {
			continue
		}
		// Revocation overrides any allow.
		if !dec.Allowed && dec.Peer != nil && dec.Peer.Revoked {
			return cloneDecision(dec), nil
		}
		if dec.Allowed {
			if firstAllow == nil {
				firstAllow = cloneDecision(dec)
			}
		} else {
			if dec.NeedsCert {
				needsCert = true
			}
			lastDeny = cloneDecision(dec)
		}
	}

	if len(errs) > 0 {
		return &types.ACLDecision{
			Allowed:   false,
			NeedsCert: needsCert,
			Reason:    "ACL provider error",
			CheckedAt: now,
		}, errors.Join(errs...)
	}
	if firstAllow != nil {
		return firstAllow, nil
	}
	if lastDeny != nil {
		if needsCert {
			lastDeny.NeedsCert = true
		}
		return lastDeny, nil
	}
	return &types.ACLDecision{
		Allowed:   false,
		NeedsCert: needsCert,
		Reason:    "denied by all ACL providers",
		CheckedAt: now,
	}, nil
}

func (c *CompositeACL) evalRequireAll(ctx context.Context, id types.ADNLID, cert *auth.DeviceCert, now time.Time) (*types.ACLDecision, error) {
	var combinedPeer *types.PeerInfo
	for _, p := range c.providers {
		dec, err := evalProviderWithCert(ctx, p, id, cert)
		if err != nil {
			return &types.ACLDecision{
				Allowed:   false,
				Reason:    "ACL provider error",
				CheckedAt: now,
			}, err
		}
		if dec == nil || !dec.Allowed {
			if dec != nil {
				return cloneDecision(dec), nil
			}
			return &types.ACLDecision{
				Allowed:   false,
				Reason:    "denied by ACL provider",
				CheckedAt: now,
			}, nil
		}
		if combinedPeer == nil && dec.Peer != nil {
			combinedPeer = clonePeer(dec.Peer)
		}
	}

	return &types.ACLDecision{
		Allowed:   true,
		Peer:      combinedPeer,
		Reason:    "authorized by all ACL providers",
		CheckedAt: now,
	}, nil
}

func (c *CompositeACL) ListPeers(ctx context.Context) ([]*types.PeerInfo, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	merged := make(map[types.ADNLID]*types.PeerInfo)
	var errs []error
	for _, p := range c.providers {
		peers, err := p.ListPeers(ctx)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		for _, peer := range peers {
			if peer == nil || peer.ADNLID.IsZero() {
				continue
			}
			existing, ok := merged[peer.ADNLID]
			if !ok {
				merged[peer.ADNLID] = clonePeer(peer)
			} else if peer.Revoked {
				existing.Revoked = true
			}
		}
	}

	out := make([]*types.PeerInfo, 0, len(merged))
	for _, p := range merged {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].ADNLID.Hex() < out[j].ADNLID.Hex()
	})
	return out, errors.Join(errs...)
}

func (c *CompositeACL) Sync(ctx context.Context) error {
	var errs []error
	for _, p := range c.providers {
		if err := p.Sync(ctx); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}
