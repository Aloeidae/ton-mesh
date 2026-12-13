package types

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"net"
	"net/netip"
	"strings"
	"time"
)

// Role bitmasks matching MeshACL.tolk.
const (
	RoleMember   uint32 = 1 << 0
	RoleAdmin    uint32 = 1 << 1
	RoleRelay    uint32 = 1 << 2
	RoleExitNode uint32 = 1 << 3
)

// ADNLID is SHA256(TL_ID(pub.ed25519) || ed25519_pubkey).
type ADNLID [32]byte

func ParseADNLID(s string) (ADNLID, error) {
	var id ADNLID
	clean := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(s)), "0x")
	b, err := hex.DecodeString(clean)
	if err != nil {
		return id, fmt.Errorf("invalid ADNL ID hex %q: %w", s, err)
	}
	if len(b) != 32 {
		return id, fmt.Errorf("invalid ADNL ID length: got %d bytes, want 32", len(b))
	}
	copy(id[:], b)
	return id, nil
}

func (id ADNLID) Hex() string {
	return hex.EncodeToString(id[:])
}

func (id ADNLID) ShortHex() string {
	return hex.EncodeToString(id[:6])
}

func (id ADNLID) String() string {
	return id.Hex()
}

func (id ADNLID) IsZero() bool {
	return id == (ADNLID{})
}

func (id ADNLID) Uint256BigInt() *big.Int {
	return new(big.Int).SetBytes(id[:])
}

func (id ADNLID) MarshalText() ([]byte, error) {
	return []byte(id.Hex()), nil
}

func (id *ADNLID) UnmarshalText(text []byte) error {
	parsed, err := ParseADNLID(string(text))
	if err != nil {
		return err
	}
	*id = parsed
	return nil
}

type PeerInfo struct {
	ADNLID         ADNLID            `json:"adnl_id" yaml:"adnl_id"`
	PublicKey      ed25519.PublicKey `json:"public_key,omitempty" yaml:"public_key,omitempty"`
	Name           string            `json:"name,omitempty" yaml:"name,omitempty"`
	MeshIP         netip.Addr        `json:"mesh_ip,omitempty" yaml:"mesh_ip,omitempty"`
	Endpoints      []string          `json:"endpoints,omitempty" yaml:"endpoints,omitempty"`
	RelayEndpoints []string          `json:"relay_endpoints,omitempty" yaml:"relay_endpoints,omitempty"`
	Roles          uint32            `json:"roles" yaml:"roles"`
	ExpiresAt      time.Time         `json:"expires_at,omitempty" yaml:"expires_at,omitempty"`
	Revoked        bool              `json:"revoked" yaml:"revoked"`
	LastSeen       time.Time         `json:"last_seen,omitempty" yaml:"last_seen,omitempty"`
}

func (p *PeerInfo) HasRole(role uint32) bool {
	if p == nil {
		return false
	}
	return p.Roles&role != 0
}

type ACLDecision struct {
	Allowed   bool      `json:"allowed"`
	NeedsCert bool      `json:"needs_cert,omitempty"`
	Peer      *PeerInfo `json:"peer,omitempty"`
	Reason    string    `json:"reason,omitempty"`
	CheckedAt time.Time `json:"checked_at"`
}

type ACLProvider interface {
	IsAuthorized(ctx context.Context, id ADNLID) (*ACLDecision, error)
	ListPeers(ctx context.Context) ([]*PeerInfo, error)
	Sync(ctx context.Context) error
}

type EndpointAnnouncement struct {
	Version   uint8    `json:"version"`
	MeshID    [32]byte `json:"mesh_id"`
	ADNLID    ADNLID   `json:"adnl_id"`
	PublicKey []byte   `json:"public_key"`
	Name      string   `json:"name,omitempty"`
	MeshIP    string   `json:"mesh_ip,omitempty"`
	Endpoints []string `json:"endpoints,omitempty"`
	Relays    []string `json:"relays,omitempty"`
	Timestamp int64    `json:"timestamp"`
	TTL       uint32   `json:"ttl"`
	Signature []byte   `json:"signature"`
}

func (a *EndpointAnnouncement) CanonicalSignBytes() ([]byte, error) {
	type signPayload struct {
		Version   uint8    `json:"version"`
		MeshID    string   `json:"mesh_id"`
		ADNLID    string   `json:"adnl_id"`
		PublicKey string   `json:"public_key"`
		Name      string   `json:"name,omitempty"`
		MeshIP    string   `json:"mesh_ip,omitempty"`
		Endpoints []string `json:"endpoints,omitempty"`
		Relays    []string `json:"relays,omitempty"`
		Timestamp int64    `json:"timestamp"`
		TTL       uint32   `json:"ttl"`
	}
	p := signPayload{
		Version:   a.Version,
		MeshID:    hex.EncodeToString(a.MeshID[:]),
		ADNLID:    a.ADNLID.Hex(),
		PublicKey: hex.EncodeToString(a.PublicKey),
		Name:      a.Name,
		MeshIP:    a.MeshIP,
		Endpoints: a.Endpoints,
		Relays:    a.Relays,
		Timestamp: a.Timestamp,
		TTL:       a.TTL,
	}
	return json.Marshal(p)
}

func (a *EndpointAnnouncement) IsExpired(now time.Time) bool {
	if a.TTL == 0 {
		return true
	}
	expiry := time.Unix(a.Timestamp, 0).Add(time.Duration(a.TTL) * time.Second)
	return now.After(expiry)
}

type DiscoveryProvider interface {
	Announce(ctx context.Context, rec *EndpointAnnouncement) error
	Lookup(ctx context.Context, meshID [32]byte, id ADNLID) (*EndpointAnnouncement, error)
	DiscoverPeers(ctx context.Context, meshID [32]byte) ([]*EndpointAnnouncement, error)
}

type DNSResolver interface {
	ResolveName(ctx context.Context, fqdn string) (ADNLID, netip.Addr, error)
	ResolveIP(ctx context.Context, ip netip.Addr) (ADNLID, string, error)
}

type PeerStatus struct {
	ADNLID         ADNLID    `json:"adnl_id"`
	Name           string    `json:"name,omitempty"`
	MeshIP         string    `json:"mesh_ip,omitempty"`
	Endpoint       string    `json:"endpoint,omitempty"`
	ViaRelay       bool      `json:"via_relay"`
	RTTMs          float64   `json:"rtt_ms"`
	BytesTx        uint64    `json:"bytes_tx"`
	BytesRx        uint64    `json:"bytes_rx"`
	ConnectedSince time.Time `json:"connected_since"`
}

type TunnelDialer interface {
	DialStream(ctx context.Context, target ADNLID, serviceAddr string) (net.Conn, error)
	Ping(ctx context.Context, target ADNLID) (time.Duration, error)
	ConnectedPeers() []PeerStatus
}

type ServiceForward struct {
	Name       string `json:"name" yaml:"name"`
	ListenAddr string `json:"listen_addr" yaml:"listen_addr"`
	TargetPeer string `json:"target_peer" yaml:"target_peer"`
	TargetAddr string `json:"target_addr" yaml:"target_addr"`
}
