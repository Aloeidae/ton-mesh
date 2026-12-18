package identity

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"time"

	"github.com/Aloeidae/ton-mesh/pkg/types"
)

const (
	AnnouncementVersion      uint8  = 1
	DefaultAnnouncementTTL   uint32 = 300
	MaxAnnouncementTTL       uint32 = 86400
	MaxAnnouncementEndpoints        = 16
	MaxAnnouncementRelays           = 8
	MaxClockSkew                    = 2 * time.Minute
)

// Little-endian TL constructor pub.ed25519 (0x4813b4c6).
var tlPubEd25519Prefix = [4]byte{0xc6, 0xb4, 0x13, 0x48}

var (
	ErrInvalidPrivateKey   = errors.New("invalid ed25519 private key length")
	ErrInvalidPublicKey    = errors.New("invalid ed25519 public key length")
	ErrNilAnnouncement     = errors.New("nil endpoint announcement")
	ErrUnsupportedVersion  = errors.New("unsupported announcement version")
	ErrADNLIDMismatch      = errors.New("announcement ADNL ID does not match public key")
	ErrInvalidSignature    = errors.New("invalid announcement signature")
	ErrAnnouncementExpired = errors.New("announcement expired")
	ErrFutureTimestamp     = errors.New("announcement timestamp too far in the future")
	ErrMeshIPMismatch      = errors.New("announcement mesh_ip does not match derived IP for ADNL ID")
	ErrInvalidAnnouncement = errors.New("invalid announcement bounds")
)

var meshSubnet = netip.MustParsePrefix("10.69.0.0/16")

func MeshSubnet() netip.Prefix {
	return meshSubnet
}

type Identity struct {
	PrivateKey ed25519.PrivateKey
	PublicKey  ed25519.PublicKey
	ADNLID     types.ADNLID
	MeshIP     netip.Addr
}

type KeyFile struct {
	SeedHex string `json:"seed_hex"`
	ADNLID  string `json:"adnl_id"`
	MeshIP  string `json:"mesh_ip"`
}

func DeriveADNLID(pub ed25519.PublicKey) types.ADNLID {
	var id types.ADNLID
	if len(pub) != ed25519.PublicKeySize {
		return id
	}
	var buf [4 + ed25519.PublicKeySize]byte
	copy(buf[:4], tlPubEd25519Prefix[:])
	copy(buf[4:], pub)
	return types.ADNLID(sha256.Sum256(buf[:]))
}

// DeriveMeshIP maps id into 10.69.0.0/16 while excluding reserved .0.0, .0.1, and .255.255.
func DeriveMeshIP(id types.ADNLID) netip.Addr {
	h := sha256.New()
	_, _ = h.Write([]byte("ton-mesh:ip:v1:"))
	_, _ = h.Write(id[:])
	sum := h.Sum(nil)
	return meshIPFromUint32(binary.BigEndian.Uint32(sum[:4]))
}

func meshIPFromUint32(v uint32) netip.Addr {
	const usableHosts = 65533 // 0x0002..0xFFFE
	host := uint16(v%usableHosts) + 2
	return netip.AddrFrom4([4]byte{10, 69, byte(host >> 8), byte(host & 0xff)})
}

func Generate() (*Identity, error) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate ed25519 key: %w", err)
	}
	return FromPrivateKey(priv)
}

func FromPrivateKey(priv ed25519.PrivateKey) (*Identity, error) {
	var key ed25519.PrivateKey
	switch len(priv) {
	case ed25519.PrivateKeySize:
		key = make(ed25519.PrivateKey, ed25519.PrivateKeySize)
		copy(key, priv)
	case ed25519.SeedSize:
		key = ed25519.NewKeyFromSeed(priv)
	default:
		return nil, fmt.Errorf("%w: got %d bytes, want %d or %d",
			ErrInvalidPrivateKey, len(priv), ed25519.PrivateKeySize, ed25519.SeedSize)
	}

	pub := make(ed25519.PublicKey, ed25519.PublicKeySize)
	copy(pub, key.Public().(ed25519.PublicKey))

	adnlID := DeriveADNLID(pub)
	return &Identity{
		PrivateKey: key,
		PublicKey:  pub,
		ADNLID:     adnlID,
		MeshIP:     DeriveMeshIP(adnlID),
	}, nil
}

func (id *Identity) SeedHex() string {
	if id == nil || len(id.PrivateKey) != ed25519.PrivateKeySize {
		return ""
	}
	return hex.EncodeToString(id.PrivateKey.Seed())
}

func (id *Identity) SaveToFile(path string) error {
	if id == nil || len(id.PrivateKey) != ed25519.PrivateKeySize {
		return ErrInvalidPrivateKey
	}
	dir := filepath.Dir(path)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return fmt.Errorf("create key directory %q: %w", dir, err)
		}
	} else {
		dir = "."
	}

	kf := KeyFile{
		SeedHex: id.SeedHex(),
		ADNLID:  id.ADNLID.Hex(),
		MeshIP:  id.MeshIP.String(),
	}
	data, err := json.MarshalIndent(kf, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal keyfile: %w", err)
	}
	data = append(data, '\n')

	tmp, err := os.CreateTemp(dir, ".node-key-*.tmp")
	if err != nil {
		return fmt.Errorf("create temporary keyfile in %q: %w", dir, err)
	}
	tmpPath := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
	}
	if err := tmp.Chmod(0o600); err != nil {
		cleanup()
		return fmt.Errorf("chmod temporary keyfile %q: %w", tmpPath, err)
	}
	if _, err := tmp.Write(data); err != nil {
		cleanup()
		return fmt.Errorf("write temporary keyfile %q: %w", tmpPath, err)
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return fmt.Errorf("sync temporary keyfile %q: %w", tmpPath, err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("close temporary keyfile %q: %w", tmpPath, err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("commit keyfile %q: %w", path, err)
	}
	_ = os.Chmod(path, 0o600)
	return nil
}

func LoadFromFile(path string) (*Identity, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}

	var kf KeyFile
	if err := json.Unmarshal(data, &kf); err != nil {
		return nil, fmt.Errorf("parse keyfile %q: %w", path, err)
	}

	seed, err := hex.DecodeString(kf.SeedHex)
	if err != nil {
		return nil, fmt.Errorf("decode keyfile seed_hex: %w", err)
	}
	if len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("%w: seed_hex decoded to %d bytes, want %d",
			ErrInvalidPrivateKey, len(seed), ed25519.SeedSize)
	}

	id, err := FromPrivateKey(seed)
	if err != nil {
		return nil, err
	}

	if kf.ADNLID != "" {
		parsedID, err := types.ParseADNLID(kf.ADNLID)
		if err != nil {
			return nil, fmt.Errorf("invalid adnl_id in keyfile: %w", err)
		}
		if parsedID != id.ADNLID {
			return nil, fmt.Errorf("%w: keyfile has %s, derived %s",
				ErrADNLIDMismatch, parsedID.Hex(), id.ADNLID.Hex())
		}
	}
	if kf.MeshIP != "" {
		parsedIP, err := netip.ParseAddr(kf.MeshIP)
		if err != nil {
			return nil, fmt.Errorf("invalid mesh_ip in keyfile: %w", err)
		}
		if parsedIP != id.MeshIP {
			return nil, fmt.Errorf("keyfile mesh_ip %s does not match derived %s", parsedIP, id.MeshIP)
		}
	}
	return id, nil
}

func LoadOrGenerate(path string) (*Identity, error) {
	id, err := LoadFromFile(path)
	if err == nil {
		return id, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	id, err = Generate()
	if err != nil {
		return nil, err
	}
	if err := id.SaveToFile(path); err != nil {
		return nil, err
	}
	return id, nil
}

func (id *Identity) SignAnnouncement(meshID [32]byte, name string, endpoints, relays []string, ttl uint32) (*types.EndpointAnnouncement, error) {
	return id.SignAnnouncementAt(meshID, name, endpoints, relays, time.Now().UTC(), ttl)
}

func (id *Identity) SignAnnouncementAt(meshID [32]byte, name string, endpoints, relays []string, now time.Time, ttl uint32) (*types.EndpointAnnouncement, error) {
	if id == nil || len(id.PrivateKey) != ed25519.PrivateKeySize {
		return nil, ErrInvalidPrivateKey
	}
	pubCopy := make([]byte, ed25519.PublicKeySize)
	copy(pubCopy, id.PublicKey)

	var epCopy []string
	if len(endpoints) > 0 {
		epCopy = append([]string(nil), endpoints...)
	}
	var relayCopy []string
	if len(relays) > 0 {
		relayCopy = append([]string(nil), relays...)
	}

	rec := &types.EndpointAnnouncement{
		Version:   AnnouncementVersion,
		MeshID:    meshID,
		ADNLID:    id.ADNLID,
		PublicKey: pubCopy,
		Name:      name,
		MeshIP:    id.MeshIP.String(),
		Endpoints: epCopy,
		Relays:    relayCopy,
		Timestamp: now.UTC().Unix(),
		TTL:       ttl,
	}

	payload, err := rec.CanonicalSignBytes()
	if err != nil {
		return nil, fmt.Errorf("encode canonical announcement bytes: %w", err)
	}
	rec.Signature = ed25519.Sign(id.PrivateKey, payload)
	return rec, nil
}

func VerifyAnnouncement(rec *types.EndpointAnnouncement, now time.Time) error {
	if rec == nil {
		return ErrNilAnnouncement
	}
	if rec.Version != AnnouncementVersion {
		return fmt.Errorf("%w: got %d, want %d", ErrUnsupportedVersion, rec.Version, AnnouncementVersion)
	}
	if len(rec.PublicKey) != ed25519.PublicKeySize {
		return fmt.Errorf("%w: got %d bytes", ErrInvalidPublicKey, len(rec.PublicKey))
	}
	if len(rec.Signature) != ed25519.SignatureSize {
		return fmt.Errorf("%w: got %d bytes", ErrInvalidSignature, len(rec.Signature))
	}

	derivedID := DeriveADNLID(ed25519.PublicKey(rec.PublicKey))
	if derivedID != rec.ADNLID {
		return fmt.Errorf("%w: got %s, derived %s", ErrADNLIDMismatch, rec.ADNLID.Hex(), derivedID.Hex())
	}

	if rec.TTL > MaxAnnouncementTTL {
		return fmt.Errorf("%w: ttl %d exceeds max %d", ErrInvalidAnnouncement, rec.TTL, MaxAnnouncementTTL)
	}
	if len(rec.Endpoints) > MaxAnnouncementEndpoints {
		return fmt.Errorf("%w: %d endpoints exceeds max %d", ErrInvalidAnnouncement, len(rec.Endpoints), MaxAnnouncementEndpoints)
	}
	if len(rec.Relays) > MaxAnnouncementRelays {
		return fmt.Errorf("%w: %d relays exceeds max %d", ErrInvalidAnnouncement, len(rec.Relays), MaxAnnouncementRelays)
	}

	if rec.MeshIP != "" {
		parsedIP, err := netip.ParseAddr(rec.MeshIP)
		if err != nil {
			return fmt.Errorf("invalid mesh_ip %q: %w", rec.MeshIP, err)
		}
		expectedIP := DeriveMeshIP(rec.ADNLID)
		if parsedIP != expectedIP {
			return fmt.Errorf("%w: got %s, derived %s", ErrMeshIPMismatch, parsedIP, expectedIP)
		}
	}

	if now.IsZero() {
		now = time.Now().UTC()
	}
	ts := time.Unix(rec.Timestamp, 0)
	if ts.After(now.Add(MaxClockSkew)) {
		return fmt.Errorf("%w: timestamp %s > now %s + %s", ErrFutureTimestamp, ts.UTC(), now.UTC(), MaxClockSkew)
	}
	if rec.IsExpired(now) {
		return ErrAnnouncementExpired
	}

	payload, err := rec.CanonicalSignBytes()
	if err != nil {
		return fmt.Errorf("encode canonical announcement bytes: %w", err)
	}
	if !ed25519.Verify(ed25519.PublicKey(rec.PublicKey), payload, rec.Signature) {
		return ErrInvalidSignature
	}
	return nil
}
