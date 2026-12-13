package auth

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/Aloeidae/ton-mesh/pkg/types"
	"github.com/xssnick/tonutils-go/address"
)

const (
	DeviceCertVersion      = 1
	ProofTypeTonProofV2    = "ton_proof_v2"
	ProofTypeDirectEd25519 = "direct_ed25519"

	MaxDeviceCertBytes = 4096
	MaxCertClockSkew   = 5 * time.Minute

	DirectCertDomain      = "ton-mesh:device-cert:v1"
	TonProofPayloadPrefix = "ton-mesh:v1:"
	tonProofItemPrefix    = "ton-proof-item-v2/"
	tonConnectPrefix      = "ton-connect"
)

var (
	ErrNilCert              = errors.New("auth: nil device certificate")
	ErrCertTooLarge         = errors.New("auth: device certificate exceeds 4096 bytes")
	ErrInvalidCertVersion   = errors.New("auth: unsupported device certificate version")
	ErrUnsupportedProofType = errors.New("auth: unsupported device certificate proof type")
	ErrCertExpired          = errors.New("auth: device certificate expired")
	ErrCertNotYetValid      = errors.New("auth: device certificate issued in the future")
	ErrCertInvalidTimeRange = errors.New("auth: invalid certificate validity window")
	ErrCertDeviceMismatch   = errors.New("auth: device certificate ADNL ID mismatch")
	ErrCertContractMismatch = errors.New("auth: device certificate mesh contract mismatch")
	ErrCertInvalidAddress   = errors.New("auth: invalid TON address in device certificate")
	ErrCertInvalidPubKey    = errors.New("auth: invalid wallet Ed25519 public key")
	ErrCertInvalidSignature = errors.New("auth: invalid device certificate signature")
	ErrCertInvalidPayload   = errors.New("auth: invalid ton_proof_v2 payload binding")
	ErrCertInvalidDomain    = errors.New("auth: missing ton_proof_v2 domain")
)

// CertACLProvider extends ACL evaluation with an optional peer-presented DeviceCert.
type CertACLProvider interface {
	AuthorizeWithCert(ctx context.Context, id types.ADNLID, cert *DeviceCert) (*types.ACLDecision, error)
}

// DeviceCert delegates access from a TON wallet owning a TEP-62 NFT to a device ADNL identity.
type DeviceCert struct {
	Version        int    `json:"version"`
	ProofType      string `json:"proof_type"`
	MeshContract   string `json:"mesh_contract"`
	DeviceADNLID   string `json:"device_adnl_id"`
	NFTItemAddress string `json:"nft_item_address"`
	WalletAddress  string `json:"wallet_address"`
	WalletPubKey   string `json:"wallet_pubkey"`
	IssuedAt       int64  `json:"issued_at"`
	ExpiresAt      int64  `json:"expires_at"`

	Domain    string `json:"domain,omitempty"`
	Timestamp int64  `json:"timestamp,omitempty"`
	Payload   string `json:"payload,omitempty"`

	Signature string `json:"signature"`
}

func ParseTONAddress(raw string) (*address.Address, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, errors.New("empty TON address")
	}
	var (
		addr *address.Address
		err  error
	)
	if addr, err = address.ParseAddr(s); err != nil {
		addr, err = address.ParseRawAddr(s)
		if err != nil {
			return nil, err
		}
	}
	if addr == nil || addr.IsAddrNone() || len(addr.Data()) != 32 {
		return nil, errors.New("expected non-empty standard TON address")
	}
	return addr, nil
}

// CanonicalTONAddress returns the bounceable non-testnet base64url form (no colons).
func CanonicalTONAddress(raw string) (string, *address.Address, error) {
	addr, err := ParseTONAddress(raw)
	if err != nil {
		return "", nil, err
	}
	canon := addr.Copy().Bounce(true).Testnet(false)
	return canon.String(), canon, nil
}

func FormatTonProofPayload(meshContract string, deviceADNL types.ADNLID, nftItemAddr string, expiresAt int64) (string, error) {
	if deviceADNL.IsZero() {
		return "", errors.New("auth: zero device ADNL ID")
	}
	if expiresAt <= 0 {
		return "", ErrCertInvalidTimeRange
	}
	canonMesh, _, err := CanonicalTONAddress(meshContract)
	if err != nil {
		return "", fmt.Errorf("%w: mesh_contract: %v", ErrCertInvalidAddress, err)
	}
	canonNFT, _, err := CanonicalTONAddress(nftItemAddr)
	if err != nil {
		return "", fmt.Errorf("%w: nft_item_address: %v", ErrCertInvalidAddress, err)
	}
	return fmt.Sprintf("%s%s:%s:%s:%d", TonProofPayloadPrefix, canonMesh, deviceADNL.Hex(), canonNFT, expiresAt), nil
}

// TonProofV2Digest implements the official TonConnect v2 ton_proof signing digest.
func TonProofV2Digest(walletAddr *address.Address, domain string, timestamp int64, payload string) ([]byte, error) {
	if walletAddr == nil || walletAddr.IsAddrNone() || len(walletAddr.Data()) != 32 {
		return nil, fmt.Errorf("%w: invalid wallet address", ErrCertInvalidAddress)
	}
	if domain == "" {
		return nil, ErrCertInvalidDomain
	}
	if timestamp <= 0 {
		return nil, ErrCertInvalidTimeRange
	}

	msgLen := len(tonProofItemPrefix) + 4 + 32 + 4 + len(domain) + 8 + len(payload)
	msg := make([]byte, 0, msgLen)
	msg = append(msg, tonProofItemPrefix...)

	var wc [4]byte
	binary.BigEndian.PutUint32(wc[:], uint32(walletAddr.Workchain()))
	msg = append(msg, wc[:]...)
	msg = append(msg, walletAddr.Data()...)

	var domLen [4]byte
	binary.LittleEndian.PutUint32(domLen[:], uint32(len(domain)))
	msg = append(msg, domLen[:]...)
	msg = append(msg, domain...)

	var ts [8]byte
	binary.LittleEndian.PutUint64(ts[:], uint64(timestamp))
	msg = append(msg, ts[:]...)
	msg = append(msg, payload...)

	msgHash := sha256.Sum256(msg)

	full := make([]byte, 0, 2+len(tonConnectPrefix)+len(msgHash))
	full = append(full, 0xff, 0xff)
	full = append(full, tonConnectPrefix...)
	full = append(full, msgHash[:]...)

	finalHash := sha256.Sum256(full)
	return finalHash[:], nil
}

// DirectCertDigest computes the domain-separated SHA-256 digest for headless direct_ed25519 signing.
func DirectCertDigest(meshContract string, deviceADNL types.ADNLID, nftItemAddr, walletAddr string, issuedAt, expiresAt int64) ([]byte, error) {
	if deviceADNL.IsZero() {
		return nil, errors.New("auth: zero device ADNL ID")
	}
	if issuedAt <= 0 || expiresAt <= issuedAt {
		return nil, ErrCertInvalidTimeRange
	}
	canonMesh, _, err := CanonicalTONAddress(meshContract)
	if err != nil {
		return nil, fmt.Errorf("%w: mesh_contract: %v", ErrCertInvalidAddress, err)
	}
	canonNFT, _, err := CanonicalTONAddress(nftItemAddr)
	if err != nil {
		return nil, fmt.Errorf("%w: nft_item_address: %v", ErrCertInvalidAddress, err)
	}
	canonWallet, _, err := CanonicalTONAddress(walletAddr)
	if err != nil {
		return nil, fmt.Errorf("%w: wallet_address: %v", ErrCertInvalidAddress, err)
	}

	h := sha256.New()
	_, _ = h.Write([]byte(DirectCertDomain))
	_, _ = h.Write([]byte("\n"))
	_, _ = h.Write([]byte(canonMesh))
	_, _ = h.Write([]byte("\n"))
	_, _ = h.Write([]byte(deviceADNL.Hex()))
	_, _ = h.Write([]byte("\n"))
	_, _ = h.Write([]byte(canonNFT))
	_, _ = h.Write([]byte("\n"))
	_, _ = h.Write([]byte(canonWallet))
	_, _ = h.Write([]byte("\n"))
	_, _ = h.Write([]byte(strconv.FormatInt(issuedAt, 10)))
	_, _ = h.Write([]byte("\n"))
	_, _ = h.Write([]byte(strconv.FormatInt(expiresAt, 10)))
	return h.Sum(nil), nil
}

func SignDirectDeviceCert(
	walletPriv ed25519.PrivateKey,
	walletAddr string,
	meshContract string,
	deviceADNL types.ADNLID,
	nftItemAddr string,
	issuedAt int64,
	expiresAt int64,
) (*DeviceCert, error) {
	if len(walletPriv) != ed25519.PrivateKeySize {
		return nil, errors.New("auth: invalid wallet ed25519 private key")
	}
	canonMesh, _, err := CanonicalTONAddress(meshContract)
	if err != nil {
		return nil, fmt.Errorf("%w: mesh_contract: %v", ErrCertInvalidAddress, err)
	}
	canonNFT, _, err := CanonicalTONAddress(nftItemAddr)
	if err != nil {
		return nil, fmt.Errorf("%w: nft_item_address: %v", ErrCertInvalidAddress, err)
	}
	canonWallet, _, err := CanonicalTONAddress(walletAddr)
	if err != nil {
		return nil, fmt.Errorf("%w: wallet_address: %v", ErrCertInvalidAddress, err)
	}

	digest, err := DirectCertDigest(canonMesh, deviceADNL, canonNFT, canonWallet, issuedAt, expiresAt)
	if err != nil {
		return nil, err
	}
	sig := ed25519.Sign(walletPriv, digest)
	pub := walletPriv.Public().(ed25519.PublicKey)

	return &DeviceCert{
		Version:        DeviceCertVersion,
		ProofType:      ProofTypeDirectEd25519,
		MeshContract:   canonMesh,
		DeviceADNLID:   deviceADNL.Hex(),
		NFTItemAddress: canonNFT,
		WalletAddress:  canonWallet,
		WalletPubKey:   hex.EncodeToString(pub),
		IssuedAt:       issuedAt,
		ExpiresAt:      expiresAt,
		Signature:      base64.StdEncoding.EncodeToString(sig),
	}, nil
}

func SignTonProofV2DeviceCert(
	walletPriv ed25519.PrivateKey,
	walletAddr string,
	meshContract string,
	deviceADNL types.ADNLID,
	nftItemAddr string,
	domain string,
	timestamp int64,
	expiresAt int64,
) (*DeviceCert, error) {
	if len(walletPriv) != ed25519.PrivateKeySize {
		return nil, errors.New("auth: invalid wallet ed25519 private key")
	}
	if timestamp <= 0 || expiresAt <= timestamp {
		return nil, ErrCertInvalidTimeRange
	}
	canonMesh, _, err := CanonicalTONAddress(meshContract)
	if err != nil {
		return nil, fmt.Errorf("%w: mesh_contract: %v", ErrCertInvalidAddress, err)
	}
	canonNFT, _, err := CanonicalTONAddress(nftItemAddr)
	if err != nil {
		return nil, fmt.Errorf("%w: nft_item_address: %v", ErrCertInvalidAddress, err)
	}
	canonWallet, parsedWallet, err := CanonicalTONAddress(walletAddr)
	if err != nil {
		return nil, fmt.Errorf("%w: wallet_address: %v", ErrCertInvalidAddress, err)
	}

	payload, err := FormatTonProofPayload(canonMesh, deviceADNL, canonNFT, expiresAt)
	if err != nil {
		return nil, err
	}
	digest, err := TonProofV2Digest(parsedWallet, domain, timestamp, payload)
	if err != nil {
		return nil, err
	}
	sig := ed25519.Sign(walletPriv, digest)
	pub := walletPriv.Public().(ed25519.PublicKey)

	return &DeviceCert{
		Version:        DeviceCertVersion,
		ProofType:      ProofTypeTonProofV2,
		MeshContract:   canonMesh,
		DeviceADNLID:   deviceADNL.Hex(),
		NFTItemAddress: canonNFT,
		WalletAddress:  canonWallet,
		WalletPubKey:   hex.EncodeToString(pub),
		IssuedAt:       timestamp,
		ExpiresAt:      expiresAt,
		Domain:         domain,
		Timestamp:      timestamp,
		Payload:        payload,
		Signature:      base64.StdEncoding.EncodeToString(sig),
	}, nil
}

func (c *DeviceCert) WalletPublicKeyBytes() (ed25519.PublicKey, error) {
	if c == nil {
		return nil, ErrNilCert
	}
	clean := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(c.WalletPubKey)), "0x")
	b, err := hex.DecodeString(clean)
	if err != nil || len(b) != ed25519.PublicKeySize {
		return nil, ErrCertInvalidPubKey
	}
	return ed25519.PublicKey(b), nil
}

func (c *DeviceCert) SignatureBytes() ([]byte, error) {
	if c == nil {
		return nil, ErrNilCert
	}
	raw := strings.TrimSpace(c.Signature)
	if raw == "" {
		return nil, ErrCertInvalidSignature
	}
	sig, err := base64.StdEncoding.DecodeString(raw)
	if err != nil {
		sig, err = base64.RawStdEncoding.DecodeString(raw)
	}
	if err != nil || len(sig) != ed25519.SignatureSize {
		return nil, ErrCertInvalidSignature
	}
	return sig, nil
}

func (c *DeviceCert) ParsedWalletAddress() (*address.Address, error) {
	if c == nil {
		return nil, ErrNilCert
	}
	_, addr, err := CanonicalTONAddress(c.WalletAddress)
	if err != nil {
		return nil, fmt.Errorf("%w: wallet_address: %v", ErrCertInvalidAddress, err)
	}
	return addr, nil
}

func (c *DeviceCert) ParsedNFTItemAddress() (*address.Address, error) {
	if c == nil {
		return nil, ErrNilCert
	}
	_, addr, err := CanonicalTONAddress(c.NFTItemAddress)
	if err != nil {
		return nil, fmt.Errorf("%w: nft_item_address: %v", ErrCertInvalidAddress, err)
	}
	return addr, nil
}

func (c *DeviceCert) ParsedMeshContractAddress() (*address.Address, error) {
	if c == nil {
		return nil, ErrNilCert
	}
	_, addr, err := CanonicalTONAddress(c.MeshContract)
	if err != nil {
		return nil, fmt.Errorf("%w: mesh_contract: %v", ErrCertInvalidAddress, err)
	}
	return addr, nil
}

// VerifyCrypto validates format, expiry, mesh/device bindings, and the Ed25519 signature.
func (c *DeviceCert) VerifyCrypto(now time.Time, expectedMeshContract string, expectedDeviceADNL types.ADNLID) error {
	if c == nil {
		return ErrNilCert
	}
	if c.Version != DeviceCertVersion {
		return fmt.Errorf("%w: got %d", ErrInvalidCertVersion, c.Version)
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}

	deviceID, err := types.ParseADNLID(c.DeviceADNLID)
	if err != nil || deviceID.IsZero() {
		return fmt.Errorf("%w: invalid device_adnl_id", ErrCertDeviceMismatch)
	}
	if !expectedDeviceADNL.IsZero() && deviceID != expectedDeviceADNL {
		return fmt.Errorf("%w: cert binds %s, peer is %s", ErrCertDeviceMismatch, deviceID.ShortHex(), expectedDeviceADNL.ShortHex())
	}

	canonMesh, meshAddr, err := CanonicalTONAddress(c.MeshContract)
	if err != nil {
		return fmt.Errorf("%w: mesh_contract: %v", ErrCertInvalidAddress, err)
	}
	if strings.TrimSpace(expectedMeshContract) != "" {
		_, expectedMeshAddr, err := CanonicalTONAddress(expectedMeshContract)
		if err != nil {
			return fmt.Errorf("%w: expected mesh_contract: %v", ErrCertInvalidAddress, err)
		}
		if !meshAddr.Equals(expectedMeshAddr) {
			return ErrCertContractMismatch
		}
	}

	canonNFT, _, err := CanonicalTONAddress(c.NFTItemAddress)
	if err != nil {
		return fmt.Errorf("%w: nft_item_address: %v", ErrCertInvalidAddress, err)
	}
	canonWallet, walletAddr, err := CanonicalTONAddress(c.WalletAddress)
	if err != nil {
		return fmt.Errorf("%w: wallet_address: %v", ErrCertInvalidAddress, err)
	}

	walletPub, err := c.WalletPublicKeyBytes()
	if err != nil {
		return err
	}
	sig, err := c.SignatureBytes()
	if err != nil {
		return err
	}

	if c.IssuedAt <= 0 || c.ExpiresAt <= c.IssuedAt {
		return ErrCertInvalidTimeRange
	}
	nowUnix := now.Unix()
	maxFuture := nowUnix + int64(MaxCertClockSkew.Seconds())
	if c.IssuedAt > maxFuture {
		return ErrCertNotYetValid
	}
	if nowUnix > c.ExpiresAt {
		return ErrCertExpired
	}

	switch c.ProofType {
	case ProofTypeTonProofV2:
		if strings.TrimSpace(c.Domain) == "" {
			return ErrCertInvalidDomain
		}
		if c.Timestamp <= 0 || c.Timestamp > maxFuture || c.Timestamp > c.ExpiresAt {
			return ErrCertInvalidTimeRange
		}
		expectedPayload, err := FormatTonProofPayload(canonMesh, deviceID, canonNFT, c.ExpiresAt)
		if err != nil {
			return err
		}
		if c.Payload != expectedPayload {
			return ErrCertInvalidPayload
		}
		digest, err := TonProofV2Digest(walletAddr, c.Domain, c.Timestamp, c.Payload)
		if err != nil {
			return err
		}
		if !ed25519.Verify(walletPub, digest, sig) {
			return ErrCertInvalidSignature
		}
		return nil

	case ProofTypeDirectEd25519:
		digest, err := DirectCertDigest(canonMesh, deviceID, canonNFT, canonWallet, c.IssuedAt, c.ExpiresAt)
		if err != nil {
			return err
		}
		if !ed25519.Verify(walletPub, digest, sig) {
			return ErrCertInvalidSignature
		}
		return nil

	default:
		return fmt.Errorf("%w: %q", ErrUnsupportedProofType, c.ProofType)
	}
}

func (c *DeviceCert) MarshalJSONBytes() ([]byte, error) {
	if c == nil {
		return nil, ErrNilCert
	}
	b, err := json.Marshal(c)
	if err != nil {
		return nil, fmt.Errorf("auth: marshal device cert: %w", err)
	}
	if len(b) > MaxDeviceCertBytes {
		return nil, fmt.Errorf("%w (%d bytes)", ErrCertTooLarge, len(b))
	}
	return b, nil
}

func (c *DeviceCert) Digest() [32]byte {
	if c == nil {
		return [32]byte{}
	}
	b, err := json.Marshal(c)
	if err != nil {
		return [32]byte{}
	}
	return sha256.Sum256(b)
}

func ParseDeviceCertJSON(raw []byte) (*DeviceCert, error) {
	if len(raw) == 0 {
		return nil, ErrNilCert
	}
	if len(raw) > MaxDeviceCertBytes {
		return nil, fmt.Errorf("%w (%d bytes)", ErrCertTooLarge, len(raw))
	}
	var cert DeviceCert
	if err := json.Unmarshal(raw, &cert); err != nil {
		return nil, fmt.Errorf("auth: parse device cert JSON: %w", err)
	}
	return &cert, nil
}

func LoadDeviceCert(path string) (*DeviceCert, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("auth: read device cert %q: %w", path, err)
	}
	return ParseDeviceCertJSON(data)
}

func SaveDeviceCert(path string, cert *DeviceCert) error {
	if cert == nil {
		return ErrNilCert
	}
	compact, err := cert.MarshalJSONBytes()
	if err != nil {
		return err
	}
	_ = compact

	pretty, err := json.MarshalIndent(cert, "", "  ")
	if err != nil {
		return fmt.Errorf("auth: marshal device cert: %w", err)
	}
	pretty = append(pretty, '\n')

	dir := filepath.Dir(path)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return fmt.Errorf("auth: create cert directory %q: %w", dir, err)
		}
	}
	tmpPath := path + ".tmp"
	if err := os.WriteFile(tmpPath, pretty, 0o600); err != nil {
		return fmt.Errorf("auth: write temporary cert %q: %w", tmpPath, err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("auth: commit device cert %q: %w", path, err)
	}
	return nil
}
