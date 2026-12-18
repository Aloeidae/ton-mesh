package identity

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"math"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Aloeidae/ton-mesh/pkg/types"
	"github.com/xssnick/tonutils-go/adnl/keys"
	"github.com/xssnick/tonutils-go/tl"
)

func TestDeriveADNLIDMatchesTONSpecAndTonutils(t *testing.T) {
	var seed [32]byte
	for i := range seed {
		seed[i] = byte(i + 1)
	}
	priv := ed25519.NewKeyFromSeed(seed[:])
	pub := priv.Public().(ed25519.PublicKey)

	got := DeriveADNLID(pub)

	h := sha256.New()
	h.Write([]byte{0xc6, 0xb4, 0x13, 0x48})
	h.Write(pub)
	var want types.ADNLID
	copy(want[:], h.Sum(nil))

	if got != want {
		t.Fatalf("DeriveADNLID mismatch:\n got: %s\nwant: %s", got.Hex(), want.Hex())
	}

	tlHash, err := tl.Hash(keys.PublicKeyED25519{Key: pub})
	if err != nil {
		t.Fatalf("tl.Hash failed: %v", err)
	}
	if !bytes.Equal(got[:], tlHash) {
		t.Fatalf("DeriveADNLID differs from tonutils tl.Hash:\n got: %x\nwant: %x", got[:], tlHash)
	}

	if !DeriveADNLID(nil).IsZero() {
		t.Fatalf("expected zero ADNLID for nil key")
	}
	if !DeriveADNLID([]byte{1, 2, 3}).IsZero() {
		t.Fatalf("expected zero ADNLID for short key")
	}
}

func TestDeriveMeshIPDeterminismAndReservedExclusion(t *testing.T) {
	reserved := map[netip.Addr]bool{
		netip.MustParseAddr("10.69.0.0"):     true,
		netip.MustParseAddr("10.69.0.1"):     true,
		netip.MustParseAddr("10.69.255.255"): true,
	}

	boundaryInputs := []uint32{
		0, 1, 2, 65531, 65532, 65533, 65534, 65535, 65536,
		65533*2 - 1, 65533 * 2, math.MaxUint32 - 1, math.MaxUint32,
	}
	for _, v := range boundaryInputs {
		ip := meshIPFromUint32(v)
		if !MeshSubnet().Contains(ip) {
			t.Fatalf("meshIPFromUint32(%d) = %s outside %s", v, ip, MeshSubnet())
		}
		if reserved[ip] {
			t.Fatalf("meshIPFromUint32(%d) produced reserved IP %s", v, ip)
		}
	}

	if got := meshIPFromUint32(0); got != netip.MustParseAddr("10.69.0.2") {
		t.Fatalf("meshIPFromUint32(0) = %s, want 10.69.0.2", got)
	}
	if got := meshIPFromUint32(65532); got != netip.MustParseAddr("10.69.255.254") {
		t.Fatalf("meshIPFromUint32(65532) = %s, want 10.69.255.254", got)
	}

	edgeIDs := []types.ADNLID{
		{},
		{0x00, 0x01},
		{0xff, 0xff},
	}
	var allFF types.ADNLID
	for i := range allFF {
		allFF[i] = 0xff
	}
	edgeIDs = append(edgeIDs, allFF)

	for _, id := range edgeIDs {
		ip1 := DeriveMeshIP(id)
		ip2 := DeriveMeshIP(id)
		if ip1 != ip2 {
			t.Fatalf("DeriveMeshIP not deterministic for %s: %s != %s", id.ShortHex(), ip1, ip2)
		}
		if !MeshSubnet().Contains(ip1) {
			t.Fatalf("DeriveMeshIP(%s) = %s outside subnet", id.ShortHex(), ip1)
		}
		if reserved[ip1] {
			t.Fatalf("DeriveMeshIP(%s) returned reserved IP %s", id.ShortHex(), ip1)
		}
	}

	for i := uint32(0); i < 70000; i++ {
		var id types.ADNLID
		binary.BigEndian.PutUint32(id[:4], i)
		ip := DeriveMeshIP(id)
		if !MeshSubnet().Contains(ip) || reserved[ip] {
			t.Fatalf("iteration %d produced invalid/reserved MeshIP %s", i, ip)
		}
	}
}

func TestGenerateAndFromPrivateKey(t *testing.T) {
	id, err := Generate()
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	if len(id.PrivateKey) != ed25519.PrivateKeySize {
		t.Fatalf("unexpected private key size: %d", len(id.PrivateKey))
	}
	if len(id.PublicKey) != ed25519.PublicKeySize {
		t.Fatalf("unexpected public key size: %d", len(id.PublicKey))
	}
	if id.ADNLID.IsZero() {
		t.Fatalf("expected non-zero ADNLID")
	}
	if !MeshSubnet().Contains(id.MeshIP) {
		t.Fatalf("MeshIP %s outside subnet", id.MeshIP)
	}

	fromFull, err := FromPrivateKey(id.PrivateKey)
	if err != nil {
		t.Fatalf("FromPrivateKey(full): %v", err)
	}
	if fromFull.ADNLID != id.ADNLID || fromFull.MeshIP != id.MeshIP {
		t.Fatalf("FromPrivateKey(full) mismatch")
	}

	fromSeed, err := FromPrivateKey(id.PrivateKey.Seed())
	if err != nil {
		t.Fatalf("FromPrivateKey(seed): %v", err)
	}
	if fromSeed.ADNLID != id.ADNLID || fromSeed.MeshIP != id.MeshIP {
		t.Fatalf("FromPrivateKey(seed) mismatch")
	}

	if _, err := FromPrivateKey([]byte("too-short")); !errors.Is(err, ErrInvalidPrivateKey) {
		t.Fatalf("expected ErrInvalidPrivateKey, got %v", err)
	}
}

func TestKeyFileRoundTripAndLoadOrGenerate(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "nested", "node.key.json")

	created, err := LoadOrGenerate(keyPath)
	if err != nil {
		t.Fatalf("LoadOrGenerate(create): %v", err)
	}

	loaded, err := LoadOrGenerate(keyPath)
	if err != nil {
		t.Fatalf("LoadOrGenerate(load): %v", err)
	}
	if loaded.ADNLID != created.ADNLID || loaded.MeshIP != created.MeshIP || !bytes.Equal(loaded.PrivateKey, created.PrivateKey) {
		t.Fatalf("LoadOrGenerate round-trip mismatch")
	}

	direct, err := LoadFromFile(keyPath)
	if err != nil {
		t.Fatalf("LoadFromFile: %v", err)
	}
	if direct.ADNLID != created.ADNLID {
		t.Fatalf("LoadFromFile ADNLID mismatch")
	}

	raw, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	var kf KeyFile
	if err := json.Unmarshal(raw, &kf); err != nil {
		t.Fatalf("Unmarshal keyfile: %v", err)
	}
	kf.ADNLID = "0000000000000000000000000000000000000000000000000000000000000001"
	tampered, _ := json.Marshal(kf)
	tamperedPath := filepath.Join(dir, "tampered.json")
	if err := os.WriteFile(tamperedPath, tampered, 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	if _, err := LoadFromFile(tamperedPath); !errors.Is(err, ErrADNLIDMismatch) {
		t.Fatalf("expected ErrADNLIDMismatch for tampered keyfile, got %v", err)
	}
}

func TestSignAndVerifyAnnouncement(t *testing.T) {
	id, err := Generate()
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	meshID := sha256.Sum256([]byte("myteam.ton"))
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

	rec, err := id.SignAnnouncementAt(
		meshID,
		"gpu-1.myteam.ton",
		[]string{"203.0.113.10:51820"},
		[]string{"198.51.100.2:4433"},
		now,
		300,
	)
	if err != nil {
		t.Fatalf("SignAnnouncementAt: %v", err)
	}

	if err := VerifyAnnouncement(rec, now); err != nil {
		t.Fatalf("VerifyAnnouncement(now) failed: %v", err)
	}
	if err := VerifyAnnouncement(rec, now.Add(299*time.Second)); err != nil {
		t.Fatalf("VerifyAnnouncement(now+299s) failed: %v", err)
	}

	if err := VerifyAnnouncement(rec, now.Add(301*time.Second)); !errors.Is(err, ErrAnnouncementExpired) {
		t.Fatalf("expected ErrAnnouncementExpired, got %v", err)
	}

	if err := VerifyAnnouncement(rec, now.Add(-(MaxClockSkew + time.Second))); !errors.Is(err, ErrFutureTimestamp) {
		t.Fatalf("expected ErrFutureTimestamp, got %v", err)
	}

	tamperedEP := *rec
	tamperedEP.Endpoints = []string{"198.51.100.99:9999"}
	if err := VerifyAnnouncement(&tamperedEP, now); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("expected ErrInvalidSignature for tampered endpoints, got %v", err)
	}

	tamperedName := *rec
	tamperedName.Name = "evil.myteam.ton"
	if err := VerifyAnnouncement(&tamperedName, now); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("expected ErrInvalidSignature for tampered name, got %v", err)
	}

	wrongID := *rec
	wrongID.ADNLID[0] ^= 0xff
	if err := VerifyAnnouncement(&wrongID, now); !errors.Is(err, ErrADNLIDMismatch) {
		t.Fatalf("expected ErrADNLIDMismatch, got %v", err)
	}

	badVer := *rec
	badVer.Version = 99
	if err := VerifyAnnouncement(&badVer, now); !errors.Is(err, ErrUnsupportedVersion) {
		t.Fatalf("expected ErrUnsupportedVersion, got %v", err)
	}

	if err := VerifyAnnouncement(nil, now); !errors.Is(err, ErrNilAnnouncement) {
		t.Fatalf("expected ErrNilAnnouncement, got %v", err)
	}

	liveRec, err := id.SignAnnouncement(meshID, "node-1", []string{"127.0.0.1:9000"}, nil, DefaultAnnouncementTTL)
	if err != nil {
		t.Fatalf("SignAnnouncement: %v", err)
	}
	if err := VerifyAnnouncement(liveRec, time.Now()); err != nil {
		t.Fatalf("VerifyAnnouncement(liveRec): %v", err)
	}
}

func TestVerifyAnnouncementMeshIPBindingAndBounds(t *testing.T) {
	id, err := Generate()
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	meshID := sha256.Sum256([]byte("bounds-mesh"))
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

	// Spoofed MeshIP that does not match DeriveMeshIP(ADNLID) must fail even if properly signed.
	rec, err := id.SignAnnouncementAt(meshID, "node-1", []string{"127.0.0.1:9000"}, nil, now, DefaultAnnouncementTTL)
	if err != nil {
		t.Fatalf("SignAnnouncementAt: %v", err)
	}
	rec.MeshIP = "10.69.0.1"
	payload, _ := rec.CanonicalSignBytes()
	rec.Signature = ed25519.Sign(id.PrivateKey, payload)
	if err := VerifyAnnouncement(rec, now); !errors.Is(err, ErrMeshIPMismatch) {
		t.Fatalf("expected ErrMeshIPMismatch for spoofed MeshIP, got %v", err)
	}

	// TTL above MaxAnnouncementTTL must be rejected.
	highTTL, err := id.SignAnnouncementAt(meshID, "node-1", []string{"127.0.0.1:9000"}, nil, now, MaxAnnouncementTTL+1)
	if err != nil {
		t.Fatalf("SignAnnouncementAt(highTTL): %v", err)
	}
	if err := VerifyAnnouncement(highTTL, now); !errors.Is(err, ErrInvalidAnnouncement) {
		t.Fatalf("expected ErrInvalidAnnouncement for TTL > max, got %v", err)
	}

	// Too many endpoints must be rejected.
	tooManyEPs := make([]string, MaxAnnouncementEndpoints+1)
	for i := range tooManyEPs {
		tooManyEPs[i] = "127.0.0.1:9000"
	}
	epRec, err := id.SignAnnouncementAt(meshID, "node-1", tooManyEPs, nil, now, DefaultAnnouncementTTL)
	if err != nil {
		t.Fatalf("SignAnnouncementAt(tooManyEPs): %v", err)
	}
	if err := VerifyAnnouncement(epRec, now); !errors.Is(err, ErrInvalidAnnouncement) {
		t.Fatalf("expected ErrInvalidAnnouncement for >16 endpoints, got %v", err)
	}

	// Too many relays must be rejected.
	tooManyRelays := make([]string, MaxAnnouncementRelays+1)
	for i := range tooManyRelays {
		tooManyRelays[i] = "127.0.0.1:4433"
	}
	relayRec, err := id.SignAnnouncementAt(meshID, "node-1", nil, tooManyRelays, now, DefaultAnnouncementTTL)
	if err != nil {
		t.Fatalf("SignAnnouncementAt(tooManyRelays): %v", err)
	}
	if err := VerifyAnnouncement(relayRec, now); !errors.Is(err, ErrInvalidAnnouncement) {
		t.Fatalf("expected ErrInvalidAnnouncement for >8 relays, got %v", err)
	}
}
