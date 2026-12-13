package auth

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"path/filepath"
	"testing"
	"time"

	"github.com/Aloeidae/ton-mesh/pkg/types"
	"github.com/xssnick/tonutils-go/address"
)

func makeAddr(b byte) string {
	raw := make([]byte, 32)
	for i := range raw {
		raw[i] = b
	}
	return address.NewAddress(0, 0, raw).Bounce(true).Testnet(false).String()
}

func makeADNL(b byte) types.ADNLID {
	var id types.ADNLID
	for i := range id {
		id[i] = b
	}
	return id
}

func TestTonProofV2DigestMatchesSpecAndVerifies(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}

	walletAddrStr := makeAddr(0x21)
	meshAddrStr := makeAddr(0x11)
	nftAddrStr := makeAddr(0x31)
	deviceID := makeADNL(0xaa)
	domain := "127.0.0.1:19448"
	ts := now.Unix()
	exp := now.Add(24 * time.Hour).Unix()

	cert, err := SignTonProofV2DeviceCert(priv, walletAddrStr, meshAddrStr, deviceID, nftAddrStr, domain, ts, exp)
	if err != nil {
		t.Fatalf("SignTonProofV2DeviceCert: %v", err)
	}

	// Independently compute TonConnect v2 ton_proof hash per official spec.
	walletAddr, err := ParseTONAddress(walletAddrStr)
	if err != nil {
		t.Fatalf("ParseTONAddress: %v", err)
	}
	var msg bytes.Buffer
	msg.WriteString("ton-proof-item-v2/")
	_ = binary.Write(&msg, binary.BigEndian, walletAddr.Workchain())
	msg.Write(walletAddr.Data())
	_ = binary.Write(&msg, binary.LittleEndian, uint32(len(domain)))
	msg.WriteString(domain)
	_ = binary.Write(&msg, binary.LittleEndian, uint64(ts))
	msg.WriteString(cert.Payload)
	msgHash := sha256.Sum256(msg.Bytes())

	var full bytes.Buffer
	full.Write([]byte{0xff, 0xff})
	full.WriteString("ton-connect")
	full.Write(msgHash[:])
	wantDigest := sha256.Sum256(full.Bytes())

	sig, err := base64.StdEncoding.DecodeString(cert.Signature)
	if err != nil {
		t.Fatalf("decode sig: %v", err)
	}
	if !ed25519.Verify(pub, wantDigest[:], sig) {
		t.Fatalf("signature does not verify against independent TonConnect v2 digest")
	}

	if err := cert.VerifyCrypto(now, meshAddrStr, deviceID); err != nil {
		t.Fatalf("VerifyCrypto valid ton_proof_v2 failed: %v", err)
	}

	// Raw format of the same mesh contract address must also match.
	_, parsedMesh, _ := CanonicalTONAddress(meshAddrStr)
	if err := cert.VerifyCrypto(now, parsedMesh.StringRaw(), deviceID); err != nil {
		t.Fatalf("VerifyCrypto with raw mesh address failed: %v", err)
	}
}

func TestDirectEd25519DeviceCertAndFailures(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	_, walletPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}

	walletAddr := makeAddr(0x22)
	meshAddr := makeAddr(0x12)
	otherMeshAddr := makeAddr(0x13)
	nftAddr := makeAddr(0x32)
	deviceID := makeADNL(0xbb)
	otherDeviceID := makeADNL(0xcc)

	cert, err := SignDirectDeviceCert(walletPriv, walletAddr, meshAddr, deviceID, nftAddr, now.Unix(), now.Add(time.Hour).Unix())
	if err != nil {
		t.Fatalf("SignDirectDeviceCert: %v", err)
	}
	if err := cert.VerifyCrypto(now, meshAddr, deviceID); err != nil {
		t.Fatalf("VerifyCrypto valid direct_ed25519 failed: %v", err)
	}

	// Replay from another device must fail.
	if err := cert.VerifyCrypto(now, meshAddr, otherDeviceID); !errors.Is(err, ErrCertDeviceMismatch) {
		t.Fatalf("expected ErrCertDeviceMismatch, got %v", err)
	}

	// Wrong mesh contract must fail.
	if err := cert.VerifyCrypto(now, otherMeshAddr, deviceID); !errors.Is(err, ErrCertContractMismatch) {
		t.Fatalf("expected ErrCertContractMismatch, got %v", err)
	}

	// Expired cert must fail.
	if err := cert.VerifyCrypto(now.Add(2*time.Hour), meshAddr, deviceID); !errors.Is(err, ErrCertExpired) {
		t.Fatalf("expected ErrCertExpired, got %v", err)
	}

	// Issued too far in the future must fail.
	if err := cert.VerifyCrypto(now.Add(-10*time.Minute), meshAddr, deviceID); !errors.Is(err, ErrCertNotYetValid) {
		t.Fatalf("expected ErrCertNotYetValid, got %v", err)
	}

	// Tampered NFT address must fail signature check.
	tampered := *cert
	tampered.NFTItemAddress = makeAddr(0x99)
	if err := tampered.VerifyCrypto(now, meshAddr, deviceID); !errors.Is(err, ErrCertInvalidSignature) {
		t.Fatalf("expected ErrCertInvalidSignature on tampered NFT, got %v", err)
	}

	// Save / Load roundtrip.
	certPath := filepath.Join(t.TempDir(), "device-cert.json")
	if err := SaveDeviceCert(certPath, cert); err != nil {
		t.Fatalf("SaveDeviceCert: %v", err)
	}
	loaded, err := LoadDeviceCert(certPath)
	if err != nil {
		t.Fatalf("LoadDeviceCert: %v", err)
	}
	if err := loaded.VerifyCrypto(now, meshAddr, deviceID); err != nil {
		t.Fatalf("loaded cert VerifyCrypto: %v", err)
	}
}

func TestLoginServerEndToEnd(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	walletPub, walletPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	walletAddr := makeAddr(0x41)
	meshAddr := makeAddr(0x42)
	nftAddr := makeAddr(0x43)
	deviceID := makeADNL(0x44)
	outPath := filepath.Join(t.TempDir(), "device-cert.json")

	srv, err := NewLoginServer(LoginServerConfig{
		ListenAddr:     "127.0.0.1:0",
		MeshContract:   meshAddr,
		DeviceADNLID:   deviceID,
		NFTItemAddress: nftAddr,
		TTL:            24 * time.Hour,
		OutPath:        outPath,
		Clock:          func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewLoginServer: %v", err)
	}
	if err := srv.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() { _ = srv.Close() }()

	// GET / serves HTML page.
	resp, err := http.Get(srv.URL() + "/")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("GET / failed: resp=%v err=%v", resp, err)
	}
	_ = resp.Body.Close()

	// GET /api/challenge returns expected challenge.
	chResp, err := http.Get(srv.URL() + "/api/challenge")
	if err != nil || chResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/challenge failed: resp=%v err=%v", chResp, err)
	}
	var challenge LoginChallenge
	if err := json.NewDecoder(chResp.Body).Decode(&challenge); err != nil {
		t.Fatalf("decode challenge: %v", err)
	}
	_ = chResp.Body.Close()

	// Reject tampered signature.
	badBody, _ := json.Marshal(loginCompleteRequest{
		WalletAddress: walletAddr,
		WalletPubKey:  hex.EncodeToString(walletPub),
		Domain:        srv.Addr(),
		Timestamp:     now.Unix(),
		Payload:       challenge.Payload,
		Signature:     base64.StdEncoding.EncodeToString(make([]byte, ed25519.SignatureSize)),
	})
	badResp, err := http.Post(srv.URL()+"/api/complete", "application/json", bytes.NewReader(badBody))
	if err != nil {
		t.Fatalf("POST bad proof: %v", err)
	}
	_ = badResp.Body.Close()
	if badResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 on bad proof, got %d", badResp.StatusCode)
	}

	// Sign valid ton_proof_v2 and complete login.
	signedCert, err := SignTonProofV2DeviceCert(walletPriv, walletAddr, meshAddr, deviceID, nftAddr, srv.Addr(), now.Unix(), challenge.ExpiresAt)
	if err != nil {
		t.Fatalf("SignTonProofV2DeviceCert: %v", err)
	}
	goodBody, _ := json.Marshal(loginCompleteRequest{
		WalletAddress: walletAddr,
		WalletPubKey:  hex.EncodeToString(walletPub),
		Domain:        signedCert.Domain,
		Timestamp:     signedCert.Timestamp,
		Payload:       signedCert.Payload,
		Signature:     signedCert.Signature,
	})
	goodResp, err := http.Post(srv.URL()+"/api/complete", "application/json", bytes.NewReader(goodBody))
	if err != nil {
		t.Fatalf("POST valid proof: %v", err)
	}
	_ = goodResp.Body.Close()
	if goodResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on valid proof, got %d", goodResp.StatusCode)
	}

	gotCert, err := srv.Wait(ctx)
	if err != nil {
		t.Fatalf("Wait: %v", err)
	}
	if err := gotCert.VerifyCrypto(now, meshAddr, deviceID); err != nil {
		t.Fatalf("returned cert VerifyCrypto: %v", err)
	}

	savedCert, err := LoadDeviceCert(outPath)
	if err != nil {
		t.Fatalf("LoadDeviceCert: %v", err)
	}
	if savedCert.Signature != signedCert.Signature {
		t.Fatalf("saved signature mismatch")
	}
}
