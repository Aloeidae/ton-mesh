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
	"github.com/xssnick/tonutils-go/tlb"
	"github.com/xssnick/tonutils-go/ton/wallet"
	"github.com/xssnick/tonutils-go/tvm/cell"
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
		CSRFToken:     challenge.CSRFToken,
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
		CSRFToken:     challenge.CSRFToken,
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

func makeWalletStateInitB64(t *testing.T, pub ed25519.PublicKey, version wallet.VersionConfig, subwallet uint32) (*address.Address, string) {
	t.Helper()
	si, err := wallet.GetStateInit(pub, version, subwallet)
	if err != nil {
		t.Fatalf("wallet.GetStateInit: %v", err)
	}
	siCell, err := tlb.ToCell(si)
	if err != nil {
		t.Fatalf("tlb.ToCell: %v", err)
	}
	addr := address.NewAddress(0, 0, siCell.Hash()).Bounce(true).Testnet(false)
	return addr, base64.StdEncoding.EncodeToString(siCell.ToBOC())
}

func TestVerifyWalletStateInitV4R2W5AndRejections(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}

	v4Addr, v4B64 := makeWalletStateInitB64(t, pub, wallet.V4R2, wallet.DefaultSubwallet)
	gotPub, ver, err := VerifyWalletStateInit(v4Addr, v4B64)
	if err != nil {
		t.Fatalf("VerifyWalletStateInit V4R2: %v", err)
	}
	if ver != wallet.V4R2 || !bytes.Equal(gotPub, pub) {
		t.Fatalf("V4R2 mismatch: ver=%v pubMatch=%v", ver, bytes.Equal(gotPub, pub))
	}

	w5Cfg := wallet.ConfigV5R1Final{NetworkGlobalID: wallet.MainnetGlobalID, Workchain: 0}
	w5Addr, w5B64 := makeWalletStateInitB64(t, pub, w5Cfg, 0)
	gotW5Pub, w5Ver, err := VerifyWalletStateInit(w5Addr, w5B64)
	if err != nil {
		t.Fatalf("VerifyWalletStateInit W5: %v", err)
	}
	if w5Ver != wallet.V5R1Final || !bytes.Equal(gotW5Pub, pub) {
		t.Fatalf("W5 mismatch: ver=%v pubMatch=%v", w5Ver, bytes.Equal(gotW5Pub, pub))
	}

	// Reject mismatched address hash.
	otherAddr := address.NewAddress(0, 0, bytes.Repeat([]byte{0x99}, 32))
	if _, _, err := VerifyWalletStateInit(otherAddr, v4B64); !errors.Is(err, ErrInvalidWalletStateInit) {
		t.Fatalf("expected ErrInvalidWalletStateInit on address mismatch, got %v", err)
	}

	// Reject unknown contract code even when hash matches address.
	customSI := &tlb.StateInit{
		Code: cell.BeginCell().MustStoreUInt(0xdeadbeef, 32).EndCell(),
		Data: cell.BeginCell().MustStoreSlice(pub, 256).EndCell(),
	}
	customCell, _ := tlb.ToCell(customSI)
	customAddr := address.NewAddress(0, 0, customCell.Hash())
	customB64 := base64.StdEncoding.EncodeToString(customCell.ToBOC())
	if _, _, err := VerifyWalletStateInit(customAddr, customB64); !errors.Is(err, ErrInvalidWalletStateInit) {
		t.Fatalf("expected ErrInvalidWalletStateInit on unknown code, got %v", err)
	}

	// Reject W5 with signature authentication disabled (bit 0 = 0).
	w5Raw, _ := base64.StdEncoding.DecodeString(w5B64)
	w5Cell, _ := cell.FromBOC(w5Raw)
	var w5SI tlb.StateInit
	_ = tlb.LoadFromCell(&w5SI, w5Cell.BeginParse())
	disabledData := cell.BeginCell().
		MustStoreBoolBit(false).
		MustStoreUInt(0, 32).
		MustStoreUInt(0, 32).
		MustStoreSlice(pub, 256).
		MustStoreDict(nil).
		EndCell()
	disabledSI := &tlb.StateInit{Code: w5SI.Code, Data: disabledData}
	disabledCell, _ := tlb.ToCell(disabledSI)
	disabledAddr := address.NewAddress(0, 0, disabledCell.Hash())
	disabledB64 := base64.StdEncoding.EncodeToString(disabledCell.ToBOC())
	if _, _, err := VerifyWalletStateInit(disabledAddr, disabledB64); !errors.Is(err, ErrInvalidWalletStateInit) {
		t.Fatalf("expected ErrInvalidWalletStateInit on W5 signature disabled, got %v", err)
	}
}

func TestLoginServerHardeningAndStateInitPubKeyExtraction(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	walletPub, walletPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	w5Cfg := wallet.ConfigV5R1Final{NetworkGlobalID: wallet.MainnetGlobalID, Workchain: 0}
	w5Addr, w5StateInit := makeWalletStateInitB64(t, walletPub, w5Cfg, 0)
	meshAddr := makeAddr(0x52)
	nftAddr := makeAddr(0x53)
	deviceID := makeADNL(0x54)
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

	ch := srv.Challenge()
	signedCert, err := SignTonProofV2DeviceCert(walletPriv, w5Addr.String(), meshAddr, deviceID, nftAddr, srv.Addr(), now.Unix(), ch.ExpiresAt)
	if err != nil {
		t.Fatalf("SignTonProofV2DeviceCert: %v", err)
	}

	client := &http.Client{Timeout: 3 * time.Second}

	// Reject non-JSON Content-Type.
	reqPlain, _ := http.NewRequest(http.MethodPost, srv.URL()+"/api/complete", bytes.NewReader([]byte(`{}`)))
	reqPlain.Header.Set("Content-Type", "text/plain")
	respPlain, err := client.Do(reqPlain)
	if err != nil {
		t.Fatalf("POST text/plain: %v", err)
	}
	_ = respPlain.Body.Close()
	if respPlain.StatusCode != http.StatusUnsupportedMediaType {
		t.Fatalf("expected 415 for text/plain, got %d", respPlain.StatusCode)
	}

	// Reject cross-origin Origin header.
	reqEvilOrigin, _ := http.NewRequest(http.MethodPost, srv.URL()+"/api/complete", bytes.NewReader([]byte(`{}`)))
	reqEvilOrigin.Header.Set("Content-Type", "application/json")
	reqEvilOrigin.Header.Set("Origin", "https://evil.example")
	respEvilOrigin, err := client.Do(reqEvilOrigin)
	if err != nil {
		t.Fatalf("POST evil origin: %v", err)
	}
	_ = respEvilOrigin.Body.Close()
	if respEvilOrigin.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for evil origin, got %d", respEvilOrigin.StatusCode)
	}

	// Reject different loopback port Origin header.
	reqWrongPort, _ := http.NewRequest(http.MethodPost, srv.URL()+"/api/complete", bytes.NewReader([]byte(`{}`)))
	reqWrongPort.Header.Set("Content-Type", "application/json")
	reqWrongPort.Header.Set("Origin", "http://127.0.0.1:9999")
	respWrongPort, err := client.Do(reqWrongPort)
	if err != nil {
		t.Fatalf("POST wrong port origin: %v", err)
	}
	_ = respWrongPort.Body.Close()
	if respWrongPort.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for wrong port origin, got %d", respWrongPort.StatusCode)
	}

	// Reject missing CSRF token.
	noCSRFBody, _ := json.Marshal(loginCompleteRequest{
		WalletAddress:   w5Addr.String(),
		WalletStateInit: w5StateInit,
		Domain:          signedCert.Domain,
		Timestamp:       signedCert.Timestamp,
		Payload:         signedCert.Payload,
		Signature:       signedCert.Signature,
	})
	respNoCSRF, err := http.Post(srv.URL()+"/api/complete", "application/json", bytes.NewReader(noCSRFBody))
	if err != nil {
		t.Fatalf("POST no CSRF: %v", err)
	}
	_ = respNoCSRF.Body.Close()
	if respNoCSRF.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for missing CSRF token, got %d", respNoCSRF.StatusCode)
	}

	// Succeed with empty WalletPubKey by extracting pubkey from W5 WalletStateInit.
	okBody, _ := json.Marshal(loginCompleteRequest{
		WalletAddress:   w5Addr.String(),
		WalletPubKey:    "",
		WalletStateInit: w5StateInit,
		Domain:          signedCert.Domain,
		Timestamp:       signedCert.Timestamp,
		Payload:         signedCert.Payload,
		Signature:       signedCert.Signature,
		CSRFToken:       ch.CSRFToken,
	})
	reqOK, _ := http.NewRequest(http.MethodPost, srv.URL()+"/api/complete", bytes.NewReader(okBody))
	reqOK.Header.Set("Content-Type", "application/json")
	reqOK.Header.Set("Origin", srv.URL())
	reqOK.Header.Set("X-Ton-Mesh-CSRF", ch.CSRFToken)
	respOK, err := client.Do(reqOK)
	if err != nil {
		t.Fatalf("POST valid W5 state_init: %v", err)
	}
	_ = respOK.Body.Close()
	if respOK.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on valid W5 state_init, got %d", respOK.StatusCode)
	}

	gotCert, err := srv.Wait(ctx)
	if err != nil {
		t.Fatalf("Wait: %v", err)
	}
	if gotCert.WalletPubKey != hex.EncodeToString(walletPub) {
		t.Fatalf("extracted pubkey mismatch: got %s, want %s", gotCert.WalletPubKey, hex.EncodeToString(walletPub))
	}
	if gotCert.WalletStateInit != w5StateInit {
		t.Fatalf("expected wallet_state_init preserved in DeviceCert")
	}
}

func TestTonProofV2DomainValidationIssuedAtBindingAndCanonicalDigest(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}

	walletAddr := makeAddr(0x61)
	meshAddr := makeAddr(0x62)
	nftAddr := makeAddr(0x63)
	deviceID := makeADNL(0x64)

	evilCert, err := SignTonProofV2DeviceCert(priv, walletAddr, meshAddr, deviceID, nftAddr, "evil.com", now.Unix(), now.Add(time.Hour).Unix())
	if err != nil {
		t.Fatalf("SignTonProofV2DeviceCert evil: %v", err)
	}
	if err := evilCert.VerifyCrypto(now, meshAddr, deviceID); !errors.Is(err, ErrCertInvalidDomain) {
		t.Fatalf("expected ErrCertInvalidDomain for evil.com, got %v", err)
	}
	if err := evilCert.VerifyCryptoForDomain(now, meshAddr, deviceID, "evil.com"); err != nil {
		t.Fatalf("expected explicit allowlist to accept evil.com, got %v", err)
	}

	validCert, err := SignTonProofV2DeviceCert(priv, walletAddr, meshAddr, deviceID, nftAddr, "ton-mesh.local", now.Unix(), now.Add(time.Hour).Unix())
	if err != nil {
		t.Fatalf("SignTonProofV2DeviceCert valid: %v", err)
	}
	if err := validCert.VerifyCrypto(now, meshAddr, deviceID); err != nil {
		t.Fatalf("expected default allowlist to accept ton-mesh.local, got %v", err)
	}

	skewedIssuedAt := *validCert
	skewedIssuedAt.IssuedAt = validCert.Timestamp - 60
	if err := skewedIssuedAt.VerifyCrypto(now, meshAddr, deviceID); !errors.Is(err, ErrCertInvalidTimeRange) {
		t.Fatalf("expected ErrCertInvalidTimeRange when IssuedAt != Timestamp, got %v", err)
	}

	// Canonical Digest must ignore unsigned WalletStateInit and formatting differences.
	baseDigest := validCert.Digest()
	reformatted := *validCert
	reformatted.WalletStateInit = "unsigned-junk-state-init"
	_, parsedMesh, _ := CanonicalTONAddress(meshAddr)
	reformatted.MeshContract = parsedMesh.StringRaw()
	reformatted.WalletPubKey = "0x" + validCert.WalletPubKey
	if reformatted.Digest() != baseDigest {
		t.Fatalf("expected canonical Digest() to match across formatting and unsigned WalletStateInit")
	}
}

func TestLoginServerCSPAndStateInitMismatchRejected(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	walletPub, walletPriv, _ := ed25519.GenerateKey(rand.Reader)
	otherPub, _, _ := ed25519.GenerateKey(rand.Reader)
	v4Addr, v4StateInit := makeWalletStateInitB64(t, walletPub, wallet.V4R2, wallet.DefaultSubwallet)
	meshAddr := makeAddr(0x71)
	nftAddr := makeAddr(0x72)
	deviceID := makeADNL(0x73)

	srv, err := NewLoginServer(LoginServerConfig{
		ListenAddr:     "127.0.0.1:0",
		MeshContract:   meshAddr,
		DeviceADNLID:   deviceID,
		NFTItemAddress: nftAddr,
		TTL:            24 * time.Hour,
		Clock:          func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewLoginServer: %v", err)
	}
	if err := srv.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() { _ = srv.Close() }()

	resp, err := http.Get(srv.URL() + "/")
	if err != nil {
		t.Fatalf("GET /: %v", err)
	}
	_ = resp.Body.Close()
	if csp := resp.Header.Get("Content-Security-Policy"); csp == "" {
		t.Fatalf("expected Content-Security-Policy header on GET /")
	}

	ch := srv.Challenge()
	signedCert, err := SignTonProofV2DeviceCert(walletPriv, v4Addr.String(), meshAddr, deviceID, nftAddr, srv.Addr(), now.Unix(), ch.ExpiresAt)
	if err != nil {
		t.Fatalf("SignTonProofV2DeviceCert: %v", err)
	}

	// Reject corrupted state_init even when WalletPubKey is provided.
	badSIBody, _ := json.Marshal(loginCompleteRequest{
		WalletAddress:   v4Addr.String(),
		WalletPubKey:    hex.EncodeToString(walletPub),
		WalletStateInit: "not-valid-boc!!!",
		Domain:          signedCert.Domain,
		Timestamp:       signedCert.Timestamp,
		Payload:         signedCert.Payload,
		Signature:       signedCert.Signature,
		CSRFToken:       ch.CSRFToken,
	})
	badSIResp, err := http.Post(srv.URL()+"/api/complete", "application/json", bytes.NewReader(badSIBody))
	if err != nil {
		t.Fatalf("POST bad state_init: %v", err)
	}
	_ = badSIResp.Body.Close()
	if badSIResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid state_init with pubkey present, got %d", badSIResp.StatusCode)
	}

	// Reject mismatched WalletPubKey vs valid WalletStateInit.
	mismatchBody, _ := json.Marshal(loginCompleteRequest{
		WalletAddress:   v4Addr.String(),
		WalletPubKey:    hex.EncodeToString(otherPub),
		WalletStateInit: v4StateInit,
		Domain:          signedCert.Domain,
		Timestamp:       signedCert.Timestamp,
		Payload:         signedCert.Payload,
		Signature:       signedCert.Signature,
		CSRFToken:       ch.CSRFToken,
	})
	mismatchResp, err := http.Post(srv.URL()+"/api/complete", "application/json", bytes.NewReader(mismatchBody))
	if err != nil {
		t.Fatalf("POST mismatched pubkey: %v", err)
	}
	_ = mismatchResp.Body.Close()
	if mismatchResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 on pubkey/state_init mismatch, got %d", mismatchResp.StatusCode)
	}
}
