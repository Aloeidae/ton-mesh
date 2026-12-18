package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Aloeidae/ton-mesh/pkg/acl"
	"github.com/Aloeidae/ton-mesh/pkg/auth"
	"github.com/Aloeidae/ton-mesh/pkg/config"
	"github.com/Aloeidae/ton-mesh/pkg/daemon"
	"github.com/Aloeidae/ton-mesh/pkg/discovery"
	"github.com/Aloeidae/ton-mesh/pkg/identity"
	"github.com/xssnick/tonutils-go/address"
)

func TestCLIVersionKeygenAndInit(t *testing.T) {
	var out, errOut bytes.Buffer

	if code := run([]string{"version"}, &out, &errOut); code != 0 {
		t.Fatalf("version exit code = %d, stderr=%s", code, errOut.String())
	}
	if !strings.Contains(out.String(), "ton-mesh v"+appVersion) {
		t.Fatalf("unexpected version output: %s", out.String())
	}

	tmpDir := t.TempDir()
	keyPath := filepath.Join(tmpDir, "node.key")
	out.Reset()
	errOut.Reset()
	if code := run([]string{"keygen", "--out", keyPath}, &out, &errOut); code != 0 {
		t.Fatalf("keygen exit code = %d, stderr=%s", code, errOut.String())
	}
	if !strings.Contains(out.String(), "ADNL ID:") || !strings.Contains(out.String(), "Mesh IP:") {
		t.Fatalf("unexpected keygen output: %s", out.String())
	}
	if _, err := identity.LoadFromFile(keyPath); err != nil {
		t.Fatalf("saved keyfile invalid: %v", err)
	}

	out.Reset()
	errOut.Reset()
	if code := run([]string{"keygen", "--out", keyPath}, &out, &errOut); code == 0 {
		t.Fatalf("expected non-zero exit when overwriting keyfile without --force")
	}

	cfgPath := filepath.Join(tmpDir, "ton-mesh.yaml")
	keyPath2 := filepath.Join(tmpDir, "node2.key")
	out.Reset()
	errOut.Reset()
	if code := run([]string{
		"init",
		"--out", cfgPath,
		"--name", "gpu-1.myteam.ton",
		"--mesh", "myteam.ton",
		"--acl-contract", "EQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAM9c",
		"--key", keyPath2,
		"--gen-key",
	}, &out, &errOut); code != 0 {
		t.Fatalf("init exit code = %d, stderr=%s", code, errOut.String())
	}

	loaded, err := config.Load(cfgPath)
	if err != nil {
		t.Fatalf("config.Load: %v", err)
	}
	if loaded.NodeName != "gpu-1.myteam.ton" || loaded.ACL.Mode != config.ACLModeTONContract {
		t.Fatalf("unexpected initialized config: %+v", loaded)
	}
	if _, err := os.Stat(keyPath2); err != nil {
		t.Fatalf("expected --gen-key to create %s: %v", keyPath2, err)
	}
}

func TestCLIStatusPeersAndPingAgainstLiveDaemons(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	idA, _ := identity.Generate()
	idB, _ := identity.Generate()
	memDisc := discovery.NewMemoryDiscovery()
	openACL := acl.NewStaticACL(acl.WithOpenMode(true))

	dA, err := daemon.New(&config.Config{
		MeshName:    "cli.ton",
		NodeName:    "alpha.cli.ton",
		ListenAddr:  "127.0.0.1:0",
		ControlAddr: "127.0.0.1:0",
	}, daemon.WithIdentity(idA), daemon.WithACLProvider(openACL), daemon.WithDiscoveryProvider(memDisc))
	if err != nil {
		t.Fatalf("New dA: %v", err)
	}
	defer func() { _ = dA.Close() }()

	dB, err := daemon.New(&config.Config{
		MeshName:   "cli.ton",
		NodeName:   "beta.cli.ton",
		ListenAddr: "127.0.0.1:0",
	}, daemon.WithIdentity(idB), daemon.WithACLProvider(openACL), daemon.WithDiscoveryProvider(memDisc))
	if err != nil {
		t.Fatalf("New dB: %v", err)
	}
	defer func() { _ = dB.Close() }()

	if err := dA.Start(ctx); err != nil {
		t.Fatalf("Start dA: %v", err)
	}
	if err := dB.Start(ctx); err != nil {
		t.Fatalf("Start dB: %v", err)
	}
	_ = dA.DiscoverNow(ctx)

	ctrlURL := "http://" + dA.ControlAddr()

	var out, errOut bytes.Buffer
	if code := run([]string{"status", "--control", ctrlURL}, &out, &errOut); code != 0 {
		t.Fatalf("status failed (%d): %s", code, errOut.String())
	}
	if !strings.Contains(out.String(), idA.ADNLID.Hex()) || !strings.Contains(out.String(), "alpha.cli.ton") {
		t.Fatalf("unexpected status output:\n%s", out.String())
	}

	out.Reset()
	errOut.Reset()
	if code := run([]string{"ping", "beta.cli.ton", "--count", "2", "--control", ctrlURL}, &out, &errOut); code != 0 {
		t.Fatalf("ping failed (%d): %s\nstdout:\n%s", code, errOut.String(), out.String())
	}
	if !strings.Contains(out.String(), "2 transmitted, 2 received, 0% packet loss") {
		t.Fatalf("unexpected ping output:\n%s", out.String())
	}

	out.Reset()
	errOut.Reset()
	if code := run([]string{"peers", "--control", ctrlURL}, &out, &errOut); code != 0 {
		t.Fatalf("peers failed (%d): %s", code, errOut.String())
	}
	if !strings.Contains(out.String(), "NAME") || !strings.Contains(out.String(), "beta.cli.ton") || !strings.Contains(out.String(), idB.ADNLID.ShortHex()) {
		t.Fatalf("unexpected peers table:\n%s", out.String())
	}
}

func TestCLIACLHash(t *testing.T) {
	tmpDir := t.TempDir()
	keyPath := filepath.Join(tmpDir, "peer.key")
	id, err := identity.Generate()
	if err != nil {
		t.Fatalf("identity.Generate: %v", err)
	}
	if err := id.SaveToFile(keyPath); err != nil {
		t.Fatalf("SaveToFile: %v", err)
	}

	salt := "my-mesh-secret"
	want := acl.BlindADNLID(id.ADNLID, []byte(salt)).Hex()

	var out, errOut bytes.Buffer
	if code := run([]string{"acl-hash", "--adnl", id.ADNLID.Hex(), "--salt", salt}, &out, &errOut); code != 0 {
		t.Fatalf("acl-hash --adnl failed (%d): %s", code, errOut.String())
	}
	if !strings.Contains(out.String(), want) || !strings.Contains(out.String(), "0x"+want) {
		t.Fatalf("unexpected acl-hash output:\n%s", out.String())
	}

	out.Reset()
	errOut.Reset()
	if code := run([]string{"acl-hash", "--pubkey", hex.EncodeToString(id.PublicKey), "--salt", salt, "--raw"}, &out, &errOut); code != 0 {
		t.Fatalf("acl-hash --pubkey failed (%d): %s", code, errOut.String())
	}
	if strings.TrimSpace(out.String()) != want {
		t.Fatalf("acl-hash --pubkey --raw = %q, want %q", strings.TrimSpace(out.String()), want)
	}

	out.Reset()
	errOut.Reset()
	if code := run([]string{"acl-hash", "--key", keyPath, "--salt-hex", hex.EncodeToString([]byte(salt)), "--raw"}, &out, &errOut); code != 0 {
		t.Fatalf("acl-hash --key --salt-hex failed (%d): %s", code, errOut.String())
	}
	if strings.TrimSpace(out.String()) != want {
		t.Fatalf("acl-hash --key --salt-hex = %q, want %q", strings.TrimSpace(out.String()), want)
	}

	out.Reset()
	errOut.Reset()
	if code := run([]string{"acl-hash", "--adnl", id.ADNLID.Hex()}, &out, &errOut); code == 0 {
		t.Fatalf("expected non-zero exit when --salt is omitted")
	}
}

func TestCLIExposeAndConnectEndToEnd(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprintf(w, "cli-tunnel:%s", r.URL.Path)
	}))
	defer backend.Close()
	targetAddr := strings.TrimPrefix(backend.URL, "http://")

	tmpDir := t.TempDir()
	srvKey := filepath.Join(tmpDir, "srv.key")
	cliKey := filepath.Join(tmpDir, "cli.key")
	badKey := filepath.Join(tmpDir, "bad.key")

	srvID, _ := identity.Generate()
	cliID, _ := identity.Generate()
	badID, _ := identity.Generate()
	_ = srvID.SaveToFile(srvKey)
	_ = cliID.SaveToFile(cliKey)
	_ = badID.SaveToFile(badKey)

	aclPath := filepath.Join(tmpDir, "static.yaml")
	aclDoc := fmt.Sprintf("allowed_peers:\n  - adnl_id: %s\n    name: laptop\n", cliID.ADNLID.Hex())
	if err := os.WriteFile(aclPath, []byte(aclDoc), 0o600); err != nil {
		t.Fatalf("write static.yaml: %v", err)
	}

	// Missing ACL flag fails closed.
	var noACLOut, noACLErr bytes.Buffer
	if err := runExpose(ctx, []string{"--target", targetAddr, "--listen", "127.0.0.1:0", "--key", srvKey}, &noACLOut, &noACLErr, nil); err == nil {
		t.Fatalf("expected expose without ACL flags to fail closed")
	}

	exposeCtx, exposeCancel := context.WithCancel(ctx)
	defer exposeCancel()
	exposeReady := make(chan string, 1)
	exposeErrCh := make(chan error, 1)
	var expOut, expErr bytes.Buffer
	go func() {
		exposeErrCh <- runExpose(exposeCtx, []string{
			"--target", targetAddr,
			"--listen", "127.0.0.1:0",
			"--key", srvKey,
			"--acl", aclPath,
			"--domain", "api.myteam.ton",
			"--pqc",
		}, &expOut, &expErr, func(addr string) {
			exposeReady <- addr
		})
	}()

	var exposeAddr string
	select {
	case exposeAddr = <-exposeReady:
	case err := <-exposeErrCh:
		t.Fatalf("runExpose exited early: %v (stderr=%s)", err, expErr.String())
	case <-ctx.Done():
		t.Fatalf("timed out waiting for expose")
	}

	connCtx, connCancel := context.WithCancel(ctx)
	defer connCancel()
	connReady := make(chan string, 1)
	connErrCh := make(chan error, 1)
	var connOut, connErr bytes.Buffer
	go func() {
		connErrCh <- runConnect(connCtx, []string{
			"--remote", exposeAddr,
			"--peer", srvID.ADNLID.Hex(),
			"--listen", "127.0.0.1:0",
			"--key", cliKey,
			"--pqc",
		}, &connOut, &connErr, func(addr string) {
			connReady <- addr
		})
	}()

	var localAddr string
	select {
	case localAddr = <-connReady:
	case err := <-connErrCh:
		t.Fatalf("runConnect exited early: %v (stderr=%s)", err, connErr.String())
	case <-ctx.Done():
		t.Fatalf("timed out waiting for connect")
	}

	httpClient := &http.Client{Timeout: 3 * time.Second}
	resp, err := httpClient.Get("http://" + localAddr + "/health")
	if err != nil {
		t.Fatalf("GET via CLI expose/connect tunnel: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if string(body) != "cli-tunnel:/health" {
		t.Fatalf("got %q, want cli-tunnel:/health", string(body))
	}

	// Unauthorized client tunnel fails to forward traffic.
	badCtx, badCancel := context.WithCancel(ctx)
	defer badCancel()
	badReady := make(chan string, 1)
	badErrCh := make(chan error, 1)
	var badOut, badErr bytes.Buffer
	go func() {
		badErrCh <- runConnect(badCtx, []string{
			"--remote", exposeAddr,
			"--peer", srvID.ADNLID.Hex(),
			"--listen", "127.0.0.1:0",
			"--key", badKey,
			"--pqc",
		}, &badOut, &badErr, func(addr string) {
			badReady <- addr
		})
	}()

	var badLocalAddr string
	select {
	case badLocalAddr = <-badReady:
	case err := <-badErrCh:
		t.Fatalf("unauthorized runConnect failed to bind: %v", err)
	case <-ctx.Done():
		t.Fatalf("timed out waiting for unauthorized connect")
	}

	if respBad, err := httpClient.Get("http://" + badLocalAddr + "/health"); err == nil {
		_ = respBad.Body.Close()
		t.Fatalf("expected unauthorized client request to fail, got HTTP %d", respBad.StatusCode)
	}

	badCancel()
	connCancel()
	exposeCancel()
	<-badErrCh
	<-connErrCh
	<-exposeErrCh
}

func TestCLIExposeAndConnectQUIC(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprintf(w, "cli-quic:%s", r.URL.Path)
	}))
	defer backend.Close()
	targetAddr := strings.TrimPrefix(backend.URL, "http://")

	tmpDir := t.TempDir()
	srvKey := filepath.Join(tmpDir, "srv.key")
	cliKey := filepath.Join(tmpDir, "cli.key")
	srvID, _ := identity.Generate()
	cliID, _ := identity.Generate()
	_ = srvID.SaveToFile(srvKey)
	_ = cliID.SaveToFile(cliKey)

	aclPath := filepath.Join(tmpDir, "static.yaml")
	aclDoc := fmt.Sprintf("allowed_peers:\n  - adnl_id: %s\n    name: laptop\n", cliID.ADNLID.Hex())
	if err := os.WriteFile(aclPath, []byte(aclDoc), 0o600); err != nil {
		t.Fatalf("write static.yaml: %v", err)
	}

	exposeCtx, exposeCancel := context.WithCancel(ctx)
	defer exposeCancel()
	exposeReady := make(chan string, 1)
	exposeErrCh := make(chan error, 1)
	var expOut, expErr bytes.Buffer
	go func() {
		exposeErrCh <- runExpose(exposeCtx, []string{
			"--target", targetAddr,
			"--listen", "127.0.0.1:0",
			"--transport", "quic",
			"--key", srvKey,
			"--acl", aclPath,
			"--pqc",
		}, &expOut, &expErr, func(addr string) {
			exposeReady <- addr
		})
	}()

	var exposeAddr string
	select {
	case exposeAddr = <-exposeReady:
	case err := <-exposeErrCh:
		t.Fatalf("runExpose(quic) exited early: %v (stderr=%s)", err, expErr.String())
	case <-ctx.Done():
		t.Fatalf("timed out waiting for expose(quic)")
	}

	connCtx, connCancel := context.WithCancel(ctx)
	defer connCancel()
	connReady := make(chan string, 1)
	connErrCh := make(chan error, 1)
	var connOut, connErr bytes.Buffer
	go func() {
		connErrCh <- runConnect(connCtx, []string{
			"--remote", exposeAddr,
			"--peer", srvID.ADNLID.Hex(),
			"--listen", "127.0.0.1:0",
			"--transport", "quic",
			"--key", cliKey,
			"--pqc",
		}, &connOut, &connErr, func(addr string) {
			connReady <- addr
		})
	}()

	var localAddr string
	select {
	case localAddr = <-connReady:
	case err := <-connErrCh:
		t.Fatalf("runConnect(quic) exited early: %v (stderr=%s)", err, connErr.String())
	case <-ctx.Done():
		t.Fatalf("timed out waiting for connect(quic)")
	}

	resp, err := (&http.Client{Timeout: 4 * time.Second}).Get("http://" + localAddr + "/status")
	if err != nil {
		t.Fatalf("GET via CLI QUIC tunnel: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if string(body) != "cli-quic:/status" {
		t.Fatalf("got %q, want cli-quic:/status", string(body))
	}

	connCancel()
	exposeCancel()
	<-connErrCh
	<-exposeErrCh
}

func TestCLICertSignAndLogin(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	tmpDir := t.TempDir()
	deviceKeyPath := filepath.Join(tmpDir, "device.key")
	deviceID, err := identity.Generate()
	if err != nil {
		t.Fatalf("identity.Generate: %v", err)
	}
	if err := deviceID.SaveToFile(deviceKeyPath); err != nil {
		t.Fatalf("SaveToFile: %v", err)
	}

	walletPub, walletPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}
	meshAddr := address.NewAddress(0, 0, bytes.Repeat([]byte{0x11}, 32)).Bounce(true).Testnet(false).String()
	nftAddr := address.NewAddress(0, 0, bytes.Repeat([]byte{0x22}, 32)).Bounce(true).Testnet(false).String()
	walletAddr := address.NewAddress(0, 0, bytes.Repeat([]byte{0x33}, 32)).Bounce(true).Testnet(false).String()

	// Test cert-sign CLI with direct_ed25519.
	certPath := filepath.Join(tmpDir, "direct-cert.json")
	var out, errOut bytes.Buffer
	if code := run([]string{
		"cert-sign",
		"--key", deviceKeyPath,
		"--acl-contract", meshAddr,
		"--nft", nftAddr,
		"--wallet", walletAddr,
		"--wallet-seed-hex", hex.EncodeToString(walletPriv.Seed()),
		"--ttl", "24h",
		"--out", certPath,
	}, &out, &errOut); code != 0 {
		t.Fatalf("cert-sign failed (%d): %s", code, errOut.String())
	}
	loadedCert, err := auth.LoadDeviceCert(certPath)
	if err != nil {
		t.Fatalf("LoadDeviceCert: %v", err)
	}
	if err := loadedCert.VerifyCrypto(time.Now().UTC(), meshAddr, deviceID.ADNLID); err != nil {
		t.Fatalf("cert-sign VerifyCrypto: %v", err)
	}

	// Test login CLI local server flow.
	loginOutPath := filepath.Join(tmpDir, "login-cert.json")
	loginReady := make(chan string, 1)
	loginErrCh := make(chan error, 1)
	var loginOut, loginErr bytes.Buffer
	go func() {
		loginErrCh <- runLogin(ctx, []string{
			"--key", deviceKeyPath,
			"--acl-contract", meshAddr,
			"--nft", nftAddr,
			"--out", loginOutPath,
			"--listen", "127.0.0.1:0",
			"--no-open",
		}, &loginOut, &loginErr, func(u string) {
			loginReady <- u
		})
	}()

	var loginURL string
	select {
	case loginURL = <-loginReady:
	case err := <-loginErrCh:
		t.Fatalf("runLogin exited early: %v (stderr=%s)", err, loginErr.String())
	case <-ctx.Done():
		t.Fatalf("timed out waiting for login server")
	}

	chResp, err := http.Get(loginURL + "/api/challenge")
	if err != nil || chResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/challenge: resp=%v err=%v", chResp, err)
	}
	var ch auth.LoginChallenge
	if err := json.NewDecoder(chResp.Body).Decode(&ch); err != nil {
		t.Fatalf("decode challenge: %v", err)
	}
	_ = chResp.Body.Close()

	now := time.Now().UTC()
	signed, err := auth.SignTonProofV2DeviceCert(walletPriv, walletAddr, meshAddr, deviceID.ADNLID, nftAddr, "127.0.0.1", now.Unix(), ch.ExpiresAt)
	if err != nil {
		t.Fatalf("SignTonProofV2DeviceCert: %v", err)
	}
	reqBody, _ := json.Marshal(map[string]any{
		"wallet_address": walletAddr,
		"wallet_pubkey":  hex.EncodeToString(walletPub),
		"domain":         signed.Domain,
		"timestamp":      signed.Timestamp,
		"payload":        signed.Payload,
		"signature":      signed.Signature,
		"csrf_token":     ch.CSRFToken,
	})
	postReq, err := http.NewRequest(http.MethodPost, loginURL+"/api/complete", bytes.NewReader(reqBody))
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	postReq.Header.Set("Content-Type", "application/json")
	postReq.Header.Set("X-Ton-Mesh-CSRF", ch.CSRFToken)
	postResp, err := http.DefaultClient.Do(postReq)
	if err != nil || postResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /api/complete: resp=%v err=%v", postResp, err)
	}
	_ = postResp.Body.Close()

	if err := <-loginErrCh; err != nil {
		t.Fatalf("runLogin returned error: %v", err)
	}
	savedLoginCert, err := auth.LoadDeviceCert(loginOutPath)
	if err != nil {
		t.Fatalf("LoadDeviceCert(login): %v", err)
	}
	if err := savedLoginCert.VerifyCrypto(time.Now().UTC(), meshAddr, deviceID.ADNLID); err != nil {
		t.Fatalf("saved login cert invalid: %v", err)
	}
}

func TestReorderFlagsBeforePositionalConsumesDashValues(t *testing.T) {
	args := []string{"beta.cli.ton", "--token", "-secret-val", "--count", "-1", "--json"}
	got := reorderFlagsBeforePositional(args, map[string]bool{"json": true})
	want := []string{"--token", "-secret-val", "--count", "-1", "--json", "beta.cli.ton"}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got[%d] = %q, want %q (full=%v)", i, got[i], want[i], got)
		}
	}
}
