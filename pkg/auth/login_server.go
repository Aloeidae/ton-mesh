package auth

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/Aloeidae/ton-mesh/pkg/types"
)

const (
	DefaultLoginListenAddr       = "127.0.0.1:19448"
	DefaultLoginTTL              = 720 * time.Hour
	DefaultTonConnectManifestURL = "https://raw.githubusercontent.com/Aloeidae/ton-mesh/main/tonconnect-manifest.json"

	maxLoginBodyBytes = 16 * 1024
)

//go:embed login.html
var loginPageHTML []byte

type LoginChallenge struct {
	MeshContract   string `json:"mesh_contract"`
	DeviceADNLID   string `json:"device_adnl_id"`
	NFTItemAddress string `json:"nft_item_address"`
	ExpiresAt      int64  `json:"expires_at"`
	Payload        string `json:"payload"`
	ManifestURL    string `json:"manifest_url"`
	CSRFToken      string `json:"csrf_token"`
}

type loginCompleteRequest struct {
	WalletAddress   string `json:"wallet_address"`
	WalletPubKey    string `json:"wallet_pubkey"`
	WalletStateInit string `json:"wallet_state_init,omitempty"`
	Domain          string `json:"domain"`
	Timestamp       int64  `json:"timestamp"`
	Payload         string `json:"payload"`
	Signature       string `json:"signature"`
	CSRFToken       string `json:"csrf_token,omitempty"`
}

type LoginServerConfig struct {
	ListenAddr     string
	MeshContract   string
	DeviceADNLID   types.ADNLID
	NFTItemAddress string
	TTL            time.Duration
	OutPath        string
	ManifestURL    string
	Clock          func() time.Time
}

// LoginServer hosts a local TonConnect UI flow that verifies ton_proof_v2 and saves a DeviceCert.
type LoginServer struct {
	cfg       LoginServerConfig
	challenge LoginChallenge
	clock     func() time.Time

	ln     net.Listener
	srv    *http.Server
	doneCh chan *DeviceCert

	mu        sync.Mutex
	completed bool
	closed    bool
}

func NewLoginServer(cfg LoginServerConfig) (*LoginServer, error) {
	if cfg.DeviceADNLID.IsZero() {
		return nil, errors.New("auth: zero device ADNL ID")
	}
	canonMesh, _, err := CanonicalTONAddress(cfg.MeshContract)
	if err != nil {
		return nil, fmt.Errorf("%w: mesh_contract: %v", ErrCertInvalidAddress, err)
	}
	canonNFT, _, err := CanonicalTONAddress(cfg.NFTItemAddress)
	if err != nil {
		return nil, fmt.Errorf("%w: nft_item_address: %v", ErrCertInvalidAddress, err)
	}
	if strings.TrimSpace(cfg.ListenAddr) == "" {
		cfg.ListenAddr = DefaultLoginListenAddr
	}
	if cfg.TTL <= 0 {
		cfg.TTL = DefaultLoginTTL
	}
	if strings.TrimSpace(cfg.ManifestURL) == "" {
		cfg.ManifestURL = DefaultTonConnectManifestURL
	}
	clock := cfg.Clock
	if clock == nil {
		clock = time.Now
	}

	now := clock().UTC()
	expiresAt := now.Add(cfg.TTL).Unix()
	payload, err := FormatTonProofPayload(canonMesh, cfg.DeviceADNLID, canonNFT, expiresAt)
	if err != nil {
		return nil, err
	}

	var csrfRaw [32]byte
	if _, err := io.ReadFull(rand.Reader, csrfRaw[:]); err != nil {
		return nil, fmt.Errorf("auth: generate login csrf token: %w", err)
	}

	cfg.MeshContract = canonMesh
	cfg.NFTItemAddress = canonNFT

	ls := &LoginServer{
		cfg:   cfg,
		clock: clock,
		challenge: LoginChallenge{
			MeshContract:   canonMesh,
			DeviceADNLID:   cfg.DeviceADNLID.Hex(),
			NFTItemAddress: canonNFT,
			ExpiresAt:      expiresAt,
			Payload:        payload,
			ManifestURL:    cfg.ManifestURL,
			CSRFToken:      hex.EncodeToString(csrfRaw[:]),
		},
		doneCh: make(chan *DeviceCert, 1),
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/", ls.handleIndex)
	mux.HandleFunc("/api/challenge", ls.handleChallenge)
	mux.HandleFunc("/api/complete", ls.handleComplete)

	ls.srv = &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
	}
	return ls, nil
}

func (s *LoginServer) Start(ctx context.Context) error {
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", s.cfg.ListenAddr)
	if err != nil {
		return fmt.Errorf("auth: listen login server %s: %w", s.cfg.ListenAddr, err)
	}
	s.ln = ln

	go func() {
		_ = s.srv.Serve(ln)
	}()
	go func() {
		<-ctx.Done()
		_ = s.Close()
	}()
	return nil
}

func (s *LoginServer) Addr() string {
	if s.ln == nil {
		return ""
	}
	return s.ln.Addr().String()
}

func (s *LoginServer) URL() string {
	addr := s.Addr()
	if addr == "" {
		return ""
	}
	return "http://" + addr
}

func (s *LoginServer) Challenge() LoginChallenge {
	return s.challenge
}

func (s *LoginServer) Wait(ctx context.Context) (*DeviceCert, error) {
	select {
	case cert := <-s.doneCh:
		return cert, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (s *LoginServer) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	s.mu.Unlock()

	shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	err := s.srv.Shutdown(shutCtx)
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

func (s *LoginServer) handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	if !isAllowedLoopbackHost(r.Host) {
		http.Error(w, "forbidden host", http.StatusForbidden)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Content-Security-Policy", "default-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'; object-src 'none'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline' https://unpkg.com https://cdn.jsdelivr.net; connect-src 'self' https: wss:; img-src 'self' data: https:")
	_, _ = w.Write(loginPageHTML)
}

func (s *LoginServer) handleChallenge(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !isAllowedLoopbackHost(r.Host) {
		writeLoginJSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": "forbidden host"})
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_ = json.NewEncoder(w).Encode(s.challenge)
}

func (s *LoginServer) handleComplete(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeLoginJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "method not allowed"})
		return
	}
	if !isAllowedLoopbackHost(r.Host) {
		writeLoginJSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": "forbidden host"})
		return
	}
	if origin := strings.TrimSpace(r.Header.Get("Origin")); origin != "" {
		if !isAllowedLoopbackOrigin(origin, s.Addr()) {
			writeLoginJSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": "forbidden origin"})
			return
		}
	}
	mediaType, _, ctErr := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if ctErr != nil || mediaType != "application/json" {
		writeLoginJSON(w, http.StatusUnsupportedMediaType, map[string]any{"ok": false, "error": "Content-Type must be application/json"})
		return
	}

	body, err := io.ReadAll(io.LimitReader(r.Body, maxLoginBodyBytes+1))
	if err != nil {
		writeLoginJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "failed to read request body"})
		return
	}
	if len(body) > maxLoginBodyBytes {
		writeLoginJSON(w, http.StatusRequestEntityTooLarge, map[string]any{"ok": false, "error": "request body too large"})
		return
	}

	var req loginCompleteRequest
	if err := json.Unmarshal(body, &req); err != nil {
		writeLoginJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid JSON payload"})
		return
	}

	hdrToken := strings.TrimSpace(r.Header.Get("X-Ton-Mesh-CSRF"))
	bodyToken := strings.TrimSpace(req.CSRFToken)
	csrfToken := bodyToken
	if csrfToken == "" {
		csrfToken = hdrToken
	}
	if hdrToken != "" && bodyToken != "" && subtle.ConstantTimeCompare([]byte(hdrToken), []byte(bodyToken)) != 1 {
		writeLoginJSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": "mismatched session CSRF token"})
		return
	}
	if subtle.ConstantTimeCompare([]byte(csrfToken), []byte(s.challenge.CSRFToken)) != 1 {
		writeLoginJSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": "invalid or missing session CSRF token"})
		return
	}

	if req.Payload != s.challenge.Payload {
		writeLoginJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "signed payload does not match challenge"})
		return
	}

	canonWallet, parsedWallet, err := CanonicalTONAddress(req.WalletAddress)
	if err != nil {
		writeLoginJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": fmt.Sprintf("invalid wallet address: %v", err)})
		return
	}

	walletPubHex := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(req.WalletPubKey)), "0x")
	walletStateInit := strings.TrimSpace(req.WalletStateInit)
	if walletStateInit != "" {
		extractedPub, _, err := VerifyWalletStateInit(parsedWallet, walletStateInit)
		if err != nil {
			writeLoginJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": fmt.Sprintf("verify wallet state_init: %v", err)})
			return
		}
		extractedHex := hex.EncodeToString(extractedPub)
		if walletPubHex == "" {
			walletPubHex = extractedHex
		} else if subtle.ConstantTimeCompare([]byte(walletPubHex), []byte(extractedHex)) != 1 {
			writeLoginJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "wallet_pubkey does not match wallet_state_init"})
			return
		}
	}

	cert := &DeviceCert{
		Version:         DeviceCertVersion,
		ProofType:       ProofTypeTonProofV2,
		MeshContract:    s.challenge.MeshContract,
		DeviceADNLID:    s.challenge.DeviceADNLID,
		NFTItemAddress:  s.challenge.NFTItemAddress,
		WalletAddress:   canonWallet,
		WalletPubKey:    walletPubHex,
		WalletStateInit: walletStateInit,
		IssuedAt:        req.Timestamp,
		ExpiresAt:       s.challenge.ExpiresAt,
		Domain:          strings.TrimSpace(req.Domain),
		Timestamp:       req.Timestamp,
		Payload:         req.Payload,
		Signature:       strings.TrimSpace(req.Signature),
	}

	if err := cert.VerifyCrypto(s.clock().UTC(), s.challenge.MeshContract, s.cfg.DeviceADNLID); err != nil {
		writeLoginJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": fmt.Sprintf("certificate verification failed: %v", err)})
		return
	}
	if _, err := cert.MarshalJSONBytes(); err != nil {
		writeLoginJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": fmt.Sprintf("certificate exceeds size limit: %v", err)})
		return
	}

	s.mu.Lock()
	if s.completed {
		s.mu.Unlock()
		writeLoginJSON(w, http.StatusConflict, map[string]any{"ok": false, "error": "login already completed"})
		return
	}
	if s.cfg.OutPath != "" {
		if err := SaveDeviceCert(s.cfg.OutPath, cert); err != nil {
			s.mu.Unlock()
			writeLoginJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": fmt.Sprintf("save certificate: %v", err)})
			return
		}
	}
	s.completed = true
	s.mu.Unlock()

	writeLoginJSON(w, http.StatusOK, map[string]any{
		"ok":             true,
		"out_path":       s.cfg.OutPath,
		"wallet_address": cert.WalletAddress,
		"expires_at":     cert.ExpiresAt,
	})

	select {
	case s.doneCh <- cert:
	default:
	}
}

func isAllowedLoopbackHost(rawHost string) bool {
	h := strings.TrimSpace(rawHost)
	if h == "" {
		return false
	}
	if host, _, err := net.SplitHostPort(h); err == nil {
		h = host
	} else {
		h = strings.TrimPrefix(strings.TrimSuffix(h, "]"), "[")
	}
	switch strings.ToLower(h) {
	case "127.0.0.1", "localhost", "::1":
		return true
	default:
		return false
	}
}

func isAllowedLoopbackOrigin(origin, listenAddr string) bool {
	u, err := url.Parse(origin)
	if err != nil || u.Scheme != "http" || u.Host == "" {
		return false
	}
	if !isAllowedLoopbackHost(u.Host) {
		return false
	}
	if listenAddr != "" {
		if _, srvPort, err := net.SplitHostPort(listenAddr); err == nil && srvPort != "" {
			if u.Port() != srvPort {
				return false
			}
		}
	}
	return true
}

func writeLoginJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}
