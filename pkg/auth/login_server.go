package auth

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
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
}

type loginCompleteRequest struct {
	WalletAddress string `json:"wallet_address"`
	WalletPubKey  string `json:"wallet_pubkey"`
	Domain        string `json:"domain"`
	Timestamp     int64  `json:"timestamp"`
	Payload       string `json:"payload"`
	Signature     string `json:"signature"`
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
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(loginPageHTML)
}

func (s *LoginServer) handleChallenge(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(s.challenge)
}

func (s *LoginServer) handleComplete(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeLoginJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "method not allowed"})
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
	if req.Payload != s.challenge.Payload {
		writeLoginJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "signed payload does not match challenge"})
		return
	}

	canonWallet, _, err := CanonicalTONAddress(req.WalletAddress)
	if err != nil {
		writeLoginJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": fmt.Sprintf("invalid wallet address: %v", err)})
		return
	}

	cert := &DeviceCert{
		Version:        DeviceCertVersion,
		ProofType:      ProofTypeTonProofV2,
		MeshContract:   s.challenge.MeshContract,
		DeviceADNLID:   s.challenge.DeviceADNLID,
		NFTItemAddress: s.challenge.NFTItemAddress,
		WalletAddress:  canonWallet,
		WalletPubKey:   strings.TrimPrefix(strings.ToLower(strings.TrimSpace(req.WalletPubKey)), "0x"),
		IssuedAt:       req.Timestamp,
		ExpiresAt:      s.challenge.ExpiresAt,
		Domain:         strings.TrimSpace(req.Domain),
		Timestamp:      req.Timestamp,
		Payload:        req.Payload,
		Signature:      strings.TrimSpace(req.Signature),
	}

	if err := cert.VerifyCrypto(s.clock().UTC(), s.challenge.MeshContract, s.cfg.DeviceADNLID); err != nil {
		writeLoginJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": fmt.Sprintf("certificate verification failed: %v", err)})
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

func writeLoginJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}
