package discovery

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Aloeidae/ton-mesh/pkg/identity"
	"github.com/Aloeidae/ton-mesh/pkg/types"
)

const (
	maxBootstrapBodyBytes = 64 * 1024
	maxAnnouncementBytes  = 8 * 1024
	maxPeersResponseBytes = 256 * 1024
	defaultPeersPageLimit = 100
	maxPeersPageLimit     = 256
	maxUDPPacketBytes     = 64 * 1024
	maxUDPResponseBytes   = 1200
	defaultUDPWorkers     = 32
)

type BootstrapServer struct {
	store *MemoryDiscovery
	mux   *http.ServeMux

	mu      sync.Mutex
	started bool
	server  *http.Server
	ln      net.Listener
}

func NewBootstrapServer(store *MemoryDiscovery) *BootstrapServer {
	if store == nil {
		store = NewMemoryDiscovery()
	}
	s := &BootstrapServer{
		store: store,
		mux:   http.NewServeMux(),
	}
	s.mux.HandleFunc("/healthz", s.handleHealth)
	s.mux.HandleFunc("/v1/announce", s.handleAnnounce)
	s.mux.HandleFunc("/v1/lookup", s.handleLookup)
	s.mux.HandleFunc("/v1/peers", s.handlePeers)
	return s
}

func (s *BootstrapServer) Store() *MemoryDiscovery {
	return s.store
}

func (s *BootstrapServer) Handler() http.Handler {
	return s.mux
}

func (s *BootstrapServer) Start(ctx context.Context, listenAddr string) error {
	s.mu.Lock()
	if s.started {
		s.mu.Unlock()
		return errors.New("bootstrap server already started")
	}
	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		s.mu.Unlock()
		return fmt.Errorf("listen bootstrap tcp %q: %w", listenAddr, err)
	}

	srv := &http.Server{
		Handler:           s.mux,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	s.started = true
	s.ln = ln
	s.server = srv
	s.mu.Unlock()

	go func() {
		<-ctx.Done()
		shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = s.Close(shutCtx)
	}()

	go func() {
		_ = srv.Serve(ln)
	}()

	return nil
}

func (s *BootstrapServer) Addr() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ln == nil {
		return ""
	}
	return s.ln.Addr().String()
}

func (s *BootstrapServer) URL() string {
	addr := s.Addr()
	if addr == "" {
		return ""
	}
	return "http://" + addr
}

func (s *BootstrapServer) Close(ctx context.Context) error {
	s.mu.Lock()
	srv := s.server
	s.server = nil
	s.ln = nil
	s.started = false
	s.mu.Unlock()

	if srv == nil {
		return nil
	}
	return srv.Shutdown(ctx)
}

func (s *BootstrapServer) handleHealth(w http.ResponseWriter, r *http.Request) {
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("ok\n"))
}

func (s *BootstrapServer) handleAnnounce(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxAnnouncementBytes+1))
	if err != nil {
		http.Error(w, "read body failed", http.StatusBadRequest)
		return
	}
	if len(body) > maxAnnouncementBytes {
		http.Error(w, "announcement too large", http.StatusRequestEntityTooLarge)
		return
	}
	var rec types.EndpointAnnouncement
	if err := json.Unmarshal(body, &rec); err != nil {
		http.Error(w, "invalid json: "+err.Error(), http.StatusBadRequest)
		return
	}
	if err := s.store.Announce(r.Context(), &rec); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *BootstrapServer) handleLookup(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	meshID, err := parseMeshIDHex(r.URL.Query().Get("mesh_id"))
	if err != nil {
		http.Error(w, "invalid mesh_id: "+err.Error(), http.StatusBadRequest)
		return
	}
	adnlID, err := types.ParseADNLID(r.URL.Query().Get("adnl_id"))
	if err != nil {
		http.Error(w, "invalid adnl_id: "+err.Error(), http.StatusBadRequest)
		return
	}
	rec, err := s.store.Lookup(r.Context(), meshID, adnlID)
	if err != nil {
		if errors.Is(err, ErrPeerNotFound) {
			http.Error(w, err.Error(), http.StatusNotFound)
			return
		}
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, rec)
}

func (s *BootstrapServer) handlePeers(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	q := r.URL.Query()
	meshID, err := parseMeshIDHex(q.Get("mesh_id"))
	if err != nil {
		http.Error(w, "invalid mesh_id: "+err.Error(), http.StatusBadRequest)
		return
	}

	offset := 0
	if rawOffset := strings.TrimSpace(q.Get("offset")); rawOffset != "" {
		v, err := strconv.Atoi(rawOffset)
		if err != nil || v < 0 {
			http.Error(w, "invalid offset", http.StatusBadRequest)
			return
		}
		offset = v
	}

	limit := defaultPeersPageLimit
	if rawLimit := strings.TrimSpace(q.Get("limit")); rawLimit != "" {
		v, err := strconv.Atoi(rawLimit)
		if err != nil || v <= 0 {
			http.Error(w, "invalid limit", http.StatusBadRequest)
			return
		}
		if v > maxPeersPageLimit {
			v = maxPeersPageLimit
		}
		limit = v
	}

	peers, err := s.store.DiscoverPeers(r.Context(), meshID)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if offset >= len(peers) {
		writeJSON(w, []*types.EndpointAnnouncement{})
		return
	}
	end := offset + limit
	if end > len(peers) {
		end = len(peers)
	}
	page := peers[offset:end]

	out, err := json.Marshal(page)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	for len(out) > maxPeersResponseBytes && len(page) > 0 {
		page = page[:len(page)/2]
		out, err = json.Marshal(page)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(out)
}

type BootstrapClient struct {
	urls       []string
	httpClient *http.Client
	clock      func() time.Time
}

var _ types.DiscoveryProvider = (*BootstrapClient)(nil)

func NewBootstrapClient(urls []string, httpClient *http.Client) *BootstrapClient {
	clean := make([]string, 0, len(urls))
	for _, u := range urls {
		trimmed := strings.TrimRight(strings.TrimSpace(u), "/")
		if trimmed != "" {
			clean = append(clean, trimmed)
		}
	}
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 5 * time.Second}
	}
	return &BootstrapClient{
		urls:       clean,
		httpClient: httpClient,
		clock:      time.Now,
	}
}

func (c *BootstrapClient) Announce(ctx context.Context, rec *types.EndpointAnnouncement) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := identity.VerifyAnnouncement(rec, c.now()); err != nil {
		return err
	}
	if len(c.urls) == 0 {
		return errors.New("no bootstrap servers configured")
	}

	payload, err := json.Marshal(rec)
	if err != nil {
		return fmt.Errorf("marshal announcement: %w", err)
	}

	var errs []error
	succeeded := 0
	for _, baseURL := range c.urls {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+"/v1/announce", bytes.NewReader(payload))
		if err != nil {
			errs = append(errs, err)
			continue
		}
		req.Header.Set("Content-Type", "application/json")

		resp, err := c.httpClient.Do(req)
		if err != nil {
			errs = append(errs, fmt.Errorf("announce to %s: %w", baseURL, err))
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()

		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			succeeded++
		} else {
			errs = append(errs, fmt.Errorf("announce to %s: status %d: %s", baseURL, resp.StatusCode, strings.TrimSpace(string(body))))
		}
	}
	if succeeded == 0 {
		return errors.Join(errs...)
	}
	return nil
}

func (c *BootstrapClient) Lookup(ctx context.Context, meshID [32]byte, id types.ADNLID) (*types.EndpointAnnouncement, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(c.urls) == 0 {
		return nil, errors.New("no bootstrap servers configured")
	}

	q := url.Values{}
	q.Set("mesh_id", hex.EncodeToString(meshID[:]))
	q.Set("adnl_id", id.Hex())

	var errs []error
	now := c.now()
	for _, baseURL := range c.urls {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+"/v1/lookup?"+q.Encode(), nil)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		resp, err := c.httpClient.Do(req)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, maxBootstrapBodyBytes))
		_ = resp.Body.Close()
		if readErr != nil {
			errs = append(errs, readErr)
			continue
		}
		if resp.StatusCode == http.StatusNotFound {
			continue
		}
		if resp.StatusCode != http.StatusOK {
			errs = append(errs, fmt.Errorf("lookup at %s: status %d", baseURL, resp.StatusCode))
			continue
		}
		var rec types.EndpointAnnouncement
		if err := json.Unmarshal(body, &rec); err != nil {
			errs = append(errs, err)
			continue
		}
		if rec.MeshID != meshID || rec.ADNLID != id {
			errs = append(errs, ErrAnnouncementMeshMismatch)
			continue
		}
		if err := identity.VerifyAnnouncement(&rec, now); err != nil {
			errs = append(errs, err)
			continue
		}
		return &rec, nil
	}
	if len(errs) > 0 {
		return nil, errors.Join(errs...)
	}
	return nil, ErrPeerNotFound
}

func (c *BootstrapClient) DiscoverPeers(ctx context.Context, meshID [32]byte) ([]*types.EndpointAnnouncement, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(c.urls) == 0 {
		return nil, errors.New("no bootstrap servers configured")
	}

	q := url.Values{}
	q.Set("mesh_id", hex.EncodeToString(meshID[:]))

	byID := make(map[types.ADNLID]*types.EndpointAnnouncement)
	var errs []error
	succeeded := 0
	now := c.now()

	for _, baseURL := range c.urls {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+"/v1/peers?"+q.Encode(), nil)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		resp, err := c.httpClient.Do(req)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, maxBootstrapBodyBytes*4))
		_ = resp.Body.Close()
		if readErr != nil {
			errs = append(errs, readErr)
			continue
		}
		if resp.StatusCode != http.StatusOK {
			errs = append(errs, fmt.Errorf("peers at %s: status %d", baseURL, resp.StatusCode))
			continue
		}
		var list []*types.EndpointAnnouncement
		if err := json.Unmarshal(body, &list); err != nil {
			errs = append(errs, err)
			continue
		}
		succeeded++
		for _, rec := range list {
			if rec == nil || rec.MeshID != meshID {
				continue
			}
			if err := identity.VerifyAnnouncement(rec, now); err != nil {
				continue
			}
			if prev, ok := byID[rec.ADNLID]; !ok || rec.Timestamp > prev.Timestamp {
				byID[rec.ADNLID] = rec
			}
		}
	}

	if succeeded == 0 && len(errs) > 0 {
		return nil, errors.Join(errs...)
	}

	out := make([]*types.EndpointAnnouncement, 0, len(byID))
	for _, rec := range byID {
		out = append(out, rec)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].ADNLID.Hex() < out[j].ADNLID.Hex()
	})
	return out, nil
}

func (c *BootstrapClient) now() time.Time {
	if c.clock != nil {
		return c.clock().UTC()
	}
	return time.Now().UTC()
}

type udpRequest struct {
	Op           string                      `json:"op"`
	MeshIDHex    string                      `json:"mesh_id,omitempty"`
	ADNLIDHex    string                      `json:"adnl_id,omitempty"`
	Announcement *types.EndpointAnnouncement `json:"announcement,omitempty"`
}

type udpResponse struct {
	OK           bool                          `json:"ok"`
	Error        string                        `json:"error,omitempty"`
	NotFound     bool                          `json:"not_found,omitempty"`
	Announcement *types.EndpointAnnouncement   `json:"announcement,omitempty"`
	Peers        []*types.EndpointAnnouncement `json:"peers,omitempty"`
}

type UDPBootstrapServer struct {
	store *MemoryDiscovery

	mu   sync.Mutex
	conn net.PacketConn
}

func NewUDPBootstrapServer(store *MemoryDiscovery) *UDPBootstrapServer {
	if store == nil {
		store = NewMemoryDiscovery()
	}
	return &UDPBootstrapServer{store: store}
}

func (u *UDPBootstrapServer) Start(ctx context.Context, listenAddr string) error {
	conn, err := net.ListenPacket("udp", listenAddr)
	if err != nil {
		return fmt.Errorf("listen bootstrap udp %q: %w", listenAddr, err)
	}

	u.mu.Lock()
	u.conn = conn
	u.mu.Unlock()

	go func() {
		<-ctx.Done()
		_ = conn.Close()
	}()

	go u.serveLoop(ctx, conn)
	return nil
}

func (u *UDPBootstrapServer) Addr() string {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.conn == nil {
		return ""
	}
	return u.conn.LocalAddr().String()
}

func (u *UDPBootstrapServer) Close() error {
	u.mu.Lock()
	conn := u.conn
	u.conn = nil
	u.mu.Unlock()
	if conn == nil {
		return nil
	}
	return conn.Close()
}

func (u *UDPBootstrapServer) serveLoop(ctx context.Context, conn net.PacketConn) {
	buf := make([]byte, maxUDPPacketBytes)
	sem := make(chan struct{}, defaultUDPWorkers)
	for {
		n, remoteAddr, err := conn.ReadFrom(buf)
		if err != nil {
			return
		}
		packet := append([]byte(nil), buf[:n]...)
		select {
		case sem <- struct{}{}:
			go func(pkt []byte, dst net.Addr) {
				defer func() { <-sem }()
				resp := u.handlePacket(ctx, pkt)
				out, err := json.Marshal(resp)
				if err != nil || len(out) > maxUDPResponseBytes {
					return
				}
				_, _ = conn.WriteTo(out, dst)
			}(packet, remoteAddr)
		default:
			// Drop packet when verification workers are saturated.
		}
	}
}

func (u *UDPBootstrapServer) handlePacket(ctx context.Context, data []byte) udpResponse {
	var req udpRequest
	if err := json.Unmarshal(data, &req); err != nil {
		return udpResponse{Error: "invalid json: " + err.Error()}
	}

	switch req.Op {
	case "announce":
		if err := u.store.Announce(ctx, req.Announcement); err != nil {
			return udpResponse{Error: err.Error()}
		}
		return udpResponse{OK: true}

	case "lookup":
		meshID, err := parseMeshIDHex(req.MeshIDHex)
		if err != nil {
			return udpResponse{Error: "invalid mesh_id: " + err.Error()}
		}
		adnlID, err := types.ParseADNLID(req.ADNLIDHex)
		if err != nil {
			return udpResponse{Error: "invalid adnl_id: " + err.Error()}
		}
		rec, err := u.store.Lookup(ctx, meshID, adnlID)
		if err != nil {
			if errors.Is(err, ErrPeerNotFound) {
				return udpResponse{NotFound: true, Error: err.Error()}
			}
			return udpResponse{Error: err.Error()}
		}
		return udpResponse{OK: true, Announcement: rec}

	case "discover":
		meshID, err := parseMeshIDHex(req.MeshIDHex)
		if err != nil {
			return udpResponse{Error: "invalid mesh_id: " + err.Error()}
		}
		peers, err := u.store.DiscoverPeers(ctx, meshID)
		if err != nil {
			return udpResponse{Error: err.Error()}
		}
		return fitUDPDiscoverResponse(peers)

	default:
		return udpResponse{Error: "unknown op: " + req.Op}
	}
}

func fitUDPDiscoverResponse(peers []*types.EndpointAnnouncement) udpResponse {
	fitted := make([]*types.EndpointAnnouncement, 0, len(peers))
	for _, p := range peers {
		candidate := append(fitted, p)
		b, err := json.Marshal(udpResponse{OK: true, Peers: candidate})
		if err != nil || len(b) > maxUDPResponseBytes {
			break
		}
		fitted = candidate
	}
	return udpResponse{OK: true, Peers: fitted}
}

type UDPBootstrapClient struct {
	serverAddr string
	timeout    time.Duration
	clock      func() time.Time
}

var _ types.DiscoveryProvider = (*UDPBootstrapClient)(nil)

func NewUDPBootstrapClient(serverAddr string, timeout time.Duration) *UDPBootstrapClient {
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	return &UDPBootstrapClient{
		serverAddr: serverAddr,
		timeout:    timeout,
		clock:      time.Now,
	}
}

func (c *UDPBootstrapClient) Announce(ctx context.Context, rec *types.EndpointAnnouncement) error {
	if err := identity.VerifyAnnouncement(rec, c.now()); err != nil {
		return err
	}
	resp, err := c.exchange(ctx, udpRequest{
		Op:           "announce",
		Announcement: rec,
	})
	if err != nil {
		return err
	}
	if !resp.OK {
		return errors.New(resp.Error)
	}
	return nil
}

func (c *UDPBootstrapClient) Lookup(ctx context.Context, meshID [32]byte, id types.ADNLID) (*types.EndpointAnnouncement, error) {
	resp, err := c.exchange(ctx, udpRequest{
		Op:        "lookup",
		MeshIDHex: hex.EncodeToString(meshID[:]),
		ADNLIDHex: id.Hex(),
	})
	if err != nil {
		return nil, err
	}
	if resp.NotFound {
		return nil, ErrPeerNotFound
	}
	if !resp.OK || resp.Announcement == nil {
		return nil, errors.New(resp.Error)
	}
	if resp.Announcement.MeshID != meshID || resp.Announcement.ADNLID != id {
		return nil, ErrAnnouncementMeshMismatch
	}
	if err := identity.VerifyAnnouncement(resp.Announcement, c.now()); err != nil {
		return nil, err
	}
	return resp.Announcement, nil
}

func (c *UDPBootstrapClient) DiscoverPeers(ctx context.Context, meshID [32]byte) ([]*types.EndpointAnnouncement, error) {
	resp, err := c.exchange(ctx, udpRequest{
		Op:        "discover",
		MeshIDHex: hex.EncodeToString(meshID[:]),
	})
	if err != nil {
		return nil, err
	}
	if !resp.OK {
		return nil, errors.New(resp.Error)
	}
	now := c.now()
	out := make([]*types.EndpointAnnouncement, 0, len(resp.Peers))
	for _, rec := range resp.Peers {
		if rec == nil || rec.MeshID != meshID {
			continue
		}
		if err := identity.VerifyAnnouncement(rec, now); err != nil {
			continue
		}
		out = append(out, rec)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].ADNLID.Hex() < out[j].ADNLID.Hex()
	})
	return out, nil
}

func (c *UDPBootstrapClient) exchange(ctx context.Context, req udpRequest) (*udpResponse, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	payload, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}

	var d net.Dialer
	conn, err := d.DialContext(ctx, "udp", c.serverAddr)
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()

	deadline := time.Now().Add(c.timeout)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	_ = conn.SetDeadline(deadline)

	if _, err := conn.Write(payload); err != nil {
		return nil, err
	}

	buf := make([]byte, maxUDPPacketBytes)
	n, err := conn.Read(buf)
	if err != nil {
		return nil, err
	}
	var resp udpResponse
	if err := json.Unmarshal(buf[:n], &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

func (c *UDPBootstrapClient) now() time.Time {
	if c.clock != nil {
		return c.clock().UTC()
	}
	return time.Now().UTC()
}

func parseMeshIDHex(s string) ([32]byte, error) {
	var out [32]byte
	clean := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(s)), "0x")
	b, err := hex.DecodeString(clean)
	if err != nil {
		return out, err
	}
	if len(b) != 32 {
		return out, fmt.Errorf("got %d bytes, want 32", len(b))
	}
	copy(out[:], b)
	return out, nil
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}
