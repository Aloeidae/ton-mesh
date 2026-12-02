package daemon

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/Aloeidae/ton-mesh/pkg/proxy"
)

type PingResponse struct {
	Target string  `json:"target"`
	ADNLID string  `json:"adnl_id"`
	RTTMs  float64 `json:"rtt_ms"`
}

type apiError struct {
	Error string `json:"error"`
}

func (d *Daemon) startControlAPI(ctx context.Context, listenAddr string) error {
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", listenAddr)
	if err != nil {
		return err
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", d.handleHealthz)
	mux.HandleFunc("/v1/status", d.handleStatus)
	mux.HandleFunc("/v1/peers", d.handlePeers)
	mux.HandleFunc("/v1/ping", d.handlePing)

	srv := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
	}

	d.mu.Lock()
	d.ctrlLn = ln
	d.ctrlServer = srv
	d.mu.Unlock()

	d.wg.Add(1)
	go func() {
		defer d.wg.Done()
		_ = srv.Serve(ln)
	}()

	return nil
}

func (d *Daemon) handleHealthz(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeAPIError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("ok\n"))
}

func (d *Daemon) handleStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeAPIError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	writeAPIJSON(w, http.StatusOK, d.Status())
}

func (d *Daemon) handlePeers(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeAPIError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	peers := d.Peers()
	if peers == nil {
		peers = []PeerEntry{}
	}
	writeAPIJSON(w, http.StatusOK, peers)
}

func (d *Daemon) handlePing(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeAPIError(w, http.StatusMethodNotAllowed, "method not allowed (use POST)")
		return
	}

	target := strings.TrimSpace(r.URL.Query().Get("target"))
	if target == "" && r.Body != nil {
		var body struct {
			Target string `json:"target"`
		}
		raw, err := io.ReadAll(io.LimitReader(r.Body, 4096))
		if err == nil && len(raw) > 0 {
			_ = json.Unmarshal(raw, &body)
			target = strings.TrimSpace(body.Target)
		}
	}
	if target == "" {
		writeAPIError(w, http.StatusBadRequest, "missing target query parameter")
		return
	}

	node := d.Transport()
	if node == nil {
		writeAPIError(w, http.StatusServiceUnavailable, "transport node not running")
		return
	}

	targetID, err := proxy.ResolvePeer(r.Context(), d.resolver, target)
	if err != nil {
		writeAPIError(w, http.StatusNotFound, err.Error())
		return
	}

	pingCtx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()

	rtt, err := node.Ping(pingCtx, targetID)
	if err != nil {
		writeAPIError(w, http.StatusBadGateway, err.Error())
		return
	}

	writeAPIJSON(w, http.StatusOK, PingResponse{
		Target: target,
		ADNLID: targetID.Hex(),
		RTTMs:  float64(rtt.Microseconds()) / 1000.0,
	})
}

func writeAPIJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeAPIError(w http.ResponseWriter, status int, msg string) {
	writeAPIJSON(w, status, apiError{Error: msg})
}
