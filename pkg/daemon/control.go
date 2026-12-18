package daemon

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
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
	loopbackOnly := isLoopbackControlAddr(listenAddr)
	if !loopbackOnly && strings.TrimSpace(os.Getenv("TON_MESH_CONTROL_TOKEN")) == "" {
		return errors.New("TON_MESH_CONTROL_TOKEN is required when control_addr is bound to a non-loopback address")
	}

	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", listenAddr)
	if err != nil {
		return err
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", d.handleHealthz)
	mux.HandleFunc("/metrics", d.withControlAuth(d.handleMetrics))
	mux.HandleFunc("/v1/status", d.withControlAuth(d.handleStatus))
	mux.HandleFunc("/v1/peers", d.withControlAuth(d.handlePeers))
	mux.HandleFunc("/v1/ping", d.withControlAuth(d.handlePing))

	srv := &http.Server{
		Handler:           withControlSecurity(mux, loopbackOnly),
		ReadHeaderTimeout: 5 * time.Second,
	}

	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		_ = ln.Close()
		return errors.New("daemon: closed")
	}
	d.ctrlLn = ln
	d.ctrlServer = srv
	d.wg.Add(1)
	d.mu.Unlock()

	go func() {
		defer d.wg.Done()
		_ = srv.Serve(ln)
	}()

	return nil
}

func isLoopbackControlAddr(addr string) bool {
	host, _, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.IsLoopback()
}

func isAllowedLoopbackHost(hostHeader string) bool {
	if hostHeader == "" {
		return false
	}
	host := hostHeader
	if h, port, err := net.SplitHostPort(hostHeader); err == nil {
		if port == "" {
			return false
		}
		for i := 0; i < len(port); i++ {
			if port[i] < '0' || port[i] > '9' {
				return false
			}
		}
		host = h
	} else if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		host = host[1 : len(host)-1]
	}
	return strings.EqualFold(host, "localhost") || host == "127.0.0.1" || host == "::1"
}

func withControlSecurity(next http.Handler, loopbackOnly bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if loopbackOnly && !isAllowedLoopbackHost(r.Host) {
			writeAPIError(w, http.StatusForbidden, "forbidden host")
			return
		}
		if r.Method == http.MethodPost {
			if strings.EqualFold(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site")), "cross-site") {
				writeAPIError(w, http.StatusForbidden, "cross-site request blocked")
				return
			}
			if origin := strings.TrimSpace(r.Header.Get("Origin")); origin != "" {
				u, err := url.Parse(origin)
				if err != nil || u.Host == "" || !strings.EqualFold(u.Host, r.Host) {
					writeAPIError(w, http.StatusForbidden, "cross-origin request blocked")
					return
				}
			}
		}
		next.ServeHTTP(w, r)
	})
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

func (d *Daemon) withControlAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		token := strings.TrimSpace(os.Getenv("TON_MESH_CONTROL_TOKEN"))
		if token == "" {
			next(w, r)
			return
		}
		got, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !ok || subtle.ConstantTimeCompare([]byte(got), []byte(token)) != 1 {
			writeAPIError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		next(w, r)
	}
}

func (d *Daemon) handleMetrics(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeAPIError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	st := d.Status()
	peers := d.Peers()

	var b strings.Builder
	b.WriteString("# HELP ton_mesh_connected_peers Currently connected mesh peers.\n")
	b.WriteString("# TYPE ton_mesh_connected_peers gauge\n")
	fmt.Fprintf(&b, "ton_mesh_connected_peers %d\n", st.ConnectedPeers)
	b.WriteString("# HELP ton_mesh_known_peers Known discovered mesh peers.\n")
	b.WriteString("# TYPE ton_mesh_known_peers gauge\n")
	fmt.Fprintf(&b, "ton_mesh_known_peers %d\n", st.KnownPeers)
	b.WriteString("# HELP ton_mesh_uptime_seconds Daemon uptime in seconds.\n")
	b.WriteString("# TYPE ton_mesh_uptime_seconds gauge\n")
	fmt.Fprintf(&b, "ton_mesh_uptime_seconds %.3f\n", st.UptimeSeconds)
	if st.DeviceCertTTLSeconds != nil {
		b.WriteString("# HELP ton_mesh_device_cert_expiry_seconds Seconds until the local DeviceCert expires.\n")
		b.WriteString("# TYPE ton_mesh_device_cert_expiry_seconds gauge\n")
		fmt.Fprintf(&b, "ton_mesh_device_cert_expiry_seconds %.0f\n", *st.DeviceCertTTLSeconds)
	}
	b.WriteString("# HELP ton_mesh_peer_bytes_tx Total plaintext bytes sent to peer.\n")
	b.WriteString("# TYPE ton_mesh_peer_bytes_tx counter\n")
	b.WriteString("# HELP ton_mesh_peer_bytes_rx Total plaintext bytes received from peer.\n")
	b.WriteString("# TYPE ton_mesh_peer_bytes_rx counter\n")
	b.WriteString("# HELP ton_mesh_peer_rtt_ms Last measured peer RTT in milliseconds.\n")
	b.WriteString("# TYPE ton_mesh_peer_rtt_ms gauge\n")
	for _, p := range peers {
		if !p.Connected {
			continue
		}
		fmt.Fprintf(&b, "ton_mesh_peer_bytes_tx{adnl_id=%q,name=%q} %d\n", p.ADNLID, p.Name, p.BytesTx)
		fmt.Fprintf(&b, "ton_mesh_peer_bytes_rx{adnl_id=%q,name=%q} %d\n", p.ADNLID, p.Name, p.BytesRx)
		fmt.Fprintf(&b, "ton_mesh_peer_rtt_ms{adnl_id=%q,name=%q} %.3f\n", p.ADNLID, p.Name, p.RTTMs)
	}
	if st.RelayPool != nil {
		b.WriteString("# HELP ton_mesh_relays_healthy Number of healthy configured relays.\n")
		b.WriteString("# TYPE ton_mesh_relays_healthy gauge\n")
		fmt.Fprintf(&b, "ton_mesh_relays_healthy %d\n", st.RelayPool.HealthyCount)
		b.WriteString("# HELP ton_mesh_relays_total Total configured relays.\n")
		b.WriteString("# TYPE ton_mesh_relays_total gauge\n")
		fmt.Fprintf(&b, "ton_mesh_relays_total %d\n", st.RelayPool.TotalCount)
		b.WriteString("# HELP ton_mesh_relay_failovers_total Total automatic relay failovers.\n")
		b.WriteString("# TYPE ton_mesh_relay_failovers_total counter\n")
		fmt.Fprintf(&b, "ton_mesh_relay_failovers_total %d\n", st.RelayPool.FailoverCount)
		b.WriteString("# HELP ton_mesh_relay_healthy Relay health status (1=healthy, 0=unhealthy).\n")
		b.WriteString("# TYPE ton_mesh_relay_healthy gauge\n")
		b.WriteString("# HELP ton_mesh_relay_active Active relay indicator (1=active, 0=standby).\n")
		b.WriteString("# TYPE ton_mesh_relay_active gauge\n")
		b.WriteString("# HELP ton_mesh_relay_rtt_ms Last measured relay probe RTT in milliseconds.\n")
		b.WriteString("# TYPE ton_mesh_relay_rtt_ms gauge\n")
		for _, r := range st.RelayPool.Relays {
			hVal := 0
			if r.Healthy {
				hVal = 1
			}
			aVal := 0
			if r.Active {
				aVal = 1
			}
			fmt.Fprintf(&b, "ton_mesh_relay_healthy{addr=%q} %d\n", r.Addr, hVal)
			fmt.Fprintf(&b, "ton_mesh_relay_active{addr=%q} %d\n", r.Addr, aVal)
			fmt.Fprintf(&b, "ton_mesh_relay_rtt_ms{addr=%q} %.3f\n", r.Addr, r.RTTMs)
		}
	}

	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(b.String()))
}

func writeAPIJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeAPIError(w http.ResponseWriter, status int, msg string) {
	writeAPIJSON(w, status, apiError{Error: msg})
}
