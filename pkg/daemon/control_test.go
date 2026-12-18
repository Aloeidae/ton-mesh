package daemon

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/Aloeidae/ton-mesh/pkg/config"
)

func TestControlAPIMetricsAndBearerAuth(t *testing.T) {
	t.Setenv("TON_MESH_CONTROL_TOKEN", "sprint2-secret")

	cfg := &config.Config{
		NodeName:    "metrics-node",
		MeshName:    "test.ton",
		ListenAddr:  "127.0.0.1:0",
		ControlAddr: "127.0.0.1:0",
	}

	d, err := New(cfg)
	if err != nil {
		t.Fatalf("daemon.New: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := d.Start(ctx); err != nil {
		t.Fatalf("daemon.Start: %v", err)
	}
	defer d.Close()

	base := "http://" + d.ControlAddr()

	resp, err := http.Get(base + "/healthz")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("expected /healthz 200 without auth, got %v %v", resp, err)
	}
	resp.Body.Close()

	unauth, err := http.Get(base + "/metrics")
	if err != nil || unauth.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected /metrics 401 without token, got %v %v", unauth, err)
	}
	unauth.Body.Close()

	req, _ := http.NewRequest(http.MethodGet, base+"/metrics", nil)
	req.Header.Set("Authorization", "Bearer sprint2-secret")
	authed, err := http.DefaultClient.Do(req)
	if err != nil || authed.StatusCode != http.StatusOK {
		t.Fatalf("expected /metrics 200 with token, got %v %v", authed, err)
	}
	body, _ := io.ReadAll(authed.Body)
	authed.Body.Close()
	if !strings.Contains(string(body), "ton_mesh_connected_peers") {
		t.Fatalf("unexpected metrics payload: %s", string(body))
	}

	// Token without explicit "Bearer " prefix must be rejected.
	noBearerReq, _ := http.NewRequest(http.MethodGet, base+"/metrics", nil)
	noBearerReq.Header.Set("Authorization", "sprint2-secret")
	noBearerResp, err := http.DefaultClient.Do(noBearerReq)
	if err != nil || noBearerResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected /metrics 401 without Bearer prefix, got %v %v", noBearerResp, err)
	}
	noBearerResp.Body.Close()
}

func TestControlAPIHardening(t *testing.T) {
	t.Setenv("TON_MESH_CONTROL_TOKEN", "")

	// Non-loopback bind without token must fail closed.
	dNonLoop, err := New(&config.Config{
		NodeName:    "nonloop-node",
		MeshName:    "test.ton",
		ListenAddr:  "127.0.0.1:0",
		ControlAddr: "0.0.0.0:0",
	})
	if err != nil {
		t.Fatalf("daemon.New: %v", err)
	}
	if err := dNonLoop.Start(context.Background()); err == nil {
		_ = dNonLoop.Close()
		t.Fatalf("expected non-loopback control_addr without TON_MESH_CONTROL_TOKEN to fail")
	}

	// Loopback control API checks Host header and cross-site POST headers.
	d, err := New(&config.Config{
		NodeName:    "hardened-node",
		MeshName:    "test.ton",
		ListenAddr:  "127.0.0.1:0",
		ControlAddr: "127.0.0.1:0",
	})
	if err != nil {
		t.Fatalf("daemon.New: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := d.Start(ctx); err != nil {
		t.Fatalf("daemon.Start: %v", err)
	}
	defer d.Close()

	base := "http://" + d.ControlAddr()

	// DNS rebinding Host header must be rejected.
	for _, badHost := range []string{"evil.com", "localhost.evil.com:19444", "127.0.0.1.evil.com"} {
		req, _ := http.NewRequest(http.MethodGet, base+"/v1/status", nil)
		req.Host = badHost
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("request with Host=%q failed: %v", badHost, err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("Host=%q status = %d, want 403", badHost, resp.StatusCode)
		}
	}

	// Allowed loopback Host headers must pass.
	for _, okHost := range []string{"localhost:19444", "127.0.0.1:19444", "[::1]:19444", "localhost"} {
		req, _ := http.NewRequest(http.MethodGet, base+"/healthz", nil)
		req.Host = okHost
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("request with Host=%q failed: %v", okHost, err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("Host=%q status = %d, want 200", okHost, resp.StatusCode)
		}
	}

	// Cross-site Origin on POST must be rejected.
	for _, origin := range []string{"http://evil.com", "null", "http://localhost:3000"} {
		req, _ := http.NewRequest(http.MethodPost, base+"/v1/ping?target=peer", nil)
		req.Header.Set("Origin", origin)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("POST with Origin=%q failed: %v", origin, err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("Origin=%q status = %d, want 403", origin, resp.StatusCode)
		}
	}

	// Sec-Fetch-Site: cross-site on POST must be rejected.
	sfsReq, _ := http.NewRequest(http.MethodPost, base+"/v1/ping?target=peer", nil)
	sfsReq.Header.Set("Sec-Fetch-Site", "cross-site")
	sfsResp, err := http.DefaultClient.Do(sfsReq)
	if err != nil {
		t.Fatalf("POST with Sec-Fetch-Site failed: %v", err)
	}
	sfsResp.Body.Close()
	if sfsResp.StatusCode != http.StatusForbidden {
		t.Fatalf("Sec-Fetch-Site=cross-site status = %d, want 403", sfsResp.StatusCode)
	}
}
