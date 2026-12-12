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
}
