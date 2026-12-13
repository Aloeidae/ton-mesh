package daemon

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Aloeidae/ton-mesh/pkg/acl"
	"github.com/Aloeidae/ton-mesh/pkg/config"
	"github.com/Aloeidae/ton-mesh/pkg/discovery"
	"github.com/Aloeidae/ton-mesh/pkg/identity"
	"github.com/Aloeidae/ton-mesh/pkg/relay"
	"github.com/Aloeidae/ton-mesh/pkg/tun"
	"github.com/Aloeidae/ton-mesh/pkg/types"
)

func TestDaemonLifecycleAndControlAPI(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	idA, err := identity.Generate()
	if err != nil {
		t.Fatalf("generate idA: %v", err)
	}
	idB, err := identity.Generate()
	if err != nil {
		t.Fatalf("generate idB: %v", err)
	}

	memDisc := discovery.NewMemoryDiscovery()
	aclA := acl.NewStaticACL(acl.WithPeers(&types.PeerInfo{
		ADNLID: idB.ADNLID,
		Name:   "beta.unit.ton",
		MeshIP: idB.MeshIP,
		Roles:  types.RoleMember,
	}))
	aclB := acl.NewStaticACL(acl.WithPeers(&types.PeerInfo{
		ADNLID: idA.ADNLID,
		Name:   "alpha.unit.ton",
		MeshIP: idA.MeshIP,
		Roles:  types.RoleMember,
	}))

	cfgA := &config.Config{
		MeshName:    "unit.ton",
		NodeName:    "alpha.unit.ton",
		ListenAddr:  "127.0.0.1:0",
		ControlAddr: "127.0.0.1:0",
		SOCKS5Addr:  "127.0.0.1:0",
		DNSAddr:     "127.0.0.1:0",
	}
	cfgB := &config.Config{
		MeshName:    "unit.ton",
		NodeName:    "beta.unit.ton",
		ListenAddr:  "127.0.0.1:0",
		ControlAddr: "127.0.0.1:0",
	}

	dA, err := New(cfgA,
		WithIdentity(idA),
		WithACLProvider(aclA),
		WithDiscoveryProvider(memDisc),
		WithDiscoverInterval(50*time.Millisecond),
		WithACLEnforceInterval(100*time.Millisecond),
	)
	if err != nil {
		t.Fatalf("New dA: %v", err)
	}
	defer func() { _ = dA.Close() }()

	dB, err := New(cfgB,
		WithIdentity(idB),
		WithACLProvider(aclB),
		WithDiscoveryProvider(memDisc),
		WithDiscoverInterval(50*time.Millisecond),
		WithACLEnforceInterval(100*time.Millisecond),
	)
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

	if dA.ListenAddr() == "" || dA.ControlAddr() == "" || dA.SOCKS5Addr() == "" || dA.DNSAddr() == "" {
		t.Fatalf("expected non-empty addresses: listen=%q ctrl=%q socks5=%q dns=%q",
			dA.ListenAddr(), dA.ControlAddr(), dA.SOCKS5Addr(), dA.DNSAddr())
	}

	if err := dA.DiscoverNow(ctx); err != nil {
		t.Fatalf("DiscoverNow: %v", err)
	}

	baseURL := "http://" + dA.ControlAddr()
	client := &http.Client{Timeout: 5 * time.Second}

	resp, err := client.Get(baseURL + "/healthz")
	if err != nil {
		t.Fatalf("GET /healthz: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("/healthz status = %d, want 200", resp.StatusCode)
	}

	resp, err = client.Get(baseURL + "/v1/status")
	if err != nil {
		t.Fatalf("GET /v1/status: %v", err)
	}
	var st Status
	if err := json.NewDecoder(resp.Body).Decode(&st); err != nil {
		_ = resp.Body.Close()
		t.Fatalf("decode status: %v", err)
	}
	_ = resp.Body.Close()
	if st.ADNLID != idA.ADNLID.Hex() || st.MeshIP != idA.MeshIP.String() || st.NodeName != "alpha.unit.ton" {
		t.Fatalf("unexpected status: %+v", st)
	}
	if st.KnownPeers != 1 {
		t.Fatalf("KnownPeers = %d, want 1", st.KnownPeers)
	}

	pingURL := baseURL + "/v1/ping?target=" + url.QueryEscape("beta.unit.ton")
	resp, err = client.Post(pingURL, "application/json", nil)
	if err != nil {
		t.Fatalf("POST /v1/ping: %v", err)
	}
	var pingResp PingResponse
	if err := json.NewDecoder(resp.Body).Decode(&pingResp); err != nil {
		_ = resp.Body.Close()
		t.Fatalf("decode ping: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("/v1/ping status = %d, want 200", resp.StatusCode)
	}
	if pingResp.ADNLID != idB.ADNLID.Hex() || pingResp.Target != "beta.unit.ton" {
		t.Fatalf("unexpected ping response: %+v", pingResp)
	}

	resp, err = client.Get(baseURL + "/v1/peers")
	if err != nil {
		t.Fatalf("GET /v1/peers: %v", err)
	}
	var peers []PeerEntry
	if err := json.NewDecoder(resp.Body).Decode(&peers); err != nil {
		_ = resp.Body.Close()
		t.Fatalf("decode peers: %v", err)
	}
	_ = resp.Body.Close()
	if len(peers) != 1 || !peers[0].Connected || peers[0].ADNLID != idB.ADNLID.Hex() {
		t.Fatalf("unexpected peers list: %+v", peers)
	}

	aclB.RevokePeer(idA.ADNLID)
	if err := dB.EnforceACLNow(ctx); err != nil {
		t.Fatalf("EnforceACLNow: %v", err)
	}
	if got := len(dB.Transport().ConnectedPeers()); got != 0 {
		t.Fatalf("expected 0 connected peers on B after revocation, got %d", got)
	}

	if err := dA.Close(); err != nil {
		t.Fatalf("first Close: %v", err)
	}
	if err := dA.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
}

func TestDaemonTUNRouterIntegration(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	idA, _ := identity.Generate()
	idB, _ := identity.Generate()
	memDisc := discovery.NewMemoryDiscovery()
	openACL := acl.NewStaticACL(acl.WithOpenMode(true))

	devA := tun.NewMemoryDevice("tonA", 1420)
	devB := tun.NewMemoryDevice("tonB", 1420)

	dA, err := New(&config.Config{MeshName: "tun.ton", NodeName: "a.tun.ton", ListenAddr: "127.0.0.1:0"},
		WithIdentity(idA), WithACLProvider(openACL), WithDiscoveryProvider(memDisc), WithTUNDevice(devA))
	if err != nil {
		t.Fatalf("New dA: %v", err)
	}
	defer func() { _ = dA.Close() }()

	dB, err := New(&config.Config{MeshName: "tun.ton", NodeName: "b.tun.ton", ListenAddr: "127.0.0.1:0"},
		WithIdentity(idB), WithACLProvider(openACL), WithDiscoveryProvider(memDisc), WithTUNDevice(devB))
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
	_ = dB.DiscoverNow(ctx)

	pkt := make([]byte, 24)
	pkt[0] = 0x45
	src4 := idA.MeshIP.As4()
	dst4 := idB.MeshIP.As4()
	copy(pkt[12:16], src4[:])
	copy(pkt[16:20], dst4[:])
	copy(pkt[20:24], []byte("PING"))

	if err := devA.InjectOutbound(pkt); err != nil {
		t.Fatalf("InjectOutbound: %v", err)
	}

	got, err := devB.ReceiveInbound(ctx)
	if err != nil {
		t.Fatalf("ReceiveInbound: %v", err)
	}
	if string(got[20:24]) != "PING" {
		t.Fatalf("received payload = %q, want PING", string(got[20:24]))
	}
}

func TestAllowedLocalTargetsCheck(t *testing.T) {
	if fn := buildAllowedTargetCheck(nil); fn != nil {
		t.Fatalf("expected nil check for empty allowlist")
	}

	fn := buildAllowedTargetCheck([]string{"127.0.0.1:", "localhost:", "10.0.0.5:5432"})
	if !fn("127.0.0.1:8080") {
		t.Fatalf("expected 127.0.0.1:8080 allowed")
	}
	if !fn("LOCALHOST:5432") {
		t.Fatalf("expected LOCALHOST:5432 allowed")
	}
	if !fn("10.0.0.5:5432") {
		t.Fatalf("expected 10.0.0.5:5432 allowed")
	}
	if fn("192.168.1.1:22") {
		t.Fatalf("expected 192.168.1.1:22 denied")
	}

	wild := buildAllowedTargetCheck([]string{"*"})
	if !wild("192.168.1.1:22") {
		t.Fatalf("expected wildcard to allow all")
	}
}

func TestDaemonQUICTransport(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	idA, _ := identity.Generate()
	idB, _ := identity.Generate()
	memDisc := discovery.NewMemoryDiscovery()
	openACL := acl.NewStaticACL(acl.WithOpenMode(true))

	dA, err := New(&config.Config{
		MeshName:    "quic.ton",
		NodeName:    "alpha.quic.ton",
		Transport:   config.TransportQUIC,
		ListenAddr:  "127.0.0.1:0",
		ControlAddr: "127.0.0.1:0",
	}, WithIdentity(idA), WithACLProvider(openACL), WithDiscoveryProvider(memDisc))
	if err != nil {
		t.Fatalf("New dA: %v", err)
	}
	defer func() { _ = dA.Close() }()

	dB, err := New(&config.Config{
		MeshName:   "quic.ton",
		NodeName:   "beta.quic.ton",
		Transport:  config.TransportQUIC,
		ListenAddr: "127.0.0.1:0",
	}, WithIdentity(idB), WithACLProvider(openACL), WithDiscoveryProvider(memDisc))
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

	st := dA.Status()
	if st.Transport != config.TransportQUIC {
		t.Fatalf("Status.Transport = %q, want quic", st.Transport)
	}

	rtt, err := dA.Transport().Ping(ctx, idB.ADNLID)
	if err != nil || rtt <= 0 {
		t.Fatalf("daemon QUIC ping failed: rtt=%v err=%v", rtt, err)
	}
}

func TestDaemonTUNAutoConfigureHook(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	id, _ := identity.Generate()
	memDisc := discovery.NewMemoryDiscovery()
	openACL := acl.NewStaticACL(acl.WithOpenMode(true))

	// Default auto_configure=false must not invoke the configurator.
	called := false
	dOff, err := New(&config.Config{
		MeshName:   "tun.ton",
		NodeName:   "off.tun.ton",
		ListenAddr: "127.0.0.1:0",
	},
		WithIdentity(id),
		WithACLProvider(openACL),
		WithDiscoveryProvider(memDisc),
		WithTUNDevice(tun.NewMemoryDevice("ton0", 1420)),
		WithTUNConfigurator(func(_ tun.InterfaceConfig) error {
			called = true
			return nil
		}),
	)
	if err != nil {
		t.Fatalf("New dOff: %v", err)
	}
	if err := dOff.Start(ctx); err != nil {
		t.Fatalf("Start dOff: %v", err)
	}
	_ = dOff.Close()
	if called {
		t.Fatal("expected TUN configurator not to run when tun.auto_configure is false")
	}

	// auto_configure=true must invoke the configurator with the device name, mesh IP, CIDR, and MTU.
	var gotCfg tun.InterfaceConfig
	dOn, err := New(&config.Config{
		MeshName:   "tun.ton",
		NodeName:   "on.tun.ton",
		ListenAddr: "127.0.0.1:0",
		TUN: config.TUNConfig{
			SubnetCIDR:    "10.69.0.0/16",
			AutoConfigure: true,
		},
	},
		WithIdentity(id),
		WithACLProvider(openACL),
		WithDiscoveryProvider(memDisc),
		WithTUNDevice(tun.NewMemoryDevice("ton9", 1380)),
		WithTUNConfigurator(func(cfg tun.InterfaceConfig) error {
			called = true
			gotCfg = cfg
			return nil
		}),
	)
	if err != nil {
		t.Fatalf("New dOn: %v", err)
	}
	if err := dOn.Start(ctx); err != nil {
		t.Fatalf("Start dOn: %v", err)
	}
	defer func() { _ = dOn.Close() }()

	if !called {
		t.Fatal("expected TUN configurator to run when tun.auto_configure is true")
	}
	if gotCfg.Name != "ton9" || gotCfg.LocalIP != id.MeshIP.String() || gotCfg.SubnetCIDR != "10.69.0.0/16" || gotCfg.MTU != 1380 {
		t.Fatalf("unexpected InterfaceConfig passed to configurator: %+v", gotCfg)
	}
}

func TestDaemonMultiRelayFailoverAndMetrics(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	srv1 := relay.NewServer("127.0.0.1:0")
	if err := srv1.Start(ctx); err != nil {
		t.Fatalf("start relay 1: %v", err)
	}
	defer func() { _ = srv1.Close() }()

	srv2 := relay.NewServer("127.0.0.1:0")
	if err := srv2.Start(ctx); err != nil {
		t.Fatalf("start relay 2: %v", err)
	}
	defer func() { _ = srv2.Close() }()

	idA, _ := identity.Generate()
	idB, _ := identity.Generate()
	memDisc := discovery.NewMemoryDiscovery()
	openACL := acl.NewStaticACL(acl.WithOpenMode(true))
	relays := []string{srv1.Addr(), srv2.Addr()}

	dA, err := New(&config.Config{
		MeshName:    "failover.ton",
		NodeName:    "alpha.failover.ton",
		ListenAddr:  "",
		ControlAddr: "127.0.0.1:0",
		Relays:      relays,
	},
		WithIdentity(idA),
		WithACLProvider(openACL),
		WithDiscoveryProvider(memDisc),
		WithDiscoverInterval(50*time.Millisecond),
		WithRelayProbeInterval(75*time.Millisecond),
	)
	if err != nil {
		t.Fatalf("New dA: %v", err)
	}
	defer func() { _ = dA.Close() }()

	dB, err := New(&config.Config{
		MeshName:   "failover.ton",
		NodeName:   "beta.failover.ton",
		ListenAddr: "",
		Relays:     relays,
	},
		WithIdentity(idB),
		WithACLProvider(openACL),
		WithDiscoveryProvider(memDisc),
		WithDiscoverInterval(50*time.Millisecond),
		WithRelayProbeInterval(75*time.Millisecond),
	)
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

	if _, err := dA.Transport().Ping(ctx, idB.ADNLID); err != nil {
		t.Fatalf("initial relayed ping via relay 1 failed: %v", err)
	}

	stBefore := dA.Status()
	if stBefore.RelayPool == nil || stBefore.RelayPool.ActiveRelay != srv1.Addr() || stBefore.RelayPool.TotalCount != 2 {
		t.Fatalf("unexpected initial relay pool status: %+v", stBefore.RelayPool)
	}

	// Kill relay 1 mid-run and wait for both daemons to fail over to relay 2.
	_ = srv1.Close()

	deadline := time.Now().Add(6 * time.Second)
	for time.Now().Before(deadline) {
		if dA.RelayPool().ActiveRelay() == srv2.Addr() && dB.RelayPool().ActiveRelay() == srv2.Addr() {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if dA.RelayPool().ActiveRelay() != srv2.Addr() || dB.RelayPool().ActiveRelay() != srv2.Addr() {
		t.Fatalf("daemons did not fail over to relay 2: A=%q B=%q want=%q",
			dA.RelayPool().ActiveRelay(), dB.RelayPool().ActiveRelay(), srv2.Addr())
	}

	if _, err := dA.Transport().Ping(ctx, idB.ADNLID); err != nil {
		t.Fatalf("post-failover ping via relay 2 failed: %v", err)
	}

	resp, err := http.Get("http://" + dA.ControlAddr() + "/metrics")
	if err != nil {
		t.Fatalf("GET /metrics: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	metricsText := string(body)
	for _, wantMetric := range []string{
		"ton_mesh_relays_healthy 1",
		"ton_mesh_relays_total 2",
		"ton_mesh_relay_failovers_total 1",
		"ton_mesh_relay_active{addr=\"" + srv2.Addr() + "\"} 1",
	} {
		if !strings.Contains(metricsText, wantMetric) {
			t.Fatalf("expected metric %q in /metrics output:\n%s", wantMetric, metricsText)
		}
	}
}
