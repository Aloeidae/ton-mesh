package daemon

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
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

	fn := buildAllowedTargetCheck([]string{
		"127.0.0.1:",
		"localhost",
		"10.0.0.5:5432",
		"127.0.0.2:80",
		"10.20.0.0/24",
		"[::1]:8080",
	})
	for _, allowed := range []string{
		"127.0.0.1:8080",
		"LOCALHOST:5432",
		"10.0.0.5:5432",
		"127.0.0.2:80",
		"10.20.0.42:9000",
		"[::1]:8080",
	} {
		if !fn(allowed) {
			t.Fatalf("expected %q allowed", allowed)
		}
	}
	for _, denied := range []string{
		"192.168.1.1:22",
		"127.0.0.2:8080",
		"localhost.evil.com:8080",
		"127.0.0.10:8080",
		"10.0.0.5:5433",
		"10.20.1.5:9000",
		"[::1]:8081",
		"not-a-hostport",
	} {
		if fn(denied) {
			t.Fatalf("expected %q denied", denied)
		}
	}

	wild := buildAllowedTargetCheck([]string{"*"})
	if !wild("192.168.1.1:22") {
		t.Fatalf("expected wildcard to allow all")
	}
}

type stubACL struct {
	fn func(id types.ADNLID) (*types.ACLDecision, error)
}

func (s *stubACL) IsAuthorized(_ context.Context, peerID types.ADNLID) (*types.ACLDecision, error) {
	return s.fn(peerID)
}

func (s *stubACL) ListPeers(_ context.Context) ([]*types.PeerInfo, error) { return nil, nil }
func (s *stubACL) Sync(_ context.Context) error                           { return nil }

type stubDiscovery struct {
	recs []*types.EndpointAnnouncement
}

func (s *stubDiscovery) Announce(_ context.Context, _ *types.EndpointAnnouncement) error { return nil }
func (s *stubDiscovery) Lookup(_ context.Context, _ [32]byte, _ types.ADNLID) (*types.EndpointAnnouncement, error) {
	return nil, nil
}
func (s *stubDiscovery) DiscoverPeers(_ context.Context, _ [32]byte) ([]*types.EndpointAnnouncement, error) {
	return s.recs, nil
}

func TestDiscoverNowSecurityInvariants(t *testing.T) {
	ctx := context.Background()
	localID, _ := identity.Generate()
	otherMeshPeer, _ := identity.Generate()
	needsCertPeer, _ := identity.Generate()
	trustedPeer, _ := identity.Generate()
	aclMeshIP := netip.MustParseAddr("10.69.77.88")

	meshID := sha256.Sum256([]byte("sec.ton"))
	wrongMeshID := sha256.Sum256([]byte("other.ton"))

	recWrongMesh, err := otherMeshPeer.SignAnnouncement(wrongMeshID, "wrong.sec.ton", []string{"127.0.0.1:9001"}, nil, 300)
	if err != nil {
		t.Fatalf("sign wrong mesh: %v", err)
	}
	recNeedsCert, err := needsCertPeer.SignAnnouncement(meshID, "hijack.sec.ton", []string{"127.0.0.1:9002"}, nil, 300)
	if err != nil {
		t.Fatalf("sign needs cert: %v", err)
	}
	recTrusted, err := trustedPeer.SignAnnouncement(meshID, "spoofed-name.sec.ton", []string{"127.0.0.1:9003"}, nil, 300)
	if err != nil {
		t.Fatalf("sign trusted: %v", err)
	}
	// Re-sign with a spoofed MeshIP by mutating before verify wouldn't pass signature unless MeshIP is self-asserted in signed payload;
	// verify that even if MeshIP is present in the signed record, DiscoverNow ignores it.
	recTrusted.MeshIP = "10.69.99.99"
	// Re-sign using identity helper isn't needed if MeshIP is unsigned or signed; check VerifyAnnouncement:
	if identity.VerifyAnnouncement(recTrusted, time.Now().UTC()) != nil {
		// If MeshIP is covered by signature, test using trustedPeer's own derived IP vs aclMeshIP.
		recTrusted, _ = trustedPeer.SignAnnouncement(meshID, "spoofed-name.sec.ton", []string{"127.0.0.1:9003"}, nil, 300)
	}

	disc := &stubDiscovery{recs: []*types.EndpointAnnouncement{recWrongMesh, recNeedsCert, recTrusted}}
	aclProv := &stubACL{fn: func(id types.ADNLID) (*types.ACLDecision, error) {
		switch id {
		case otherMeshPeer.ADNLID:
			return &types.ACLDecision{Allowed: true}, nil
		case needsCertPeer.ADNLID:
			return &types.ACLDecision{Allowed: false, NeedsCert: true}, nil
		case trustedPeer.ADNLID:
			return &types.ACLDecision{
				Allowed: true,
				Peer: &types.PeerInfo{
					ADNLID: trustedPeer.ADNLID,
					Name:   "acl-name.sec.ton",
					MeshIP: aclMeshIP,
				},
			}, nil
		default:
			return &types.ACLDecision{Allowed: false}, nil
		}
	}}

	d, err := New(&config.Config{
		MeshName:   "sec.ton",
		NodeName:   "local.sec.ton",
		ListenAddr: "127.0.0.1:0",
	}, WithIdentity(localID), WithACLProvider(aclProv), WithDiscoveryProvider(disc))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = d.Close() }()

	if err := d.DiscoverNow(ctx); err != nil {
		t.Fatalf("DiscoverNow: %v", err)
	}

	// Wrong-mesh peer must be skipped completely.
	if _, _, err := d.Resolver().ResolveName(ctx, "wrong.sec.ton"); err == nil {
		t.Fatalf("expected wrong-mesh peer not to be registered in DNS")
	}
	for _, p := range d.Peers() {
		if p.ADNLID == otherMeshPeer.ADNLID.Hex() {
			t.Fatalf("expected wrong-mesh peer not in known peers")
		}
	}

	// NeedsCert peer must not be registered in DNS or MeshIP.
	if _, _, err := d.Resolver().ResolveName(ctx, "hijack.sec.ton"); err == nil {
		t.Fatalf("expected NeedsCert peer not to be registered in DNS")
	}
	if _, _, err := d.Resolver().ResolveIP(ctx, needsCertPeer.MeshIP); err == nil {
		t.Fatalf("expected NeedsCert peer IP not to be registered in resolver")
	}

	// Trusted peer must use aclPeer.Name and aclPeer.MeshIP, not self-asserted values.
	gotID, gotIP, err := d.Resolver().ResolveName(ctx, "acl-name.sec.ton")
	if err != nil {
		t.Fatalf("expected acl-name.sec.ton to resolve: %v", err)
	}
	if gotID != trustedPeer.ADNLID || gotIP != aclMeshIP {
		t.Fatalf("resolved (%s, %s), want (%s, %s)", gotID.ShortHex(), gotIP, trustedPeer.ADNLID.ShortHex(), aclMeshIP)
	}
	if _, _, err := d.Resolver().ResolveName(ctx, "spoofed-name.sec.ton"); err == nil {
		t.Fatalf("expected self-asserted name not to override ACL name")
	}
}

func TestDaemonConcurrentStartClose(t *testing.T) {
	for i := 0; i < 10; i++ {
		id, _ := identity.Generate()
		d, err := New(&config.Config{
			MeshName:    "race.ton",
			NodeName:    "node.race.ton",
			ListenAddr:  "127.0.0.1:0",
			ControlAddr: "127.0.0.1:0",
		},
			WithIdentity(id),
			WithACLProvider(acl.NewStaticACL(acl.WithOpenMode(true))),
			WithDiscoveryProvider(discovery.NewMemoryDiscovery()),
		)
		if err != nil {
			t.Fatalf("New: %v", err)
		}

		ctx, cancel := context.WithCancel(context.Background())
		var wg sync.WaitGroup
		wg.Add(3)
		go func() {
			defer wg.Done()
			_ = d.Start(ctx)
		}()
		go func() {
			defer wg.Done()
			_ = d.Start(ctx)
		}()
		go func() {
			defer wg.Done()
			_ = d.Close()
		}()
		wg.Wait()
		cancel()
		_ = d.Close()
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
	if err != nil || rtt < 0 {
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
