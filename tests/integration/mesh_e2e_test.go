package integration

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"testing"
	"time"

	"github.com/Aloeidae/ton-mesh/pkg/acl"
	"github.com/Aloeidae/ton-mesh/pkg/config"
	"github.com/Aloeidae/ton-mesh/pkg/daemon"
	"github.com/Aloeidae/ton-mesh/pkg/discovery"
	"github.com/Aloeidae/ton-mesh/pkg/dns"
	"github.com/Aloeidae/ton-mesh/pkg/identity"
	"github.com/Aloeidae/ton-mesh/pkg/relay"
	"github.com/Aloeidae/ton-mesh/pkg/types"
)

func startEchoServer(t *testing.T) (string, uint16) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen echo server: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				_, _ = io.Copy(c, c)
			}(conn)
		}
	}()

	_, portStr, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatalf("split echo addr: %v", err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		t.Fatalf("parse echo port: %v", err)
	}
	return ln.Addr().String(), uint16(port)
}

func waitForCondition(t *testing.T, timeout time.Duration, desc string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("timed out after %s waiting for: %s", timeout, desc)
}

func queryUDP(t *testing.T, dnsAddr, name string, qtype uint16) *dns.DNSMessage {
	t.Helper()
	req, err := dns.BuildDNSQuery(0x1337, name, qtype)
	if err != nil {
		t.Fatalf("BuildDNSQuery(%s): %v", name, err)
	}

	conn, err := net.DialTimeout("udp", dnsAddr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial dns %s: %v", dnsAddr, err)
	}
	defer func() { _ = conn.Close() }()

	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := conn.Write(req); err != nil {
		t.Fatalf("write dns query: %v", err)
	}

	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatalf("read dns response: %v", err)
	}
	msg, err := dns.ParseDNSMessage(buf[:n])
	if err != nil {
		t.Fatalf("ParseDNSMessage: %v", err)
	}
	return msg
}

func socks5RoundTripDomain(t *testing.T, socks5Addr, domain string, port uint16, payload []byte) []byte {
	t.Helper()
	conn, err := net.DialTimeout("tcp", socks5Addr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial socks5 %s: %v", socks5Addr, err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		t.Fatalf("socks5 greeting write: %v", err)
	}
	var methodResp [2]byte
	if _, err := io.ReadFull(conn, methodResp[:]); err != nil {
		t.Fatalf("socks5 greeting read: %v", err)
	}
	if methodResp != [2]byte{0x05, 0x00} {
		t.Fatalf("unexpected socks5 method selection: %x", methodResp)
	}

	req := make([]byte, 0, 7+len(domain))
	req = append(req, 0x05, 0x01, 0x00, 0x03, byte(len(domain)))
	req = append(req, domain...)
	var pbuf [2]byte
	binary.BigEndian.PutUint16(pbuf[:], port)
	req = append(req, pbuf[:]...)
	if _, err := conn.Write(req); err != nil {
		t.Fatalf("socks5 connect write: %v", err)
	}

	var rep [10]byte
	if _, err := io.ReadFull(conn, rep[:]); err != nil {
		t.Fatalf("socks5 connect read: %v", err)
	}
	if rep[0] != 0x05 || rep[1] != 0x00 {
		t.Fatalf("socks5 connect failed with reply code 0x%02x", rep[1])
	}

	if _, err := conn.Write(payload); err != nil {
		t.Fatalf("socks5 payload write: %v", err)
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("socks5 payload read: %v", err)
	}
	return got
}

func socks5RoundTripIPv4(t *testing.T, socks5Addr string, ip netip.Addr, port uint16, payload []byte) []byte {
	t.Helper()
	conn, err := net.DialTimeout("tcp", socks5Addr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial socks5 %s: %v", socks5Addr, err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		t.Fatalf("socks5 greeting write: %v", err)
	}
	var methodResp [2]byte
	if _, err := io.ReadFull(conn, methodResp[:]); err != nil {
		t.Fatalf("socks5 greeting read: %v", err)
	}
	if methodResp != [2]byte{0x05, 0x00} {
		t.Fatalf("unexpected socks5 method selection: %x", methodResp)
	}

	ip4 := ip.As4()
	req := make([]byte, 10)
	req[0], req[1], req[2], req[3] = 0x05, 0x01, 0x00, 0x01
	copy(req[4:8], ip4[:])
	binary.BigEndian.PutUint16(req[8:10], port)
	if _, err := conn.Write(req); err != nil {
		t.Fatalf("socks5 ipv4 connect write: %v", err)
	}

	var rep [10]byte
	if _, err := io.ReadFull(conn, rep[:]); err != nil {
		t.Fatalf("socks5 ipv4 connect read: %v", err)
	}
	if rep[0] != 0x05 || rep[1] != 0x00 {
		t.Fatalf("socks5 ipv4 connect failed with reply code 0x%02x", rep[1])
	}

	if _, err := conn.Write(payload); err != nil {
		t.Fatalf("socks5 ipv4 payload write: %v", err)
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("socks5 ipv4 payload read: %v", err)
	}
	return got
}

func tcpRoundTrip(t *testing.T, addr string, payload []byte) []byte {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial %s: %v", addr, err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	if _, err := conn.Write(payload); err != nil {
		t.Fatalf("write to %s: %v", addr, err)
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("read from %s: %v", addr, err)
	}
	return got
}

func TestE2EMultiNodeDirectMeshAndSOCKS5AndDNS(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	bs := discovery.NewBootstrapServer(nil)
	if err := bs.Start(ctx, "127.0.0.1:0"); err != nil {
		t.Fatalf("start bootstrap server: %v", err)
	}
	defer func() {
		shutCtx, shutCancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer shutCancel()
		_ = bs.Close(shutCtx)
	}()

	echoAddr, echoPort := startEchoServer(t)

	idA, err := identity.Generate()
	if err != nil {
		t.Fatalf("generate idA: %v", err)
	}
	idB, err := identity.Generate()
	if err != nil {
		t.Fatalf("generate idB: %v", err)
	}

	cfgA := &config.Config{
		MeshName:    "test.ton",
		NodeName:    "alpha.test.ton",
		ListenAddr:  "127.0.0.1:0",
		ControlAddr: "127.0.0.1:0",
		SOCKS5Addr:  "127.0.0.1:0",
		DNSAddr:     "127.0.0.1:0",
		ACL: config.ACLConfig{
			Mode: config.ACLModeStatic,
			AllowedPeers: []config.StaticPeerConfig{
				{ADNLID: idB.ADNLID.Hex(), Name: "beta.test.ton", MeshIP: idB.MeshIP.String(), Roles: types.RoleMember},
			},
		},
		Discovery: config.DiscoveryConfig{
			Mode:                    config.DiscoveryModeBootstrap,
			BootstrapURL:            bs.URL(),
			AnnounceIntervalSeconds: 2,
			TTLSeconds:              60,
		},
		Forwards: []types.ServiceForward{
			{
				Name:       "echo",
				ListenAddr: "127.0.0.1:0",
				TargetPeer: "beta.test.ton",
				TargetAddr: echoAddr,
			},
		},
	}

	cfgB := &config.Config{
		MeshName:    "test.ton",
		NodeName:    "beta.test.ton",
		ListenAddr:  "127.0.0.1:0",
		ControlAddr: "127.0.0.1:0",
		ACL: config.ACLConfig{
			Mode: config.ACLModeStatic,
			AllowedPeers: []config.StaticPeerConfig{
				{ADNLID: idA.ADNLID.Hex(), Name: "alpha.test.ton", MeshIP: idA.MeshIP.String(), Roles: types.RoleMember},
			},
		},
		Discovery: config.DiscoveryConfig{
			Mode:                    config.DiscoveryModeBootstrap,
			BootstrapURL:            bs.URL(),
			AnnounceIntervalSeconds: 2,
			TTLSeconds:              60,
		},
	}

	nodeA, err := daemon.New(cfgA,
		daemon.WithIdentity(idA),
		daemon.WithDiscoverInterval(75*time.Millisecond),
	)
	if err != nil {
		t.Fatalf("daemon.New nodeA: %v", err)
	}
	defer func() { _ = nodeA.Close() }()

	nodeB, err := daemon.New(cfgB,
		daemon.WithIdentity(idB),
		daemon.WithDiscoverInterval(75*time.Millisecond),
	)
	if err != nil {
		t.Fatalf("daemon.New nodeB: %v", err)
	}
	defer func() { _ = nodeB.Close() }()

	if err := nodeA.Start(ctx); err != nil {
		t.Fatalf("nodeA.Start: %v", err)
	}
	if err := nodeB.Start(ctx); err != nil {
		t.Fatalf("nodeB.Start: %v", err)
	}

	waitForCondition(t, 5*time.Second, "Node A discovers Node B via BootstrapServer", func() bool {
		return nodeA.Status().KnownPeers >= 1
	})

	dnsResp := queryUDP(t, nodeA.DNSAddr(), "beta.test.ton", dns.TypeA)
	if dnsResp.Header.RCode() != dns.RCodeNoError || len(dnsResp.Answers) != 1 {
		t.Fatalf("unexpected DNS A response: rcode=%d answers=%d", dnsResp.Header.RCode(), len(dnsResp.Answers))
	}
	resolvedIP, ok := dnsResp.Answers[0].IPv4()
	if !ok || resolvedIP != idB.MeshIP {
		t.Fatalf("DNS A resolved %v (ok=%v), want %s", resolvedIP, ok, idB.MeshIP)
	}

	oct := idB.MeshIP.As4()
	ptrName := fmt.Sprintf("%d.%d.%d.%d.in-addr.arpa", oct[3], oct[2], oct[1], oct[0])
	ptrResp := queryUDP(t, nodeA.DNSAddr(), ptrName, dns.TypePTR)
	if ptrResp.Header.RCode() != dns.RCodeNoError || len(ptrResp.Answers) != 1 {
		t.Fatalf("unexpected DNS PTR response: rcode=%d answers=%d", ptrResp.Header.RCode(), len(ptrResp.Answers))
	}

	httpClient := &http.Client{Timeout: 5 * time.Second}
	pingURL := "http://" + nodeA.ControlAddr() + "/v1/ping?target=" + url.QueryEscape("beta.test.ton")
	resp, err := httpClient.Post(pingURL, "application/json", nil)
	if err != nil {
		t.Fatalf("POST /v1/ping: %v", err)
	}
	var pingRes daemon.PingResponse
	if err := json.NewDecoder(resp.Body).Decode(&pingRes); err != nil {
		_ = resp.Body.Close()
		t.Fatalf("decode ping response: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("/v1/ping status = %d, want 200", resp.StatusCode)
	}
	if pingRes.ADNLID != idB.ADNLID.Hex() {
		t.Fatalf("ping adnl_id = %s, want %s", pingRes.ADNLID, idB.ADNLID.Hex())
	}

	fwdAddr := nodeA.ForwardAddrs()["echo"]
	if fwdAddr == "" {
		t.Fatalf("missing echo forward address")
	}
	fwdPayload := []byte("hello-over-ton-mesh-tcp-forward-encrypted-tunnel!")
	if got := tcpRoundTrip(t, fwdAddr, fwdPayload); !bytes.Equal(got, fwdPayload) {
		t.Fatalf("TCPForwarder echo mismatch: got %q, want %q", got, fwdPayload)
	}

	s5DomainPayload := []byte("hello-over-ton-mesh-socks5-domain-beta.test.ton!")
	if got := socks5RoundTripDomain(t, nodeA.SOCKS5Addr(), "beta.test.ton", echoPort, s5DomainPayload); !bytes.Equal(got, s5DomainPayload) {
		t.Fatalf("SOCKS5 domain echo mismatch: got %q, want %q", got, s5DomainPayload)
	}

	s5IPPayload := []byte("hello-over-ton-mesh-socks5-mesh-ip!")
	if got := socks5RoundTripIPv4(t, nodeA.SOCKS5Addr(), idB.MeshIP, echoPort, s5IPPayload); !bytes.Equal(got, s5IPPayload) {
		t.Fatalf("SOCKS5 IPv4 echo mismatch: got %q, want %q", got, s5IPPayload)
	}

	resp, err = httpClient.Get("http://" + nodeA.ControlAddr() + "/v1/peers")
	if err != nil {
		t.Fatalf("GET /v1/peers: %v", err)
	}
	var peers []daemon.PeerEntry
	if err := json.NewDecoder(resp.Body).Decode(&peers); err != nil {
		_ = resp.Body.Close()
		t.Fatalf("decode peers: %v", err)
	}
	_ = resp.Body.Close()
	if len(peers) != 1 || !peers[0].Connected || peers[0].ViaRelay {
		t.Fatalf("unexpected peers telemetry: %+v", peers)
	}
	if peers[0].BytesTx == 0 || peers[0].BytesRx == 0 {
		t.Fatalf("expected non-zero TX/RX counters, got tx=%d rx=%d", peers[0].BytesTx, peers[0].BytesRx)
	}
}

func TestE2EUnauthorizedAndRevokedPeerRejection(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	bs := discovery.NewBootstrapServer(nil)
	if err := bs.Start(ctx, "127.0.0.1:0"); err != nil {
		t.Fatalf("start bootstrap server: %v", err)
	}
	defer func() {
		shutCtx, shutCancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer shutCancel()
		_ = bs.Close(shutCtx)
	}()

	echoAddr, _ := startEchoServer(t)

	idA, _ := identity.Generate()
	idB, _ := identity.Generate()
	idC, _ := identity.Generate()

	aclB := acl.NewStaticACL(acl.WithPeers(&types.PeerInfo{
		ADNLID: idA.ADNLID,
		Name:   "alpha.test.ton",
		MeshIP: idA.MeshIP,
		Roles:  types.RoleMember,
	}))

	makeBootstrapCfg := func(nodeName string, aclMode string) *config.Config {
		return &config.Config{
			MeshName:   "acltest.ton",
			NodeName:   nodeName,
			ListenAddr: "127.0.0.1:0",
			ACL: config.ACLConfig{
				Mode: aclMode,
			},
			Discovery: config.DiscoveryConfig{
				Mode:                    config.DiscoveryModeBootstrap,
				BootstrapURL:            bs.URL(),
				AnnounceIntervalSeconds: 2,
				TTLSeconds:              60,
			},
		}
	}

	nodeA, err := daemon.New(makeBootstrapCfg("alpha.test.ton", config.ACLModeOpen),
		daemon.WithIdentity(idA),
		daemon.WithDiscoverInterval(75*time.Millisecond),
	)
	if err != nil {
		t.Fatalf("New nodeA: %v", err)
	}
	defer func() { _ = nodeA.Close() }()

	nodeB, err := daemon.New(makeBootstrapCfg("beta.test.ton", config.ACLModeStatic),
		daemon.WithIdentity(idB),
		daemon.WithACLProvider(aclB),
		daemon.WithDiscoverInterval(75*time.Millisecond),
		daemon.WithACLEnforceInterval(100*time.Millisecond),
	)
	if err != nil {
		t.Fatalf("New nodeB: %v", err)
	}
	defer func() { _ = nodeB.Close() }()

	nodeC, err := daemon.New(makeBootstrapCfg("rogue.test.ton", config.ACLModeOpen),
		daemon.WithIdentity(idC),
		daemon.WithDiscoverInterval(75*time.Millisecond),
	)
	if err != nil {
		t.Fatalf("New nodeC: %v", err)
	}
	defer func() { _ = nodeC.Close() }()

	if err := nodeA.Start(ctx); err != nil {
		t.Fatalf("Start nodeA: %v", err)
	}
	if err := nodeB.Start(ctx); err != nil {
		t.Fatalf("Start nodeB: %v", err)
	}
	if err := nodeC.Start(ctx); err != nil {
		t.Fatalf("Start nodeC: %v", err)
	}

	waitForCondition(t, 5*time.Second, "Node A and Node C discover Node B", func() bool {
		_, _, errA := nodeA.Resolver().ResolveName(ctx, "beta.test.ton")
		_, _, errC := nodeC.Resolver().ResolveName(ctx, "beta.test.ton")
		return errA == nil && errC == nil
	})

	if _, err := nodeC.Transport().Ping(ctx, idB.ADNLID); err == nil {
		t.Fatalf("expected unauthorized rogue Node C ping to Node B to fail, but it succeeded")
	}
	if conn, err := nodeC.Transport().DialStream(ctx, idB.ADNLID, echoAddr); err == nil {
		_ = conn.Close()
		t.Fatalf("expected unauthorized rogue Node C DialStream to Node B to fail, but it succeeded")
	}

	if _, err := nodeA.Transport().Ping(ctx, idB.ADNLID); err != nil {
		t.Fatalf("expected authorized Node A ping to Node B to succeed: %v", err)
	}
	waitForCondition(t, 2*time.Second, "Node B registers Node A active session", func() bool {
		return len(nodeB.Transport().ConnectedPeers()) == 1
	})

	aclB.RevokePeer(idA.ADNLID)
	if err := nodeB.EnforceACLNow(ctx); err != nil {
		t.Fatalf("EnforceACLNow: %v", err)
	}

	waitForCondition(t, 3*time.Second, "Node B terminates revoked Node A tunnel", func() bool {
		return len(nodeB.Transport().ConnectedPeers()) == 0
	})

	waitForCondition(t, 3*time.Second, "Node A sees revoked session rejected", func() bool {
		_, err := nodeA.Transport().Ping(ctx, idB.ADNLID)
		return err != nil
	})
	if conn, err := nodeA.Transport().DialStream(ctx, idB.ADNLID, echoAddr); err == nil {
		_ = conn.Close()
		t.Fatalf("expected revoked Node A DialStream to Node B to fail, but it succeeded")
	}
}

func TestE2ENATRelayedMeshCommunication(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	relaySrv := relay.NewServer("127.0.0.1:0")
	if err := relaySrv.Start(ctx); err != nil {
		t.Fatalf("start relay server: %v", err)
	}
	defer func() { _ = relaySrv.Close() }()

	bs := discovery.NewBootstrapServer(nil)
	if err := bs.Start(ctx, "127.0.0.1:0"); err != nil {
		t.Fatalf("start bootstrap server: %v", err)
	}
	defer func() {
		shutCtx, shutCancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer shutCancel()
		_ = bs.Close(shutCtx)
	}()

	echoAddr, echoPort := startEchoServer(t)

	idA, _ := identity.Generate()
	idB, _ := identity.Generate()

	// Empty ListenAddr simulates symmetric NAT (relay-only)
	cfgA := &config.Config{
		MeshName:    "nat.ton",
		NodeName:    "nat-a.nat.ton",
		ListenAddr:  "",
		ControlAddr: "127.0.0.1:0",
		SOCKS5Addr:  "127.0.0.1:0",
		Relays:      []string{relaySrv.Addr()},
		ACL: config.ACLConfig{
			Mode: config.ACLModeStatic,
			AllowedPeers: []config.StaticPeerConfig{
				{ADNLID: idB.ADNLID.Hex(), Name: "nat-b.nat.ton", MeshIP: idB.MeshIP.String(), Roles: types.RoleMember},
			},
		},
		Discovery: config.DiscoveryConfig{
			Mode:                    config.DiscoveryModeBootstrap,
			BootstrapURL:            bs.URL(),
			AnnounceIntervalSeconds: 2,
			TTLSeconds:              60,
		},
		Forwards: []types.ServiceForward{
			{
				Name:       "relayed-echo",
				ListenAddr: "127.0.0.1:0",
				TargetPeer: "nat-b.nat.ton",
				TargetAddr: echoAddr,
			},
		},
	}

	cfgB := &config.Config{
		MeshName:   "nat.ton",
		NodeName:   "nat-b.nat.ton",
		ListenAddr: "",
		Relays:     []string{relaySrv.Addr()},
		ACL: config.ACLConfig{
			Mode: config.ACLModeStatic,
			AllowedPeers: []config.StaticPeerConfig{
				{ADNLID: idA.ADNLID.Hex(), Name: "nat-a.nat.ton", MeshIP: idA.MeshIP.String(), Roles: types.RoleMember},
			},
		},
		Discovery: config.DiscoveryConfig{
			Mode:                    config.DiscoveryModeBootstrap,
			BootstrapURL:            bs.URL(),
			AnnounceIntervalSeconds: 2,
			TTLSeconds:              60,
		},
	}

	nodeA, err := daemon.New(cfgA,
		daemon.WithIdentity(idA),
		daemon.WithDiscoverInterval(75*time.Millisecond),
	)
	if err != nil {
		t.Fatalf("New nodeA: %v", err)
	}
	defer func() { _ = nodeA.Close() }()

	nodeB, err := daemon.New(cfgB,
		daemon.WithIdentity(idB),
		daemon.WithDiscoverInterval(75*time.Millisecond),
	)
	if err != nil {
		t.Fatalf("New nodeB: %v", err)
	}
	defer func() { _ = nodeB.Close() }()

	if err := nodeA.Start(ctx); err != nil {
		t.Fatalf("Start nodeA: %v", err)
	}
	if err := nodeB.Start(ctx); err != nil {
		t.Fatalf("Start nodeB: %v", err)
	}

	if nodeA.ListenAddr() != "" || nodeB.ListenAddr() != "" {
		t.Fatalf("expected relay-only nodes with empty ListenAddr, got A=%q B=%q", nodeA.ListenAddr(), nodeB.ListenAddr())
	}

	waitForCondition(t, 5*time.Second, "Node A discovers Node B relay record", func() bool {
		peers := nodeA.Peers()
		return len(peers) == 1 && len(peers[0].Endpoints) == 0 && len(peers[0].Relays) == 1 && peers[0].Relays[0] == relaySrv.Addr()
	})

	httpClient := &http.Client{Timeout: 5 * time.Second}
	pingURL := "http://" + nodeA.ControlAddr() + "/v1/ping?target=" + url.QueryEscape("nat-b.nat.ton")
	resp, err := httpClient.Post(pingURL, "application/json", nil)
	if err != nil {
		t.Fatalf("POST /v1/ping over relay: %v", err)
	}
	var pingRes daemon.PingResponse
	if err := json.NewDecoder(resp.Body).Decode(&pingRes); err != nil {
		_ = resp.Body.Close()
		t.Fatalf("decode relay ping response: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || pingRes.ADNLID != idB.ADNLID.Hex() {
		t.Fatalf("unexpected relay ping: status=%d resp=%+v", resp.StatusCode, pingRes)
	}

	connected := nodeA.Transport().ConnectedPeers()
	if len(connected) != 1 || !connected[0].ViaRelay {
		t.Fatalf("expected 1 relayed peer on Node A, got: %+v", connected)
	}

	fwdPayload := []byte("end-to-end-chacha20-poly1305-relayed-forward-payload!")
	if got := tcpRoundTrip(t, nodeA.ForwardAddrs()["relayed-echo"], fwdPayload); !bytes.Equal(got, fwdPayload) {
		t.Fatalf("relayed TCPForwarder echo mismatch: got %q, want %q", got, fwdPayload)
	}

	s5Payload := []byte("end-to-end-chacha20-poly1305-relayed-socks5-payload!")
	if got := socks5RoundTripDomain(t, nodeA.SOCKS5Addr(), "nat-b.nat.ton", echoPort, s5Payload); !bytes.Equal(got, s5Payload) {
		t.Fatalf("relayed SOCKS5 echo mismatch: got %q, want %q", got, s5Payload)
	}

	stats := relaySrv.Stats()
	if stats.RegisteredPeers != 2 || stats.ActiveSessions < 1 || stats.TotalSessions < 1 {
		t.Fatalf("expected active relayed session between 2 peers, got stats=%+v", stats)
	}
	if connected[0].BytesTx == 0 || connected[0].BytesRx == 0 {
		t.Fatalf("expected non-zero encrypted tunnel bytes on Node A, got tx=%d rx=%d", connected[0].BytesTx, connected[0].BytesRx)
	}

	// Closing nodes flushes BytesRelayed once io.Copy finishes.
	_ = nodeA.Close()
	_ = nodeB.Close()
	waitForCondition(t, 3*time.Second, "relay server records relayed bytes after session close", func() bool {
		return relaySrv.Stats().BytesRelayed > 0
	})
}
