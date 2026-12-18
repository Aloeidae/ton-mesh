package proxy

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Aloeidae/ton-mesh/pkg/transport"
	"github.com/Aloeidae/ton-mesh/pkg/types"
)

type mockDNS struct {
	byName map[string]struct {
		id types.ADNLID
		ip netip.Addr
	}
	byIP map[netip.Addr]struct {
		id   types.ADNLID
		name string
	}
}

func newMockDNS() *mockDNS {
	return &mockDNS{
		byName: make(map[string]struct {
			id types.ADNLID
			ip netip.Addr
		}),
		byIP: make(map[netip.Addr]struct {
			id   types.ADNLID
			name string
		}),
	}
}

func (m *mockDNS) Register(name string, id types.ADNLID, ip netip.Addr) {
	m.byName[strings.ToLower(name)] = struct {
		id types.ADNLID
		ip netip.Addr
	}{id: id, ip: ip}
	m.byIP[ip] = struct {
		id   types.ADNLID
		name string
	}{id: id, name: name}
}

func (m *mockDNS) ResolveName(_ context.Context, fqdn string) (types.ADNLID, netip.Addr, error) {
	rec, ok := m.byName[strings.ToLower(fqdn)]
	if !ok {
		return types.ADNLID{}, netip.Addr{}, fmt.Errorf("unknown host %q", fqdn)
	}
	return rec.id, rec.ip, nil
}

func (m *mockDNS) ResolveIP(_ context.Context, ip netip.Addr) (types.ADNLID, string, error) {
	rec, ok := m.byIP[ip]
	if !ok {
		return types.ADNLID{}, "", fmt.Errorf("unknown IP %s", ip)
	}
	return rec.id, rec.name, nil
}

type mockDialer struct {
	mu          sync.Mutex
	lastTarget  types.ADNLID
	lastService string
}

func (d *mockDialer) DialStream(_ context.Context, target types.ADNLID, serviceAddr string) (net.Conn, error) {
	d.mu.Lock()
	d.lastTarget = target
	d.lastService = serviceAddr
	d.mu.Unlock()

	c1, c2 := net.Pipe()
	go func() {
		defer c2.Close()
		buf := make([]byte, 4096)
		n, err := c2.Read(buf)
		if err != nil {
			return
		}
		reply := fmt.Sprintf("[%s@%s]%s", target.ShortHex(), serviceAddr, string(buf[:n]))
		_, _ = c2.Write([]byte(reply))
	}()
	return c1, nil
}

func (d *mockDialer) Ping(_ context.Context, _ types.ADNLID) (time.Duration, error) {
	return time.Millisecond, nil
}

func (d *mockDialer) ConnectedPeers() []types.PeerStatus { return nil }

func socks5ConnectDomain(t *testing.T, proxyAddr, domain string, port uint16) (net.Conn, byte) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", proxyAddr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial socks5: %v", err)
	}
	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		t.Fatalf("write greeting: %v", err)
	}
	var methodResp [2]byte
	if _, err := io.ReadFull(conn, methodResp[:]); err != nil {
		t.Fatalf("read greeting resp: %v", err)
	}
	if methodResp != [2]byte{0x05, 0x00} {
		t.Fatalf("unexpected method resp: %x", methodResp)
	}

	req := make([]byte, 0, 4+1+len(domain)+2)
	req = append(req, 0x05, 0x01, 0x00, 0x03, byte(len(domain)))
	req = append(req, domain...)
	var portBuf [2]byte
	binary.BigEndian.PutUint16(portBuf[:], port)
	req = append(req, portBuf[:]...)
	if _, err := conn.Write(req); err != nil {
		t.Fatalf("write request: %v", err)
	}

	var reply [10]byte
	if _, err := io.ReadFull(conn, reply[:]); err != nil {
		t.Fatalf("read reply: %v", err)
	}
	return conn, reply[1]
}

func socks5ConnectIPv4(t *testing.T, proxyAddr string, ip [4]byte, port uint16) (net.Conn, byte) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", proxyAddr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial socks5: %v", err)
	}
	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		t.Fatalf("write greeting: %v", err)
	}
	var methodResp [2]byte
	if _, err := io.ReadFull(conn, methodResp[:]); err != nil {
		t.Fatalf("read greeting resp: %v", err)
	}

	var req [10]byte
	req[0], req[1], req[2], req[3] = 0x05, 0x01, 0x00, 0x01
	copy(req[4:8], ip[:])
	binary.BigEndian.PutUint16(req[8:10], port)
	if _, err := conn.Write(req[:]); err != nil {
		t.Fatalf("write ipv4 req: %v", err)
	}

	var reply [10]byte
	if _, err := io.ReadFull(conn, reply[:]); err != nil {
		t.Fatalf("read ipv4 reply: %v", err)
	}
	return conn, reply[1]
}

func TestSOCKS5DomainIPv4AndADNL(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	dns := newMockDNS()
	dialer := &mockDialer{}

	var gpuID types.ADNLID
	for i := range gpuID {
		gpuID[i] = byte(i + 1)
	}
	gpuIP := netip.MustParseAddr("10.69.0.42")
	dns.Register("gpu-1.myteam.ton", gpuID, gpuIP)

	srv := NewSOCKS5Server("127.0.0.1:0", dns, dialer)
	if err := srv.Start(ctx); err != nil {
		t.Fatalf("start SOCKS5: %v", err)
	}
	defer srv.Close()

	conn1, rep1 := socks5ConnectDomain(t, srv.Addr(), "gpu-1.myteam.ton", 5432)
	defer conn1.Close()
	if rep1 != repSucceeded {
		t.Fatalf("domain connect failed with rep=0x%02x", rep1)
	}
	if _, err := conn1.Write([]byte("ping-pg")); err != nil {
		t.Fatalf("write domain conn: %v", err)
	}
	got1, err := io.ReadAll(conn1)
	if err != nil {
		t.Fatalf("read domain conn: %v", err)
	}
	want1 := fmt.Sprintf("[%s@127.0.0.1:5432]ping-pg", gpuID.ShortHex())
	if string(got1) != want1 {
		t.Fatalf("domain echo got %q, want %q", got1, want1)
	}

	conn2, rep2 := socks5ConnectIPv4(t, srv.Addr(), [4]byte{10, 69, 0, 42}, 22)
	defer conn2.Close()
	if rep2 != repSucceeded {
		t.Fatalf("ipv4 connect failed with rep=0x%02x", rep2)
	}
	if _, err := conn2.Write([]byte("ssh-hello")); err != nil {
		t.Fatalf("write ipv4 conn: %v", err)
	}
	got2, err := io.ReadAll(conn2)
	if err != nil {
		t.Fatalf("read ipv4 conn: %v", err)
	}
	want2 := fmt.Sprintf("[%s@127.0.0.1:22]ssh-hello", gpuID.ShortHex())
	if string(got2) != want2 {
		t.Fatalf("ipv4 echo got %q, want %q", got2, want2)
	}

	var rawID types.ADNLID
	rawID[0] = 0xab
	rawID[31] = 0xcd
	conn3, rep3 := socks5ConnectDomain(t, srv.Addr(), rawID.Hex()+".adnl", 8080)
	defer conn3.Close()
	if rep3 != repSucceeded {
		t.Fatalf(".adnl connect failed with rep=0x%02x", rep3)
	}
	if _, err := conn3.Write([]byte("http-get")); err != nil {
		t.Fatalf("write .adnl conn: %v", err)
	}
	got3, err := io.ReadAll(conn3)
	if err != nil {
		t.Fatalf("read .adnl conn: %v", err)
	}
	want3 := fmt.Sprintf("[%s@127.0.0.1:8080]http-get", rawID.ShortHex())
	if string(got3) != want3 {
		t.Fatalf(".adnl echo got %q, want %q", got3, want3)
	}

	conn4, rep4 := socks5ConnectDomain(t, srv.Addr(), "missing.myteam.ton", 80)
	conn4.Close()
	if rep4 != repHostUnreachable {
		t.Fatalf("expected repHostUnreachable (0x04), got 0x%02x", rep4)
	}
}

func TestTCPForwarderWithRealEncryptedTunnel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	backendLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen backend: %v", err)
	}
	defer backendLn.Close()
	go func() {
		for {
			c, err := backendLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				buf := make([]byte, 1024)
				n, err := conn.Read(buf)
				if err != nil {
					return
				}
				_, _ = conn.Write(append([]byte("backend:"), buf[:n]...))
			}(c)
		}
	}()

	meshID := sha256.Sum256([]byte("proxy-e2e-mesh"))
	pubA, privA, _ := ed25519.GenerateKey(rand.Reader)
	pubB, privB, _ := ed25519.GenerateKey(rand.Reader)
	idA := transport.DeriveADNLID(pubA)
	idB := transport.DeriveADNLID(pubB)

	disc := &staticDiscovery{records: make(map[types.ADNLID]*types.EndpointAnnouncement)}
	nodeB, err := transport.NewNode(transport.NodeConfig{
		PrivateKey: privB,
		MeshID:     meshID,
		ListenAddr: "127.0.0.1:0",
		Discovery:  disc,
	})
	if err != nil {
		t.Fatalf("NewNode B: %v", err)
	}
	if err := nodeB.Start(ctx); err != nil {
		t.Fatalf("Start B: %v", err)
	}
	defer nodeB.Close()

	_ = disc.Announce(ctx, &types.EndpointAnnouncement{
		Version:   1,
		MeshID:    meshID,
		ADNLID:    idB,
		Endpoints: []string{nodeB.ListenAddr()},
	})

	nodeA, err := transport.NewNode(transport.NodeConfig{
		PrivateKey: privA,
		MeshID:     meshID,
		ListenAddr: "127.0.0.1:0",
		Discovery:  disc,
	})
	if err != nil {
		t.Fatalf("NewNode A: %v", err)
	}
	if err := nodeA.Start(ctx); err != nil {
		t.Fatalf("Start A: %v", err)
	}
	defer nodeA.Close()
	_ = idA

	dns := newMockDNS()
	dns.Register("gpu-1.myteam.ton", idB, netip.MustParseAddr("10.69.0.10"))

	fwd := NewTCPForwarder([]types.ServiceForward{
		{
			Name:       "pg-by-name",
			ListenAddr: "127.0.0.1:0",
			TargetPeer: "gpu-1.myteam.ton",
			TargetAddr: backendLn.Addr().String(),
		},
		{
			Name:       "pg-by-adnl",
			ListenAddr: "127.0.0.1:0",
			TargetPeer: idB.Hex(),
			TargetAddr: backendLn.Addr().String(),
		},
	}, dns, nodeA)
	if err := fwd.Start(ctx); err != nil {
		t.Fatalf("Start TCPForwarder: %v", err)
	}
	defer fwd.Close()

	addrs := fwd.Addrs()
	for _, name := range []string{"pg-by-name", "pg-by-adnl"} {
		addr := addrs[name]
		conn, err := net.DialTimeout("tcp", addr, 3*time.Second)
		if err != nil {
			t.Fatalf("dial forward %s (%s): %v", name, addr, err)
		}
		msg := []byte("query-" + name)
		if _, err := conn.Write(msg); err != nil {
			conn.Close()
			t.Fatalf("write %s: %v", name, err)
		}
		want := append([]byte("backend:"), msg...)
		got := make([]byte, len(want))
		if _, err := io.ReadFull(conn, got); err != nil {
			conn.Close()
			t.Fatalf("read %s: %v", name, err)
		}
		conn.Close()
		if !bytes.Equal(got, want) {
			t.Fatalf("forward %s got %q, want %q", name, got, want)
		}
	}
}

type staticDiscovery struct {
	mu      sync.RWMutex
	records map[types.ADNLID]*types.EndpointAnnouncement
}

func (d *staticDiscovery) Announce(_ context.Context, rec *types.EndpointAnnouncement) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.records[rec.ADNLID] = rec
	return nil
}

func (d *staticDiscovery) Lookup(_ context.Context, _ [32]byte, id types.ADNLID) (*types.EndpointAnnouncement, error) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	rec, ok := d.records[id]
	if !ok {
		return nil, errors.New("not found")
	}
	return rec, nil
}

func (d *staticDiscovery) DiscoverPeers(_ context.Context, _ [32]byte) ([]*types.EndpointAnnouncement, error) {
	return nil, nil
}

func TestSOCKS5RejectsPortZero(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	dns := newMockDNS()
	var id types.ADNLID
	id[0] = 0x42
	dns.Register("gpu-1.myteam.ton", id, netip.MustParseAddr("10.69.1.5"))

	srv := NewSOCKS5Server("127.0.0.1:0", dns, &mockDialer{})
	if err := srv.Start(ctx); err != nil {
		t.Fatalf("start socks5: %v", err)
	}
	defer srv.Close()

	conn, rep := socks5ConnectDomain(t, srv.Addr(), "gpu-1.myteam.ton", 0)
	defer conn.Close()
	if rep != repConnectionRefused {
		t.Fatalf("expected repConnectionRefused (0x05) for port 0, got 0x%02x", rep)
	}
}
