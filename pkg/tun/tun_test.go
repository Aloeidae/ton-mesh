package tun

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
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Aloeidae/ton-mesh/pkg/transport"
	"github.com/Aloeidae/ton-mesh/pkg/types"
)

type mockResolver struct {
	byIP map[netip.Addr]types.ADNLID
}

func (m *mockResolver) ResolveName(_ context.Context, fqdn string) (types.ADNLID, netip.Addr, error) {
	return types.ADNLID{}, netip.Addr{}, fmt.Errorf("not implemented: %s", fqdn)
}

func (m *mockResolver) ResolveIP(_ context.Context, ip netip.Addr) (types.ADNLID, string, error) {
	id, ok := m.byIP[ip]
	if !ok {
		return types.ADNLID{}, "", fmt.Errorf("unknown IP %s", ip)
	}
	return id, ip.String(), nil
}

func buildIPv4Packet(src, dst netip.Addr, payload []byte) []byte {
	totalLen := 20 + len(payload)
	pkt := make([]byte, totalLen)
	pkt[0] = (4 << 4) | 5
	binary.BigEndian.PutUint16(pkt[2:4], uint16(totalLen))
	pkt[8] = 64
	pkt[9] = 17
	s4 := src.As4()
	d4 := dst.As4()
	copy(pkt[12:16], s4[:])
	copy(pkt[16:20], d4[:])
	copy(pkt[20:], payload)
	return pkt
}

func TestVirtualTUNPacketRoutingBetweenTwoRouters(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	var idA, idB types.ADNLID
	idA[0] = 0x0a
	idB[0] = 0x0b
	ipA := netip.MustParseAddr("10.69.0.1")
	ipB := netip.MustParseAddr("10.69.0.2")

	resolver := &mockResolver{
		byIP: map[netip.Addr]types.ADNLID{
			ipA: idA,
			ipB: idB,
		},
	}

	devA := NewMemoryDevice("tonA", DefaultMTU)
	devB := NewMemoryDevice("tonB", DefaultMTU)

	var routerA, routerB *Router
	routerA = NewRouter(devA, resolver, func(_ context.Context, target types.ADNLID, pkt []byte) error {
		if target != idB {
			return fmt.Errorf("unexpected target %s", target.ShortHex())
		}
		return routerB.HandleIncoming(idA, pkt)
	})
	routerB = NewRouter(devB, resolver, func(_ context.Context, target types.ADNLID, pkt []byte) error {
		if target != idA {
			return fmt.Errorf("unexpected target %s", target.ShortHex())
		}
		return routerA.HandleIncoming(idB, pkt)
	})

	if err := routerA.Start(ctx); err != nil {
		t.Fatalf("start routerA: %v", err)
	}
	defer routerA.Close()
	if err := routerB.Start(ctx); err != nil {
		t.Fatalf("start routerB: %v", err)
	}
	defer routerB.Close()

	pktAB := buildIPv4Packet(ipA, ipB, []byte("hello-l3-from-A"))
	if err := devA.InjectOutbound(pktAB); err != nil {
		t.Fatalf("inject outbound A->B: %v", err)
	}
	gotB, err := devB.ReceiveInbound(ctx)
	if err != nil {
		t.Fatalf("receive inbound on B: %v", err)
	}
	if !bytes.Equal(gotB, pktAB) {
		t.Fatalf("packet A->B mismatch: got %x, want %x", gotB, pktAB)
	}

	pktBA := buildIPv4Packet(ipB, ipA, []byte("reply-l3-from-B"))
	if err := devB.InjectOutbound(pktBA); err != nil {
		t.Fatalf("inject outbound B->A: %v", err)
	}
	gotA, err := devA.ReceiveInbound(ctx)
	if err != nil {
		t.Fatalf("receive inbound on A: %v", err)
	}
	if !bytes.Equal(gotA, pktBA) {
		t.Fatalf("packet B->A mismatch: got %x, want %x", gotA, pktBA)
	}

	if st := routerA.Stats(); st.PacketsSent != 1 || st.PacketsReceived != 1 || st.SpoofedDropped != 0 {
		t.Fatalf("unexpected routerA stats: %+v", st)
	}
	if st := routerB.Stats(); st.PacketsSent != 1 || st.PacketsReceived != 1 || st.SpoofedDropped != 0 {
		t.Fatalf("unexpected routerB stats: %+v", st)
	}
}

func TestSourceIPSpoofingAndInvalidPacketsRejected(t *testing.T) {
	var idA, idB, idAttacker types.ADNLID
	idA[0] = 0x01
	idB[0] = 0x02
	idAttacker[0] = 0xee

	ipA := netip.MustParseAddr("10.69.0.1")
	ipB := netip.MustParseAddr("10.69.0.2")
	ipAttacker := netip.MustParseAddr("10.69.0.99")

	resolver := &mockResolver{
		byIP: map[netip.Addr]types.ADNLID{
			ipA:        idA,
			ipB:        idB,
			ipAttacker: idAttacker,
		},
	}

	devB := NewMemoryDevice("tonB", DefaultMTU)
	defer devB.Close()
	routerB := NewRouter(devB, resolver, func(context.Context, types.ADNLID, []byte) error { return nil })

	spoofed := buildIPv4Packet(ipA, ipB, []byte("spoofed-payload"))
	err := routerB.HandleIncoming(idAttacker, spoofed)
	if !errors.Is(err, ErrSpoofedSourceIP) {
		t.Fatalf("expected ErrSpoofedSourceIP, got %v", err)
	}

	unknownSrc := buildIPv4Packet(netip.MustParseAddr("10.69.200.200"), ipB, []byte("unknown-src"))
	err = routerB.HandleIncoming(idAttacker, unknownSrc)
	if !errors.Is(err, ErrSpoofedSourceIP) {
		t.Fatalf("expected ErrSpoofedSourceIP for unknown src IP, got %v", err)
	}

	if err := routerB.HandleIncoming(idA, []byte{0x45, 0x00, 0x01}); !errors.Is(err, ErrInvalidIPv4Packet) {
		t.Fatalf("expected ErrInvalidIPv4Packet for truncated packet, got %v", err)
	}
	ipv6 := make([]byte, 40)
	ipv6[0] = 6 << 4
	if err := routerB.HandleIncoming(idA, ipv6); !errors.Is(err, ErrInvalidIPv4Packet) {
		t.Fatalf("expected ErrInvalidIPv4Packet for IPv6 packet, got %v", err)
	}

	st := routerB.Stats()
	if st.SpoofedDropped != 2 || st.PacketsDropped != 4 || st.PacketsReceived != 0 {
		t.Fatalf("unexpected routerB stats after rejections: %+v", st)
	}

	shortCtx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if pkt, err := devB.ReceiveInbound(shortCtx); err == nil {
		t.Fatalf("expected no packet delivered to devB, got %x", pkt)
	}
}

func TestTUNRouterOverEncryptedTransportNodes(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	meshID := sha256.Sum256([]byte("tun-encrypted-mesh"))
	pubA, privA, _ := ed25519.GenerateKey(rand.Reader)
	pubB, privB, _ := ed25519.GenerateKey(rand.Reader)
	idA := transport.DeriveADNLID(pubA)
	idB := transport.DeriveADNLID(pubB)

	ipA := netip.MustParseAddr("10.69.1.1")
	ipB := netip.MustParseAddr("10.69.1.2")

	resolver := &mockResolver{
		byIP: map[netip.Addr]types.ADNLID{
			ipA: idA,
			ipB: idB,
		},
	}

	disc := &testDiscovery{records: make(map[types.ADNLID]*types.EndpointAnnouncement)}
	devA := NewMemoryDevice("tonA", DefaultMTU)
	devB := NewMemoryDevice("tonB", DefaultMTU)

	var routerA, routerB *Router
	var nodeA, nodeB *transport.Node
	var err error

	nodeB, err = transport.NewNode(transport.NodeConfig{
		PrivateKey: privB,
		MeshID:     meshID,
		ListenAddr: "127.0.0.1:0",
		Discovery:  disc,
		PacketHandler: func(from types.ADNLID, pkt []byte) {
			_ = routerB.HandleIncoming(from, pkt)
		},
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

	nodeA, err = transport.NewNode(transport.NodeConfig{
		PrivateKey: privA,
		MeshID:     meshID,
		ListenAddr: "127.0.0.1:0",
		Discovery:  disc,
		PacketHandler: func(from types.ADNLID, pkt []byte) {
			_ = routerA.HandleIncoming(from, pkt)
		},
	})
	if err != nil {
		t.Fatalf("NewNode A: %v", err)
	}
	if err := nodeA.Start(ctx); err != nil {
		t.Fatalf("Start A: %v", err)
	}
	defer nodeA.Close()

	routerA = NewRouter(devA, resolver, nodeA.SendPacket)
	routerB = NewRouter(devB, resolver, nodeB.SendPacket)
	if err := routerA.Start(ctx); err != nil {
		t.Fatalf("start routerA: %v", err)
	}
	defer routerA.Close()
	if err := routerB.Start(ctx); err != nil {
		t.Fatalf("start routerB: %v", err)
	}
	defer routerB.Close()

	pkt := buildIPv4Packet(ipA, ipB, []byte("ip-packet-over-encrypted-mesh"))
	if err := devA.InjectOutbound(pkt); err != nil {
		t.Fatalf("inject outbound: %v", err)
	}

	got, err := devB.ReceiveInbound(ctx)
	if err != nil {
		t.Fatalf("receive inbound on B: %v", err)
	}
	if !bytes.Equal(got, pkt) {
		t.Fatalf("encrypted TUN packet mismatch: got %x, want %x", got, pkt)
	}
}

type testDiscovery struct {
	mu      sync.RWMutex
	records map[types.ADNLID]*types.EndpointAnnouncement
}

func (d *testDiscovery) Announce(_ context.Context, rec *types.EndpointAnnouncement) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.records[rec.ADNLID] = rec
	return nil
}

func (d *testDiscovery) Lookup(_ context.Context, _ [32]byte, id types.ADNLID) (*types.EndpointAnnouncement, error) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	rec, ok := d.records[id]
	if !ok {
		return nil, errors.New("not found")
	}
	return rec, nil
}

func (d *testDiscovery) DiscoverPeers(_ context.Context, _ [32]byte) ([]*types.EndpointAnnouncement, error) {
	return nil, nil
}

type flakyReadDevice struct {
	packets  chan []byte
	done     chan struct{}
	once     sync.Once
	failed   atomic.Bool
	closeHit atomic.Bool
}

func (d *flakyReadDevice) ReadPacket(buf []byte) (int, error) {
	if d.failed.CompareAndSwap(false, true) {
		return 0, errors.New("transient read error")
	}
	select {
	case <-d.done:
		return 0, io.EOF
	case pkt := <-d.packets:
		return copy(buf, pkt), nil
	}
}

func (d *flakyReadDevice) WritePacket(pkt []byte) (int, error) { return len(pkt), nil }
func (d *flakyReadDevice) Name() string                        { return "flaky0" }
func (d *flakyReadDevice) MTU() int                            { return DefaultMTU }
func (d *flakyReadDevice) Close() error {
	d.once.Do(func() {
		d.closeHit.Store(true)
		close(d.done)
	})
	return nil
}

func TestRouterTransientReadErrorAndCleanClose(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	var idB types.ADNLID
	idB[0] = 0x22
	ipA := netip.MustParseAddr("10.69.0.10")
	ipB := netip.MustParseAddr("10.69.0.20")
	resolver := &mockResolver{byIP: map[netip.Addr]types.ADNLID{ipB: idB}}

	dev := &flakyReadDevice{
		packets: make(chan []byte, 4),
		done:    make(chan struct{}),
	}

	sentCh := make(chan []byte, 1)
	router := NewRouter(dev, resolver, func(_ context.Context, target types.ADNLID, pkt []byte) error {
		if target == idB {
			sentCh <- pkt
		}
		return nil
	})
	if err := router.Start(ctx); err != nil {
		t.Fatalf("router.Start: %v", err)
	}

	pkt := buildIPv4Packet(ipA, ipB, []byte("after-transient-err"))
	dev.packets <- pkt

	select {
	case got := <-sentCh:
		if !bytes.Equal(got, pkt) {
			t.Fatalf("packet mismatch")
		}
	case <-ctx.Done():
		t.Fatalf("router exited instead of surviving transient ReadPacket error")
	}

	if st := router.Stats(); st.PacketsDropped < 1 || st.PacketsSent != 1 {
		t.Fatalf("unexpected stats after transient error: %+v", st)
	}

	closeDone := make(chan error, 1)
	go func() {
		closeDone <- router.Close()
	}()
	select {
	case err := <-closeDone:
		if err != nil {
			t.Fatalf("router.Close: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("router.Close deadlocked")
	}
}
