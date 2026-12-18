package dns

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/Aloeidae/ton-mesh/pkg/identity"
	"github.com/Aloeidae/ton-mesh/pkg/types"
)

type mockTONDNSBackend struct {
	mu      sync.Mutex
	domains map[string]types.ADNLID
	calls   int
}

func newMockTONDNSBackend() *mockTONDNSBackend {
	return &mockTONDNSBackend{
		domains: make(map[string]types.ADNLID),
	}
}

func (m *mockTONDNSBackend) ResolveADNL(ctx context.Context, domain string) (types.ADNLID, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.calls++
	id, ok := m.domains[NormalizeFQDN(domain)]
	if !ok {
		return types.ADNLID{}, ErrNotFound
	}
	return id, nil
}

func sendUDPQuery(t *testing.T, addr string, pkt []byte) []byte {
	t.Helper()
	conn, err := net.DialTimeout("udp", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial udp %s: %v", addr, err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))

	if _, err := conn.Write(pkt); err != nil {
		t.Fatalf("write udp query: %v", err)
	}
	buf := make([]byte, maxDNSPacketSize)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatalf("read udp response: %v", err)
	}
	return buf[:n]
}

func TestMeshResolverRegistrationAndTONDNSFallback(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }

	mockTON := newMockTONDNSBackend()
	resolver := NewMeshResolver(
		WithTONDNS(mockTON),
		WithDefaultDomain("myteam.ton"),
		WithCacheTTL(30*time.Second),
		WithClock(clock),
	)

	gpu1, _ := identity.Generate()
	db1, _ := identity.Generate()
	tonNode, _ := identity.Generate()

	explicitIP := netip.MustParseAddr("10.69.10.1")
	if err := resolver.Register("GPU-1.MyTeam.TON.", gpu1.ADNLID, explicitIP); err != nil {
		t.Fatalf("Register(gpu-1): %v", err)
	}

	if err := resolver.Register("db-1.myteam.ton", db1.ADNLID, netip.Addr{}); err != nil {
		t.Fatalf("Register(db-1): %v", err)
	}

	gotID, gotIP, err := resolver.ResolveName(ctx, "gpu-1.myteam.ton")
	if err != nil || gotID != gpu1.ADNLID || gotIP != explicitIP {
		t.Fatalf("ResolveName(gpu-1): id=%s ip=%s err=%v", gotID.ShortHex(), gotIP, err)
	}

	gotID, gotIP, err = resolver.ResolveName(ctx, "gpu-1")
	if err != nil || gotID != gpu1.ADNLID || gotIP != explicitIP {
		t.Fatalf("ResolveName(short gpu-1): id=%s ip=%s err=%v", gotID.ShortHex(), gotIP, err)
	}

	gotID, gotIP, err = resolver.ResolveName(ctx, "db-1.myteam.ton")
	if err != nil || gotID != db1.ADNLID || gotIP != db1.MeshIP {
		t.Fatalf("ResolveName(db-1): id=%s ip=%s want=%s err=%v", gotID.ShortHex(), gotIP, db1.MeshIP, err)
	}

	revID, revName, err := resolver.ResolveIP(ctx, explicitIP)
	if err != nil || revID != gpu1.ADNLID || revName != "gpu-1.myteam.ton" {
		t.Fatalf("ResolveIP(explicitIP): id=%s name=%q err=%v", revID.ShortHex(), revName, err)
	}

	mockTON.domains["gateway.ton"] = tonNode.ADNLID
	tonID, tonIP, err := resolver.ResolveName(ctx, "gateway.ton")
	if err != nil || tonID != tonNode.ADNLID || tonIP != tonNode.MeshIP {
		t.Fatalf("ResolveName(gateway.ton): id=%s ip=%s want=%s err=%v", tonID.ShortHex(), tonIP, tonNode.MeshIP, err)
	}
	if mockTON.calls != 1 {
		t.Fatalf("expected 1 TON DNS call, got %d", mockTON.calls)
	}

	_, _, err = resolver.ResolveName(ctx, "gateway.ton")
	if err != nil || mockTON.calls != 1 {
		t.Fatalf("expected TON DNS cache hit, calls=%d err=%v", mockTON.calls, err)
	}

	revTONID, revTONName, err := resolver.ResolveIP(ctx, tonIP)
	if err != nil || revTONID != tonNode.ADNLID || revTONName != "gateway.ton" {
		t.Fatalf("ResolveIP(tonIP): id=%s name=%q err=%v", revTONID.ShortHex(), revTONName, err)
	}

	now = now.Add(31 * time.Second)
	_, _, err = resolver.ResolveName(ctx, "gateway.ton")
	if err != nil || mockTON.calls != 2 {
		t.Fatalf("expected fresh TON DNS call after TTL expiry, calls=%d err=%v", mockTON.calls, err)
	}

	if _, _, err := resolver.ResolveName(ctx, "missing.ton"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}

	resolver.Unregister("gpu-1.myteam.ton")
	if _, _, err := resolver.ResolveName(ctx, "gpu-1.myteam.ton"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound after Unregister, got %v", err)
	}
	if _, _, err := resolver.ResolveIP(ctx, explicitIP); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected reverse ErrNotFound after Unregister, got %v", err)
	}

	recs := resolver.ListRecords()
	if len(recs) != 1 || recs[0].FQDN != "db-1.myteam.ton" {
		t.Fatalf("unexpected ListRecords: %+v", recs)
	}
}

func TestLocalDNSServerLiveUDPQueries(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	mockTON := newMockTONDNSBackend()
	resolver := NewMeshResolver(WithTONDNS(mockTON))

	gpu1, _ := identity.Generate()
	tonSite, _ := identity.Generate()

	gpuIP := netip.MustParseAddr("10.69.4.20")
	if err := resolver.Register("gpu-1.myteam.ton", gpu1.ADNLID, gpuIP); err != nil {
		t.Fatalf("Register: %v", err)
	}
	mockTON.domains["relay.ton"] = tonSite.ADNLID

	upstreamRes := NewMeshResolver()
	extID, _ := identity.Generate()
	extIP := netip.MustParseAddr("93.184.216.34")
	_ = upstreamRes.Register("example.com", extID.ADNLID, extIP)
	upstreamSrv := NewLocalDNSServer(upstreamRes)
	if err := upstreamSrv.Start(ctx, "127.0.0.1:0"); err != nil {
		t.Fatalf("upstream Start: %v", err)
	}
	defer func() { _ = upstreamSrv.Close() }()

	srv := NewLocalDNSServer(resolver, WithRecordTTL(45), WithUpstream(upstreamSrv.Addr().String()))
	if err := srv.Start(ctx, "127.0.0.1:0"); err != nil {
		t.Fatalf("LocalDNSServer.Start: %v", err)
	}
	defer func() { _ = srv.Close() }()
	addr := srv.Addr().String()

	qA, err := BuildDNSQuery(0x1234, "gpu-1.myteam.ton", TypeA)
	if err != nil {
		t.Fatalf("BuildDNSQuery(A): %v", err)
	}
	respBytes := sendUDPQuery(t, addr, qA)
	msg, err := ParseDNSMessage(respBytes)
	if err != nil {
		t.Fatalf("ParseDNSMessage(A): %v", err)
	}
	if msg.Header.ID != 0x1234 || msg.Header.RCode() != RCodeNoError || len(msg.Answers) != 1 {
		t.Fatalf("unexpected A response: %+v", msg)
	}
	ansIP, ok := msg.Answers[0].IPv4()
	if !ok || ansIP != gpuIP || msg.Answers[0].TTL != 45 {
		t.Fatalf("unexpected A answer record: ip=%s ok=%v ttl=%d", ansIP, ok, msg.Answers[0].TTL)
	}

	qTON, _ := BuildDNSQuery(0x2222, "relay.ton", TypeA)
	msgTON, err := ParseDNSMessage(sendUDPQuery(t, addr, qTON))
	if err != nil {
		t.Fatalf("ParseDNSMessage(relay.ton): %v", err)
	}
	if msgTON.Header.RCode() != RCodeNoError || len(msgTON.Answers) != 1 {
		t.Fatalf("unexpected relay.ton response: %+v", msgTON)
	}
	tonAnsIP, ok := msgTON.Answers[0].IPv4()
	if !ok || tonAnsIP != tonSite.MeshIP {
		t.Fatalf("relay.ton IP mismatch: got %s, want %s", tonAnsIP, tonSite.MeshIP)
	}

	qAAAA, _ := BuildDNSQuery(0x3333, "gpu-1.myteam.ton", TypeAAAA)
	msgAAAA, err := ParseDNSMessage(sendUDPQuery(t, addr, qAAAA))
	if err != nil {
		t.Fatalf("ParseDNSMessage(AAAA): %v", err)
	}
	if msgAAAA.Header.RCode() != RCodeNoError || len(msgAAAA.Answers) != 0 {
		t.Fatalf("expected NOERROR + 0 answers for AAAA on mesh host, got rcode=%d answers=%d",
			msgAAAA.Header.RCode(), len(msgAAAA.Answers))
	}

	qPTR, _ := BuildDNSQuery(0x4444, "20.4.69.10.in-addr.arpa", TypePTR)
	msgPTR, err := ParseDNSMessage(sendUDPQuery(t, addr, qPTR))
	if err != nil {
		t.Fatalf("ParseDNSMessage(PTR): %v", err)
	}
	if msgPTR.Header.RCode() != RCodeNoError || len(msgPTR.Answers) != 1 || msgPTR.Answers[0].Type != TypePTR {
		t.Fatalf("unexpected PTR response: %+v", msgPTR)
	}
	ptrName, _, err := DecodeDomainName(msgPTR.Answers[0].RData, 0)
	if err != nil || ptrName != "gpu-1.myteam.ton" {
		t.Fatalf("unexpected PTR target %q err=%v", ptrName, err)
	}

	qMissing, _ := BuildDNSQuery(0x5555, "does-not-exist.ton", TypeA)
	msgMissing, err := ParseDNSMessage(sendUDPQuery(t, addr, qMissing))
	if err != nil {
		t.Fatalf("ParseDNSMessage(NXDOMAIN): %v", err)
	}
	if msgMissing.Header.RCode() != RCodeNameError {
		t.Fatalf("expected NXDOMAIN (3) for unknown .ton domain, got %d", msgMissing.Header.RCode())
	}

	qExt, _ := BuildDNSQuery(0x6666, "example.com", TypeA)
	msgExt, err := ParseDNSMessage(sendUDPQuery(t, addr, qExt))
	if err != nil {
		t.Fatalf("ParseDNSMessage(upstream): %v", err)
	}
	if msgExt.Header.RCode() != RCodeNoError || len(msgExt.Answers) != 1 {
		t.Fatalf("unexpected upstream response: %+v", msgExt)
	}
	gotExtIP, ok := msgExt.Answers[0].IPv4()
	if !ok || gotExtIP != extIP {
		t.Fatalf("upstream IP mismatch: got %s, want %s", gotExtIP, extIP)
	}
}

func TestDNSServerDropsResponseAndNonZeroOpcode(t *testing.T) {
	srv := NewLocalDNSServer(NewMeshResolver())

	q, err := BuildDNSQuery(0x1111, "gpu-1.ton", TypeA)
	if err != nil {
		t.Fatalf("BuildDNSQuery: %v", err)
	}

	respPkt := append([]byte(nil), q...)
	binary.BigEndian.PutUint16(respPkt[2:4], flagQR|flagRD)
	if out, err := srv.HandleQuery(context.Background(), respPkt); err != nil || out != nil {
		t.Fatalf("expected QR=1 packet dropped, got len=%d err=%v", len(out), err)
	}

	opcodePkt := append([]byte(nil), q...)
	binary.BigEndian.PutUint16(opcodePkt[2:4], (1<<11)|flagRD)
	if out, err := srv.HandleQuery(context.Background(), opcodePkt); err != nil || out != nil {
		t.Fatalf("expected Opcode!=0 packet dropped, got len=%d err=%v", len(out), err)
	}
}

func TestDNSServerDecodeNameHardening(t *testing.T) {
	// Forward pointer from offset 12 to offset 16.
	fwdPkt := make([]byte, 24)
	fwdPkt[12] = 0xc0
	fwdPkt[13] = 16
	fwdPkt[16] = 1
	fwdPkt[17] = 'a'
	fwdPkt[18] = 0
	if _, _, err := DecodeDomainName(fwdPkt, 12); !errors.Is(err, ErrMalformedPacket) {
		t.Fatalf("expected ErrMalformedPacket for forward pointer, got %v", err)
	}

	// Pointer into header (offset 4).
	hdrPtr := make([]byte, 16)
	hdrPtr[12] = 0xc0
	hdrPtr[13] = 4
	if _, _, err := DecodeDomainName(hdrPtr, 12); !errors.Is(err, ErrMalformedPacket) {
		t.Fatalf("expected ErrMalformedPacket for header pointer, got %v", err)
	}

	// Overlong name (>255 wire bytes).
	longPkt := make([]byte, dnsHeaderSize)
	for i := 0; i < 5; i++ {
		longPkt = append(longPkt, 60)
		for j := 0; j < 60; j++ {
			longPkt = append(longPkt, 'a')
		}
	}
	longPkt = append(longPkt, 0)
	if _, _, err := DecodeDomainName(longPkt, dnsHeaderSize); !errors.Is(err, ErrMalformedPacket) {
		t.Fatalf("expected ErrMalformedPacket for >255 byte name, got %v", err)
	}
}

func TestDNSServerNODATAAndMeshPTRNoLeak(t *testing.T) {
	ctx := context.Background()
	resolver := NewMeshResolver()
	id1, _ := identity.Generate()
	_ = resolver.Register("node1.myteam.ton", id1.ADNLID, netip.MustParseAddr("10.69.1.2"))

	// Unreachable upstream to verify mesh PTR does not forward and non-mesh PTR returns SERVFAIL.
	srv := NewLocalDNSServer(resolver, WithUpstream("127.0.0.1:1"), WithUpstreamTimeout(100*time.Millisecond))

	// Unsupported RR type (HTTPS=65) on existing .ton name returns NOERROR (NODATA).
	qHTTPS, _ := BuildDNSQuery(0x7001, "node1.myteam.ton", 65)
	respHTTPS, err := srv.HandleQuery(ctx, qHTTPS)
	if err != nil {
		t.Fatalf("HandleQuery(HTTPS): %v", err)
	}
	msgHTTPS, err := ParseDNSMessage(respHTTPS)
	if err != nil || msgHTTPS.Header.RCode() != RCodeNoError || len(msgHTTPS.Answers) != 0 {
		t.Fatalf("expected NODATA for HTTPS on existing .ton name, got %+v err=%v", msgHTTPS, err)
	}

	// Unregistered 10.69.0.0/16 PTR must return NXDOMAIN locally without forwarding to upstream.
	qMeshPTR, _ := BuildDNSQuery(0x7002, "99.99.69.10.in-addr.arpa", TypePTR)
	respMeshPTR, err := srv.HandleQuery(ctx, qMeshPTR)
	if err != nil {
		t.Fatalf("HandleQuery(mesh PTR): %v", err)
	}
	msgMeshPTR, err := ParseDNSMessage(respMeshPTR)
	if err != nil || msgMeshPTR.Header.RCode() != RCodeNameError {
		t.Fatalf("expected NXDOMAIN for unregistered mesh PTR, got rcode=%d err=%v", msgMeshPTR.Header.RCode(), err)
	}

	// Non-mesh PTR with failing upstream must return SERVFAIL.
	qExtPTR, _ := BuildDNSQuery(0x7003, "1.1.1.1.in-addr.arpa", TypePTR)
	respExtPTR, err := srv.HandleQuery(ctx, qExtPTR)
	if err != nil {
		t.Fatalf("HandleQuery(ext PTR): %v", err)
	}
	msgExtPTR, err := ParseDNSMessage(respExtPTR)
	if err != nil || msgExtPTR.Header.RCode() != RCodeServerFailure {
		t.Fatalf("expected SERVFAIL for failing upstream PTR, got rcode=%d err=%v", msgExtPTR.Header.RCode(), err)
	}
}

func TestMeshResolverConflictAndNegativeCache(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	mockTON := newMockTONDNSBackend()
	resolver := NewMeshResolver(
		WithTONDNS(mockTON),
		WithCacheTTL(30*time.Second),
		WithClock(func() time.Time { return now }),
	)

	id1, _ := identity.Generate()
	id2, _ := identity.Generate()
	ip1 := netip.MustParseAddr("10.69.2.1")
	ip2 := netip.MustParseAddr("10.69.2.2")

	if err := resolver.Register("alpha.ton", id1.ADNLID, ip1); err != nil {
		t.Fatalf("Register alpha: %v", err)
	}
	if err := resolver.Register("alpha.ton", id2.ADNLID, ip2); !errors.Is(err, ErrConflict) {
		t.Fatalf("expected ErrConflict on duplicate name with different ADNL ID, got %v", err)
	}
	if err := resolver.Register("beta.ton", id2.ADNLID, ip1); !errors.Is(err, ErrConflict) {
		t.Fatalf("expected ErrConflict on duplicate IP with different ADNL ID, got %v", err)
	}
	if err := resolver.Register("alpha-new.ton", id1.ADNLID, ip2); err != nil {
		t.Fatalf("Register same ADNL ID rename: %v", err)
	}
	if _, _, err := resolver.ResolveName(ctx, "alpha.ton"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected old name cleaned up on rename, got %v", err)
	}

	callsBefore := mockTON.calls
	if _, _, err := resolver.ResolveName(ctx, "nope.ton"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound: %v", err)
	}
	if mockTON.calls != callsBefore+1 {
		t.Fatalf("expected %d TON DNS calls, got %d", callsBefore+1, mockTON.calls)
	}
	if _, _, err := resolver.ResolveName(ctx, "nope.ton"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected cached ErrNotFound: %v", err)
	}
	if mockTON.calls != callsBefore+1 {
		t.Fatalf("expected negative cache hit (calls=%d), got %d", callsBefore+1, mockTON.calls)
	}
}
