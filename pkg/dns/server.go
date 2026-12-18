package dns

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Aloeidae/ton-mesh/pkg/types"
)

const (
	TypeA    uint16 = 1
	TypePTR  uint16 = 12
	TypeAAAA uint16 = 28
	TypeANY  uint16 = 255

	ClassIN uint16 = 1

	RCodeNoError        uint16 = 0
	RCodeFormatError    uint16 = 1
	RCodeServerFailure  uint16 = 2
	RCodeNameError      uint16 = 3 // NXDOMAIN
	RCodeNotImplemented uint16 = 4

	flagQR uint16 = 1 << 15
	flagAA uint16 = 1 << 10
	flagRD uint16 = 1 << 8
	flagRA uint16 = 1 << 7

	dnsHeaderSize         = 12
	maxDNSPacketSize      = 4096
	maxDNSNameWireLen     = 255
	defaultRecordTTL      = 30
	defaultUpstreamTime   = 3 * time.Second
	maxCompressionPointer = 16
	defaultMaxDNSWorkers  = 64
)

var (
	ErrMalformedPacket = errors.New("malformed dns packet")
	meshReversePrefix  = netip.MustParsePrefix("10.69.0.0/16")
)

type DNSHeader struct {
	ID      uint16
	Flags   uint16
	QDCount uint16
	ANCount uint16
	NSCount uint16
	ARCount uint16
}

func (h DNSHeader) RCode() uint16 {
	return h.Flags & 0x000f
}

type DNSQuestion struct {
	Name  string
	Type  uint16
	Class uint16
}

type DNSResourceRecord struct {
	Name  string
	Type  uint16
	Class uint16
	TTL   uint32
	RData []byte
}

func (rr DNSResourceRecord) IPv4() (netip.Addr, bool) {
	if rr.Type != TypeA || len(rr.RData) != 4 {
		return netip.Addr{}, false
	}
	return netip.AddrFrom4([4]byte{rr.RData[0], rr.RData[1], rr.RData[2], rr.RData[3]}), true
}

type DNSMessage struct {
	Header    DNSHeader
	Questions []DNSQuestion
	Answers   []DNSResourceRecord
}

type ServerOption func(*LocalDNSServer)

func WithRecordTTL(ttl uint32) ServerOption {
	return func(s *LocalDNSServer) {
		if ttl > 0 {
			s.recordTTL = ttl
		}
	}
}

func WithUpstream(addr string) ServerOption {
	return func(s *LocalDNSServer) {
		s.upstreamAddr = strings.TrimSpace(addr)
	}
}

func WithUpstreamTimeout(d time.Duration) ServerOption {
	return func(s *LocalDNSServer) {
		if d > 0 {
			s.upstreamTimeout = d
		}
	}
}

type LocalDNSServer struct {
	resolver        types.DNSResolver
	recordTTL       uint32
	upstreamAddr    string
	upstreamTimeout time.Duration

	mu   sync.Mutex
	conn net.PacketConn
}

func NewLocalDNSServer(resolver types.DNSResolver, opts ...ServerOption) *LocalDNSServer {
	s := &LocalDNSServer{
		resolver:        resolver,
		recordTTL:       defaultRecordTTL,
		upstreamTimeout: defaultUpstreamTime,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(s)
		}
	}
	return s
}

func (s *LocalDNSServer) Start(ctx context.Context, listenAddr string) error {
	conn, err := net.ListenPacket("udp", listenAddr)
	if err != nil {
		return fmt.Errorf("listen dns udp %q: %w", listenAddr, err)
	}

	s.mu.Lock()
	s.conn = conn
	s.mu.Unlock()

	go func() {
		<-ctx.Done()
		_ = conn.Close()
	}()

	go func() {
		_ = s.ServeConn(ctx, conn)
	}()
	return nil
}

func (s *LocalDNSServer) ServeConn(ctx context.Context, conn net.PacketConn) error {
	s.mu.Lock()
	s.conn = conn
	s.mu.Unlock()

	buf := make([]byte, maxDNSPacketSize)
	sem := make(chan struct{}, defaultMaxDNSWorkers)
	for {
		n, remoteAddr, err := conn.ReadFrom(buf)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		req := append([]byte(nil), buf[:n]...)
		select {
		case sem <- struct{}{}:
			go func(pkt []byte, dst net.Addr) {
				defer func() { <-sem }()
				resp, err := s.HandleQuery(ctx, pkt)
				if err != nil || len(resp) == 0 {
					return
				}
				_, _ = conn.WriteTo(resp, dst)
			}(req, remoteAddr)
		default:
		}
	}
}

func (s *LocalDNSServer) Addr() net.Addr {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.conn == nil {
		return nil
	}
	return s.conn.LocalAddr()
}

func (s *LocalDNSServer) Close() error {
	s.mu.Lock()
	conn := s.conn
	s.conn = nil
	s.mu.Unlock()
	if conn == nil {
		return nil
	}
	return conn.Close()
}

func (s *LocalDNSServer) HandleQuery(ctx context.Context, req []byte) ([]byte, error) {
	if len(req) >= dnsHeaderSize {
		flags := binary.BigEndian.Uint16(req[2:4])
		opcode := (flags >> 11) & 0x0f
		if flags&flagQR != 0 || opcode != 0 {
			return nil, nil
		}
	}

	msg, _, err := parseDNSQuery(req)
	if err != nil {
		if len(req) >= dnsHeaderSize {
			id := binary.BigEndian.Uint16(req[0:2])
			rd := binary.BigEndian.Uint16(req[2:4]) & flagRD
			return buildEmptyResponse(id, flagQR|rd|RCodeFormatError), nil
		}
		return nil, err
	}

	rd := msg.Header.Flags & flagRD
	if len(msg.Questions) == 0 {
		return buildEmptyResponse(msg.Header.ID, flagQR|flagAA|rd|RCodeFormatError), nil
	}

	q := msg.Questions[0]
	encodedQ, err := encodeQuestion(q.Name, q.Type, q.Class)
	if err != nil {
		return buildEmptyResponse(msg.Header.ID, flagQR|rd|RCodeFormatError), nil
	}
	qname := NormalizeFQDN(q.Name)

	if q.Type == TypePTR && q.Class == ClassIN {
		ip, ok := ParseReverseIPv4(qname)
		if ok && s.resolver != nil {
			if _, fqdn, err := s.resolver.ResolveIP(ctx, ip); err == nil && fqdn != "" {
				rdata, encErr := EncodeDomainName(fqdn)
				if encErr == nil {
					return buildSingleAnswerResponse(msg.Header.ID, rd, encodedQ, TypePTR, ClassIN, s.recordTTL, rdata), nil
				}
			}
		}
		// Never leak mesh subnet reverse lookups to public upstream DNS.
		if ok && meshReversePrefix.Contains(ip) {
			return buildQuestionOnlyResponse(msg.Header.ID, flagQR|flagAA|rd|RCodeNameError, encodedQ), nil
		}
		if s.upstreamAddr != "" {
			resp, err := s.forwardUpstream(ctx, req)
			if err == nil {
				return resp, nil
			}
			return buildQuestionOnlyResponse(msg.Header.ID, flagQR|rd|RCodeServerFailure, encodedQ), nil
		}
		return buildQuestionOnlyResponse(msg.Header.ID, flagQR|flagAA|rd|RCodeNameError, encodedQ), nil
	}

	if q.Class == ClassIN && s.resolver != nil {
		_, ip, err := s.resolver.ResolveName(ctx, qname)
		if err == nil && ip.IsValid() {
			v4 := ip.Unmap()
			if (q.Type == TypeA || q.Type == TypeANY) && v4.Is4() {
				b := v4.As4()
				return buildSingleAnswerResponse(msg.Header.ID, rd, encodedQ, TypeA, ClassIN, s.recordTTL, b[:]), nil
			}
			// Name exists but has no records for this RR type (NODATA per RFC 4074).
			return buildQuestionOnlyResponse(msg.Header.ID, flagQR|flagAA|rd|RCodeNoError, encodedQ), nil
		}
	}

	// Never leak unresolved .ton domains to public upstream DNS.
	if s.upstreamAddr != "" && !strings.HasSuffix(qname, ".ton") {
		resp, err := s.forwardUpstream(ctx, req)
		if err == nil {
			return resp, nil
		}
		return buildQuestionOnlyResponse(msg.Header.ID, flagQR|rd|RCodeServerFailure, encodedQ), nil
	}

	return buildQuestionOnlyResponse(msg.Header.ID, flagQR|flagAA|rd|RCodeNameError, encodedQ), nil
}

func (s *LocalDNSServer) forwardUpstream(ctx context.Context, req []byte) ([]byte, error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "udp", s.upstreamAddr)
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()

	deadline := time.Now().Add(s.upstreamTimeout)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	_ = conn.SetDeadline(deadline)

	if _, err := conn.Write(req); err != nil {
		return nil, err
	}
	buf := make([]byte, maxDNSPacketSize)
	n, err := conn.Read(buf)
	if err != nil {
		return nil, err
	}
	return append([]byte(nil), buf[:n]...), nil
}

func BuildDNSQuery(id uint16, name string, qtype uint16) ([]byte, error) {
	qname, err := EncodeDomainName(name)
	if err != nil {
		return nil, err
	}
	pkt := make([]byte, dnsHeaderSize+len(qname)+4)
	binary.BigEndian.PutUint16(pkt[0:2], id)
	binary.BigEndian.PutUint16(pkt[2:4], flagRD)
	binary.BigEndian.PutUint16(pkt[4:6], 1)
	copy(pkt[dnsHeaderSize:], qname)
	off := dnsHeaderSize + len(qname)
	binary.BigEndian.PutUint16(pkt[off:off+2], qtype)
	binary.BigEndian.PutUint16(pkt[off+2:off+4], ClassIN)
	return pkt, nil
}

func EncodeDomainName(name string) ([]byte, error) {
	norm := NormalizeFQDN(name)
	if norm == "" {
		return []byte{0}, nil
	}
	labels := strings.Split(norm, ".")
	var out []byte
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 {
			return nil, fmt.Errorf("%w: invalid label %q", ErrInvalidName, label)
		}
		out = append(out, byte(len(label)))
		out = append(out, label...)
	}
	out = append(out, 0)
	if len(out) > 255 {
		return nil, fmt.Errorf("%w: encoded name exceeds 255 bytes", ErrInvalidName)
	}
	return out, nil
}

func DecodeDomainName(pkt []byte, offset int) (string, int, error) {
	if offset < 0 || offset >= len(pkt) {
		return "", 0, ErrMalformedPacket
	}
	var (
		labels  []string
		pos     = offset
		nextPos = -1
		jumps   = 0
		wireLen = 0
	)
	for {
		if pos >= len(pkt) {
			return "", 0, ErrMalformedPacket
		}
		length := int(pkt[pos])
		if length == 0 {
			wireLen++
			if wireLen > maxDNSNameWireLen {
				return "", 0, ErrMalformedPacket
			}
			if nextPos < 0 {
				nextPos = pos + 1
			}
			break
		}
		if length&0xc0 == 0xc0 {
			if pos+1 >= len(pkt) {
				return "", 0, ErrMalformedPacket
			}
			ptr := int(binary.BigEndian.Uint16(pkt[pos:pos+2]) & 0x3fff)
			if ptr < dnsHeaderSize || ptr >= pos {
				return "", 0, ErrMalformedPacket
			}
			if nextPos < 0 {
				nextPos = pos + 2
			}
			jumps++
			if jumps > maxCompressionPointer {
				return "", 0, ErrMalformedPacket
			}
			pos = ptr
			continue
		}
		if length&0xc0 != 0 {
			return "", 0, ErrMalformedPacket
		}
		wireLen += 1 + length
		if wireLen >= maxDNSNameWireLen {
			return "", 0, ErrMalformedPacket
		}
		pos++
		if pos+length > len(pkt) {
			return "", 0, ErrMalformedPacket
		}
		labels = append(labels, string(pkt[pos:pos+length]))
		pos += length
	}
	return strings.Join(labels, "."), nextPos, nil
}

func encodeQuestion(name string, qtype, qclass uint16) ([]byte, error) {
	qname, err := EncodeDomainName(name)
	if err != nil {
		return nil, err
	}
	out := make([]byte, len(qname)+4)
	copy(out, qname)
	off := len(qname)
	binary.BigEndian.PutUint16(out[off:off+2], qtype)
	binary.BigEndian.PutUint16(out[off+2:off+4], qclass)
	return out, nil
}

func ParseDNSMessage(pkt []byte) (*DNSMessage, error) {
	if len(pkt) < dnsHeaderSize {
		return nil, ErrMalformedPacket
	}
	hdr := DNSHeader{
		ID:      binary.BigEndian.Uint16(pkt[0:2]),
		Flags:   binary.BigEndian.Uint16(pkt[2:4]),
		QDCount: binary.BigEndian.Uint16(pkt[4:6]),
		ANCount: binary.BigEndian.Uint16(pkt[6:8]),
		NSCount: binary.BigEndian.Uint16(pkt[8:10]),
		ARCount: binary.BigEndian.Uint16(pkt[10:12]),
	}
	msg := &DNSMessage{Header: hdr}
	off := dnsHeaderSize

	for i := uint16(0); i < hdr.QDCount; i++ {
		name, next, err := DecodeDomainName(pkt, off)
		if err != nil || next+4 > len(pkt) {
			return nil, ErrMalformedPacket
		}
		msg.Questions = append(msg.Questions, DNSQuestion{
			Name:  name,
			Type:  binary.BigEndian.Uint16(pkt[next : next+2]),
			Class: binary.BigEndian.Uint16(pkt[next+2 : next+4]),
		})
		off = next + 4
	}

	for i := uint16(0); i < hdr.ANCount; i++ {
		name, next, err := DecodeDomainName(pkt, off)
		if err != nil || next+10 > len(pkt) {
			return nil, ErrMalformedPacket
		}
		rrType := binary.BigEndian.Uint16(pkt[next : next+2])
		rrClass := binary.BigEndian.Uint16(pkt[next+2 : next+4])
		rrTTL := binary.BigEndian.Uint32(pkt[next+4 : next+8])
		rdLen := int(binary.BigEndian.Uint16(pkt[next+8 : next+10]))
		rdataStart := next + 10
		if rdataStart+rdLen > len(pkt) {
			return nil, ErrMalformedPacket
		}
		rdata := append([]byte(nil), pkt[rdataStart:rdataStart+rdLen]...)
		msg.Answers = append(msg.Answers, DNSResourceRecord{
			Name:  name,
			Type:  rrType,
			Class: rrClass,
			TTL:   rrTTL,
			RData: rdata,
		})
		off = rdataStart + rdLen
	}

	return msg, nil
}

func ParseReverseIPv4(qname string) (netip.Addr, bool) {
	norm := NormalizeFQDN(qname)
	const suffix = ".in-addr.arpa"
	if !strings.HasSuffix(norm, suffix) {
		return netip.Addr{}, false
	}
	prefix := strings.TrimSuffix(norm, suffix)
	parts := strings.Split(prefix, ".")
	if len(parts) != 4 {
		return netip.Addr{}, false
	}
	var octets [4]byte
	for i := 0; i < 4; i++ {
		v, err := strconv.Atoi(parts[3-i])
		if err != nil || v < 0 || v > 255 {
			return netip.Addr{}, false
		}
		octets[i] = byte(v)
	}
	return netip.AddrFrom4(octets), true
}

func parseDNSQuery(pkt []byte) (*DNSMessage, int, error) {
	if len(pkt) < dnsHeaderSize {
		return nil, 0, ErrMalformedPacket
	}
	hdr := DNSHeader{
		ID:      binary.BigEndian.Uint16(pkt[0:2]),
		Flags:   binary.BigEndian.Uint16(pkt[2:4]),
		QDCount: binary.BigEndian.Uint16(pkt[4:6]),
		ANCount: binary.BigEndian.Uint16(pkt[6:8]),
		NSCount: binary.BigEndian.Uint16(pkt[8:10]),
		ARCount: binary.BigEndian.Uint16(pkt[10:12]),
	}
	msg := &DNSMessage{Header: hdr}
	off := dnsHeaderSize
	if hdr.QDCount > 0 {
		name, next, err := DecodeDomainName(pkt, off)
		if err != nil || next+4 > len(pkt) {
			return nil, 0, ErrMalformedPacket
		}
		msg.Questions = append(msg.Questions, DNSQuestion{
			Name:  name,
			Type:  binary.BigEndian.Uint16(pkt[next : next+2]),
			Class: binary.BigEndian.Uint16(pkt[next+2 : next+4]),
		})
		off = next + 4
	}
	return msg, off, nil
}

func buildEmptyResponse(id uint16, flags uint16) []byte {
	out := make([]byte, dnsHeaderSize)
	binary.BigEndian.PutUint16(out[0:2], id)
	binary.BigEndian.PutUint16(out[2:4], flags)
	return out
}

func buildQuestionOnlyResponse(id uint16, flags uint16, rawQuestion []byte) []byte {
	out := make([]byte, dnsHeaderSize+len(rawQuestion))
	binary.BigEndian.PutUint16(out[0:2], id)
	binary.BigEndian.PutUint16(out[2:4], flags)
	binary.BigEndian.PutUint16(out[4:6], 1)
	copy(out[dnsHeaderSize:], rawQuestion)
	return out
}

func buildSingleAnswerResponse(id uint16, rd uint16, rawQuestion []byte, rrType, rrClass uint16, ttl uint32, rdata []byte) []byte {
	// Compression pointer 0xC00C points to question QNAME at offset 12.
	ansLen := 2 + 2 + 2 + 4 + 2 + len(rdata)
	out := make([]byte, dnsHeaderSize+len(rawQuestion)+ansLen)

	binary.BigEndian.PutUint16(out[0:2], id)
	binary.BigEndian.PutUint16(out[2:4], flagQR|flagAA|rd|flagRA|RCodeNoError)
	binary.BigEndian.PutUint16(out[4:6], 1)
	binary.BigEndian.PutUint16(out[6:8], 1)

	off := dnsHeaderSize
	copy(out[off:], rawQuestion)
	off += len(rawQuestion)

	out[off] = 0xc0
	out[off+1] = dnsHeaderSize
	binary.BigEndian.PutUint16(out[off+2:off+4], rrType)
	binary.BigEndian.PutUint16(out[off+4:off+6], rrClass)
	binary.BigEndian.PutUint32(out[off+6:off+10], ttl)
	binary.BigEndian.PutUint16(out[off+10:off+12], uint16(len(rdata)))
	copy(out[off+12:], rdata)
	return out
}
