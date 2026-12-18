package tun

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"

	"github.com/Aloeidae/ton-mesh/pkg/types"
)

const ipv4MinHeaderLen = 20

var (
	ErrInvalidIPv4Packet = errors.New("tun: invalid IPv4 packet")
	ErrSpoofedSourceIP   = errors.New("tun: source IP spoofing detected")
)

type PacketSender func(ctx context.Context, target types.ADNLID, pkt []byte) error

type RouterStats struct {
	PacketsSent     uint64
	PacketsReceived uint64
	PacketsDropped  uint64
	SpoofedDropped  uint64
}

func ParseIPv4Header(pkt []byte) (src, dst netip.Addr, err error) {
	if len(pkt) < ipv4MinHeaderLen {
		return netip.Addr{}, netip.Addr{}, fmt.Errorf("%w: length %d < %d", ErrInvalidIPv4Packet, len(pkt), ipv4MinHeaderLen)
	}
	version := pkt[0] >> 4
	if version != 4 {
		return netip.Addr{}, netip.Addr{}, fmt.Errorf("%w: unsupported IP version %d", ErrInvalidIPv4Packet, version)
	}
	ihl := int(pkt[0]&0x0f) * 4
	if ihl < ipv4MinHeaderLen || ihl > len(pkt) {
		return netip.Addr{}, netip.Addr{}, fmt.Errorf("%w: invalid IHL %d for packet length %d", ErrInvalidIPv4Packet, ihl, len(pkt))
	}
	src = netip.AddrFrom4([4]byte{pkt[12], pkt[13], pkt[14], pkt[15]})
	dst = netip.AddrFrom4([4]byte{pkt[16], pkt[17], pkt[18], pkt[19]})
	return src, dst, nil
}

// Router forwards L3 IPv4 packets over the mesh with source-IP anti-spoofing.
type Router struct {
	packetsSent     atomic.Uint64
	packetsReceived atomic.Uint64
	packetsDropped  atomic.Uint64
	spoofedDropped  atomic.Uint64

	dev      Device
	resolver types.DNSResolver
	sender   PacketSender

	mu      sync.Mutex
	started bool
	closed  bool
	ctx     context.Context
	cancel  context.CancelFunc
	wg      sync.WaitGroup
}

func NewRouter(dev Device, resolver types.DNSResolver, sender PacketSender) *Router {
	return &Router{
		dev:      dev,
		resolver: resolver,
		sender:   sender,
	}
}

func (r *Router) Start(ctx context.Context) error {
	if r.dev == nil {
		return errors.New("tun: nil Device")
	}
	if r.resolver == nil {
		return errors.New("tun: nil DNSResolver")
	}
	if r.sender == nil {
		return errors.New("tun: nil PacketSender")
	}

	r.mu.Lock()
	if r.started {
		r.mu.Unlock()
		return errors.New("tun: router already started")
	}
	if r.closed {
		r.mu.Unlock()
		return ErrDeviceClosed
	}

	runCtx, cancel := context.WithCancel(ctx)
	r.ctx = runCtx
	r.cancel = cancel
	r.started = true
	r.wg.Add(2)
	r.mu.Unlock()

	go func() {
		defer r.wg.Done()
		<-runCtx.Done()
		_ = r.closeInternal(false)
	}()

	go func() {
		defer r.wg.Done()
		r.outboundLoop(runCtx)
	}()

	return nil
}

func (r *Router) outboundLoop(ctx context.Context) {
	bufSize := r.dev.MTU()
	if bufSize < 2048 {
		bufSize = 2048
	}
	buf := make([]byte, bufSize+64)

	for {
		n, err := r.dev.ReadPacket(buf)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, io.EOF) || errors.Is(err, os.ErrClosed) || errors.Is(err, ErrDeviceClosed) {
				return
			}
			r.packetsDropped.Add(1)
			continue
		}
		if ctx.Err() != nil {
			return
		}

		pkt := append([]byte(nil), buf[:n]...)
		_, dstIP, err := ParseIPv4Header(pkt)
		if err != nil {
			r.packetsDropped.Add(1)
			continue
		}

		targetID, _, err := r.resolver.ResolveIP(ctx, dstIP)
		if err != nil {
			r.packetsDropped.Add(1)
			continue
		}

		if err := r.sender(ctx, targetID, pkt); err != nil {
			r.packetsDropped.Add(1)
			continue
		}
		r.packetsSent.Add(1)
	}
}

// HandleIncoming verifies source-IP ownership before writing to the TUN device.
func (r *Router) HandleIncoming(from types.ADNLID, pkt []byte) error {
	if r.dev == nil {
		r.packetsDropped.Add(1)
		return errors.New("tun: nil Device")
	}
	if r.resolver == nil {
		r.packetsDropped.Add(1)
		return errors.New("tun: nil DNSResolver")
	}

	srcIP, _, err := ParseIPv4Header(pkt)
	if err != nil {
		r.packetsDropped.Add(1)
		return err
	}

	r.mu.Lock()
	ctx := r.ctx
	r.mu.Unlock()
	if ctx == nil {
		ctx = context.Background()
	}

	expectedOwner, _, err := r.resolver.ResolveIP(ctx, srcIP)
	if err != nil || expectedOwner != from {
		r.spoofedDropped.Add(1)
		r.packetsDropped.Add(1)
		return fmt.Errorf("%w: packet from %s claimed source IP %s (owner=%s)", ErrSpoofedSourceIP, from.ShortHex(), srcIP, expectedOwner.ShortHex())
	}

	if _, err := r.dev.WritePacket(pkt); err != nil {
		r.packetsDropped.Add(1)
		return err
	}
	r.packetsReceived.Add(1)
	return nil
}

func (r *Router) Stats() RouterStats {
	return RouterStats{
		PacketsSent:     r.packetsSent.Load(),
		PacketsReceived: r.packetsReceived.Load(),
		PacketsDropped:  r.packetsDropped.Load(),
		SpoofedDropped:  r.spoofedDropped.Load(),
	}
}

func (r *Router) Close() error {
	return r.closeInternal(true)
}

func (r *Router) closeInternal(wait bool) error {
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		if wait {
			r.wg.Wait()
		}
		return nil
	}
	r.closed = true
	cancel := r.cancel
	r.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	var err error
	if r.dev != nil {
		err = r.dev.Close()
	}
	if wait {
		r.wg.Wait()
	}
	return err
}
