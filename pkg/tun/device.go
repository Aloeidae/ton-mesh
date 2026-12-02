package tun

import (
	"context"
	"errors"
	"io"
	"sync"
)

const (
	// Leaves headroom for AEAD/TCP framing.
	DefaultMTU       = 1420
	defaultQueueSize = 256
)

var (
	ErrDeviceClosed   = errors.New("tun: device closed")
	ErrBufferTooShort = errors.New("tun: read buffer too short for packet")
)

type Device interface {
	ReadPacket(buf []byte) (int, error)
	WritePacket(pkt []byte) (int, error)
	Name() string
	MTU() int
	Close() error
}

var _ Device = (*MemoryDevice)(nil)

// MemoryDevice is an in-memory TUN Device for privilege-free routing and tests.
type MemoryDevice struct {
	name       string
	mtu        int
	outboundCh chan []byte // OS -> Router
	inboundCh  chan []byte // Router -> OS

	closeOnce sync.Once
	done      chan struct{}
}

func NewMemoryDevice(name string, mtu int) *MemoryDevice {
	if name == "" {
		name = "ton0"
	}
	if mtu <= 0 {
		mtu = DefaultMTU
	}
	return &MemoryDevice{
		name:       name,
		mtu:        mtu,
		outboundCh: make(chan []byte, defaultQueueSize),
		inboundCh:  make(chan []byte, defaultQueueSize),
		done:       make(chan struct{}),
	}
}

func (d *MemoryDevice) Name() string {
	return d.name
}

func (d *MemoryDevice) MTU() int {
	return d.mtu
}

func (d *MemoryDevice) ReadPacket(buf []byte) (int, error) {
	select {
	case <-d.done:
		return 0, io.EOF
	case pkt := <-d.outboundCh:
		if len(buf) < len(pkt) {
			return 0, ErrBufferTooShort
		}
		return copy(buf, pkt), nil
	}
}

func (d *MemoryDevice) WritePacket(pkt []byte) (int, error) {
	cp := append([]byte(nil), pkt...)
	select {
	case <-d.done:
		return 0, ErrDeviceClosed
	case d.inboundCh <- cp:
		return len(cp), nil
	}
}

func (d *MemoryDevice) InjectOutbound(pkt []byte) error {
	cp := append([]byte(nil), pkt...)
	select {
	case <-d.done:
		return ErrDeviceClosed
	case d.outboundCh <- cp:
		return nil
	}
}

func (d *MemoryDevice) ReceiveInbound(ctx context.Context) ([]byte, error) {
	select {
	case <-d.done:
		return nil, ErrDeviceClosed
	case <-ctx.Done():
		return nil, ctx.Err()
	case pkt := <-d.inboundCh:
		return pkt, nil
	}
}

func (d *MemoryDevice) Close() error {
	d.closeOnce.Do(func() {
		close(d.done)
	})
	return nil
}
