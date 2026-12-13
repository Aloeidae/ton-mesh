//go:build windows

package tun

import (
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"unsafe"
)

const (
	wintunRingCapacity    uint32 = 0x400000 // 4 MiB ring buffer
	wintunTunnelType             = "TON Mesh"
	errNoMoreItems               = syscall.Errno(259)
	waitPollMilliseconds  uint32 = 200
)

var (
	ErrOSUnsupported  = errors.New("tun: OS TUN device unsupported on this platform")
	ErrWinTunNotFound = errors.New("tun: wintun.dll not found")

	kernel32DLL       = syscall.NewLazyDLL("kernel32.dll")
	procRtlMoveMemory = kernel32DLL.NewProc("RtlMoveMemory")
)

type wintunAPI struct {
	dll                 *syscall.LazyDLL
	createAdapter       *syscall.LazyProc
	openAdapter         *syscall.LazyProc
	closeAdapter        *syscall.LazyProc
	startSession        *syscall.LazyProc
	endSession          *syscall.LazyProc
	getReadWaitEvent    *syscall.LazyProc
	receivePacket       *syscall.LazyProc
	releaseReceivePkt   *syscall.LazyProc
	allocateSendPacket  *syscall.LazyProc
	sendPacket          *syscall.LazyProc
}

func loadWinTun() (*wintunAPI, error) {
	dll := syscall.NewLazyDLL("wintun.dll")
	if err := dll.Load(); err != nil {
		return nil, fmt.Errorf(
			"%w (%v): download wintun.dll from https://www.wintun.net/ and place it next to ton-mesh.exe or in System32, or use MemoryDevice / SOCKS5 proxy",
			ErrWinTunNotFound, err,
		)
	}
	api := &wintunAPI{
		dll:                dll,
		createAdapter:      dll.NewProc("WintunCreateAdapter"),
		openAdapter:        dll.NewProc("WintunOpenAdapter"),
		closeAdapter:       dll.NewProc("WintunCloseAdapter"),
		startSession:       dll.NewProc("WintunStartSession"),
		endSession:         dll.NewProc("WintunEndSession"),
		getReadWaitEvent:   dll.NewProc("WintunGetReadWaitEvent"),
		receivePacket:      dll.NewProc("WintunReceivePacket"),
		releaseReceivePkt:  dll.NewProc("WintunReleaseReceivePacket"),
		allocateSendPacket: dll.NewProc("WintunAllocateSendPacket"),
		sendPacket:         dll.NewProc("WintunSendPacket"),
	}
	for _, p := range []*syscall.LazyProc{
		api.createAdapter,
		api.openAdapter,
		api.closeAdapter,
		api.startSession,
		api.endSession,
		api.getReadWaitEvent,
		api.receivePacket,
		api.releaseReceivePkt,
		api.allocateSendPacket,
		api.sendPacket,
	} {
		if err := p.Find(); err != nil {
			return nil, fmt.Errorf("tun: incomplete wintun.dll (%s): %w", p.Name, err)
		}
	}
	return api, nil
}

type WindowsDevice struct {
	api       *wintunAPI
	adapter   uintptr
	session   uintptr
	readEvent syscall.Handle
	name      string
	mtu       int

	closed    atomic.Bool
	closeOnce sync.Once
}

var _ Device = (*WindowsDevice)(nil)

// OpenOSDevice opens or creates a Windows WinTun Layer-3 adapter via dynamic wintun.dll loading.
func OpenOSDevice(name string, mtu int) (Device, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		name = "ton0"
	}
	if mtu <= 0 {
		mtu = DefaultMTU
	}

	api, err := loadWinTun()
	if err != nil {
		return nil, err
	}

	nameUTF16, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return nil, fmt.Errorf("tun: invalid interface name %q: %w", name, err)
	}
	typeUTF16, err := syscall.UTF16PtrFromString(wintunTunnelType)
	if err != nil {
		return nil, err
	}

	adapter, _, _ := api.openAdapter.Call(uintptr(unsafe.Pointer(nameUTF16)))
	if adapter == 0 {
		var callErr error
		adapter, _, callErr = api.createAdapter.Call(
			uintptr(unsafe.Pointer(nameUTF16)),
			uintptr(unsafe.Pointer(typeUTF16)),
			0,
		)
		if adapter == 0 {
			return nil, fmt.Errorf("tun: WintunCreateAdapter %q failed (Administrator privileges required): %w", name, callErr)
		}
	}

	session, _, callErr := api.startSession.Call(adapter, uintptr(wintunRingCapacity))
	if session == 0 {
		_, _, _ = api.closeAdapter.Call(adapter)
		return nil, fmt.Errorf("tun: WintunStartSession %q failed: %w", name, callErr)
	}

	ev, _, _ := api.getReadWaitEvent.Call(session)
	return &WindowsDevice{
		api:       api,
		adapter:   adapter,
		session:   session,
		readEvent: syscall.Handle(ev),
		name:      name,
		mtu:       mtu,
	}, nil
}

func (d *WindowsDevice) ReadPacket(buf []byte) (int, error) {
	for {
		if d.closed.Load() {
			return 0, io.EOF
		}

		var pktSize uint32
		pktPtr, _, callErr := d.api.receivePacket.Call(d.session, uintptr(unsafe.Pointer(&pktSize)))
		if pktPtr != 0 {
			n := int(pktSize)
			if len(buf) < n {
				_, _, _ = d.api.releaseReceivePkt.Call(d.session, pktPtr)
				return 0, ErrBufferTooShort
			}
			if n > 0 {
				_, _, _ = procRtlMoveMemory.Call(
					uintptr(unsafe.Pointer(&buf[0])),
					pktPtr,
					uintptr(n),
				)
			}
			_, _, _ = d.api.releaseReceivePkt.Call(d.session, pktPtr)
			return n, nil
		}

		if errors.Is(callErr, errNoMoreItems) {
			if d.closed.Load() {
				return 0, io.EOF
			}
			_, _ = syscall.WaitForSingleObject(d.readEvent, waitPollMilliseconds)
			continue
		}
		if d.closed.Load() {
			return 0, io.EOF
		}
		return 0, fmt.Errorf("tun: WintunReceivePacket: %w", callErr)
	}
}

func (d *WindowsDevice) WritePacket(pkt []byte) (int, error) {
	if d.closed.Load() {
		return 0, ErrDeviceClosed
	}
	if len(pkt) == 0 {
		return 0, nil
	}

	pktPtr, _, callErr := d.api.allocateSendPacket.Call(d.session, uintptr(uint32(len(pkt))))
	if pktPtr == 0 {
		if d.closed.Load() {
			return 0, ErrDeviceClosed
		}
		return 0, fmt.Errorf("tun: WintunAllocateSendPacket: %w", callErr)
	}

	_, _, _ = procRtlMoveMemory.Call(
		pktPtr,
		uintptr(unsafe.Pointer(&pkt[0])),
		uintptr(len(pkt)),
	)
	_, _, _ = d.api.sendPacket.Call(d.session, pktPtr)
	return len(pkt), nil
}

func (d *WindowsDevice) Name() string {
	return d.name
}

func (d *WindowsDevice) MTU() int {
	return d.mtu
}

func (d *WindowsDevice) Close() error {
	d.closeOnce.Do(func() {
		d.closed.Store(true)
		if d.session != 0 {
			_, _, _ = d.api.endSession.Call(d.session)
			d.session = 0
		}
		if d.adapter != 0 {
			_, _, _ = d.api.closeAdapter.Call(d.adapter)
			d.adapter = 0
		}
	})
	return nil
}
