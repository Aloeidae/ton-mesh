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

	"golang.org/x/sys/windows"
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

	kernel32DLL       = windows.NewLazySystemDLL("kernel32.dll")
	procRtlMoveMemory = kernel32DLL.NewProc("RtlMoveMemory")
)

type wintunAPI struct {
	dll                *windows.DLL
	createAdapter      *windows.Proc
	openAdapter        *windows.Proc
	closeAdapter       *windows.Proc
	startSession       *windows.Proc
	endSession         *windows.Proc
	getReadWaitEvent   *windows.Proc
	receivePacket      *windows.Proc
	releaseReceivePkt  *windows.Proc
	allocateSendPacket *windows.Proc
	sendPacket         *windows.Proc
}

func loadWinTun() (*wintunAPI, error) {
	const searchFlags = windows.LOAD_LIBRARY_SEARCH_APPLICATION_DIR | windows.LOAD_LIBRARY_SEARCH_SYSTEM32
	h, err := windows.LoadLibraryEx("wintun.dll", 0, searchFlags)
	if err != nil {
		return nil, fmt.Errorf(
			"%w (%v): download wintun.dll from https://www.wintun.net/ and place it next to ton-mesh.exe or in System32, or use MemoryDevice / SOCKS5 proxy",
			ErrWinTunNotFound, err,
		)
	}
	dll := &windows.DLL{Name: "wintun.dll", Handle: h}
	findProc := func(name string) (*windows.Proc, error) {
		p, err := dll.FindProc(name)
		if err != nil {
			return nil, fmt.Errorf("tun: incomplete wintun.dll (%s): %w", name, err)
		}
		return p, nil
	}

	api := &wintunAPI{dll: dll}
	procs := []struct {
		name string
		dst  **windows.Proc
	}{
		{"WintunCreateAdapter", &api.createAdapter},
		{"WintunOpenAdapter", &api.openAdapter},
		{"WintunCloseAdapter", &api.closeAdapter},
		{"WintunStartSession", &api.startSession},
		{"WintunEndSession", &api.endSession},
		{"WintunGetReadWaitEvent", &api.getReadWaitEvent},
		{"WintunReceivePacket", &api.receivePacket},
		{"WintunReleaseReceivePacket", &api.releaseReceivePkt},
		{"WintunAllocateSendPacket", &api.allocateSendPacket},
		{"WintunSendPacket", &api.sendPacket},
	}
	for _, spec := range procs {
		p, err := findProc(spec.name)
		if err != nil {
			_ = dll.Release()
			return nil, err
		}
		*spec.dst = p
	}
	return api, nil
}

type WindowsDevice struct {
	api        *wintunAPI
	adapter    uintptr
	session    uintptr
	readEvent  windows.Handle
	closeEvent windows.Handle
	name       string
	mtu        int

	ioMu      sync.RWMutex
	writeMu   sync.Mutex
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
	closeEv, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		_, _, _ = api.endSession.Call(session)
		_, _, _ = api.closeAdapter.Call(adapter)
		return nil, fmt.Errorf("tun: CreateEvent failed: %w", err)
	}
	return &WindowsDevice{
		api:        api,
		adapter:    adapter,
		session:    session,
		readEvent:  windows.Handle(ev),
		closeEvent: closeEv,
		name:       name,
		mtu:        mtu,
	}, nil
}

func (d *WindowsDevice) ReadPacket(buf []byte) (int, error) {
	for {
		if d.closed.Load() {
			return 0, io.EOF
		}

		d.ioMu.RLock()
		if d.closed.Load() || d.session == 0 {
			d.ioMu.RUnlock()
			return 0, io.EOF
		}

		var pktSize uint32
		pktPtr, _, callErr := d.api.receivePacket.Call(d.session, uintptr(unsafe.Pointer(&pktSize)))
		if pktPtr != 0 {
			n := int(pktSize)
			if len(buf) < n {
				_, _, _ = d.api.releaseReceivePkt.Call(d.session, pktPtr)
				d.ioMu.RUnlock()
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
			d.ioMu.RUnlock()
			return n, nil
		}

		if errors.Is(callErr, errNoMoreItems) {
			if d.closed.Load() {
				d.ioMu.RUnlock()
				return 0, io.EOF
			}
			if d.closeEvent != 0 {
				handles := []windows.Handle{d.closeEvent, d.readEvent}
				waitRes, _ := windows.WaitForMultipleObjects(handles, false, waitPollMilliseconds)
				d.ioMu.RUnlock()
				if waitRes == windows.WAIT_OBJECT_0 {
					return 0, io.EOF
				}
			} else {
				_, _ = windows.WaitForSingleObject(d.readEvent, waitPollMilliseconds)
				d.ioMu.RUnlock()
			}
			continue
		}
		d.ioMu.RUnlock()
		if d.closed.Load() {
			return 0, io.EOF
		}
		return 0, fmt.Errorf("tun: WintunReceivePacket: %w", callErr)
	}
}

func (d *WindowsDevice) WritePacket(pkt []byte) (int, error) {
	if len(pkt) == 0 {
		if d.closed.Load() {
			return 0, ErrDeviceClosed
		}
		return 0, nil
	}

	d.ioMu.RLock()
	defer d.ioMu.RUnlock()

	if d.closed.Load() || d.session == 0 {
		return 0, ErrDeviceClosed
	}

	d.writeMu.Lock()
	defer d.writeMu.Unlock()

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
		if d.closeEvent != 0 {
			_ = windows.SetEvent(d.closeEvent)
		}

		d.ioMu.Lock()
		if d.session != 0 {
			_, _, _ = d.api.endSession.Call(d.session)
			d.session = 0
		}
		if d.adapter != 0 {
			_, _, _ = d.api.closeAdapter.Call(d.adapter)
			d.adapter = 0
		}
		if d.closeEvent != 0 {
			_ = windows.CloseHandle(d.closeEvent)
			d.closeEvent = 0
		}
		d.readEvent = 0
		d.ioMu.Unlock()
	})
	return nil
}
