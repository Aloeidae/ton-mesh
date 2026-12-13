//go:build darwin

package tun

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

const (
	utunControlName = "com.apple.net.utun_control"
	sysprotoControl = 2 // SYSPROTO_CONTROL in <sys/sys_domain.h>
	utunOptIfname   = 2 // UTUN_OPT_IFNAME in <net/if_utun.h>
	utunHeaderSize  = 4
)

var ErrOSUnsupported = errors.New("tun: OS TUN device unsupported on this platform")

type DarwinDevice struct {
	file *os.File
	name string
	mtu  int
}

var _ Device = (*DarwinDevice)(nil)

// OpenOSDevice opens a macOS utun kernel control interface with 4-byte AF header framing.
func OpenOSDevice(name string, mtu int) (Device, error) {
	unit, err := parseDarwinUTUNUnit(name)
	if err != nil {
		return nil, err
	}
	if mtu <= 0 {
		mtu = DefaultMTU
	}

	fd, err := unix.Socket(unix.AF_SYSTEM, unix.SOCK_DGRAM, sysprotoControl)
	if err != nil {
		return nil, fmt.Errorf("tun: open utun socket: %w", err)
	}
	unix.CloseOnExec(fd)

	ctlInfo := &unix.CtlInfo{}
	copy(ctlInfo.Name[:], utunControlName)
	if err := unix.IoctlCtlInfo(fd, ctlInfo); err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("tun: resolve %s: %w", utunControlName, err)
	}

	if err := unix.Connect(fd, &unix.SockaddrCtl{
		ID:   ctlInfo.Id,
		Unit: unit,
	}); err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("tun: connect utun (unit=%d): %w", unit, err)
	}

	actualName, err := unix.GetsockoptString(fd, sysprotoControl, utunOptIfname)
	if err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("tun: query utun name: %w", err)
	}
	actualName = strings.TrimRight(actualName, "\x00")

	if err := unix.SetNonblock(fd, true); err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("tun: set utun nonblock: %w", err)
	}

	return &DarwinDevice{
		file: os.NewFile(uintptr(fd), actualName),
		name: actualName,
		mtu:  mtu,
	}, nil
}

func parseDarwinUTUNUnit(name string) (uint32, error) {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" || trimmed == "utun" || trimmed == "ton0" {
		return 0, nil
	}
	if !strings.HasPrefix(trimmed, "utun") {
		return 0, fmt.Errorf("tun: macOS utun name %q must be empty, \"utun\", or \"utunN\"", name)
	}
	n, err := strconv.Atoi(strings.TrimPrefix(trimmed, "utun"))
	if err != nil || n < 0 {
		return 0, fmt.Errorf("tun: invalid macOS utun name %q", name)
	}
	// SockaddrCtl.Unit is 1-based (Unit=1 maps to utun0; Unit=0 auto-assigns).
	return uint32(n + 1), nil
}

func (d *DarwinDevice) ReadPacket(buf []byte) (int, error) {
	readLen := len(buf) + utunHeaderSize
	if minLen := d.mtu + utunHeaderSize; readLen < minLen {
		readLen = minLen
	}
	frame := make([]byte, readLen)
	n, err := d.file.Read(frame)
	if err != nil {
		return 0, err
	}
	if n <= utunHeaderSize {
		return 0, fmt.Errorf("tun: short utun frame (%d bytes)", n)
	}
	payload := frame[utunHeaderSize:n]
	if len(buf) < len(payload) {
		return 0, ErrBufferTooShort
	}
	return copy(buf, payload), nil
}

func (d *DarwinDevice) WritePacket(pkt []byte) (int, error) {
	if len(pkt) == 0 {
		return 0, errors.New("tun: empty packet")
	}
	var af uint32
	switch pkt[0] >> 4 {
	case 4:
		af = uint32(unix.AF_INET)
	case 6:
		af = uint32(unix.AF_INET6)
	default:
		return 0, fmt.Errorf("tun: unsupported IP version %d", pkt[0]>>4)
	}

	frame := make([]byte, utunHeaderSize+len(pkt))
	binary.BigEndian.PutUint32(frame[:utunHeaderSize], af)
	copy(frame[utunHeaderSize:], pkt)

	n, err := d.file.Write(frame)
	if err != nil {
		return 0, err
	}
	if n <= utunHeaderSize {
		return 0, nil
	}
	return n - utunHeaderSize, nil
}

func (d *DarwinDevice) Name() string {
	return d.name
}

func (d *DarwinDevice) MTU() int {
	return d.mtu
}

func (d *DarwinDevice) Close() error {
	return d.file.Close()
}
