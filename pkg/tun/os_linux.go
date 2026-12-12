//go:build linux

package tun

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"unsafe"

	"golang.org/x/sys/unix"
)

var ErrOSUnsupported = errors.New("tun: OS TUN device unsupported on this platform")

type LinuxDevice struct {
	file *os.File
	name string
	mtu  int
}

var _ Device = (*LinuxDevice)(nil)

// OpenOSDevice creates or attaches to a Linux /dev/net/tun Layer-3 interface (IFF_TUN | IFF_NO_PI).
func OpenOSDevice(name string, mtu int) (Device, error) {
	if name == "" {
		name = "ton0"
	}
	if len(name) >= unix.IFNAMSIZ {
		return nil, fmt.Errorf("tun: interface name %q exceeds %d chars", name, unix.IFNAMSIZ-1)
	}
	if mtu <= 0 {
		mtu = DefaultMTU
	}

	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("tun: open /dev/net/tun: %w", err)
	}

	var ifr [unix.IFNAMSIZ + 24]byte
	copy(ifr[:], name)
	flags := uint16(unix.IFF_TUN | unix.IFF_NO_PI)
	*(*uint16)(unsafe.Pointer(&ifr[unix.IFNAMSIZ])) = flags

	_, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), uintptr(unix.TUNSETIFF), uintptr(unsafe.Pointer(&ifr[0])))
	if errno != 0 {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("tun: ioctl TUNSETIFF %q: %w", name, errno)
	}

	actualName := strings.TrimRight(string(ifr[:unix.IFNAMSIZ]), "\x00")
	return &LinuxDevice{
		file: os.NewFile(uintptr(fd), "/dev/net/tun"),
		name: actualName,
		mtu:  mtu,
	}, nil
}

func (d *LinuxDevice) ReadPacket(buf []byte) (int, error) {
	return d.file.Read(buf)
}

func (d *LinuxDevice) WritePacket(pkt []byte) (int, error) {
	return d.file.Write(pkt)
}

func (d *LinuxDevice) Name() string {
	return d.name
}

func (d *LinuxDevice) MTU() int {
	return d.mtu
}

func (d *LinuxDevice) Close() error {
	return d.file.Close()
}
