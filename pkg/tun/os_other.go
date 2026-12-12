//go:build !linux

package tun

import (
	"errors"
	"runtime"
)

var ErrOSUnsupported = errors.New("tun: OS TUN device requires Linux /dev/net/tun; use MemoryDevice or SOCKS5 proxy on " + runtime.GOOS)

func OpenOSDevice(_ string, _ int) (Device, error) {
	return nil, ErrOSUnsupported
}
