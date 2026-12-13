//go:build !linux && !darwin && !windows

package tun

import (
	"errors"
	"runtime"
)

var ErrOSUnsupported = errors.New("tun: OS TUN device unsupported on " + runtime.GOOS + "; use MemoryDevice or SOCKS5 proxy")

func OpenOSDevice(_ string, _ int) (Device, error) {
	return nil, ErrOSUnsupported
}
