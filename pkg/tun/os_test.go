package tun

import (
	"errors"
	"runtime"
	"testing"
)

func TestOpenOSDevicePlatformBehavior(t *testing.T) {
	dev, err := OpenOSDevice("ton0", DefaultMTU)
	switch runtime.GOOS {
	case "linux", "darwin", "windows":
		if errors.Is(err, ErrOSUnsupported) {
			t.Fatalf("expected native OS TUN support on %s, got ErrOSUnsupported", runtime.GOOS)
		}
		if err == nil && dev != nil {
			_ = dev.Close()
		}
	default:
		if !errors.Is(err, ErrOSUnsupported) {
			t.Fatalf("expected ErrOSUnsupported on %s, got dev=%v err=%v", runtime.GOOS, dev, err)
		}
	}
}
