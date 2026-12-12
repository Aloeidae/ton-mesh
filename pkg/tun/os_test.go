package tun

import (
	"errors"
	"runtime"
	"testing"
)

func TestOpenOSDevicePlatformBehavior(t *testing.T) {
	dev, err := OpenOSDevice("ton0", DefaultMTU)
	if runtime.GOOS != "linux" {
		if !errors.Is(err, ErrOSUnsupported) {
			t.Fatalf("expected ErrOSUnsupported on %s, got dev=%v err=%v", runtime.GOOS, dev, err)
		}
		return
	}
	if err == nil && dev != nil {
		_ = dev.Close()
	}
}
