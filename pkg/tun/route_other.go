//go:build !linux && !darwin && !windows

package tun

func platformConfigureCommands(_ normalizedInterfaceConfig) ([]OSCommand, error) {
	return nil, ErrUnsupportedOS
}
