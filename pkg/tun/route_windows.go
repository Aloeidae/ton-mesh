//go:build windows

package tun

import "fmt"

func platformConfigureCommands(cfg normalizedInterfaceConfig) ([]OSCommand, error) {
	mask := ipv4MaskString(cfg.prefix.Bits())
	return []OSCommand{
		{
			Name: "netsh",
			Args: []string{"interface", "ip", "set", "address", "name=" + cfg.name, "static", cfg.localIP.String(), mask},
		},
		{
			Name: "netsh",
			Args: []string{"interface", "ipv4", "set", "subinterface", "interface=" + cfg.name, fmt.Sprintf("mtu=%d", cfg.mtu)},
		},
	}, nil
}
