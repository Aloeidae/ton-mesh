//go:build darwin

package tun

import "strconv"

func platformConfigureCommands(cfg normalizedInterfaceConfig) ([]OSCommand, error) {
	ip := cfg.localIP.String()
	mask := ipv4MaskString(cfg.prefix.Bits())
	return []OSCommand{
		{
			Name: "ifconfig",
			Args: []string{cfg.name, "inet", ip, ip, "netmask", mask, "mtu", strconv.Itoa(cfg.mtu), "up"},
		},
		{
			Name: "route",
			Args: []string{"-n", "add", "-net", cfg.prefix.String(), "-interface", cfg.name},
		},
	}, nil
}
