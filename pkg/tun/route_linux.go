//go:build linux

package tun

import (
	"fmt"
	"strconv"
)

func platformConfigureCommands(cfg normalizedInterfaceConfig) ([]OSCommand, error) {
	ipWithMask := fmt.Sprintf("%s/%d", cfg.localIP.String(), cfg.prefix.Bits())
	return []OSCommand{
		{
			Name: "ip",
			Args: []string{"addr", "replace", ipWithMask, "dev", cfg.name},
		},
		{
			Name: "ip",
			Args: []string{"link", "set", "dev", cfg.name, "mtu", strconv.Itoa(cfg.mtu), "up"},
		},
		{
			Name: "ip",
			Args: []string{"route", "replace", cfg.prefix.String(), "dev", cfg.name},
		},
	}, nil
}
