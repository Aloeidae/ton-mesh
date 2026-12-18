//go:build darwin

package tun

import (
	"errors"
	"strconv"
	"strings"
	"syscall"
)

func init() {
	handleCommandError = handleDarwinCommandError
}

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

func handleDarwinCommandError(cmd OSCommand, err error) error {
	if cmd.Name != "route" || len(cmd.Args) < 4 || cmd.Args[0] != "-n" || cmd.Args[1] != "add" || cmd.Args[2] != "-net" {
		return err
	}
	if !isDarwinRouteExistsErr(err) {
		return err
	}
	_ = runOSCommand(OSCommand{
		Name: "route",
		Args: []string{"-n", "delete", "-net", cmd.Args[3]},
	})
	return runOSCommand(cmd)
}

func isDarwinRouteExistsErr(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, syscall.EEXIST) {
		return true
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "file exists") || strings.Contains(msg, "eexist")
}
