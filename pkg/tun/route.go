package tun

import (
	"errors"
	"fmt"
	"net/netip"
	"os/exec"
	"strings"
)

const (
	DefaultSubnetCIDR = "10.69.0.0/16"
	MinMTU            = 576
	MaxMTU            = 65535
)

var ErrUnsupportedOS = errors.New("tun: automatic interface configuration unsupported on this OS")

type OSCommand struct {
	Name string
	Args []string
}

func (c OSCommand) String() string {
	if len(c.Args) == 0 {
		return c.Name
	}
	return c.Name + " " + strings.Join(c.Args, " ")
}

type InterfaceConfig struct {
	Name       string
	LocalIP    string
	SubnetCIDR string
	MTU        int
}

type normalizedInterfaceConfig struct {
	name    string
	localIP netip.Addr
	prefix  netip.Prefix
	mtu     int
}

func (c InterfaceConfig) Validate() error {
	_, err := normalizeInterfaceConfig(c)
	return err
}

func normalizeInterfaceConfig(cfg InterfaceConfig) (normalizedInterfaceConfig, error) {
	for _, r := range cfg.Name {
		if r < 0x20 || r == 0x7f {
			return normalizedInterfaceConfig{}, fmt.Errorf("tun: interface name %q contains control characters", cfg.Name)
		}
	}
	name := strings.TrimSpace(cfg.Name)
	if name == "" {
		return normalizedInterfaceConfig{}, errors.New("tun: interface name is required")
	}
	if strings.HasPrefix(name, "-") {
		return normalizedInterfaceConfig{}, fmt.Errorf("tun: interface name %q must not start with '-'", name)
	}

	ipStr := strings.TrimSpace(cfg.LocalIP)
	ip, err := netip.ParseAddr(ipStr)
	if err != nil || !ip.Is4() {
		return normalizedInterfaceConfig{}, fmt.Errorf("tun: invalid IPv4 local_ip %q", cfg.LocalIP)
	}

	cidrStr := strings.TrimSpace(cfg.SubnetCIDR)
	if cidrStr == "" {
		cidrStr = DefaultSubnetCIDR
	}
	prefix, err := netip.ParsePrefix(cidrStr)
	if err != nil || !prefix.Addr().Is4() {
		return normalizedInterfaceConfig{}, fmt.Errorf("tun: invalid IPv4 subnet_cidr %q", cfg.SubnetCIDR)
	}
	prefix = prefix.Masked()
	if !prefix.Contains(ip) {
		return normalizedInterfaceConfig{}, fmt.Errorf("tun: local_ip %s is outside subnet %s", ip, prefix)
	}

	mtu := cfg.MTU
	if mtu == 0 {
		mtu = DefaultMTU
	}
	if mtu < MinMTU || mtu > MaxMTU {
		return normalizedInterfaceConfig{}, fmt.Errorf("tun: invalid mtu %d (want %d..%d)", mtu, MinMTU, MaxMTU)
	}

	return normalizedInterfaceConfig{
		name:    name,
		localIP: ip,
		prefix:  prefix,
		mtu:     mtu,
	}, nil
}

func ipv4MaskString(bits int) string {
	var mask uint32
	if bits > 0 {
		mask = ^uint32(0) << (32 - bits)
	}
	return fmt.Sprintf("%d.%d.%d.%d",
		byte(mask>>24),
		byte(mask>>16),
		byte(mask>>8),
		byte(mask),
	)
}

func ConfigureCommands(cfg InterfaceConfig) ([]OSCommand, error) {
	norm, err := normalizeInterfaceConfig(cfg)
	if err != nil {
		return nil, err
	}
	return platformConfigureCommands(norm)
}

var runOSCommand = defaultRunOSCommand

func defaultRunOSCommand(cmd OSCommand) error {
	out, err := exec.Command(cmd.Name, cmd.Args...).CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if msg != "" {
			return fmt.Errorf("tun: %s failed: %w (%s)", cmd.String(), err, msg)
		}
		return fmt.Errorf("tun: %s failed: %w", cmd.String(), err)
	}
	return nil
}

func ConfigureInterface(cfg InterfaceConfig) error {
	cmds, err := ConfigureCommands(cfg)
	if err != nil {
		return err
	}
	for _, cmd := range cmds {
		if err := runOSCommand(cmd); err != nil {
			return err
		}
	}
	return nil
}
