package tun

import (
	"errors"
	"reflect"
	"runtime"
	"testing"
)

func TestInterfaceConfigValidation(t *testing.T) {
	valid := []InterfaceConfig{
		{Name: "ton0", LocalIP: "10.69.1.2"},
		{Name: "ton0", LocalIP: "10.69.1.2", SubnetCIDR: "10.69.0.0/16", MTU: 1420},
		{Name: "utun7", LocalIP: "10.70.0.5", SubnetCIDR: "10.70.0.0/24", MTU: 1280},
	}
	for _, cfg := range valid {
		if err := cfg.Validate(); err != nil {
			t.Fatalf("expected valid config %+v, got error: %v", cfg, err)
		}
	}

	invalid := []struct {
		name string
		cfg  InterfaceConfig
	}{
		{"empty name", InterfaceConfig{Name: "", LocalIP: "10.69.1.2"}},
		{"dash prefix name", InterfaceConfig{Name: "-ton0", LocalIP: "10.69.1.2"}},
		{"control char name", InterfaceConfig{Name: "ton0\n", LocalIP: "10.69.1.2"}},
		{"whitespace in name", InterfaceConfig{Name: "ton 0", LocalIP: "10.69.1.2"}},
		{"trailing space in name", InterfaceConfig{Name: "ton0 ", LocalIP: "10.69.1.2"}},
		{"equals in name", InterfaceConfig{Name: "ton0=1", LocalIP: "10.69.1.2"}},
		{"double quote in name", InterfaceConfig{Name: "ton\"0", LocalIP: "10.69.1.2"}},
		{"single quote in name", InterfaceConfig{Name: "ton'0", LocalIP: "10.69.1.2"}},
		{"slash in name", InterfaceConfig{Name: "ton/0", LocalIP: "10.69.1.2"}},
		{"backslash in name", InterfaceConfig{Name: "ton\\0", LocalIP: "10.69.1.2"}},
		{"dotdot name", InterfaceConfig{Name: "..", LocalIP: "10.69.1.2"}},
		{"empty ip", InterfaceConfig{Name: "ton0", LocalIP: ""}},
		{"invalid ip", InterfaceConfig{Name: "ton0", LocalIP: "999.1.2.3"}},
		{"ipv6 local ip", InterfaceConfig{Name: "ton0", LocalIP: "fd00::1"}},
		{"invalid cidr", InterfaceConfig{Name: "ton0", LocalIP: "10.69.1.2", SubnetCIDR: "not-a-cidr"}},
		{"ipv6 cidr", InterfaceConfig{Name: "ton0", LocalIP: "10.69.1.2", SubnetCIDR: "fd00::/64"}},
		{"ip outside subnet", InterfaceConfig{Name: "ton0", LocalIP: "192.168.1.5", SubnetCIDR: "10.69.0.0/16"}},
		{"mtu too small", InterfaceConfig{Name: "ton0", LocalIP: "10.69.1.2", MTU: 500}},
		{"mtu negative", InterfaceConfig{Name: "ton0", LocalIP: "10.69.1.2", MTU: -1}},
		{"mtu too large", InterfaceConfig{Name: "ton0", LocalIP: "10.69.1.2", MTU: 70000}},
	}
	for _, tc := range invalid {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.cfg.Validate(); err == nil {
				t.Fatalf("expected error for %s (%+v), got nil", tc.name, tc.cfg)
			}
			if _, err := ConfigureCommands(tc.cfg); err == nil {
				t.Fatalf("expected ConfigureCommands error for %s", tc.name)
			}
		})
	}
}

func TestIPv4MaskString(t *testing.T) {
	cases := map[int]string{
		8:  "255.0.0.0",
		16: "255.255.0.0",
		24: "255.255.255.0",
		32: "255.255.255.255",
	}
	for bits, want := range cases {
		if got := ipv4MaskString(bits); got != want {
			t.Fatalf("ipv4MaskString(%d) = %q, want %q", bits, got, want)
		}
	}
}

func TestConfigureCommandsForCurrentOS(t *testing.T) {
	cfg := InterfaceConfig{
		Name:       "ton0",
		LocalIP:    "10.69.4.2",
		SubnetCIDR: "10.69.0.0/16",
		MTU:        1420,
	}

	cmds, err := ConfigureCommands(cfg)
	switch runtime.GOOS {
	case "linux":
		if err != nil {
			t.Fatalf("ConfigureCommands(linux): %v", err)
		}
		want := []OSCommand{
			{Name: "ip", Args: []string{"addr", "replace", "10.69.4.2/16", "dev", "ton0"}},
			{Name: "ip", Args: []string{"link", "set", "dev", "ton0", "mtu", "1420", "up"}},
			{Name: "ip", Args: []string{"route", "replace", "10.69.0.0/16", "dev", "ton0"}},
		}
		if !reflect.DeepEqual(cmds, want) {
			t.Fatalf("linux commands = %#v, want %#v", cmds, want)
		}
	case "darwin":
		if err != nil {
			t.Fatalf("ConfigureCommands(darwin): %v", err)
		}
		want := []OSCommand{
			{Name: "ifconfig", Args: []string{"ton0", "inet", "10.69.4.2", "10.69.4.2", "netmask", "255.255.0.0", "mtu", "1420", "up"}},
			{Name: "route", Args: []string{"-n", "add", "-net", "10.69.0.0/16", "-interface", "ton0"}},
		}
		if !reflect.DeepEqual(cmds, want) {
			t.Fatalf("darwin commands = %#v, want %#v", cmds, want)
		}
	case "windows":
		if err != nil {
			t.Fatalf("ConfigureCommands(windows): %v", err)
		}
		want := []OSCommand{
			{Name: "netsh", Args: []string{"interface", "ip", "set", "address", "name=ton0", "static", "10.69.4.2", "255.255.0.0"}},
			{Name: "netsh", Args: []string{"interface", "ipv4", "set", "subinterface", "interface=ton0", "mtu=1420"}},
		}
		if !reflect.DeepEqual(cmds, want) {
			t.Fatalf("windows commands = %#v, want %#v", cmds, want)
		}
	default:
		if !errors.Is(err, ErrUnsupportedOS) {
			t.Fatalf("expected ErrUnsupportedOS on %s, got cmds=%v err=%v", runtime.GOOS, cmds, err)
		}
	}
}

func TestConfigureInterfaceExecutesAndStopsOnError(t *testing.T) {
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" && runtime.GOOS != "windows" {
		t.Skip("unsupported OS")
	}

	orig := runOSCommand
	defer func() { runOSCommand = orig }()

	var ran []OSCommand
	runOSCommand = func(cmd OSCommand) error {
		ran = append(ran, cmd)
		return nil
	}

	cfg := InterfaceConfig{Name: "ton0", LocalIP: "10.69.9.1"}
	wantCmds, err := ConfigureCommands(cfg)
	if err != nil {
		t.Fatalf("ConfigureCommands: %v", err)
	}
	if err := ConfigureInterface(cfg); err != nil {
		t.Fatalf("ConfigureInterface: %v", err)
	}
	if !reflect.DeepEqual(ran, wantCmds) {
		t.Fatalf("executed commands = %#v, want %#v", ran, wantCmds)
	}

	boom := errors.New("permission denied")
	calls := 0
	runOSCommand = func(_ OSCommand) error {
		calls++
		return boom
	}
	if err := ConfigureInterface(cfg); !errors.Is(err, boom) {
		t.Fatalf("expected %v, got %v", boom, err)
	}
	if calls != 1 {
		t.Fatalf("expected execution to stop after first error, got %d calls", calls)
	}
}
