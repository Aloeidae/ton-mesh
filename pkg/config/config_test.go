package config

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Aloeidae/ton-mesh/pkg/acl"
	"github.com/Aloeidae/ton-mesh/pkg/identity"
	"github.com/Aloeidae/ton-mesh/pkg/types"
)

func TestDefaultConfigAndResolveMeshID(t *testing.T) {
	cfg := DefaultConfig("gpu-1.myteam.ton", "myteam.ton")
	if cfg.NodeName != "gpu-1.myteam.ton" {
		t.Fatalf("NodeName = %q, want gpu-1.myteam.ton", cfg.NodeName)
	}
	if cfg.MeshName != "myteam.ton" {
		t.Fatalf("MeshName = %q, want myteam.ton", cfg.MeshName)
	}
	if cfg.KeyFile != DefaultKeyFile {
		t.Fatalf("KeyFile = %q, want %q", cfg.KeyFile, DefaultKeyFile)
	}
	if cfg.ListenAddr != DefaultListenAddr {
		t.Fatalf("ListenAddr = %q, want %q", cfg.ListenAddr, DefaultListenAddr)
	}
	if cfg.ControlAddr != DefaultControlAddr {
		t.Fatalf("ControlAddr = %q, want %q", cfg.ControlAddr, DefaultControlAddr)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("DefaultConfig failed Validate: %v", err)
	}

	gotID, err := cfg.ResolveMeshID()
	if err != nil {
		t.Fatalf("ResolveMeshID failed: %v", err)
	}
	wantID := sha256.Sum256([]byte("myteam.ton"))
	if gotID != wantID {
		t.Fatalf("ResolveMeshID = %x, want %x", gotID, wantID)
	}

	customHex := strings.Repeat("ab", 32)
	cfg.MeshID = "0x" + customHex
	gotOverride, err := cfg.ResolveMeshID()
	if err != nil {
		t.Fatalf("ResolveMeshID override failed: %v", err)
	}
	if hex.EncodeToString(gotOverride[:]) != customHex {
		t.Fatalf("ResolveMeshID override = %x, want %s", gotOverride, customHex)
	}
}

func TestConfigYAMLRoundTrip(t *testing.T) {
	peerID, err := identity.Generate()
	if err != nil {
		t.Fatalf("identity.Generate: %v", err)
	}

	orig := DefaultConfig("gpu-1.myteam.ton", "myteam.ton")
	orig.AdvertiseEndpoints = []string{"203.0.113.10:19443"}
	orig.DNSUpstream = "1.1.1.1:53"
	orig.Relays = []string{"relay.myteam.ton:19445"}
	orig.ACL.AllowedPeers = []StaticPeerConfig{
		{
			ADNLID: peerID.ADNLID.Hex(),
			Name:   "db-1.myteam.ton",
			MeshIP: peerID.MeshIP.String(),
			Roles:  types.RoleMember | types.RoleAdmin,
		},
	}
	orig.Forwards = []types.ServiceForward{
		{
			Name:       "postgres",
			ListenAddr: "127.0.0.1:5432",
			TargetPeer: "db-1.myteam.ton",
			TargetAddr: "127.0.0.1:5432",
		},
	}

	path := filepath.Join(t.TempDir(), "sub", "ton-mesh.yaml")
	if err := Save(path, orig); err != nil {
		t.Fatalf("Save failed: %v", err)
	}

	loaded, err := Load(path)
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}

	if loaded.MeshName != orig.MeshName || loaded.NodeName != orig.NodeName {
		t.Fatalf("names mismatch: got (%q,%q), want (%q,%q)", loaded.MeshName, loaded.NodeName, orig.MeshName, orig.NodeName)
	}
	if loaded.ListenAddr != orig.ListenAddr || loaded.ControlAddr != orig.ControlAddr {
		t.Fatalf("addrs mismatch: listen=%q control=%q", loaded.ListenAddr, loaded.ControlAddr)
	}
	if len(loaded.AdvertiseEndpoints) != 1 || loaded.AdvertiseEndpoints[0] != "203.0.113.10:19443" {
		t.Fatalf("AdvertiseEndpoints = %v", loaded.AdvertiseEndpoints)
	}
	if len(loaded.Relays) != 1 || loaded.Relays[0] != "relay.myteam.ton:19445" {
		t.Fatalf("Relays = %v", loaded.Relays)
	}
	if len(loaded.ACL.AllowedPeers) != 1 || loaded.ACL.AllowedPeers[0].ADNLID != peerID.ADNLID.Hex() {
		t.Fatalf("AllowedPeers = %+v", loaded.ACL.AllowedPeers)
	}
	if len(loaded.Forwards) != 1 || loaded.Forwards[0].Name != "postgres" {
		t.Fatalf("Forwards = %+v", loaded.Forwards)
	}

	peers, err := loaded.ToPeerInfos()
	if err != nil {
		t.Fatalf("ToPeerInfos failed: %v", err)
	}
	if len(peers) != 1 || peers[0].ADNLID != peerID.ADNLID || peers[0].MeshIP != peerID.MeshIP || !peers[0].HasRole(types.RoleAdmin) {
		t.Fatalf("unexpected peer info: %+v", peers)
	}
}

func TestConfigLoadPreservesExplicitEmptyListenAddr(t *testing.T) {
	yamlDoc := `
mesh_name: relaytest.ton
node_name: nat-1.relaytest.ton
listen_addr: ""
acl:
  mode: open
discovery:
  mode: memory
relays:
  - 127.0.0.1:19445
`
	path := filepath.Join(t.TempDir(), "relay-only.yaml")
	if err := os.WriteFile(path, []byte(yamlDoc), 0o600); err != nil {
		t.Fatalf("write yaml: %v", err)
	}

	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	if cfg.ListenAddr != "" {
		t.Fatalf("ListenAddr = %q, want empty string for relay-only mode", cfg.ListenAddr)
	}
	if cfg.ControlAddr != DefaultControlAddr {
		t.Fatalf("ControlAddr = %q, want default %q", cfg.ControlAddr, DefaultControlAddr)
	}
	if cfg.KeyFile != DefaultKeyFile {
		t.Fatalf("KeyFile = %q, want default %q", cfg.KeyFile, DefaultKeyFile)
	}
}

func TestConfigValidationErrors(t *testing.T) {
	cases := []struct {
		name string
		mod  func(*Config)
	}{
		{
			name: "missing mesh name and mesh id",
			mod: func(c *Config) {
				c.MeshName = ""
				c.MeshID = ""
			},
		},
		{
			name: "bad mesh id hex",
			mod: func(c *Config) {
				c.MeshID = "not-valid-hex"
			},
		},
		{
			name: "short mesh id",
			mod: func(c *Config) {
				c.MeshID = "deadbeef"
			},
		},
		{
			name: "invalid acl mode",
			mod: func(c *Config) {
				c.ACL.Mode = "magic"
			},
		},
		{
			name: "ton-contract missing address",
			mod: func(c *Config) {
				c.ACL.Mode = ACLModeTONContract
				c.ACL.ContractAddress = ""
			},
		},
		{
			name: "bad allowed peer adnl",
			mod: func(c *Config) {
				c.ACL.AllowedPeers = []StaticPeerConfig{{ADNLID: "xyz"}}
			},
		},
		{
			name: "bad allowed peer mesh ip",
			mod: func(c *Config) {
				id, _ := identity.Generate()
				c.ACL.AllowedPeers = []StaticPeerConfig{{ADNLID: id.ADNLID.Hex(), MeshIP: "999.999.999.999"}}
			},
		},
		{
			name: "invalid discovery mode",
			mod: func(c *Config) {
				c.Discovery.Mode = "carrier-pigeon"
			},
		},
		{
			name: "bootstrap missing url",
			mod: func(c *Config) {
				c.Discovery.Mode = DiscoveryModeBootstrap
				c.Discovery.BootstrapURL = ""
			},
		},
		{
			name: "forward missing target addr",
			mod: func(c *Config) {
				c.Forwards = []types.ServiceForward{{Name: "bad", ListenAddr: "127.0.0.1:8080", TargetPeer: "peer.ton"}}
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := DefaultConfig("n1.mesh.ton", "mesh.ton")
			tc.mod(cfg)
			if err := cfg.Validate(); err == nil {
				t.Fatalf("expected validation error for %q, got nil", tc.name)
			}
		})
	}
}

func TestResolveTONGlobalConfig(t *testing.T) {
	url, isFile := ResolveTONGlobalConfig("")
	if isFile || url != acl.MainnetGlobalConfigURL {
		t.Fatalf("empty -> (%q, %v)", url, isFile)
	}
	url, isFile = ResolveTONGlobalConfig("testnet")
	if isFile || url != acl.TestnetGlobalConfigURL {
		t.Fatalf("testnet -> (%q, %v)", url, isFile)
	}
	url, isFile = ResolveTONGlobalConfig("https://example.com/global.json")
	if isFile || url != "https://example.com/global.json" {
		t.Fatalf("custom url -> (%q, %v)", url, isFile)
	}
	url, isFile = ResolveTONGlobalConfig("/etc/ton/global.config.json")
	if !isFile || url != "/etc/ton/global.config.json" {
		t.Fatalf("local file -> (%q, %v)", url, isFile)
	}
}

func TestConfigBlindSaltRoundTripAndPrecedence(t *testing.T) {
	cfg := DefaultConfig("n1.mesh.ton", "mesh.ton")
	if len(cfg.EffectiveBlindSalt()) != 0 {
		t.Fatalf("expected empty default blind salt")
	}

	cfg.MeshSalt = "top-level-salt"
	if got := string(cfg.EffectiveBlindSalt()); got != "top-level-salt" {
		t.Fatalf("EffectiveBlindSalt() = %q, want top-level-salt", got)
	}

	cfg.ACL.BlindSalt = "acl-specific-salt"
	if got := string(cfg.EffectiveBlindSalt()); got != "acl-specific-salt" {
		t.Fatalf("EffectiveBlindSalt() = %q, want acl-specific-salt", got)
	}

	path := filepath.Join(t.TempDir(), "blind.yaml")
	if err := Save(path, cfg); err != nil {
		t.Fatalf("Save: %v", err)
	}
	loaded, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if loaded.ACL.BlindSalt != "acl-specific-salt" || loaded.MeshSalt != "top-level-salt" {
		t.Fatalf("salt fields did not round-trip: acl=%q mesh=%q", loaded.ACL.BlindSalt, loaded.MeshSalt)
	}
}

func TestConfigTransportAndNFTBindings(t *testing.T) {
	peerID, _ := identity.Generate()
	validAddr := "0:1111111111111111111111111111111111111111111111111111111111111111"
	itemAddr := "0:2222222222222222222222222222222222222222222222222222222222222222"
	ownerAddr := "0:3333333333333333333333333333333333333333333333333333333333333333"

	cfg := DefaultConfig("n1.mesh.ton", "mesh.ton")
	cfg.Transport = TransportQUIC
	cfg.ACL.Mode = ACLModeTONContract
	cfg.ACL.ContractAddress = validAddr
	cfg.ACL.NFTCollection = validAddr
	cfg.ACL.AllowedPeers = []StaticPeerConfig{
		{
			ADNLID:      peerID.ADNLID.Hex(),
			Name:        "nft-holder.mesh.ton",
			NFTItemAddr: itemAddr,
			NFTOwner:    ownerAddr,
		},
	}

	path := filepath.Join(t.TempDir(), "quic-nft.yaml")
	if err := Save(path, cfg); err != nil {
		t.Fatalf("Save: %v", err)
	}
	loaded, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if loaded.Transport != TransportQUIC {
		t.Fatalf("Transport = %q, want quic", loaded.Transport)
	}
	if loaded.ACL.NFTCollection != validAddr {
		t.Fatalf("NFTCollection = %q, want %q", loaded.ACL.NFTCollection, validAddr)
	}
	bindings, err := loaded.ToPeerNFTBindings()
	if err != nil {
		t.Fatalf("ToPeerNFTBindings: %v", err)
	}
	got, ok := bindings[peerID.ADNLID]
	if !ok || got.ItemAddress != itemAddr || got.OwnerAddress != ownerAddr {
		t.Fatalf("unexpected NFT binding: %+v ok=%v", got, ok)
	}

	cfgBadTransport := DefaultConfig("n1.mesh.ton", "mesh.ton")
	cfgBadTransport.Transport = "udp-raw"
	if err := cfgBadTransport.Validate(); err == nil {
		t.Fatalf("expected error for invalid transport")
	}

	cfgBadCol := DefaultConfig("n1.mesh.ton", "mesh.ton")
	cfgBadCol.ACL.NFTCollection = "not-a-ton-address"
	if err := cfgBadCol.Validate(); err == nil {
		t.Fatalf("expected error for invalid nft_collection")
	}

	cfgOwnerWithoutItem := DefaultConfig("n1.mesh.ton", "mesh.ton")
	cfgOwnerWithoutItem.ACL.AllowedPeers = []StaticPeerConfig{
		{ADNLID: peerID.ADNLID.Hex(), NFTOwner: ownerAddr},
	}
	if err := cfgOwnerWithoutItem.Validate(); err == nil {
		t.Fatalf("expected error when nft_owner is set without nft_item")
	}
}

func TestConfigTUNSettingsAndValidation(t *testing.T) {
	cfg := DefaultConfig("n1.mesh.ton", "mesh.ton")
	if cfg.TUN.AutoConfigure || cfg.TUN.Enabled {
		t.Fatalf("expected TUN disabled and auto_configure=false by default: %+v", cfg.TUN)
	}

	cfg.TUN = TUNConfig{
		Enabled:       true,
		Name:          "ton0",
		MTU:           1420,
		SubnetCIDR:    "10.69.0.0/16",
		AutoConfigure: true,
	}
	path := filepath.Join(t.TempDir(), "tun.yaml")
	if err := Save(path, cfg); err != nil {
		t.Fatalf("Save: %v", err)
	}
	loaded, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !loaded.TUN.Enabled || !loaded.TUN.AutoConfigure || loaded.TUN.Name != "ton0" || loaded.TUN.MTU != 1420 || loaded.TUN.SubnetCIDR != "10.69.0.0/16" {
		t.Fatalf("TUN config did not round-trip: %+v", loaded.TUN)
	}

	badCIDR := DefaultConfig("n1.mesh.ton", "mesh.ton")
	badCIDR.TUN.SubnetCIDR = "not-cidr"
	if err := badCIDR.Validate(); err == nil {
		t.Fatal("expected error for invalid tun.subnet_cidr")
	}

	badMTU := DefaultConfig("n1.mesh.ton", "mesh.ton")
	badMTU.TUN.MTU = 128
	if err := badMTU.Validate(); err == nil {
		t.Fatal("expected error for invalid tun.mtu")
	}
}

func TestConfigLoadRejectsUnknownFields(t *testing.T) {
	yamlDoc := `
mesh_name: strict.ton
node_name: n1.strict.ton
unknown_typo_field: true
acl:
  mode: open
discovery:
  mode: memory
`
	path := filepath.Join(t.TempDir(), "unknown.yaml")
	if err := os.WriteFile(path, []byte(yamlDoc), 0o600); err != nil {
		t.Fatalf("write yaml: %v", err)
	}
	if _, err := Load(path); err == nil {
		t.Fatalf("expected Load to reject unknown YAML field")
	}
}

func TestConfigSaveAtomicLeavesNoTempFiles(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "ton-mesh.yaml")
	cfg := DefaultConfig("n1.mesh.ton", "mesh.ton")
	if err := Save(path, cfg); err != nil {
		t.Fatalf("Save: %v", err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	if len(entries) != 1 || entries[0].Name() != "ton-mesh.yaml" {
		t.Fatalf("unexpected files in config dir after Save: %v", entries)
	}
}
