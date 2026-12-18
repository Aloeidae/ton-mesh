package config

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strings"

	"github.com/Aloeidae/ton-mesh/pkg/acl"
	"github.com/Aloeidae/ton-mesh/pkg/types"
	"gopkg.in/yaml.v3"
)

const (
	DefaultKeyFile                 = "./ton-mesh.key"
	DefaultListenAddr              = "0.0.0.0:19443"
	DefaultControlAddr             = "127.0.0.1:19444"
	DefaultBootstrapURL            = "http://127.0.0.1:19446"
	DefaultCacheTTLSeconds         = 30
	DefaultAnnounceIntervalSeconds = 30
	DefaultAnnouncementTTLSeconds  = 300
)

const (
	ACLModeStatic      = "static"
	ACLModeTONContract = "ton-contract"
	ACLModeComposite   = "composite"
	ACLModeOpen        = "open"
)

const (
	DiscoveryModeBootstrap = "bootstrap"
	DiscoveryModeTONDHT    = "ton-dht"
	DiscoveryModeMemory    = "memory"
)

const (
	TransportTCP  = "tcp"
	TransportQUIC = "quic"
)

type StaticPeerConfig struct {
	ADNLID      string `yaml:"adnl_id" json:"adnl_id"`
	Name        string `yaml:"name,omitempty" json:"name,omitempty"`
	MeshIP      string `yaml:"mesh_ip,omitempty" json:"mesh_ip,omitempty"`
	Roles       uint32 `yaml:"roles,omitempty" json:"roles,omitempty"`
	NFTItemAddr string `yaml:"nft_item,omitempty" json:"nft_item,omitempty"`
	NFTOwner    string `yaml:"nft_owner,omitempty" json:"nft_owner,omitempty"`
}

type ACLConfig struct {
	Mode            string             `yaml:"mode" json:"mode"`
	ContractAddress string             `yaml:"contract_address,omitempty" json:"contract_address,omitempty"`
	TONNetwork      string             `yaml:"ton_network,omitempty" json:"ton_network,omitempty"`
	BlindSalt       string             `yaml:"blind_salt,omitempty" json:"blind_salt,omitempty"`
	NFTCollection   string             `yaml:"nft_collection,omitempty" json:"nft_collection,omitempty"`
	CacheTTLSeconds int                `yaml:"cache_ttl_seconds,omitempty" json:"cache_ttl_seconds,omitempty"`
	AllowedPeers    []StaticPeerConfig `yaml:"allowed_peers,omitempty" json:"allowed_peers,omitempty"`
}

type DiscoveryConfig struct {
	Mode                    string `yaml:"mode" json:"mode"`
	BootstrapURL            string `yaml:"bootstrap_url,omitempty" json:"bootstrap_url,omitempty"`
	AnnounceIntervalSeconds int    `yaml:"announce_interval_seconds,omitempty" json:"announce_interval_seconds,omitempty"`
	TTLSeconds              int    `yaml:"ttl_seconds,omitempty" json:"ttl_seconds,omitempty"`
}

type TUNConfig struct {
	Enabled       bool   `yaml:"enabled,omitempty" json:"enabled,omitempty"`
	Name          string `yaml:"name,omitempty" json:"name,omitempty"`
	MTU           int    `yaml:"mtu,omitempty" json:"mtu,omitempty"`
	SubnetCIDR    string `yaml:"subnet_cidr,omitempty" json:"subnet_cidr,omitempty"`
	AutoConfigure bool   `yaml:"auto_configure,omitempty" json:"auto_configure,omitempty"`
}

type Config struct {
	MeshName            string                 `yaml:"mesh_name" json:"mesh_name"`
	MeshID              string                 `yaml:"mesh_id,omitempty" json:"mesh_id,omitempty"`
	MeshSalt            string                 `yaml:"mesh_salt,omitempty" json:"mesh_salt,omitempty"`
	NodeName            string                 `yaml:"node_name" json:"node_name"`
	KeyFile             string                 `yaml:"key_file" json:"key_file"`
	DeviceCertFile      string                 `yaml:"device_cert_file,omitempty" json:"device_cert_file,omitempty"`
	Transport           string                 `yaml:"transport,omitempty" json:"transport,omitempty"`
	EnablePQC           bool                   `yaml:"enable_pqc,omitempty" json:"enable_pqc,omitempty"`
	ListenAddr          string                 `yaml:"listen_addr" json:"listen_addr"`
	AdvertiseEndpoints  []string               `yaml:"advertise_endpoints,omitempty" json:"advertise_endpoints,omitempty"`
	ControlAddr         string                 `yaml:"control_addr" json:"control_addr"`
	SOCKS5Addr          string                 `yaml:"socks5_addr,omitempty" json:"socks5_addr,omitempty"`
	DNSAddr             string                 `yaml:"dns_addr,omitempty" json:"dns_addr,omitempty"`
	DNSUpstream         string                 `yaml:"dns_upstream,omitempty" json:"dns_upstream,omitempty"`
	ACL                 ACLConfig              `yaml:"acl" json:"acl"`
	Discovery           DiscoveryConfig        `yaml:"discovery" json:"discovery"`
	TUN                 TUNConfig              `yaml:"tun,omitempty" json:"tun,omitempty"`
	Relays              []string               `yaml:"relays,omitempty" json:"relays,omitempty"`
	Forwards            []types.ServiceForward `yaml:"forwards,omitempty" json:"forwards,omitempty"`
	AllowedLocalTargets []string               `yaml:"allowed_local_targets,omitempty" json:"allowed_local_targets,omitempty"`
}

func DefaultConfig(nodeName, meshName string) *Config {
	meshName = strings.TrimSpace(meshName)
	if meshName == "" {
		meshName = "myteam.ton"
	}
	nodeName = strings.TrimSpace(nodeName)
	if nodeName == "" {
		nodeName = "node-1." + meshName
	}

	return &Config{
		MeshName:    meshName,
		NodeName:    nodeName,
		KeyFile:     DefaultKeyFile,
		Transport:   TransportTCP,
		ListenAddr:  DefaultListenAddr,
		ControlAddr: DefaultControlAddr,
		SOCKS5Addr:  "127.0.0.1:1080",
		DNSAddr:     "127.0.0.1:15353",
		ACL: ACLConfig{
			Mode:            ACLModeStatic,
			TONNetwork:      "testnet",
			CacheTTLSeconds: DefaultCacheTTLSeconds,
			AllowedPeers:    []StaticPeerConfig{},
		},
		Discovery: DiscoveryConfig{
			Mode:                    DiscoveryModeBootstrap,
			BootstrapURL:            DefaultBootstrapURL,
			AnnounceIntervalSeconds: DefaultAnnounceIntervalSeconds,
			TTLSeconds:              DefaultAnnouncementTTLSeconds,
		},
		AllowedLocalTargets: []string{"127.0.0.1:", "localhost:"},
	}
}

func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config %q: %w", path, err)
	}

	// Pre-populate so explicit empty listen_addr (relay-only) isn't overwritten.
	cfg := &Config{
		KeyFile:     DefaultKeyFile,
		Transport:   TransportTCP,
		ListenAddr:  DefaultListenAddr,
		ControlAddr: DefaultControlAddr,
		ACL: ACLConfig{
			Mode:            ACLModeStatic,
			CacheTTLSeconds: DefaultCacheTTLSeconds,
		},
		Discovery: DiscoveryConfig{
			Mode:                    DiscoveryModeBootstrap,
			AnnounceIntervalSeconds: DefaultAnnounceIntervalSeconds,
			TTLSeconds:              DefaultAnnouncementTTLSeconds,
		},
	}

	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(cfg); err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("parse config %q: %w", path, err)
	}

	cfg.applyDefaults()
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("invalid config %q: %w", path, err)
	}
	return cfg, nil
}

func Save(path string, cfg *Config) error {
	if cfg == nil {
		return errors.New("config: nil config")
	}
	if err := cfg.Validate(); err != nil {
		return fmt.Errorf("config: %w", err)
	}

	dir := filepath.Dir(path)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return fmt.Errorf("create config directory %q: %w", dir, err)
		}
	}

	data, err := yaml.Marshal(cfg)
	if err != nil {
		return fmt.Errorf("marshal config: %w", err)
	}

	tmpFile, err := os.CreateTemp(dir, ".ton-mesh-*.tmp")
	if err != nil {
		return fmt.Errorf("create temporary config in %q: %w", dir, err)
	}
	tmpPath := tmpFile.Name()
	cleanup := func() {
		_ = os.Remove(tmpPath)
	}

	if err := tmpFile.Chmod(0o600); err != nil {
		_ = tmpFile.Close()
		cleanup()
		return fmt.Errorf("chmod temporary config %q: %w", tmpPath, err)
	}
	if _, err := tmpFile.Write(data); err != nil {
		_ = tmpFile.Close()
		cleanup()
		return fmt.Errorf("write temporary config %q: %w", tmpPath, err)
	}
	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		cleanup()
		return fmt.Errorf("sync temporary config %q: %w", tmpPath, err)
	}
	if err := tmpFile.Close(); err != nil {
		cleanup()
		return fmt.Errorf("close temporary config %q: %w", tmpPath, err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		cleanup()
		return fmt.Errorf("commit config %q: %w", path, err)
	}
	return nil
}

func (c *Config) EffectiveBlindSalt() []byte {
	if c == nil {
		return nil
	}
	if s := strings.TrimSpace(c.ACL.BlindSalt); s != "" {
		return []byte(s)
	}
	if s := strings.TrimSpace(c.MeshSalt); s != "" {
		return []byte(s)
	}
	return nil
}

func (c *Config) ResolveMeshID() ([32]byte, error) {
	var out [32]byte
	if c == nil {
		return out, errors.New("nil config")
	}
	if raw := strings.TrimSpace(c.MeshID); raw != "" {
		clean := strings.TrimPrefix(strings.ToLower(raw), "0x")
		b, err := hex.DecodeString(clean)
		if err != nil {
			return out, fmt.Errorf("invalid mesh_id hex %q: %w", c.MeshID, err)
		}
		if len(b) != 32 {
			return out, fmt.Errorf("invalid mesh_id length: got %d bytes, want 32", len(b))
		}
		copy(out[:], b)
		return out, nil
	}

	name := strings.TrimSpace(c.MeshName)
	if name == "" {
		return out, errors.New("either mesh_name or mesh_id must be specified")
	}
	return sha256.Sum256([]byte(name)), nil
}

func (c *Config) Validate() error {
	if c == nil {
		return errors.New("nil config")
	}
	if _, err := c.ResolveMeshID(); err != nil {
		return err
	}

	proto := strings.ToLower(strings.TrimSpace(c.Transport))
	switch proto {
	case "", TransportTCP, TransportQUIC:
	default:
		return fmt.Errorf("unsupported transport %q (want tcp or quic)", c.Transport)
	}

	aclMode := strings.ToLower(strings.TrimSpace(c.ACL.Mode))
	switch aclMode {
	case "", ACLModeStatic, ACLModeOpen:
	case ACLModeTONContract, ACLModeComposite:
		if strings.TrimSpace(c.ACL.ContractAddress) == "" {
			return fmt.Errorf("acl.contract_address is required for acl.mode %q", aclMode)
		}
	default:
		return fmt.Errorf("unsupported acl.mode %q (want static, ton-contract, composite, or open)", c.ACL.Mode)
	}

	if col := strings.TrimSpace(c.ACL.NFTCollection); col != "" {
		if err := acl.ValidateTONAddress(col); err != nil {
			return fmt.Errorf("acl.nft_collection %q: %w", col, err)
		}
	}

	for i, peer := range c.ACL.AllowedPeers {
		if _, err := types.ParseADNLID(peer.ADNLID); err != nil {
			return fmt.Errorf("acl.allowed_peers[%d].adnl_id: %w", i, err)
		}
		if ipStr := strings.TrimSpace(peer.MeshIP); ipStr != "" {
			if _, err := netip.ParseAddr(ipStr); err != nil {
				return fmt.Errorf("acl.allowed_peers[%d].mesh_ip %q: %w", i, peer.MeshIP, err)
			}
		}
		itemStr := strings.TrimSpace(peer.NFTItemAddr)
		ownerStr := strings.TrimSpace(peer.NFTOwner)
		if itemStr != "" {
			if err := acl.ValidateTONAddress(itemStr); err != nil {
				return fmt.Errorf("acl.allowed_peers[%d].nft_item %q: %w", i, itemStr, err)
			}
		}
		if ownerStr != "" {
			if itemStr == "" {
				return fmt.Errorf("acl.allowed_peers[%d].nft_owner requires nft_item", i)
			}
			if err := acl.ValidateTONAddress(ownerStr); err != nil {
				return fmt.Errorf("acl.allowed_peers[%d].nft_owner %q: %w", i, ownerStr, err)
			}
		}
	}

	discMode := strings.ToLower(strings.TrimSpace(c.Discovery.Mode))
	switch discMode {
	case "", DiscoveryModeMemory, DiscoveryModeTONDHT:
	case DiscoveryModeBootstrap:
		if strings.TrimSpace(c.Discovery.BootstrapURL) == "" {
			return errors.New("discovery.bootstrap_url is required for discovery.mode \"bootstrap\"")
		}
	default:
		return fmt.Errorf("unsupported discovery.mode %q (want bootstrap, ton-dht, or memory)", c.Discovery.Mode)
	}

	for i, fwd := range c.Forwards {
		if strings.TrimSpace(fwd.ListenAddr) == "" {
			return fmt.Errorf("forwards[%d].listen_addr must not be empty", i)
		}
		if strings.TrimSpace(fwd.TargetPeer) == "" {
			return fmt.Errorf("forwards[%d].target_peer must not be empty", i)
		}
		if strings.TrimSpace(fwd.TargetAddr) == "" {
			return fmt.Errorf("forwards[%d].target_addr must not be empty", i)
		}
	}

	if cidr := strings.TrimSpace(c.TUN.SubnetCIDR); cidr != "" {
		pfx, err := netip.ParsePrefix(cidr)
		if err != nil || !pfx.Addr().Is4() {
			return fmt.Errorf("tun.subnet_cidr %q must be a valid IPv4 CIDR", c.TUN.SubnetCIDR)
		}
	}
	if c.TUN.MTU != 0 && (c.TUN.MTU < 576 || c.TUN.MTU > 65535) {
		return fmt.Errorf("tun.mtu %d out of range (want 576..65535)", c.TUN.MTU)
	}

	return nil
}

func ResolveTONGlobalConfig(tonNetwork string) (target string, isFile bool) {
	v := strings.TrimSpace(tonNetwork)
	switch strings.ToLower(v) {
	case "", "mainnet":
		return acl.MainnetGlobalConfigURL, false
	case "testnet":
		return acl.TestnetGlobalConfigURL, false
	}
	lower := strings.ToLower(v)
	if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") {
		return v, false
	}
	return v, true
}

func (c *Config) ToPeerInfos() ([]*types.PeerInfo, error) {
	if c == nil || len(c.ACL.AllowedPeers) == 0 {
		return nil, nil
	}
	out := make([]*types.PeerInfo, 0, len(c.ACL.AllowedPeers))
	for i, sp := range c.ACL.AllowedPeers {
		id, err := types.ParseADNLID(sp.ADNLID)
		if err != nil {
			return nil, fmt.Errorf("acl.allowed_peers[%d]: %w", i, err)
		}
		var ip netip.Addr
		if ipStr := strings.TrimSpace(sp.MeshIP); ipStr != "" {
			ip, err = netip.ParseAddr(ipStr)
			if err != nil {
				return nil, fmt.Errorf("acl.allowed_peers[%d].mesh_ip: %w", i, err)
			}
		}
		roles := sp.Roles
		if roles == 0 {
			roles = types.RoleMember
		}
		out = append(out, &types.PeerInfo{
			ADNLID: id,
			Name:   strings.TrimSpace(sp.Name),
			MeshIP: ip,
			Roles:  roles,
		})
	}
	return out, nil
}

func (c *Config) ToPeerNFTBindings() (map[types.ADNLID]acl.PeerNFTBinding, error) {
	if c == nil || len(c.ACL.AllowedPeers) == 0 {
		return nil, nil
	}
	var out map[types.ADNLID]acl.PeerNFTBinding
	for i, sp := range c.ACL.AllowedPeers {
		item := strings.TrimSpace(sp.NFTItemAddr)
		if item == "" {
			continue
		}
		id, err := types.ParseADNLID(sp.ADNLID)
		if err != nil {
			return nil, fmt.Errorf("acl.allowed_peers[%d]: %w", i, err)
		}
		if out == nil {
			out = make(map[types.ADNLID]acl.PeerNFTBinding)
		}
		out[id] = acl.PeerNFTBinding{
			ItemAddress:  item,
			OwnerAddress: strings.TrimSpace(sp.NFTOwner),
		}
	}
	return out, nil
}

func (c *Config) applyDefaults() {
	if strings.TrimSpace(c.Transport) == "" {
		c.Transport = TransportTCP
	} else {
		c.Transport = strings.ToLower(strings.TrimSpace(c.Transport))
	}
	if strings.TrimSpace(c.ACL.Mode) == "" {
		c.ACL.Mode = ACLModeStatic
	}
	if c.ACL.CacheTTLSeconds <= 0 {
		c.ACL.CacheTTLSeconds = DefaultCacheTTLSeconds
	}
	if strings.TrimSpace(c.Discovery.Mode) == "" {
		c.Discovery.Mode = DiscoveryModeBootstrap
	}
	if c.Discovery.AnnounceIntervalSeconds <= 0 {
		c.Discovery.AnnounceIntervalSeconds = DefaultAnnounceIntervalSeconds
	}
	if c.Discovery.TTLSeconds <= 0 {
		c.Discovery.TTLSeconds = DefaultAnnouncementTTLSeconds
	}
}
