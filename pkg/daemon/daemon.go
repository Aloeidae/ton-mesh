package daemon

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Aloeidae/ton-mesh/pkg/acl"
	"github.com/Aloeidae/ton-mesh/pkg/auth"
	"github.com/Aloeidae/ton-mesh/pkg/config"
	"github.com/Aloeidae/ton-mesh/pkg/discovery"
	"github.com/Aloeidae/ton-mesh/pkg/dns"
	"github.com/Aloeidae/ton-mesh/pkg/identity"
	"github.com/Aloeidae/ton-mesh/pkg/proxy"
	"github.com/Aloeidae/ton-mesh/pkg/relay"
	"github.com/Aloeidae/ton-mesh/pkg/transport"
	"github.com/Aloeidae/ton-mesh/pkg/tun"
	"github.com/Aloeidae/ton-mesh/pkg/types"
)

const (
	defaultDiscoverInterval   = 5 * time.Second
	defaultACLEnforceInterval = 10 * time.Second
	certExpiryWarnThreshold   = 7 * 24 * time.Hour
)

type Option func(*daemonOptions)

type daemonOptions struct {
	identity           *identity.Identity
	deviceCert         *auth.DeviceCert
	aclProvider        types.ACLProvider
	discovery          types.DiscoveryProvider
	resolver           *dns.MeshResolver
	tunDevice          tun.Device
	configureTUN       func(tun.InterfaceConfig) error
	logger             *log.Logger
	discoverInterval   time.Duration
	enforceInterval    time.Duration
	relayProbeInterval time.Duration
}

func WithIdentity(id *identity.Identity) Option {
	return func(o *daemonOptions) {
		o.identity = id
	}
}

func WithDeviceCert(cert *auth.DeviceCert) Option {
	return func(o *daemonOptions) {
		o.deviceCert = cert
	}
}

func WithACLProvider(p types.ACLProvider) Option {
	return func(o *daemonOptions) {
		o.aclProvider = p
	}
}

func WithDiscoveryProvider(p types.DiscoveryProvider) Option {
	return func(o *daemonOptions) {
		o.discovery = p
	}
}

func WithDNSResolver(r *dns.MeshResolver) Option {
	return func(o *daemonOptions) {
		o.resolver = r
	}
}

func WithTUNDevice(dev tun.Device) Option {
	return func(o *daemonOptions) {
		o.tunDevice = dev
	}
}

func WithLogger(l *log.Logger) Option {
	return func(o *daemonOptions) {
		o.logger = l
	}
}

func WithDiscoverInterval(d time.Duration) Option {
	return func(o *daemonOptions) {
		if d > 0 {
			o.discoverInterval = d
		}
	}
}

func WithACLEnforceInterval(d time.Duration) Option {
	return func(o *daemonOptions) {
		if d > 0 {
			o.enforceInterval = d
		}
	}
}

func WithRelayProbeInterval(d time.Duration) Option {
	return func(o *daemonOptions) {
		if d > 0 {
			o.relayProbeInterval = d
		}
	}
}

func WithTUNConfigurator(fn func(tun.InterfaceConfig) error) Option {
	return func(o *daemonOptions) {
		o.configureTUN = fn
	}
}

type Status struct {
	ADNLID         string           `json:"adnl_id"`
	MeshID         string           `json:"mesh_id"`
	MeshIP         string           `json:"mesh_ip"`
	NodeName             string           `json:"node_name"`
	MeshName             string           `json:"mesh_name"`
	Transport            string           `json:"transport,omitempty"`
	EnablePQC            bool             `json:"enable_pqc,omitempty"`
	ListenAddr           string           `json:"listen_addr"`
	ControlAddr          string           `json:"control_addr"`
	SOCKS5Addr           string           `json:"socks5_addr"`
	DNSAddr              string           `json:"dns_addr"`
	Relays               []string         `json:"relays,omitempty"`
	RelayPool            *relay.PoolStats `json:"relay_pool,omitempty"`
	DeviceCertExpiresAt  int64            `json:"device_cert_expires_at,omitempty"`
	DeviceCertTTLSeconds *float64         `json:"device_cert_ttl_seconds,omitempty"`
	ConnectedPeers       int              `json:"connected_peers"`
	KnownPeers           int              `json:"known_peers"`
	UptimeSeconds        float64          `json:"uptime_seconds"`
}

type PeerEntry struct {
	ADNLID         string    `json:"adnl_id"`
	Name           string    `json:"name,omitempty"`
	MeshIP         string    `json:"mesh_ip,omitempty"`
	Endpoint       string    `json:"endpoint,omitempty"`
	Endpoints      []string  `json:"endpoints,omitempty"`
	Relays         []string  `json:"relays,omitempty"`
	Connected      bool      `json:"connected"`
	ViaRelay       bool      `json:"via_relay"`
	RTTMs          float64   `json:"rtt_ms"`
	BytesTx        uint64    `json:"bytes_tx"`
	BytesRx        uint64    `json:"bytes_rx"`
	ConnectedSince time.Time `json:"connected_since,omitempty"`
	LastSeen       time.Time `json:"last_seen,omitempty"`
}

type discoveredPeer struct {
	ADNLID    types.ADNLID
	Name      string
	MeshIP    string
	Endpoints []string
	Relays    []string
	LastSeen  time.Time
}

type Daemon struct {
	cfg          *config.Config
	meshID       [32]byte
	id           *identity.Identity
	deviceCert   *auth.DeviceCert
	resolver     *dns.MeshResolver
	logger       *log.Logger
	tunDev       tun.Device
	configureTUN func(tun.InterfaceConfig) error

	announceInterval   time.Duration
	announcementTTL    uint32
	discoverInterval   time.Duration
	enforceInterval    time.Duration
	relayProbeInterval time.Duration

	mu          sync.RWMutex
	aclProvider types.ACLProvider
	discovery   types.DiscoveryProvider
	relayPool   *relay.RelayPool
	node        *transport.Node
	dnsServer   *dns.LocalDNSServer
	socks5      *proxy.SOCKS5Server
	forwarder   *proxy.TCPForwarder
	tunRouter   *tun.Router
	ctrlServer  *http.Server
	ctrlLn      net.Listener
	knownPeers  map[types.ADNLID]*discoveredPeer
	cleanups    []func()

	starting  bool
	started   bool
	closed    bool
	startedAt time.Time
	runCtx    context.Context
	cancel    context.CancelFunc
	wg        sync.WaitGroup
}

func New(cfg *config.Config, opts ...Option) (*Daemon, error) {
	if cfg == nil {
		return nil, errors.New("daemon: nil config")
	}

	var opt daemonOptions
	for _, fn := range opts {
		if fn != nil {
			fn(&opt)
		}
	}

	// Snapshot config to avoid caller mutation races.
	cfgCopy := *cfg
	proto, err := transport.NormalizeTransport(cfgCopy.Transport)
	if err != nil {
		return nil, fmt.Errorf("daemon: %w", err)
	}
	cfgCopy.Transport = proto
	meshID, err := cfgCopy.ResolveMeshID()
	if err != nil {
		return nil, fmt.Errorf("daemon: %w", err)
	}

	if opt.aclProvider == nil {
		aclMode := strings.ToLower(strings.TrimSpace(cfgCopy.ACL.Mode))
		switch aclMode {
		case "", config.ACLModeStatic, config.ACLModeOpen:
		case config.ACLModeTONContract, config.ACLModeComposite:
			if strings.TrimSpace(cfgCopy.ACL.ContractAddress) == "" {
				return nil, fmt.Errorf("daemon: acl.contract_address is required for acl.mode %q", aclMode)
			}
		default:
			return nil, fmt.Errorf("daemon: unsupported acl.mode %q", cfgCopy.ACL.Mode)
		}
	}
	if opt.discovery == nil {
		discMode := strings.ToLower(strings.TrimSpace(cfgCopy.Discovery.Mode))
		switch discMode {
		case "", config.DiscoveryModeMemory, config.DiscoveryModeTONDHT:
		case config.DiscoveryModeBootstrap:
			if strings.TrimSpace(cfgCopy.Discovery.BootstrapURL) == "" {
				return nil, errors.New("daemon: discovery.bootstrap_url is required for bootstrap discovery mode")
			}
		default:
			return nil, fmt.Errorf("daemon: unsupported discovery.mode %q", cfgCopy.Discovery.Mode)
		}
	}
	for i, fwd := range cfgCopy.Forwards {
		if strings.TrimSpace(fwd.ListenAddr) == "" || strings.TrimSpace(fwd.TargetPeer) == "" || strings.TrimSpace(fwd.TargetAddr) == "" {
			return nil, fmt.Errorf("daemon: forwards[%d] requires listen_addr, target_peer, and target_addr", i)
		}
	}

	id := opt.identity
	if id == nil {
		if strings.TrimSpace(cfgCopy.KeyFile) != "" {
			id, err = identity.LoadOrGenerate(cfgCopy.KeyFile)
		} else {
			id, err = identity.Generate()
		}
		if err != nil {
			return nil, fmt.Errorf("daemon: init identity: %w", err)
		}
	}

	logger := opt.logger
	if logger == nil {
		logger = log.New(io.Discard, "", 0)
	}

	deviceCert := opt.deviceCert
	if deviceCert == nil && strings.TrimSpace(cfgCopy.DeviceCertFile) != "" {
		deviceCert, err = auth.LoadDeviceCert(cfgCopy.DeviceCertFile)
		if err != nil {
			return nil, fmt.Errorf("daemon: load device_cert_file: %w", err)
		}
	}
	if deviceCert != nil {
		now := time.Now().UTC()
		expectedContract := strings.TrimSpace(cfgCopy.ACL.ContractAddress)
		if err := deviceCert.VerifyCrypto(now, expectedContract, id.ADNLID); err != nil {
			return nil, fmt.Errorf("daemon: invalid device certificate: %w", err)
		}
		if rem := time.Unix(deviceCert.ExpiresAt, 0).UTC().Sub(now); rem < certExpiryWarnThreshold {
			logger.Printf("warning: device certificate expires in %s (at %s); renew with `ton-mesh login`",
				rem.Truncate(time.Second), time.Unix(deviceCert.ExpiresAt, 0).UTC().Format(time.RFC3339))
		}
	}

	resolver := opt.resolver
	if resolver == nil {
		var rOpts []dns.ResolverOption
		if strings.TrimSpace(cfgCopy.MeshName) != "" {
			rOpts = append(rOpts, dns.WithDefaultDomain(cfgCopy.MeshName))
		}
		resolver = dns.NewMeshResolver(rOpts...)
	}
	if name := strings.TrimSpace(cfgCopy.NodeName); name != "" {
		_ = resolver.Register(name, id.ADNLID, id.MeshIP)
	}

	staticPeers, err := cfgCopy.ToPeerInfos()
	if err != nil {
		return nil, fmt.Errorf("daemon: %w", err)
	}
	for _, p := range staticPeers {
		if p.Name != "" {
			_ = resolver.Register(p.Name, p.ADNLID, p.MeshIP)
		}
	}

	aclProv := opt.aclProvider
	if aclProv == nil {
		mode := strings.ToLower(strings.TrimSpace(cfgCopy.ACL.Mode))
		switch mode {
		case "", config.ACLModeStatic:
			aclProv = acl.NewStaticACL(acl.WithPeers(staticPeers...))
		case config.ACLModeOpen:
			aclProv = acl.NewStaticACL(acl.WithOpenMode(true), acl.WithPeers(staticPeers...))
		}
	}

	discProv := opt.discovery
	if discProv == nil {
		mode := strings.ToLower(strings.TrimSpace(cfgCopy.Discovery.Mode))
		switch mode {
		case "", config.DiscoveryModeMemory:
			discProv = discovery.NewMemoryDiscovery()
		case config.DiscoveryModeBootstrap:
			rawURLs := strings.Split(cfgCopy.Discovery.BootstrapURL, ",")
			discProv = discovery.NewBootstrapClient(rawURLs, nil)
		}
	}

	announceSec := cfgCopy.Discovery.AnnounceIntervalSeconds
	if announceSec <= 0 {
		announceSec = config.DefaultAnnounceIntervalSeconds
	}
	announceInterval := time.Duration(announceSec) * time.Second

	ttlSec := cfgCopy.Discovery.TTLSeconds
	if ttlSec <= 0 {
		ttlSec = config.DefaultAnnouncementTTLSeconds
	}

	discoverInterval := opt.discoverInterval
	if discoverInterval <= 0 {
		discoverInterval = defaultDiscoverInterval
		if announceInterval < discoverInterval {
			discoverInterval = announceInterval
		}
	}

	enforceInterval := opt.enforceInterval
	if enforceInterval <= 0 {
		if cfgCopy.ACL.CacheTTLSeconds > 0 {
			enforceInterval = time.Duration(cfgCopy.ACL.CacheTTLSeconds) * time.Second
			if enforceInterval > defaultACLEnforceInterval {
				enforceInterval = defaultACLEnforceInterval
			}
		} else {
			enforceInterval = defaultACLEnforceInterval
		}
	}

	configureTUN := opt.configureTUN
	if configureTUN == nil {
		configureTUN = tun.ConfigureInterface
	}

	d := &Daemon{
		cfg:                &cfgCopy,
		meshID:             meshID,
		id:                 id,
		deviceCert:         deviceCert,
		resolver:           resolver,
		logger:             logger,
		tunDev:             opt.tunDevice,
		configureTUN:       configureTUN,
		announceInterval:   announceInterval,
		announcementTTL:    uint32(ttlSec),
		discoverInterval:   discoverInterval,
		enforceInterval:    enforceInterval,
		relayProbeInterval: opt.relayProbeInterval,
		aclProvider:        aclProv,
		discovery:          discProv,
		knownPeers:         make(map[types.ADNLID]*discoveredPeer),
	}

	if aclProv != nil {
		if peers, err := aclProv.ListPeers(context.Background()); err == nil {
			for _, p := range peers {
				if p != nil && !p.Revoked && p.Name != "" {
					_ = resolver.Register(p.Name, p.ADNLID, p.MeshIP)
				}
			}
		}
	}

	if d.aclProvider != nil && d.discovery != nil {
		if err := d.initTransportAndRouter(); err != nil {
			return nil, err
		}
	}

	return d, nil
}

func (d *Daemon) initTransportAndRouter() error {
	d.mu.RLock()
	if d.closed {
		d.mu.RUnlock()
		return errors.New("daemon: closed")
	}
	existingNode := d.node
	tunDev := d.tunDev
	existingRouter := d.tunRouter
	existingPool := d.relayPool
	aclProv := d.aclProvider
	discProv := d.discovery
	d.mu.RUnlock()

	if existingNode != nil {
		if tunDev != nil && existingRouter == nil {
			router := tun.NewRouter(tunDev, d.resolver, existingNode.SendPacket)
			d.mu.Lock()
			if d.closed {
				d.mu.Unlock()
				_ = router.Close()
				return errors.New("daemon: closed")
			}
			if d.tunRouter == nil {
				d.tunRouter = router
			}
			d.mu.Unlock()
		}
		return nil
	}

	pktHandler := func(from types.ADNLID, pkt []byte) {
		d.mu.RLock()
		router := d.tunRouter
		d.mu.RUnlock()
		if router != nil {
			_ = router.HandleIncoming(from, pkt)
		}
	}

	pool := existingPool
	var createdPool *relay.RelayPool
	if len(d.cfg.Relays) > 0 && pool == nil {
		var err error
		pool, err = relay.NewRelayPool(relay.PoolConfig{
			Addrs:         d.cfg.Relays,
			PrivateKey:    d.id.PrivateKey,
			LocalID:       d.id.ADNLID,
			ProbeInterval: d.relayProbeInterval,
			OnFailover:    d.handleRelayFailover,
		})
		if err != nil {
			return fmt.Errorf("daemon: init relay pool: %w", err)
		}
		createdPool = pool
	}

	node, err := transport.NewNode(transport.NodeConfig{
		PrivateKey:         d.id.PrivateKey,
		MeshID:             d.meshID,
		Transport:          d.cfg.Transport,
		EnablePQC:          d.cfg.EnablePQC,
		ListenAddr:         d.cfg.ListenAddr,
		ACL:                aclProv,
		DeviceCert:         d.deviceCert,
		Discovery:          discProv,
		RelayAddrs:         d.cfg.Relays,
		RelayPool:          pool,
		AllowedTargetCheck: buildAllowedTargetCheck(d.cfg.AllowedLocalTargets),
		PacketHandler:      pktHandler,
	})
	if err != nil {
		if createdPool != nil {
			_ = createdPool.Close()
		}
		return fmt.Errorf("daemon: init transport node: %w", err)
	}

	var router *tun.Router
	if tunDev != nil {
		router = tun.NewRouter(tunDev, d.resolver, node.SendPacket)
	}

	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		if router != nil {
			_ = router.Close()
		}
		_ = node.Close()
		if createdPool != nil {
			_ = createdPool.Close()
		}
		return errors.New("daemon: closed")
	}
	if createdPool != nil {
		d.relayPool = createdPool
	}
	d.node = node
	if router != nil {
		d.tunRouter = router
	}
	d.mu.Unlock()
	return nil
}

func (d *Daemon) handleRelayFailover(from, to string) {
	d.logger.Printf("relay failover: %s -> %s", from, to)
	d.mu.RLock()
	if d.closed || d.runCtx == nil {
		d.mu.RUnlock()
		return
	}
	ctx := d.runCtx
	d.wg.Add(1)
	d.mu.RUnlock()
	go func() {
		defer d.wg.Done()
		if err := d.AnnounceNow(ctx); err != nil && ctx.Err() == nil {
			d.logger.Printf("post-failover announce error: %v", err)
		}
	}()
}

func (d *Daemon) Start(ctx context.Context) error {
	d.mu.Lock()
	if d.started || d.starting {
		d.mu.Unlock()
		return errors.New("daemon: already started")
	}
	if d.closed {
		d.mu.Unlock()
		return errors.New("daemon: closed")
	}
	d.starting = true
	runCtx, cancel := context.WithCancel(ctx)
	d.runCtx = runCtx
	d.cancel = cancel
	tunDev := d.tunDev
	d.mu.Unlock()

	fail := func(err error) error {
		d.mu.Lock()
		d.starting = false
		d.mu.Unlock()
		_ = d.Close()
		return err
	}

	if tunDev == nil && d.cfg.TUN.Enabled {
		dev, err := tun.OpenOSDevice(d.cfg.TUN.Name, d.cfg.TUN.MTU)
		if err != nil {
			return fail(fmt.Errorf("daemon: open os tun: %w", err))
		}
		d.mu.Lock()
		if d.closed {
			d.mu.Unlock()
			_ = dev.Close()
			return fail(errors.New("daemon: closed"))
		}
		d.tunDev = dev
		d.cleanups = append(d.cleanups, func() { _ = dev.Close() })
		tunDev = dev
		d.mu.Unlock()
	}

	if tunDev != nil && d.cfg.TUN.AutoConfigure {
		if err := d.configureTUN(tun.InterfaceConfig{
			Name:       tunDev.Name(),
			LocalIP:    d.id.MeshIP.String(),
			SubnetCIDR: d.cfg.TUN.SubnetCIDR,
			MTU:        tunDev.MTU(),
		}); err != nil {
			return fail(fmt.Errorf("daemon: auto-configure tun %s: %w", tunDev.Name(), err))
		}
	}

	if err := d.initNetworkProviders(runCtx); err != nil {
		return fail(err)
	}
	if err := d.initTransportAndRouter(); err != nil {
		return fail(err)
	}

	d.mu.RLock()
	node := d.node
	tunRouter := d.tunRouter
	d.mu.RUnlock()

	if err := node.Start(runCtx); err != nil {
		return fail(fmt.Errorf("daemon: start transport: %w", err))
	}

	if tunRouter != nil {
		if err := tunRouter.Start(runCtx); err != nil {
			return fail(fmt.Errorf("daemon: start tun router: %w", err))
		}
	}

	if addr := strings.TrimSpace(d.cfg.DNSAddr); addr != "" {
		var dnsOpts []dns.ServerOption
		if up := strings.TrimSpace(d.cfg.DNSUpstream); up != "" {
			dnsOpts = append(dnsOpts, dns.WithUpstream(up))
		}
		dnsSrv := dns.NewLocalDNSServer(d.resolver, dnsOpts...)
		if err := dnsSrv.Start(runCtx, addr); err != nil {
			return fail(fmt.Errorf("daemon: start dns server: %w", err))
		}
		d.mu.Lock()
		if d.closed {
			d.mu.Unlock()
			_ = dnsSrv.Close()
			return fail(errors.New("daemon: closed"))
		}
		d.dnsServer = dnsSrv
		d.mu.Unlock()
	}

	if addr := strings.TrimSpace(d.cfg.SOCKS5Addr); addr != "" {
		s5 := proxy.NewSOCKS5Server(addr, d.resolver, node)
		if err := s5.Start(runCtx); err != nil {
			return fail(fmt.Errorf("daemon: start socks5 server: %w", err))
		}
		d.mu.Lock()
		if d.closed {
			d.mu.Unlock()
			_ = s5.Close()
			return fail(errors.New("daemon: closed"))
		}
		d.socks5 = s5
		d.mu.Unlock()
	}

	if len(d.cfg.Forwards) > 0 {
		fwd := proxy.NewTCPForwarder(d.cfg.Forwards, d.resolver, node)
		if err := fwd.Start(runCtx); err != nil {
			return fail(fmt.Errorf("daemon: start tcp forwarder: %w", err))
		}
		d.mu.Lock()
		if d.closed {
			d.mu.Unlock()
			_ = fwd.Close()
			return fail(errors.New("daemon: closed"))
		}
		d.forwarder = fwd
		d.mu.Unlock()
	}

	if addr := strings.TrimSpace(d.cfg.ControlAddr); addr != "" {
		if err := d.startControlAPI(runCtx, addr); err != nil {
			return fail(fmt.Errorf("daemon: start control api: %w", err))
		}
	}

	d.mu.Lock()
	if d.closed {
		d.starting = false
		d.mu.Unlock()
		return errors.New("daemon: closed")
	}
	d.starting = false
	d.started = true
	d.startedAt = time.Now().UTC()
	d.wg.Add(4)
	d.mu.Unlock()

	go func() {
		defer d.wg.Done()
		<-runCtx.Done()
		_ = d.closeInternal(false)
	}()

	go func() {
		defer d.wg.Done()
		d.announceLoop(runCtx)
	}()

	go func() {
		defer d.wg.Done()
		d.discoverLoop(runCtx)
	}()

	go func() {
		defer d.wg.Done()
		d.aclEnforceLoop(runCtx)
	}()

	if err := d.AnnounceNow(runCtx); err != nil {
		d.logger.Printf("initial announce warning: %v", err)
	}
	if err := d.DiscoverNow(runCtx); err != nil {
		d.logger.Printf("initial discovery warning: %v", err)
	}

	return nil
}

func (d *Daemon) initNetworkProviders(ctx context.Context) error {
	d.mu.Lock()
	needACL := d.aclProvider == nil
	needDisc := d.discovery == nil
	d.mu.Unlock()

	if needACL {
		mode := strings.ToLower(strings.TrimSpace(d.cfg.ACL.Mode))
		cacheTTL := time.Duration(d.cfg.ACL.CacheTTLSeconds) * time.Second
		if cacheTTL <= 0 {
			cacheTTL = acl.DefaultCacheTTL
		}

		target, isFile := config.ResolveTONGlobalConfig(d.cfg.ACL.TONNetwork)
		var aclOpts []acl.TONContractOption
		if salt := d.cfg.EffectiveBlindSalt(); len(salt) > 0 {
			aclOpts = append(aclOpts, acl.WithBlindSalt(salt))
		}
		if col := strings.TrimSpace(d.cfg.ACL.NFTCollection); col != "" {
			aclOpts = append(aclOpts, acl.WithNFTCollection(col))
		}
		if peerNFTs, err := d.cfg.ToPeerNFTBindings(); err != nil {
			return fmt.Errorf("daemon: parse peer NFT bindings: %w", err)
		} else if len(peerNFTs) > 0 {
			aclOpts = append(aclOpts, acl.WithPeerNFTs(peerNFTs))
		}
		var (
			tonACL *acl.TONContractACL
			err    error
		)
		if isFile {
			tonACL, err = acl.ConnectTONContractACLFromFile(ctx, d.cfg.ACL.ContractAddress, target, cacheTTL, aclOpts...)
		} else {
			tonACL, err = acl.ConnectTONContractACL(ctx, d.cfg.ACL.ContractAddress, target, cacheTTL, aclOpts...)
		}
		if err != nil {
			return fmt.Errorf("daemon: connect TON contract ACL: %w", err)
		}

		d.mu.Lock()
		d.cleanups = append(d.cleanups, tonACL.Close)
		if mode == config.ACLModeComposite {
			staticPeers, _ := d.cfg.ToPeerInfos()
			staticACL := acl.NewStaticACL(acl.WithPeers(staticPeers...))
			d.aclProvider = acl.NewCompositeACL(staticACL, tonACL)
		} else {
			d.aclProvider = tonACL
		}
		d.mu.Unlock()
	}

	if needDisc {
		mode := strings.ToLower(strings.TrimSpace(d.cfg.Discovery.Mode))
		if mode == config.DiscoveryModeTONDHT {
			target, isFile := config.ResolveTONGlobalConfig(d.cfg.ACL.TONNetwork)
			if isFile {
				return fmt.Errorf("daemon: ton-dht discovery does not support local global config file %q (use mainnet, testnet, or an http/https URL)", target)
			}
			dhtDisc, closeFn, err := discovery.ConnectTONDHT(ctx, d.id.PrivateKey, target, "")
			if err != nil {
				return fmt.Errorf("daemon: connect TON DHT discovery: %w", err)
			}
			d.mu.Lock()
			if d.closed {
				d.mu.Unlock()
				if closeFn != nil {
					closeFn()
				}
				return errors.New("daemon: closed")
			}
			d.discovery = dhtDisc
			if closeFn != nil {
				d.cleanups = append(d.cleanups, closeFn)
			}
			d.mu.Unlock()
		}
	}

	return nil
}

func (d *Daemon) Close() error {
	return d.closeInternal(true)
}

func (d *Daemon) closeInternal(wait bool) error {
	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		if wait {
			d.wg.Wait()
		}
		return nil
	}
	d.closed = true
	cancel := d.cancel
	ctrlSrv := d.ctrlServer
	ctrlLn := d.ctrlLn
	fwd := d.forwarder
	s5 := d.socks5
	dnsSrv := d.dnsServer
	tunRouter := d.tunRouter
	node := d.node
	pool := d.relayPool
	cleanups := append([]func(){}, d.cleanups...)
	d.cleanups = nil
	d.mu.Unlock()

	if cancel != nil {
		cancel()
	}

	var errs []error
	if ctrlSrv != nil {
		shutCtx, shutCancel := context.WithTimeout(context.Background(), 2*time.Second)
		if err := ctrlSrv.Shutdown(shutCtx); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errs = append(errs, err)
		}
		shutCancel()
	} else if ctrlLn != nil {
		_ = ctrlLn.Close()
	}
	if fwd != nil {
		if err := fwd.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			errs = append(errs, err)
		}
	}
	if s5 != nil {
		if err := s5.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			errs = append(errs, err)
		}
	}
	if dnsSrv != nil {
		if err := dnsSrv.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			errs = append(errs, err)
		}
	}
	if tunRouter != nil {
		if err := tunRouter.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			errs = append(errs, err)
		}
	}
	if node != nil {
		if err := node.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			errs = append(errs, err)
		}
	}
	if pool != nil {
		if err := pool.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			errs = append(errs, err)
		}
	}
	for _, fn := range cleanups {
		if fn != nil {
			fn()
		}
	}

	if wait {
		d.wg.Wait()
	}
	return errors.Join(errs...)
}

func (d *Daemon) announcedRelays() []string {
	d.mu.RLock()
	pool := d.relayPool
	d.mu.RUnlock()
	if pool != nil {
		if healthy := pool.HealthyRelays(); len(healthy) > 0 {
			return healthy
		}
	}
	return d.cfg.Relays
}

func (d *Daemon) AnnounceNow(ctx context.Context) error {
	d.mu.RLock()
	disc := d.discovery
	d.mu.RUnlock()
	if disc == nil {
		return nil
	}

	endpoints := d.advertisedEndpoints()
	rec, err := d.id.SignAnnouncement(d.meshID, d.cfg.NodeName, endpoints, d.announcedRelays(), d.announcementTTL)
	if err != nil {
		return fmt.Errorf("sign announcement: %w", err)
	}
	return disc.Announce(ctx, rec)
}

func (d *Daemon) DiscoverNow(ctx context.Context) error {
	d.mu.RLock()
	disc := d.discovery
	aclProv := d.aclProvider
	d.mu.RUnlock()
	if disc == nil {
		return nil
	}

	if dhtDisc, ok := disc.(*discovery.TONDHTDiscovery); ok && aclProv != nil {
		if aclPeers, err := aclProv.ListPeers(ctx); err == nil {
			ids := make([]types.ADNLID, 0, len(aclPeers))
			for _, p := range aclPeers {
				if p != nil && !p.Revoked {
					ids = append(ids, p.ADNLID)
				}
			}
			dhtDisc.SetKnownPeers(ids)
		}
	}

	recs, err := disc.DiscoverPeers(ctx, d.meshID)
	if err != nil {
		return err
	}

	now := time.Now().UTC()
	for _, rec := range recs {
		if rec == nil || rec.ADNLID == d.id.ADNLID {
			continue
		}
		if rec.MeshID != d.meshID {
			continue
		}
		if err := identity.VerifyAnnouncement(rec, now); err != nil {
			continue
		}

		var aclPeer *types.PeerInfo
		registerDNS := true
		if aclProv != nil {
			dec, err := aclProv.IsAuthorized(ctx, rec.ADNLID)
			if err != nil || dec == nil || (!dec.Allowed && !dec.NeedsCert) {
				d.mu.Lock()
				delete(d.knownPeers, rec.ADNLID)
				d.mu.Unlock()
				d.resolver.UnregisterByADNL(rec.ADNLID)
				continue
			}
			aclPeer = dec.Peer
			if !dec.Allowed {
				registerDNS = false
				d.resolver.UnregisterByADNL(rec.ADNLID)
			}
		}

		var name string
		if aclPeer != nil {
			name = strings.TrimSpace(aclPeer.Name)
		}
		if name == "" {
			name = strings.TrimSpace(rec.Name)
		}

		var meshIP netip.Addr
		if aclPeer != nil && aclPeer.MeshIP.IsValid() {
			meshIP = aclPeer.MeshIP
		}
		if !meshIP.IsValid() {
			meshIP = identity.DeriveMeshIP(rec.ADNLID)
		}

		dp := &discoveredPeer{
			ADNLID:    rec.ADNLID,
			Name:      name,
			MeshIP:    meshIP.String(),
			Endpoints: append([]string(nil), rec.Endpoints...),
			Relays:    append([]string(nil), rec.Relays...),
			LastSeen:  time.Unix(rec.Timestamp, 0).UTC(),
		}

		d.mu.Lock()
		d.knownPeers[rec.ADNLID] = dp
		d.mu.Unlock()

		if registerDNS && name != "" {
			_ = d.resolver.Register(name, rec.ADNLID, meshIP)
		}
	}

	return nil
}

func (d *Daemon) EnforceACLNow(ctx context.Context) error {
	d.mu.RLock()
	aclProv := d.aclProvider
	node := d.node
	d.mu.RUnlock()

	var errs []error
	if aclProv != nil {
		if err := aclProv.Sync(ctx); err != nil {
			errs = append(errs, err)
		}
	}
	if node != nil {
		if err := node.EnforceACL(ctx); err != nil {
			errs = append(errs, err)
		}
	}

	if aclProv != nil {
		d.mu.RLock()
		ids := make([]types.ADNLID, 0, len(d.knownPeers))
		for id := range d.knownPeers {
			ids = append(ids, id)
		}
		d.mu.RUnlock()

		for _, id := range ids {
			dec, err := aclProv.IsAuthorized(ctx, id)
			if err != nil || dec == nil || (!dec.Allowed && !dec.NeedsCert) {
				d.mu.Lock()
				delete(d.knownPeers, id)
				d.mu.Unlock()
				d.resolver.UnregisterByADNL(id)
			} else if !dec.Allowed {
				d.resolver.UnregisterByADNL(id)
			}
		}
	}

	return errors.Join(errs...)
}

func (d *Daemon) announceLoop(ctx context.Context) {
	ticker := time.NewTicker(d.announceInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := d.AnnounceNow(ctx); err != nil && ctx.Err() == nil {
				d.logger.Printf("announce error: %v", err)
			}
		}
	}
}

func (d *Daemon) discoverLoop(ctx context.Context) {
	ticker := time.NewTicker(d.discoverInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := d.DiscoverNow(ctx); err != nil && ctx.Err() == nil {
				d.logger.Printf("discovery error: %v", err)
			}
		}
	}
}

func (d *Daemon) aclEnforceLoop(ctx context.Context) {
	ticker := time.NewTicker(d.enforceInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := d.EnforceACLNow(ctx); err != nil && ctx.Err() == nil {
				d.logger.Printf("acl enforce error: %v", err)
			}
		}
	}
}

func (d *Daemon) advertisedEndpoints() []string {
	if len(d.cfg.AdvertiseEndpoints) > 0 {
		out := make([]string, 0, len(d.cfg.AdvertiseEndpoints))
		for _, ep := range d.cfg.AdvertiseEndpoints {
			ep = strings.TrimSpace(ep)
			if ep != "" {
				out = append(out, ep)
			}
		}
		return out
	}

	listenAddr := d.ListenAddr()
	if listenAddr == "" {
		return nil
	}

	host, port, err := net.SplitHostPort(listenAddr)
	if err != nil {
		return []string{listenAddr}
	}

	if host == "" || host == "0.0.0.0" || host == "::" {
		if ips := nonLoopbackIPv4s(); len(ips) > 0 {
			eps := make([]string, 0, len(ips))
			for _, ip := range ips {
				eps = append(eps, net.JoinHostPort(ip, port))
			}
			return eps
		}
		return []string{net.JoinHostPort("127.0.0.1", port)}
	}

	return []string{listenAddr}
}

func nonLoopbackIPv4s() []string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var out []string
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			ipNet, ok := addr.(*net.IPNet)
			if !ok || ipNet.IP == nil {
				continue
			}
			v4 := ipNet.IP.To4()
			if v4 == nil || v4.IsLoopback() || v4.IsLinkLocalUnicast() {
				continue
			}
			out = append(out, v4.String())
		}
	}
	return out
}

type allowedTargetRule struct {
	wildcard bool
	prefix   netip.Prefix
	hasPfx   bool
	host     string
	hostIP   netip.Addr
	port     string
}

func buildAllowedTargetCheck(patterns []string) func(string) bool {
	var rules []allowedTargetRule
	for _, raw := range patterns {
		p := strings.TrimSpace(raw)
		if p == "" {
			continue
		}
		if p == "*" {
			rules = append(rules, allowedTargetRule{wildcard: true})
			continue
		}
		if pfx, err := netip.ParsePrefix(p); err == nil {
			rules = append(rules, allowedTargetRule{prefix: pfx, hasPfx: true})
			continue
		}

		var host, port string
		if h, pt, err := net.SplitHostPort(p); err == nil {
			host = strings.TrimSpace(h)
			port = strings.TrimSpace(pt)
		} else {
			host = strings.TrimPrefix(strings.TrimSuffix(p, "]"), "[")
		}
		if host == "" {
			continue
		}
		r := allowedTargetRule{
			host: strings.ToLower(host),
			port: port,
		}
		if ip, err := netip.ParseAddr(host); err == nil {
			r.hostIP = ip.Unmap()
		}
		rules = append(rules, r)
	}
	if len(rules) == 0 {
		return nil // nil falls back to loopback-only default
	}
	return func(targetAddr string) bool {
		host, port, err := net.SplitHostPort(strings.TrimSpace(targetAddr))
		if err != nil || host == "" || port == "" {
			return false
		}
		lowerHost := strings.ToLower(host)
		targetIP, ipErr := netip.ParseAddr(host)
		if ipErr == nil {
			targetIP = targetIP.Unmap()
		}

		for _, r := range rules {
			if r.wildcard {
				return true
			}
			if r.hasPfx {
				if ipErr == nil && r.prefix.Contains(targetIP) {
					return true
				}
				continue
			}
			if r.port != "" && r.port != port {
				continue
			}
			if r.hostIP.IsValid() {
				if ipErr == nil && r.hostIP == targetIP {
					return true
				}
				continue
			}
			if lowerHost == r.host {
				return true
			}
		}
		return false
	}
}

func (d *Daemon) Status() Status {
	d.mu.RLock()
	startedAt := d.startedAt
	knownCount := len(d.knownPeers)
	node := d.node
	pool := d.relayPool
	d.mu.RUnlock()

	connectedCount := 0
	if node != nil {
		connectedCount = len(node.ConnectedPeers())
	}

	var poolStats *relay.PoolStats
	if pool != nil {
		ps := pool.Stats()
		poolStats = &ps
	}

	var uptime float64
	if !startedAt.IsZero() {
		uptime = time.Since(startedAt).Seconds()
	}

	var (
		certExp int64
		certTTL *float64
	)
	if d.deviceCert != nil {
		certExp = d.deviceCert.ExpiresAt
		rem := time.Until(time.Unix(d.deviceCert.ExpiresAt, 0).UTC()).Seconds()
		certTTL = &rem
	}

	return Status{
		ADNLID:               d.id.ADNLID.Hex(),
		MeshID:               hex.EncodeToString(d.meshID[:]),
		MeshIP:               d.id.MeshIP.String(),
		NodeName:             d.cfg.NodeName,
		MeshName:             d.cfg.MeshName,
		Transport:            d.cfg.Transport,
		EnablePQC:            d.cfg.EnablePQC,
		ListenAddr:           d.ListenAddr(),
		ControlAddr:          d.ControlAddr(),
		SOCKS5Addr:           d.SOCKS5Addr(),
		DNSAddr:              d.DNSAddr(),
		Relays:               append([]string(nil), d.cfg.Relays...),
		RelayPool:            poolStats,
		DeviceCertExpiresAt:  certExp,
		DeviceCertTTLSeconds: certTTL,
		ConnectedPeers:       connectedCount,
		KnownPeers:           knownCount,
		UptimeSeconds:        uptime,
	}
}

func (d *Daemon) Peers() []PeerEntry {
	byID := make(map[types.ADNLID]*PeerEntry)

	d.mu.RLock()
	for id, dp := range d.knownPeers {
		byID[id] = &PeerEntry{
			ADNLID:    id.Hex(),
			Name:      dp.Name,
			MeshIP:    dp.MeshIP,
			Endpoints: append([]string(nil), dp.Endpoints...),
			Relays:    append([]string(nil), dp.Relays...),
			LastSeen:  dp.LastSeen,
		}
		if len(dp.Endpoints) > 0 {
			byID[id].Endpoint = dp.Endpoints[0]
		} else if len(dp.Relays) > 0 {
			byID[id].Endpoint = "relay://" + dp.Relays[0]
		}
	}
	node := d.node
	d.mu.RUnlock()

	if node != nil {
		for _, st := range node.ConnectedPeers() {
			entry, ok := byID[st.ADNLID]
			if !ok {
				entry = &PeerEntry{
					ADNLID: st.ADNLID.Hex(),
				}
				byID[st.ADNLID] = entry
			}
			if st.Name != "" {
				entry.Name = st.Name
			}
			if st.MeshIP != "" {
				entry.MeshIP = st.MeshIP
			}
			if entry.MeshIP == "" {
				entry.MeshIP = identity.DeriveMeshIP(st.ADNLID).String()
			}
			entry.Endpoint = st.Endpoint
			entry.Connected = true
			entry.ViaRelay = st.ViaRelay
			entry.RTTMs = st.RTTMs
			entry.BytesTx = st.BytesTx
			entry.BytesRx = st.BytesRx
			entry.ConnectedSince = st.ConnectedSince
		}
	}

	out := make([]PeerEntry, 0, len(byID))
	for _, entry := range byID {
		out = append(out, *entry)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Name != out[j].Name {
			if out[i].Name == "" {
				return false
			}
			if out[j].Name == "" {
				return true
			}
			return out[i].Name < out[j].Name
		}
		return out[i].ADNLID < out[j].ADNLID
	})
	return out
}

func (d *Daemon) ControlAddr() string {
	d.mu.RLock()
	ln := d.ctrlLn
	d.mu.RUnlock()
	if ln == nil {
		return ""
	}
	return ln.Addr().String()
}

func (d *Daemon) ListenAddr() string {
	d.mu.RLock()
	node := d.node
	d.mu.RUnlock()
	if node == nil {
		return ""
	}
	return node.ListenAddr()
}

func (d *Daemon) SOCKS5Addr() string {
	d.mu.RLock()
	s5 := d.socks5
	d.mu.RUnlock()
	if s5 == nil {
		return ""
	}
	return s5.Addr()
}

func (d *Daemon) DNSAddr() string {
	d.mu.RLock()
	srv := d.dnsServer
	d.mu.RUnlock()
	if srv == nil {
		return ""
	}
	addr := srv.Addr()
	if addr == nil {
		return ""
	}
	return addr.String()
}

func (d *Daemon) ForwardAddrs() map[string]string {
	d.mu.RLock()
	fwd := d.forwarder
	d.mu.RUnlock()
	if fwd == nil {
		return nil
	}
	return fwd.Addrs()
}

func (d *Daemon) Identity() *identity.Identity {
	return d.id
}

func (d *Daemon) Transport() *transport.Node {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.node
}

func (d *Daemon) Resolver() *dns.MeshResolver {
	return d.resolver
}

func (d *Daemon) RelayPool() *relay.RelayPool {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.relayPool
}
