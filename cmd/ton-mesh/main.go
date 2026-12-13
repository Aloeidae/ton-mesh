package main

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"math"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/Aloeidae/ton-mesh/pkg/acl"
	"github.com/Aloeidae/ton-mesh/pkg/auth"
	"github.com/Aloeidae/ton-mesh/pkg/config"
	"github.com/Aloeidae/ton-mesh/pkg/daemon"
	"github.com/Aloeidae/ton-mesh/pkg/discovery"
	"github.com/Aloeidae/ton-mesh/pkg/identity"
	"github.com/Aloeidae/ton-mesh/pkg/relay"
	"github.com/Aloeidae/ton-mesh/pkg/transport"
	"github.com/Aloeidae/ton-mesh/pkg/tunnel"
	"github.com/Aloeidae/ton-mesh/pkg/types"
)

var appVersion = "0.4.0"

const certExpiryWarnThreshold = 7 * 24 * time.Hour

const (
	protocolVersion = "ton-mesh/1"
	cryptoSuite     = "Ed25519 + X25519 (+ optional ML-KEM-768) + HKDF-SHA256 + ChaCha20-Poly1305 + yamux (TCP/QUIC)"

	defaultControlURL    = "http://127.0.0.1:19444"
	defaultConfigPath    = "./ton-mesh.yaml"
	defaultClientKeyFile = "./ton-mesh-client.key"
	defaultRelayListen   = "0.0.0.0:19445"
	defaultBootstrapAddr = "0.0.0.0:19446"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printUsage(stdout)
		return 0
	}

	sub := args[0]
	subArgs := args[1:]

	var err error
	switch sub {
	case "keygen":
		err = cmdKeygen(subArgs, stdout, stderr)
	case "init":
		err = cmdInit(subArgs, stdout, stderr)
	case "join":
		err = cmdJoin(subArgs, stdout, stderr)
	case "up":
		err = cmdUp(subArgs, stdout, stderr)
	case "expose":
		err = cmdExpose(subArgs, stdout, stderr)
	case "connect":
		err = cmdConnect(subArgs, stdout, stderr)
	case "login":
		err = cmdLogin(subArgs, stdout, stderr)
	case "cert-sign":
		err = cmdCertSign(subArgs, stdout, stderr)
	case "cert-inspect":
		err = cmdCertInspect(subArgs, stdout, stderr)
	case "acl-hash":
		err = cmdACLHash(subArgs, stdout, stderr)
	case "doctor":
		err = cmdDoctor(subArgs, stdout, stderr)
	case "status":
		err = cmdStatus(subArgs, stdout, stderr)
	case "peers":
		err = cmdPeers(subArgs, stdout, stderr)
	case "ping":
		err = cmdPing(subArgs, stdout, stderr)
	case "relay":
		err = cmdRelay(subArgs, stdout, stderr)
	case "bootstrap":
		err = cmdBootstrap(subArgs, stdout, stderr)
	case "version", "--version", "-v":
		cmdVersion(stdout)
		return 0
	case "help", "--help", "-h":
		printUsage(stdout)
		return 0
	default:
		fmt.Fprintf(stderr, "error: unknown command %q\n\n", sub)
		printUsage(stderr)
		return 2
	}

	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	return 0
}

func printUsage(w io.Writer) {
	fmt.Fprintf(w, `ton-mesh - TON-native decentralized zero-trust mesh VPN

Usage:
  ton-mesh <command> [flags]

Commands:
  keygen        Generate a new Ed25519 node keypair and print ADNL ID + Mesh IP
  init          Scaffold a ready-to-edit YAML configuration file
  join          Single-command onboarding: keygen, optional TonConnect login, and config setup
  up            Start the ton-mesh node daemon
  expose        Expose a local TCP service behind an encrypted TON ACL tunnel
  connect       Connect a local port to a remote ton-mesh expose tunnel
  login         Authorize this device via TonConnect wallet signature (device-cert.json)
  cert-sign     Sign a DeviceCert headlessly with a wallet Ed25519 key (CI/testing)
  cert-inspect  Inspect and verify a device-cert.json file (locally or on-chain)
  acl-hash      Compute a blinded 256-bit MeshACL lookup key from an ADNL ID + salt
  doctor        Run preflight diagnostics for keys, certs, TUN, MeshACL, relays, and daemon
  status        Query the running daemon status via local control API
  peers         List connected and discovered mesh peers
  ping          Send encrypted mesh pings to a peer by .ton name, Mesh IP, or ADNL ID
  relay         Run a standalone zero-knowledge NAT-traversal relay server
  bootstrap     Run a standalone HTTP peer directory bootstrap server
  version       Print build version and protocol details

Run "ton-mesh <command> --help" for flags and usage of a specific command.
`)
}

func cmdVersion(w io.Writer) {
	fmt.Fprintf(w, "ton-mesh v%s\n", appVersion)
	fmt.Fprintf(w, "Protocol: %s\n", protocolVersion)
	fmt.Fprintf(w, "Crypto:   %s\n", cryptoSuite)
	fmt.Fprintf(w, "Go:       %s (%s/%s)\n", runtime.Version(), runtime.GOOS, runtime.GOARCH)
}

func cmdKeygen(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("keygen", flag.ContinueOnError)
	fs.SetOutput(stderr)
	outPath := fs.String("out", config.DefaultKeyFile, "Output path for JSON keyfile")
	force := fs.Bool("force", false, "Overwrite existing keyfile if present")
	if err := fs.Parse(args); err != nil {
		return err
	}

	if !*force {
		if _, err := os.Stat(*outPath); err == nil {
			return fmt.Errorf("keyfile %q already exists (use --force to overwrite)", *outPath)
		}
	}

	id, err := identity.Generate()
	if err != nil {
		return err
	}
	if err := id.SaveToFile(*outPath); err != nil {
		return err
	}

	fmt.Fprintf(stdout, "Generated TON Mesh node identity:\n")
	fmt.Fprintf(stdout, "  Key File:   %s\n", *outPath)
	fmt.Fprintf(stdout, "  ADNL ID:    %s\n", id.ADNLID.Hex())
	fmt.Fprintf(stdout, "  Public Key: %s\n", hex.EncodeToString(id.PublicKey))
	fmt.Fprintf(stdout, "  Mesh IP:    %s\n", id.MeshIP.String())
	return nil
}

func cmdInit(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	fs.SetOutput(stderr)
	outPath := fs.String("out", defaultConfigPath, "Output path for YAML configuration file")
	nodeName := fs.String("name", "node.myteam.ton", "Mesh node FQDN (e.g. gpu-1.myteam.ton)")
	meshName := fs.String("mesh", "myteam.ton", "Mesh network name (e.g. myteam.ton)")
	aclContract := fs.String("acl-contract", "", "TON MeshACL smart contract address (enables ton-contract ACL mode)")
	aclBlindSalt := fs.String("acl-blind-salt", "", "Optional secret salt for privacy-preserving blinded MeshACL lookups")
	transportProto := fs.String("transport", config.TransportTCP, "Mesh transport protocol (tcp or quic)")
	keyFile := fs.String("key", config.DefaultKeyFile, "Path to node Ed25519 keyfile")
	genKey := fs.Bool("gen-key", false, "Also generate keyfile if it does not already exist")
	force := fs.Bool("force", false, "Overwrite existing config file if present")
	if err := fs.Parse(args); err != nil {
		return err
	}

	if !*force {
		if _, err := os.Stat(*outPath); err == nil {
			return fmt.Errorf("config file %q already exists (use --force to overwrite)", *outPath)
		}
	}

	proto, err := transport.NormalizeTransport(*transportProto)
	if err != nil {
		return err
	}

	cfg := config.DefaultConfig(*nodeName, *meshName)
	cfg.KeyFile = *keyFile
	cfg.Transport = proto
	if addr := strings.TrimSpace(*aclContract); addr != "" {
		cfg.ACL.Mode = config.ACLModeTONContract
		cfg.ACL.ContractAddress = addr
	}
	if salt := strings.TrimSpace(*aclBlindSalt); salt != "" {
		cfg.ACL.BlindSalt = salt
	}

	if err := config.Save(*outPath, cfg); err != nil {
		return err
	}

	meshID, _ := cfg.ResolveMeshID()
	fmt.Fprintf(stdout, "Initialized ton-mesh configuration:\n")
	fmt.Fprintf(stdout, "  Config File: %s\n", *outPath)
	fmt.Fprintf(stdout, "  Node Name:   %s\n", cfg.NodeName)
	fmt.Fprintf(stdout, "  Mesh Name:   %s\n", cfg.MeshName)
	fmt.Fprintf(stdout, "  Mesh ID:     %s\n", hex.EncodeToString(meshID[:]))
	fmt.Fprintf(stdout, "  ACL Mode:    %s\n", cfg.ACL.Mode)
	if cfg.ACL.ContractAddress != "" {
		fmt.Fprintf(stdout, "  Contract:    %s\n", cfg.ACL.ContractAddress)
	}

	if *genKey {
		id, err := identity.LoadOrGenerate(cfg.KeyFile)
		if err != nil {
			return fmt.Errorf("generate keyfile %q: %w", cfg.KeyFile, err)
		}
		fmt.Fprintf(stdout, "  Key File:    %s\n", cfg.KeyFile)
		fmt.Fprintf(stdout, "  ADNL ID:     %s\n", id.ADNLID.Hex())
		fmt.Fprintf(stdout, "  Mesh IP:     %s\n", id.MeshIP.String())
	}

	fmt.Fprintf(stdout, "\nNext step: edit %s and run:\n  ton-mesh up --config %s\n", *outPath, *outPath)
	return nil
}

func cmdUp(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("up", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("config", defaultConfigPath, "Path to ton-mesh YAML config file")
	if err := fs.Parse(args); err != nil {
		return err
	}

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return err
	}

	logger := log.New(stderr, "[ton-mesh] ", log.LstdFlags)
	d, err := daemon.New(cfg, daemon.WithLogger(logger))
	if err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := d.Start(ctx); err != nil {
		return err
	}
	defer func() {
		_ = d.Close()
	}()

	st := d.Status()
	fmt.Fprintf(stdout, "ton-mesh v%s running\n", appVersion)
	fmt.Fprintf(stdout, "  Node Name:   %s\n", fallbackDash(st.NodeName))
	fmt.Fprintf(stdout, "  Mesh:        %s (%s)\n", fallbackDash(st.MeshName), shortHex(st.MeshID))
	fmt.Fprintf(stdout, "  ADNL ID:     %s\n", st.ADNLID)
	fmt.Fprintf(stdout, "  Mesh IP:     %s\n", st.MeshIP)
	fmt.Fprintf(stdout, "  Transport:   %s\n", fallbackDash(st.Transport))
	fmt.Fprintf(stdout, "  Listen:      %s\n", fallbackNone(st.ListenAddr, "relay-only"))
	fmt.Fprintf(stdout, "  Control API: %s\n", fallbackNone(st.ControlAddr, "disabled"))
	fmt.Fprintf(stdout, "  SOCKS5:      %s\n", fallbackNone(st.SOCKS5Addr, "disabled"))
	fmt.Fprintf(stdout, "  DNS:         %s\n", fallbackNone(st.DNSAddr, "disabled"))
	if len(st.Relays) > 0 {
		fmt.Fprintf(stdout, "  Relays:      %s\n", strings.Join(st.Relays, ", "))
	}
	if fwds := d.ForwardAddrs(); len(fwds) > 0 {
		fmt.Fprintf(stdout, "  Forwards:    %d active\n", len(fwds))
	}
	fmt.Fprintf(stdout, "\nPress Ctrl+C to stop.\n")

	<-ctx.Done()
	fmt.Fprintf(stdout, "\nShutting down ton-mesh daemon...\n")
	return d.Close()
}

func cmdExpose(args []string, stdout, stderr io.Writer) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return runExpose(ctx, args, stdout, stderr, nil)
}

func runExpose(ctx context.Context, args []string, stdout, stderr io.Writer, onReady func(addr string)) error {
	fs := flag.NewFlagSet("expose", flag.ContinueOnError)
	fs.SetOutput(stderr)
	targetAddr := fs.String("target", "", "Local TCP target address to expose (e.g. 127.0.0.1:8080)")
	listenAddr := fs.String("listen", tunnel.DefaultExposeListen, "Listen address for encrypted tunnel (TCP or UDP for QUIC)")
	transportProto := fs.String("transport", transport.TransportTCP, "Tunnel transport protocol (tcp or quic)")
	keyFile := fs.String("key", config.DefaultKeyFile, "Path to node Ed25519 keyfile (created if missing)")
	certFile := fs.String("cert", "", "Optional path to DeviceCert JSON for mutual NFT-gated authentication")
	aclFile := fs.String("acl", "", "Path to static ACL YAML file (also supplies optional peer nft_item/nft_owner mappings)")
	aclContract := fs.String("acl-contract", "", "TON MeshACL smart contract address (verified via TON liteservers)")
	aclBlindSalt := fs.String("acl-blind-salt", "", "Optional secret salt for blinded MeshACL lookups")
	nftCollection := fs.String("nft-collection", "", "Optional TEP-62 NFT collection address for NFT-gated verification")
	network := fs.String("network", "mainnet", "TON network for --acl-contract (mainnet, testnet, config URL, or file path)")
	cacheTTL := fs.Duration("cache-ttl", acl.DefaultCacheTTL, "On-chain ACL cache TTL")
	domain := fs.String("domain", "", "Optional .ton domain or service label")
	meshName := fs.String("mesh", "", "Optional mesh name (overrides default tunnel mesh ID)")
	enablePQC := fs.Bool("pqc", false, "Require hybrid post-quantum handshake (X25519 + ML-KEM-768 + Ed25519)")
	openMode := fs.Bool("open", false, "Allow any authenticated peer without ACL (unsafe for public endpoints)")
	if err := fs.Parse(args); err != nil {
		return err
	}

	if strings.TrimSpace(*targetAddr) == "" {
		return errors.New("usage: ton-mesh expose --target 127.0.0.1:8080 --listen :19443 --key node.key [--transport tcp|quic] [--acl static.yaml | --acl-contract EQ...]")
	}

	proto, err := transport.NormalizeTransport(*transportProto)
	if err != nil {
		return err
	}

	id, err := identity.LoadOrGenerate(*keyFile)
	if err != nil {
		return fmt.Errorf("load key %q: %w", *keyFile, err)
	}

	var devCert *auth.DeviceCert
	if path := strings.TrimSpace(*certFile); path != "" {
		devCert, err = auth.LoadDeviceCert(path)
		if err != nil {
			return fmt.Errorf("load cert %q: %w", path, err)
		}
		now := time.Now().UTC()
		if err := devCert.VerifyCrypto(now, strings.TrimSpace(*aclContract), id.ADNLID); err != nil {
			return fmt.Errorf("device cert %q invalid for key %s: %w", path, id.ADNLID.ShortHex(), err)
		}
		warnIfCertExpiringSoon(stderr, path, devCert, now)
	}

	var (
		aclProv   types.ACLProvider
		aclLabel  string
		closeACL  func()
		staticACL *acl.StaticACL
		peerNFTs  map[types.ADNLID]acl.PeerNFTBinding
	)

	if path := strings.TrimSpace(*aclFile); path != "" {
		st, count, err := tunnel.LoadStaticACLFile(path)
		if err != nil {
			return err
		}
		peerNFTs, err = tunnel.LoadPeerNFTBindingsFile(path)
		if err != nil {
			return err
		}
		staticACL = st
		aclProv = st
		aclLabel = fmt.Sprintf("static (%s, %d peers)", path, count)
	}

	if addr := strings.TrimSpace(*aclContract); addr != "" {
		cfgTarget, isFile := config.ResolveTONGlobalConfig(*network)
		var aclOpts []acl.TONContractOption
		if salt := strings.TrimSpace(*aclBlindSalt); salt != "" {
			aclOpts = append(aclOpts, acl.WithBlindSalt([]byte(salt)))
		}
		if col := strings.TrimSpace(*nftCollection); col != "" {
			aclOpts = append(aclOpts, acl.WithNFTCollection(col))
		}
		if len(peerNFTs) > 0 {
			aclOpts = append(aclOpts, acl.WithPeerNFTs(peerNFTs))
		}
		var tonACL *acl.TONContractACL
		if isFile {
			tonACL, err = acl.ConnectTONContractACLFromFile(ctx, addr, cfgTarget, *cacheTTL, aclOpts...)
		} else {
			tonACL, err = acl.ConnectTONContractACL(ctx, addr, cfgTarget, *cacheTTL, aclOpts...)
		}
		if err != nil {
			return fmt.Errorf("connect TON MeshACL %q: %w", addr, err)
		}
		closeACL = tonACL.Close
		blindNote := ""
		if tonACL.Blinded() {
			blindNote = ", blinded"
		}
		if staticACL != nil {
			if len(peerNFTs) == 0 {
				aclProv = acl.NewCompositeACL(staticACL, tonACL)
				aclLabel = fmt.Sprintf("composite (%s + ton-contract %s%s)", *aclFile, addr, blindNote)
			} else if nonNFTStatic, kept := filterStaticACLWithoutNFTs(staticACL, peerNFTs); kept > 0 {
				aclProv = acl.NewCompositeACL(nonNFTStatic, tonACL)
				aclLabel = fmt.Sprintf("composite (%d static + ton-contract %s%s)", kept, addr, blindNote)
			} else {
				aclProv = tonACL
				aclLabel = fmt.Sprintf("ton-contract (%s via %s%s)", addr, *network, blindNote)
			}
		} else {
			aclProv = tonACL
			aclLabel = fmt.Sprintf("ton-contract (%s via %s%s)", addr, *network, blindNote)
		}
	}

	if aclProv == nil {
		if *openMode {
			aclProv = acl.NewStaticACL(acl.WithOpenMode(true))
			aclLabel = "open (all authenticated peers)"
		} else {
			return errors.New("expose requires --acl <static.yaml>, --acl-contract <EQ...>, or explicit --open")
		}
	}
	if closeACL != nil {
		defer closeACL()
	}

	logger := log.New(stderr, "[ton-mesh expose] ", log.LstdFlags)
	exposer, err := tunnel.NewExposer(tunnel.ExposeConfig{
		Identity:   id,
		DeviceCert: devCert,
		TargetAddr: *targetAddr,
		ListenAddr: *listenAddr,
		Transport:  proto,
		ACL:        aclProv,
		MeshID:     tunnel.ResolveMeshID(*meshName),
		Domain:     strings.TrimSpace(*domain),
		EnablePQC:  *enablePQC,
		Logger:     logger,
	})
	if err != nil {
		return err
	}

	if err := exposer.Start(ctx); err != nil {
		return err
	}
	defer func() { _ = exposer.Close() }()

	if onReady != nil {
		onReady(exposer.ListenAddr())
	}

	handshakeLabel := "X25519 + Ed25519 (v1)"
	if *enablePQC {
		handshakeLabel = "X25519 + ML-KEM-768 + Ed25519 (v2 PQC)"
	}

	fmt.Fprintf(stdout, "ton-mesh expose v%s running\n", appVersion)
	if d := strings.TrimSpace(*domain); d != "" {
		fmt.Fprintf(stdout, "  Domain:    %s\n", d)
	}
	fmt.Fprintf(stdout, "  Target:    %s\n", *targetAddr)
	fmt.Fprintf(stdout, "  Transport: %s\n", proto)
	fmt.Fprintf(stdout, "  Listen:    %s\n", exposer.ListenAddr())
	fmt.Fprintf(stdout, "  ADNL ID:   %s\n", id.ADNLID.Hex())
	fmt.Fprintf(stdout, "  PubKey:    %s\n", hex.EncodeToString(id.PublicKey))
	fmt.Fprintf(stdout, "  ACL:       %s\n", aclLabel)
	fmt.Fprintf(stdout, "  Handshake: %s\n", handshakeLabel)
	fmt.Fprintf(stdout, "\nConnect from an authorized client:\n")
	extraFlags := ""
	if proto != transport.TransportTCP {
		extraFlags += " --transport " + proto
	}
	if *enablePQC {
		extraFlags += " --pqc"
	}
	fmt.Fprintf(stdout, "  ton-mesh connect --remote <host:port> --peer %s --listen 127.0.0.1:18080 --key client.key%s\n", id.ADNLID.Hex(), extraFlags)
	fmt.Fprintf(stdout, "\nPress Ctrl+C to stop.\n")

	<-ctx.Done()
	fmt.Fprintf(stdout, "\nShutting down ton-mesh expose...\n")
	return exposer.Close()
}

func cmdConnect(args []string, stdout, stderr io.Writer) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return runConnect(ctx, args, stdout, stderr, nil)
}

func runConnect(ctx context.Context, args []string, stdout, stderr io.Writer, onReady func(addr string)) error {
	fs := flag.NewFlagSet("connect", flag.ContinueOnError)
	fs.SetOutput(stderr)
	remoteAddr := fs.String("remote", "", "Remote ton-mesh expose host:port")
	peer := fs.String("peer", "", "Expected remote peer 64-hex ADNL ID or Ed25519 public key")
	listenAddr := fs.String("listen", tunnel.DefaultConnectListen, "Local TCP listen address")
	transportProto := fs.String("transport", transport.TransportTCP, "Tunnel transport protocol (tcp or quic)")
	keyFile := fs.String("key", defaultClientKeyFile, "Path to client Ed25519 keyfile (created if missing)")
	certFile := fs.String("cert", "", "Optional path to DeviceCert JSON for zero-config NFT-gated authentication")
	meshName := fs.String("mesh", "", "Optional mesh name (must match expose --mesh if set)")
	enablePQC := fs.Bool("pqc", false, "Require hybrid post-quantum handshake (X25519 + ML-KEM-768 + Ed25519)")
	if err := fs.Parse(args); err != nil {
		return err
	}

	if strings.TrimSpace(*remoteAddr) == "" || strings.TrimSpace(*peer) == "" {
		return errors.New("usage: ton-mesh connect --remote <host:port> --peer <adnl-hex-or-pubkey> --listen 127.0.0.1:18080 --key client.key [--cert device-cert.json] [--transport tcp|quic] [--pqc]")
	}

	proto, err := transport.NormalizeTransport(*transportProto)
	if err != nil {
		return err
	}

	id, err := identity.LoadOrGenerate(*keyFile)
	if err != nil {
		return fmt.Errorf("load key %q: %w", *keyFile, err)
	}

	var devCert *auth.DeviceCert
	if path := strings.TrimSpace(*certFile); path != "" {
		devCert, err = auth.LoadDeviceCert(path)
		if err != nil {
			return fmt.Errorf("load cert %q: %w", path, err)
		}
		now := time.Now().UTC()
		if err := devCert.VerifyCrypto(now, "", id.ADNLID); err != nil {
			return fmt.Errorf("device cert %q invalid for key %s: %w", path, id.ADNLID.ShortHex(), err)
		}
		warnIfCertExpiringSoon(stderr, path, devCert, now)
	}

	logger := log.New(stderr, "[ton-mesh connect] ", log.LstdFlags)
	conn, err := tunnel.NewConnector(tunnel.ConnectConfig{
		Identity:   id,
		DeviceCert: devCert,
		RemoteAddr: *remoteAddr,
		Peer:       *peer,
		ListenAddr: *listenAddr,
		Transport:  proto,
		MeshID:     tunnel.ResolveMeshID(*meshName),
		EnablePQC:  *enablePQC,
		Logger:     logger,
	})
	if err != nil {
		return err
	}

	if err := conn.Start(ctx); err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()

	if onReady != nil {
		onReady(conn.ListenAddr())
	}

	handshakeLabel := "X25519 + Ed25519 (v1)"
	if *enablePQC {
		handshakeLabel = "X25519 + ML-KEM-768 + Ed25519 (v2 PQC)"
	}

	fmt.Fprintf(stdout, "ton-mesh connect v%s running\n", appVersion)
	fmt.Fprintf(stdout, "  Local:     %s\n", conn.ListenAddr())
	fmt.Fprintf(stdout, "  Remote:    %s\n", *remoteAddr)
	fmt.Fprintf(stdout, "  Transport: %s\n", proto)
	fmt.Fprintf(stdout, "  Peer:      %s\n", *peer)
	fmt.Fprintf(stdout, "  Client ID: %s\n", id.ADNLID.Hex())
	if devCert != nil {
		fmt.Fprintf(stdout, "  Cert:      %s (wallet %s)\n", *certFile, devCert.WalletAddress)
	}
	fmt.Fprintf(stdout, "  Handshake: %s\n", handshakeLabel)
	fmt.Fprintf(stdout, "\nPress Ctrl+C to stop.\n")

	<-ctx.Done()
	fmt.Fprintf(stdout, "\nShutting down ton-mesh connect...\n")
	return conn.Close()
}

func cmdLogin(args []string, stdout, stderr io.Writer) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return runLogin(ctx, args, stdout, stderr, nil)
}

func runLogin(ctx context.Context, args []string, stdout, stderr io.Writer, onReady func(url string)) error {
	fs := flag.NewFlagSet("login", flag.ContinueOnError)
	fs.SetOutput(stderr)
	keyFile := fs.String("key", config.DefaultKeyFile, "Path to device Ed25519 keyfile (created if missing)")
	aclContract := fs.String("acl-contract", "", "TON MeshACL smart contract address")
	nftItem := fs.String("nft", "", "TEP-62 NFT item address owned by your TON wallet")
	outPath := fs.String("out", "", "Output path for device-cert.json (defaults next to --key)")
	ttl := fs.Duration("ttl", auth.DefaultLoginTTL, "Device certificate validity duration")
	listenAddr := fs.String("listen", auth.DefaultLoginListenAddr, "Local HTTP listen address for TonConnect login UI")
	manifestURL := fs.String("manifest-url", auth.DefaultTonConnectManifestURL, "Public TonConnect manifest URL")
	noOpen := fs.Bool("no-open", false, "Do not automatically open the browser")
	if err := fs.Parse(args); err != nil {
		return err
	}

	if strings.TrimSpace(*aclContract) == "" || strings.TrimSpace(*nftItem) == "" {
		return errors.New("usage: ton-mesh login --key ton-mesh.key --acl-contract EQ... --nft EQ... [--out device-cert.json] [--ttl 720h] [--listen 127.0.0.1:19448] [--no-open]")
	}

	id, err := identity.LoadOrGenerate(*keyFile)
	if err != nil {
		return fmt.Errorf("load key %q: %w", *keyFile, err)
	}

	certOut := strings.TrimSpace(*outPath)
	if certOut == "" {
		certOut = filepath.Join(filepath.Dir(*keyFile), "device-cert.json")
	}

	srv, err := auth.NewLoginServer(auth.LoginServerConfig{
		ListenAddr:     *listenAddr,
		MeshContract:   *aclContract,
		DeviceADNLID:   id.ADNLID,
		NFTItemAddress: *nftItem,
		TTL:            *ttl,
		OutPath:        certOut,
		ManifestURL:    *manifestURL,
	})
	if err != nil {
		return err
	}
	if err := srv.Start(ctx); err != nil {
		return err
	}
	defer func() { _ = srv.Close() }()

	loginURL := srv.URL()
	if onReady != nil {
		onReady(loginURL)
	}

	ch := srv.Challenge()
	fmt.Fprintf(stdout, "ton-mesh wallet login ready\n")
	fmt.Fprintf(stdout, "  Open URL:      %s\n", loginURL)
	fmt.Fprintf(stdout, "  Device ADNL:   %s\n", ch.DeviceADNLID)
	fmt.Fprintf(stdout, "  MeshACL:       %s\n", ch.MeshContract)
	fmt.Fprintf(stdout, "  NFT Item:      %s\n", ch.NFTItemAddress)
	fmt.Fprintf(stdout, "  Output File:   %s\n", certOut)
	fmt.Fprintf(stdout, "  Expires (UTC): %s\n", time.Unix(ch.ExpiresAt, 0).UTC().Format(time.RFC3339))
	fmt.Fprintf(stdout, "\nWaiting for TonConnect wallet signature (Ctrl+C to cancel)...\n")

	if !*noOpen {
		_ = openBrowser(loginURL)
	}

	cert, err := srv.Wait(ctx)
	if err != nil {
		if errors.Is(err, context.Canceled) {
			return errors.New("login cancelled")
		}
		return err
	}

	fmt.Fprintf(stdout, "\nDevice certificate saved:\n")
	fmt.Fprintf(stdout, "  File:       %s\n", certOut)
	fmt.Fprintf(stdout, "  Proof Type: %s\n", cert.ProofType)
	fmt.Fprintf(stdout, "  Wallet:     %s\n", cert.WalletAddress)
	fmt.Fprintf(stdout, "  Device ID:  %s\n", cert.DeviceADNLID)
	fmt.Fprintf(stdout, "  Expires:    %s\n", time.Unix(cert.ExpiresAt, 0).UTC().Format(time.RFC3339))
	return nil
}

func cmdCertSign(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("cert-sign", flag.ContinueOnError)
	fs.SetOutput(stderr)
	keyFile := fs.String("key", "", "Device Ed25519 keyfile to bind (alternative to --adnl)")
	adnlHex := fs.String("adnl", "", "Device 64-hex ADNL ID to bind (alternative to --key)")
	aclContract := fs.String("acl-contract", "", "TON MeshACL smart contract address")
	nftItem := fs.String("nft", "", "TEP-62 NFT item address")
	walletAddr := fs.String("wallet", "", "TON wallet address owning the NFT")
	walletSeedHex := fs.String("wallet-seed-hex", "", "64-hex 32-byte Ed25519 wallet private seed")
	walletKeyFile := fs.String("wallet-key-file", "", "Keyfile JSON containing the wallet Ed25519 seed (alternative to --wallet-seed-hex)")
	proofType := fs.String("proof-type", auth.ProofTypeDirectEd25519, "Proof type: direct_ed25519 or ton_proof_v2")
	domain := fs.String("domain", "localhost:19448", "Domain value (used only with --proof-type ton_proof_v2)")
	ttl := fs.Duration("ttl", auth.DefaultLoginTTL, "Certificate validity duration")
	outPath := fs.String("out", "./device-cert.json", "Output path for signed DeviceCert JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}

	var (
		deviceID types.ADNLID
		err      error
		hasID    bool
	)
	switch {
	case strings.TrimSpace(*adnlHex) != "":
		deviceID, err = types.ParseADNLID(*adnlHex)
		if err != nil {
			return err
		}
		hasID = true
	case strings.TrimSpace(*keyFile) != "":
		id, err := identity.LoadFromFile(*keyFile)
		if err != nil {
			return fmt.Errorf("load device key %q: %w", *keyFile, err)
		}
		deviceID = id.ADNLID
		hasID = true
	}

	if !hasID || strings.TrimSpace(*aclContract) == "" || strings.TrimSpace(*nftItem) == "" || strings.TrimSpace(*walletAddr) == "" {
		return errors.New("usage: ton-mesh cert-sign (--key device.key | --adnl <hex>) --acl-contract EQ... --nft EQ... --wallet EQ... (--wallet-seed-hex <64hex> | --wallet-key-file wallet.key) [--out device-cert.json] [--ttl 720h]")
	}
	if *ttl <= 0 {
		return errors.New("--ttl must be positive")
	}

	var walletPriv ed25519.PrivateKey
	switch {
	case strings.TrimSpace(*walletSeedHex) != "":
		clean := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(*walletSeedHex)), "0x")
		seed, decErr := hex.DecodeString(clean)
		if decErr != nil {
			return fmt.Errorf("invalid --wallet-seed-hex: %w", decErr)
		}
		defer clear(seed)
		if len(seed) != ed25519.SeedSize {
			return fmt.Errorf("invalid --wallet-seed-hex length: got %d bytes, want %d", len(seed), ed25519.SeedSize)
		}
		walletPriv = ed25519.NewKeyFromSeed(seed)
	case strings.TrimSpace(*walletKeyFile) != "":
		wid, loadErr := identity.LoadFromFile(*walletKeyFile)
		if loadErr != nil {
			return fmt.Errorf("load wallet key %q: %w", *walletKeyFile, loadErr)
		}
		walletPriv = make(ed25519.PrivateKey, len(wid.PrivateKey))
		copy(walletPriv, wid.PrivateKey)
		clear(wid.PrivateKey)
	default:
		return errors.New("either --wallet-seed-hex or --wallet-key-file is required")
	}
	defer clear(walletPriv)

	now := time.Now().UTC()
	issuedAt := now.Unix()
	expiresAt := now.Add(*ttl).Unix()

	var cert *auth.DeviceCert
	switch strings.ToLower(strings.TrimSpace(*proofType)) {
	case auth.ProofTypeDirectEd25519:
		cert, err = auth.SignDirectDeviceCert(walletPriv, *walletAddr, *aclContract, deviceID, *nftItem, issuedAt, expiresAt)
	case auth.ProofTypeTonProofV2:
		cert, err = auth.SignTonProofV2DeviceCert(walletPriv, *walletAddr, *aclContract, deviceID, *nftItem, *domain, issuedAt, expiresAt)
	default:
		return fmt.Errorf("unsupported --proof-type %q (want direct_ed25519 or ton_proof_v2)", *proofType)
	}
	if err != nil {
		return err
	}

	if err := auth.SaveDeviceCert(*outPath, cert); err != nil {
		return err
	}

	fmt.Fprintf(stdout, "Signed DeviceCert:\n")
	fmt.Fprintf(stdout, "  File:       %s\n", *outPath)
	fmt.Fprintf(stdout, "  Proof Type: %s\n", cert.ProofType)
	fmt.Fprintf(stdout, "  MeshACL:    %s\n", cert.MeshContract)
	fmt.Fprintf(stdout, "  Device ID:  %s\n", cert.DeviceADNLID)
	fmt.Fprintf(stdout, "  Wallet:     %s\n", cert.WalletAddress)
	fmt.Fprintf(stdout, "  NFT Item:   %s\n", cert.NFTItemAddress)
	fmt.Fprintf(stdout, "  Expires:    %s\n", time.Unix(cert.ExpiresAt, 0).UTC().Format(time.RFC3339))
	return nil
}

func openBrowser(targetURL string) error {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", targetURL)
	case "darwin":
		cmd = exec.Command("open", targetURL)
	default:
		cmd = exec.Command("xdg-open", targetURL)
	}
	return cmd.Start()
}

func cmdACLHash(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("acl-hash", flag.ContinueOnError)
	fs.SetOutput(stderr)
	adnlHex := fs.String("adnl", "", "Peer 64-hex ADNL ID")
	pubkeyHex := fs.String("pubkey", "", "Peer 64-hex Ed25519 public key (alternative to --adnl)")
	keyFile := fs.String("key", "", "Path to peer keyfile (alternative to --adnl)")
	saltStr := fs.String("salt", "", "Secret mesh salt string (UTF-8)")
	saltHex := fs.String("salt-hex", "", "Secret mesh salt as hex bytes (alternative to --salt)")
	rawOut := fs.Bool("raw", false, "Print only the 64-char hex blinded ID")
	if err := fs.Parse(args); err != nil {
		return err
	}

	var (
		adnlID types.ADNLID
		err    error
		hasID  bool
	)
	switch {
	case strings.TrimSpace(*adnlHex) != "":
		adnlID, err = types.ParseADNLID(*adnlHex)
		if err != nil {
			return err
		}
		hasID = true
	case strings.TrimSpace(*pubkeyHex) != "":
		clean := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(*pubkeyHex)), "0x")
		b, err := hex.DecodeString(clean)
		if err != nil {
			return fmt.Errorf("invalid --pubkey hex: %w", err)
		}
		if len(b) != ed25519.PublicKeySize {
			return fmt.Errorf("invalid --pubkey length: got %d bytes, want %d", len(b), ed25519.PublicKeySize)
		}
		adnlID = identity.DeriveADNLID(ed25519.PublicKey(b))
		hasID = true
	case strings.TrimSpace(*keyFile) != "":
		id, err := identity.LoadFromFile(*keyFile)
		if err != nil {
			return fmt.Errorf("load key %q: %w", *keyFile, err)
		}
		adnlID = id.ADNLID
		hasID = true
	}
	if !hasID {
		return errors.New("usage: ton-mesh acl-hash (--adnl <hex> | --pubkey <hex> | --key <file>) (--salt <secret> | --salt-hex <hex>)")
	}

	var salt []byte
	if h := strings.TrimSpace(*saltHex); h != "" {
		clean := strings.TrimPrefix(strings.ToLower(h), "0x")
		salt, err = hex.DecodeString(clean)
		if err != nil {
			return fmt.Errorf("invalid --salt-hex: %w", err)
		}
	} else {
		salt = []byte(*saltStr)
	}
	if len(salt) == 0 {
		return errors.New("--salt or --salt-hex must be non-empty")
	}

	blinded := acl.BlindADNLID(adnlID, salt)
	if *rawOut {
		fmt.Fprintln(stdout, blinded.Hex())
		return nil
	}
	fmt.Fprintf(stdout, "ADNL ID:    %s\n", adnlID.Hex())
	fmt.Fprintf(stdout, "Blinded ID: %s\n", blinded.Hex())
	fmt.Fprintf(stdout, "Uint256:    0x%s\n", blinded.Hex())
	return nil
}

func cmdStatus(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	fs.SetOutput(stderr)
	ctrlURL := fs.String("control", defaultControlURL, "Daemon control API base URL")
	token := fs.String("token", "", "Control API bearer token (defaults to TON_MESH_CONTROL_TOKEN)")
	asJSON := fs.Bool("json", false, "Output raw JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}

	base := normalizeControlURL(*ctrlURL)
	client := &http.Client{Timeout: 5 * time.Second}

	resp, err := doControlRequest(client, http.MethodGet, base+"/v1/status", resolveControlToken(*token))
	if err != nil {
		return fmt.Errorf("query %s/v1/status: %w", base, err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return readHTTPError(resp)
	}

	var st daemon.Status
	if err := json.NewDecoder(resp.Body).Decode(&st); err != nil {
		return fmt.Errorf("decode status response: %w", err)
	}

	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(st)
	}

	fmt.Fprintf(stdout, "TON Mesh Node Status\n")
	fmt.Fprintf(stdout, "  Node Name:       %s\n", fallbackDash(st.NodeName))
	fmt.Fprintf(stdout, "  Mesh Name:       %s\n", fallbackDash(st.MeshName))
	fmt.Fprintf(stdout, "  Mesh ID:         %s\n", st.MeshID)
	fmt.Fprintf(stdout, "  ADNL ID:         %s\n", st.ADNLID)
	fmt.Fprintf(stdout, "  Mesh IP:         %s\n", st.MeshIP)
	fmt.Fprintf(stdout, "  Transport:       %s\n", fallbackDash(st.Transport))
	if st.EnablePQC {
		fmt.Fprintf(stdout, "  Handshake:       hybrid PQC (X25519 + ML-KEM-768 + Ed25519)\n")
	}
	fmt.Fprintf(stdout, "  Listen Addr:     %s\n", fallbackNone(st.ListenAddr, "relay-only"))
	fmt.Fprintf(stdout, "  Control Addr:    %s\n", fallbackNone(st.ControlAddr, "disabled"))
	fmt.Fprintf(stdout, "  SOCKS5 Addr:     %s\n", fallbackNone(st.SOCKS5Addr, "disabled"))
	fmt.Fprintf(stdout, "  DNS Addr:        %s\n", fallbackNone(st.DNSAddr, "disabled"))
	fmt.Fprintf(stdout, "  Connected Peers: %d\n", st.ConnectedPeers)
	fmt.Fprintf(stdout, "  Known Peers:     %d\n", st.KnownPeers)
	if st.DeviceCertExpiresAt > 0 {
		expTime := time.Unix(st.DeviceCertExpiresAt, 0).UTC()
		rem := time.Until(expTime)
		if st.DeviceCertTTLSeconds != nil {
			rem = time.Duration(*st.DeviceCertTTLSeconds * float64(time.Second))
		}
		warn := ""
		if rem <= 0 {
			warn = " [EXPIRED]"
		} else if rem < certExpiryWarnThreshold {
			warn = " [WARNING: expires soon]"
		}
		fmt.Fprintf(stdout, "  Device Cert:     expires %s (%s remaining)%s\n",
			expTime.Format(time.RFC3339), rem.Truncate(time.Second), warn)
	}
	if st.RelayPool != nil {
		fmt.Fprintf(stdout, "  Active Relay:    %s (%d/%d healthy, %d failovers)\n",
			fallbackNone(st.RelayPool.ActiveRelay, "none"),
			st.RelayPool.HealthyCount,
			st.RelayPool.TotalCount,
			st.RelayPool.FailoverCount,
		)
	}
	fmt.Fprintf(stdout, "  Uptime:          %s\n", (time.Duration(st.UptimeSeconds * float64(time.Second))).Truncate(time.Second))
	return nil
}

func cmdPeers(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("peers", flag.ContinueOnError)
	fs.SetOutput(stderr)
	ctrlURL := fs.String("control", defaultControlURL, "Daemon control API base URL")
	token := fs.String("token", "", "Control API bearer token (defaults to TON_MESH_CONTROL_TOKEN)")
	asJSON := fs.Bool("json", false, "Output raw JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}

	base := normalizeControlURL(*ctrlURL)
	client := &http.Client{Timeout: 5 * time.Second}

	resp, err := doControlRequest(client, http.MethodGet, base+"/v1/peers", resolveControlToken(*token))
	if err != nil {
		return fmt.Errorf("query %s/v1/peers: %w", base, err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return readHTTPError(resp)
	}

	var peers []daemon.PeerEntry
	if err := json.NewDecoder(resp.Body).Decode(&peers); err != nil {
		return fmt.Errorf("decode peers response: %w", err)
	}

	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(peers)
	}

	tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "NAME\tADNL ID\tMESH IP\tENDPOINT\tVIA RELAY\tRTT\tTX/RX")
	for _, p := range peers {
		rtt := "-"
		if p.Connected && p.RTTMs > 0 {
			rtt = fmt.Sprintf("%.2fms", p.RTTMs)
		}
		viaRelay := "no"
		if p.ViaRelay {
			viaRelay = "yes"
		}
		txrx := "-"
		if p.Connected {
			txrx = fmt.Sprintf("%s / %s", formatBytes(p.BytesTx), formatBytes(p.BytesRx))
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
			fallbackDash(p.Name),
			shortHex(p.ADNLID),
			fallbackDash(p.MeshIP),
			fallbackDash(p.Endpoint),
			viaRelay,
			rtt,
			txrx,
		)
	}
	return tw.Flush()
}

type pingSeqResult struct {
	Seq   int     `json:"seq"`
	RTTMs float64 `json:"rtt_ms,omitempty"`
	Error string  `json:"error,omitempty"`
}

type pingSummaryJSON struct {
	Target        string          `json:"target"`
	ADNLID        string          `json:"adnl_id,omitempty"`
	Sent          int             `json:"sent"`
	Received      int             `json:"received"`
	PacketLossPct float64         `json:"packet_loss_pct"`
	MinRTTMs      float64         `json:"min_rtt_ms,omitempty"`
	AvgRTTMs      float64         `json:"avg_rtt_ms,omitempty"`
	MaxRTTMs      float64         `json:"max_rtt_ms,omitempty"`
	Results       []pingSeqResult `json:"results"`
}

func cmdPing(args []string, stdout, stderr io.Writer) error {
	reordered := reorderFlagsBeforePositional(args, map[string]bool{"json": true})

	fs := flag.NewFlagSet("ping", flag.ContinueOnError)
	fs.SetOutput(stderr)
	count := fs.Int("count", 4, "Number of encrypted mesh pings to send")
	ctrlURL := fs.String("control", defaultControlURL, "Daemon control API base URL")
	token := fs.String("token", "", "Control API bearer token (defaults to TON_MESH_CONTROL_TOKEN)")
	asJSON := fs.Bool("json", false, "Output JSON ping summary")
	if err := fs.Parse(reordered); err != nil {
		return err
	}

	if fs.NArg() < 1 {
		return errors.New("usage: ton-mesh ping <name-or-adnl> [--count 4] [--control http://127.0.0.1:19444] [--token ...] [--json]")
	}
	if *count <= 0 {
		return errors.New("--count must be >= 1")
	}

	target := fs.Arg(0)
	base := normalizeControlURL(*ctrlURL)
	authToken := resolveControlToken(*token)
	client := &http.Client{Timeout: 12 * time.Second}

	var (
		sent     int
		received int
		minRTT   = math.MaxFloat64
		maxRTT   = 0.0
		sumRTT   = 0.0
		lastID   string
		results  = make([]pingSeqResult, 0, *count)
	)

	if !*asJSON {
		fmt.Fprintf(stdout, "PING %s via %s:\n", target, base)
	}
	for i := 1; i <= *count; i++ {
		sent++
		reqURL := base + "/v1/ping?target=" + url.QueryEscape(target)
		resp, err := doControlRequest(client, http.MethodPost, reqURL, authToken)
		if err != nil {
			results = append(results, pingSeqResult{Seq: i, Error: err.Error()})
			if !*asJSON {
				fmt.Fprintf(stdout, "  seq=%d error: %v\n", i, err)
			}
			continue
		}
		if resp.StatusCode != http.StatusOK {
			apiErr := readHTTPError(resp)
			_ = resp.Body.Close()
			results = append(results, pingSeqResult{Seq: i, Error: apiErr.Error()})
			if !*asJSON {
				fmt.Fprintf(stdout, "  seq=%d error: %v\n", i, apiErr)
			}
			continue
		}
		var pr daemon.PingResponse
		err = json.NewDecoder(resp.Body).Decode(&pr)
		_ = resp.Body.Close()
		if err != nil {
			results = append(results, pingSeqResult{Seq: i, Error: err.Error()})
			if !*asJSON {
				fmt.Fprintf(stdout, "  seq=%d decode error: %v\n", i, err)
			}
			continue
		}

		received++
		lastID = pr.ADNLID
		sumRTT += pr.RTTMs
		if pr.RTTMs < minRTT {
			minRTT = pr.RTTMs
		}
		if pr.RTTMs > maxRTT {
			maxRTT = pr.RTTMs
		}
		results = append(results, pingSeqResult{Seq: i, RTTMs: pr.RTTMs})

		if !*asJSON {
			fmt.Fprintf(stdout, "  pong from %s (%s): seq=%d rtt=%.2fms\n", target, shortHex(pr.ADNLID), i, pr.RTTMs)
		}
		if i < *count {
			time.Sleep(250 * time.Millisecond)
		}
	}

	lossPct := float64(sent-received) / float64(sent) * 100.0
	if *asJSON {
		summary := pingSummaryJSON{
			Target:        target,
			ADNLID:        lastID,
			Sent:          sent,
			Received:      received,
			PacketLossPct: lossPct,
			Results:       results,
		}
		if received > 0 {
			summary.MinRTTMs = minRTT
			summary.AvgRTTMs = sumRTT / float64(received)
			summary.MaxRTTMs = maxRTT
		}
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(summary)
		if received == 0 {
			return fmt.Errorf("all %d pings to %q failed", sent, target)
		}
		return nil
	}

	fmt.Fprintf(stdout, "\n--- %s (%s) ping statistics ---\n", target, shortHex(lastID))
	fmt.Fprintf(stdout, "%d transmitted, %d received, %.0f%% packet loss\n", sent, received, lossPct)
	if received > 0 {
		fmt.Fprintf(stdout, "rtt min/avg/max = %.2f/%.2f/%.2f ms\n", minRTT, sumRTT/float64(received), maxRTT)
		return nil
	}
	return fmt.Errorf("all %d pings to %q failed", sent, target)
}

func cmdRelay(args []string, stdout, stderr io.Writer) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return runRelay(ctx, args, stdout, stderr, nil)
}

func runRelay(ctx context.Context, args []string, stdout, stderr io.Writer, onReady func(relayAddr, metricsAddr string)) error {
	fs := flag.NewFlagSet("relay", flag.ContinueOnError)
	fs.SetOutput(stderr)
	listenAddr := fs.String("listen", defaultRelayListen, "TCP listen address for zero-knowledge relay")
	metricsAddr := fs.String("metrics-addr", "", "Optional HTTP listen address for /healthz, /v1/stats, and /metrics")
	statsInterval := fs.Duration("stats-interval", 30*time.Second, "Periodic stats logging interval (0 to disable)")
	if err := fs.Parse(args); err != nil {
		return err
	}

	srv := relay.NewServer(*listenAddr)
	if err := srv.Start(ctx); err != nil {
		return err
	}
	defer func() { _ = srv.Close() }()

	boundMetrics := ""
	if addr := strings.TrimSpace(*metricsAddr); addr != "" {
		var err error
		boundMetrics, err = srv.StartMetrics(ctx, addr)
		if err != nil {
			return err
		}
	}

	if onReady != nil {
		onReady(srv.Addr(), boundMetrics)
	}

	fmt.Fprintf(stdout, "ton-mesh zero-knowledge relay listening on %s\n", srv.Addr())
	if boundMetrics != "" {
		fmt.Fprintf(stdout, "  Metrics/Health: http://%s (/healthz, /v1/stats, /metrics)\n", boundMetrics)
	}
	fmt.Fprintf(stdout, "Press Ctrl+C to stop.\n")

	if *statsInterval > 0 {
		ticker := time.NewTicker(*statsInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				st := srv.Stats()
				fmt.Fprintf(stdout, "\nShutting down relay (total_sessions=%d bytes_relayed=%s)\n",
					st.TotalSessions, formatBytes(st.BytesRelayed))
				return srv.Close()
			case <-ticker.C:
				st := srv.Stats()
				fmt.Fprintf(stdout, "[relay] registered_peers=%d active_sessions=%d total_sessions=%d bytes_relayed=%s\n",
					st.RegisteredPeers, st.ActiveSessions, st.TotalSessions, formatBytes(st.BytesRelayed))
			}
		}
	}

	<-ctx.Done()
	fmt.Fprintf(stdout, "\nShutting down relay...\n")
	return srv.Close()
}

func cmdBootstrap(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("bootstrap", flag.ContinueOnError)
	fs.SetOutput(stderr)
	listenAddr := fs.String("listen", defaultBootstrapAddr, "HTTP listen address for bootstrap peer directory")
	if err := fs.Parse(args); err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	srv := discovery.NewBootstrapServer(nil)
	if err := srv.Start(ctx, *listenAddr); err != nil {
		return err
	}

	fmt.Fprintf(stdout, "ton-mesh bootstrap directory listening on %s\n", srv.URL())
	fmt.Fprintf(stdout, "  Endpoints: GET /healthz, POST /v1/announce, GET /v1/lookup, GET /v1/peers\n")
	fmt.Fprintf(stdout, "Press Ctrl+C to stop.\n")

	<-ctx.Done()
	fmt.Fprintf(stdout, "\nShutting down bootstrap server...\n")
	shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	return srv.Close(shutCtx)
}

func normalizeControlURL(raw string) string {
	s := strings.TrimRight(strings.TrimSpace(raw), "/")
	if s == "" {
		return defaultControlURL
	}
	if !strings.HasPrefix(s, "http://") && !strings.HasPrefix(s, "https://") {
		return "http://" + s
	}
	return s
}

func readHTTPError(resp *http.Response) error {
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	var apiErr struct {
		Error string `json:"error"`
	}
	if json.Unmarshal(body, &apiErr) == nil && apiErr.Error != "" {
		return fmt.Errorf("HTTP %d: %s", resp.StatusCode, apiErr.Error)
	}
	msg := strings.TrimSpace(string(body))
	if msg == "" {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return fmt.Errorf("HTTP %d: %s", resp.StatusCode, msg)
}

func resolveControlToken(flagToken string) string {
	if t := strings.TrimSpace(flagToken); t != "" {
		return t
	}
	return strings.TrimSpace(os.Getenv("TON_MESH_CONTROL_TOKEN"))
}

func doControlRequest(client *http.Client, method, reqURL, token string) (*http.Response, error) {
	req, err := http.NewRequest(method, reqURL, nil)
	if err != nil {
		return nil, err
	}
	if method == http.MethodPost {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	return client.Do(req)
}

func warnIfCertExpiringSoon(w io.Writer, path string, cert *auth.DeviceCert, now time.Time) {
	if cert == nil || w == nil {
		return
	}
	rem := time.Unix(cert.ExpiresAt, 0).UTC().Sub(now)
	if rem < certExpiryWarnThreshold {
		fmt.Fprintf(w, "warning: device cert %q expires in %s (at %s); renew with `ton-mesh login`\n",
			path, rem.Truncate(time.Second), time.Unix(cert.ExpiresAt, 0).UTC().Format(time.RFC3339))
	}
}

func filterStaticACLWithoutNFTs(st *acl.StaticACL, peerNFTs map[types.ADNLID]acl.PeerNFTBinding) (*acl.StaticACL, int) {
	peers, err := st.ListPeers(context.Background())
	if err != nil {
		return nil, 0
	}
	out := acl.NewStaticACL()
	kept := 0
	for _, p := range peers {
		if p == nil {
			continue
		}
		if _, hasNFT := peerNFTs[p.ADNLID]; hasNFT {
			continue
		}
		out.AllowPeer(p)
		kept++
	}
	return out, kept
}

func reorderFlagsBeforePositional(args []string, boolFlags map[string]bool) []string {
	var flags, positional []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			positional = append(positional, args[i+1:]...)
			break
		}
		if strings.HasPrefix(arg, "-") && arg != "-" {
			flags = append(flags, arg)
			name := strings.TrimLeft(arg, "-")
			if eq := strings.IndexByte(name, '='); eq >= 0 {
				continue
			}
			if boolFlags[name] {
				continue
			}
			if i+1 < len(args) && !strings.HasPrefix(args[i+1], "-") {
				flags = append(flags, args[i+1])
				i++
			}
		} else {
			positional = append(positional, arg)
		}
	}
	return append(flags, positional...)
}

func shortHex(s string) string {
	if len(s) <= 12 {
		if s == "" {
			return "-"
		}
		return s
	}
	return s[:12]
}

func fallbackDash(s string) string {
	if strings.TrimSpace(s) == "" {
		return "-"
	}
	return s
}

func fallbackNone(s, emptyLabel string) string {
	if strings.TrimSpace(s) == "" {
		return emptyLabel
	}
	return s
}

func formatBytes(b uint64) string {
	const unit = 1024
	if b < unit {
		return fmt.Sprintf("%dB", b)
	}
	div, exp := uint64(unit), 0
	for n := b / unit; n >= unit; n /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f%ciB", float64(b)/float64(div), "KMGTPE"[exp])
}
