package main

import (
	"context"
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
	"os/signal"
	"runtime"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/Aloeidae/ton-mesh/pkg/config"
	"github.com/Aloeidae/ton-mesh/pkg/daemon"
	"github.com/Aloeidae/ton-mesh/pkg/discovery"
	"github.com/Aloeidae/ton-mesh/pkg/identity"
	"github.com/Aloeidae/ton-mesh/pkg/relay"
)

const (
	appVersion      = "0.1.0"
	protocolVersion = "ton-mesh/1"
	cryptoSuite     = "Ed25519 + X25519 + HKDF-SHA256 + ChaCha20-Poly1305 + yamux"

	defaultControlURL    = "http://127.0.0.1:19444"
	defaultConfigPath    = "./ton-mesh.yaml"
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
	case "up":
		err = cmdUp(subArgs, stdout, stderr)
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
  keygen      Generate a new Ed25519 node keypair and print ADNL ID + Mesh IP
  init        Scaffold a ready-to-edit YAML configuration file
  up          Start the ton-mesh node daemon
  status      Query the running daemon status via local control API
  peers       List connected and discovered mesh peers
  ping        Send encrypted mesh pings to a peer by .ton name, Mesh IP, or ADNL ID
  relay       Run a standalone zero-knowledge NAT-traversal relay server
  bootstrap   Run a standalone HTTP peer directory bootstrap server
  version     Print build version and protocol details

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

	cfg := config.DefaultConfig(*nodeName, *meshName)
	cfg.KeyFile = *keyFile
	if addr := strings.TrimSpace(*aclContract); addr != "" {
		cfg.ACL.Mode = config.ACLModeTONContract
		cfg.ACL.ContractAddress = addr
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

func cmdStatus(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	fs.SetOutput(stderr)
	ctrlURL := fs.String("control", defaultControlURL, "Daemon control API base URL")
	asJSON := fs.Bool("json", false, "Output raw JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}

	base := normalizeControlURL(*ctrlURL)
	client := &http.Client{Timeout: 5 * time.Second}

	resp, err := client.Get(base + "/v1/status")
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
	fmt.Fprintf(stdout, "  Listen Addr:     %s\n", fallbackNone(st.ListenAddr, "relay-only"))
	fmt.Fprintf(stdout, "  Control Addr:    %s\n", fallbackNone(st.ControlAddr, "disabled"))
	fmt.Fprintf(stdout, "  SOCKS5 Addr:     %s\n", fallbackNone(st.SOCKS5Addr, "disabled"))
	fmt.Fprintf(stdout, "  DNS Addr:        %s\n", fallbackNone(st.DNSAddr, "disabled"))
	fmt.Fprintf(stdout, "  Connected Peers: %d\n", st.ConnectedPeers)
	fmt.Fprintf(stdout, "  Known Peers:     %d\n", st.KnownPeers)
	fmt.Fprintf(stdout, "  Uptime:          %s\n", (time.Duration(st.UptimeSeconds * float64(time.Second))).Truncate(time.Second))
	return nil
}

func cmdPeers(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("peers", flag.ContinueOnError)
	fs.SetOutput(stderr)
	ctrlURL := fs.String("control", defaultControlURL, "Daemon control API base URL")
	asJSON := fs.Bool("json", false, "Output raw JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}

	base := normalizeControlURL(*ctrlURL)
	client := &http.Client{Timeout: 5 * time.Second}

	resp, err := client.Get(base + "/v1/peers")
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

func cmdPing(args []string, stdout, stderr io.Writer) error {
	// Allow flags after positional target.
	reordered := reorderFlagsBeforePositional(args)

	fs := flag.NewFlagSet("ping", flag.ContinueOnError)
	fs.SetOutput(stderr)
	count := fs.Int("count", 4, "Number of encrypted mesh pings to send")
	ctrlURL := fs.String("control", defaultControlURL, "Daemon control API base URL")
	if err := fs.Parse(reordered); err != nil {
		return err
	}

	if fs.NArg() < 1 {
		return errors.New("usage: ton-mesh ping <name-or-adnl> [--count 4] [--control http://127.0.0.1:19444]")
	}
	if *count <= 0 {
		return errors.New("--count must be >= 1")
	}

	target := fs.Arg(0)
	base := normalizeControlURL(*ctrlURL)
	client := &http.Client{Timeout: 12 * time.Second}

	var (
		sent     int
		received int
		minRTT   = math.MaxFloat64
		maxRTT   = 0.0
		sumRTT   = 0.0
		lastID   string
	)

	fmt.Fprintf(stdout, "PING %s via %s:\n", target, base)
	for i := 1; i <= *count; i++ {
		sent++
		reqURL := base + "/v1/ping?target=" + url.QueryEscape(target)
		resp, err := client.Post(reqURL, "application/json", nil)
		if err != nil {
			fmt.Fprintf(stdout, "  seq=%d error: %v\n", i, err)
			continue
		}
		if resp.StatusCode != http.StatusOK {
			apiErr := readHTTPError(resp)
			_ = resp.Body.Close()
			fmt.Fprintf(stdout, "  seq=%d error: %v\n", i, apiErr)
			continue
		}
		var pr daemon.PingResponse
		err = json.NewDecoder(resp.Body).Decode(&pr)
		_ = resp.Body.Close()
		if err != nil {
			fmt.Fprintf(stdout, "  seq=%d decode error: %v\n", i, err)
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

		fmt.Fprintf(stdout, "  pong from %s (%s): seq=%d rtt=%.2fms\n", target, shortHex(pr.ADNLID), i, pr.RTTMs)
		if i < *count {
			time.Sleep(250 * time.Millisecond)
		}
	}

	lossPct := float64(sent-received) / float64(sent) * 100.0
	fmt.Fprintf(stdout, "\n--- %s (%s) ping statistics ---\n", target, shortHex(lastID))
	fmt.Fprintf(stdout, "%d transmitted, %d received, %.0f%% packet loss\n", sent, received, lossPct)
	if received > 0 {
		fmt.Fprintf(stdout, "rtt min/avg/max = %.2f/%.2f/%.2f ms\n", minRTT, sumRTT/float64(received), maxRTT)
		return nil
	}
	return fmt.Errorf("all %d pings to %q failed", sent, target)
}

func cmdRelay(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("relay", flag.ContinueOnError)
	fs.SetOutput(stderr)
	listenAddr := fs.String("listen", defaultRelayListen, "TCP listen address for zero-knowledge relay")
	statsInterval := fs.Duration("stats-interval", 30*time.Second, "Periodic stats logging interval (0 to disable)")
	if err := fs.Parse(args); err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	srv := relay.NewServer(*listenAddr)
	if err := srv.Start(ctx); err != nil {
		return err
	}
	defer func() { _ = srv.Close() }()

	fmt.Fprintf(stdout, "ton-mesh zero-knowledge relay listening on %s\n", srv.Addr())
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

func reorderFlagsBeforePositional(args []string) []string {
	var flags, positional []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			positional = append(positional, args[i+1:]...)
			break
		}
		if strings.HasPrefix(arg, "-") && arg != "-" {
			flags = append(flags, arg)
			if !strings.Contains(arg, "=") && i+1 < len(args) && !strings.HasPrefix(args[i+1], "-") {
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
