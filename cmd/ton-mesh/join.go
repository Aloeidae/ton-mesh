package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/Aloeidae/ton-mesh/pkg/auth"
	"github.com/Aloeidae/ton-mesh/pkg/config"
	"github.com/Aloeidae/ton-mesh/pkg/identity"
	"github.com/Aloeidae/ton-mesh/pkg/transport"
)

func cmdJoin(args []string, stdout, stderr io.Writer) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return runJoin(ctx, args, stdout, stderr, nil)
}

func runJoin(ctx context.Context, args []string, stdout, stderr io.Writer, onLoginReady func(url string)) error {
	fs := flag.NewFlagSet("join", flag.ContinueOnError)
	fs.SetOutput(stderr)
	meshName := fs.String("mesh", "myteam.ton", "Mesh network name (e.g. myteam.ton)")
	nodeName := fs.String("name", "", "Node FQDN (defaults to <hostname>.<mesh>)")
	aclContract := fs.String("acl-contract", "", "TON MeshACL smart contract address")
	nftItem := fs.String("nft", "", "Optional TEP-62 NFT item address (triggers TonConnect login to generate device-cert.json)")
	network := fs.String("network", "mainnet", "TON network (mainnet, testnet, config URL, or file path)")
	transportProto := fs.String("transport", config.TransportTCP, "Mesh transport protocol (tcp or quic)")
	enablePQC := fs.Bool("pqc", false, "Enable hybrid post-quantum handshake (X25519 + ML-KEM-768 + Ed25519)")
	relaysCSV := fs.String("relay", "", "Optional comma-separated relay host:port addresses")
	bootstrapURL := fs.String("bootstrap", "", "Optional bootstrap HTTP URL (defaults to ton-dht when --acl-contract is set)")
	keyFile := fs.String("key", config.DefaultKeyFile, "Path to node Ed25519 keyfile (created if missing)")
	certOut := fs.String("cert", "", "Output path for device-cert.json when --nft is used (defaults next to --key)")
	outPath := fs.String("out", defaultConfigPath, "Output path for ton-mesh.yaml")
	ttl := fs.Duration("ttl", auth.DefaultLoginTTL, "Device certificate validity duration (used with --nft)")
	listenAddr := fs.String("listen", auth.DefaultLoginListenAddr, "Local HTTP listen address for TonConnect login UI")
	manifestURL := fs.String("manifest-url", auth.DefaultTonConnectManifestURL, "Public TonConnect manifest URL")
	noOpen := fs.Bool("no-open", false, "Do not automatically open the browser during login")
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

	contractAddr := strings.TrimSpace(*aclContract)
	nftAddr := strings.TrimSpace(*nftItem)
	if nftAddr != "" && contractAddr == "" {
		return errors.New("--acl-contract is required when --nft is provided")
	}

	_, statErr := os.Stat(*keyFile)
	keyExisted := statErr == nil
	id, err := identity.LoadOrGenerate(*keyFile)
	if err != nil {
		return fmt.Errorf("init key %q: %w", *keyFile, err)
	}
	if keyExisted {
		fmt.Fprintf(stdout, "Using existing keyfile %s (ADNL: %s, Mesh IP: %s)\n", *keyFile, id.ADNLID.Hex(), id.MeshIP.String())
	} else {
		fmt.Fprintf(stdout, "Generated new keyfile %s (ADNL: %s, Mesh IP: %s)\n", *keyFile, id.ADNLID.Hex(), id.MeshIP.String())
	}

	resolvedCert := ""
	if nftAddr != "" {
		resolvedCert = strings.TrimSpace(*certOut)
		if resolvedCert == "" {
			resolvedCert = filepath.Join(filepath.Dir(*keyFile), "device-cert.json")
		}
		loginArgs := []string{
			"--key", *keyFile,
			"--acl-contract", contractAddr,
			"--nft", nftAddr,
			"--out", resolvedCert,
			"--ttl", ttl.String(),
			"--listen", *listenAddr,
			"--manifest-url", *manifestURL,
		}
		if *noOpen {
			loginArgs = append(loginArgs, "--no-open")
		}
		if err := runLogin(ctx, loginArgs, stdout, stderr, onLoginReady); err != nil {
			return err
		}
	}

	resolvedNodeName := strings.TrimSpace(*nodeName)
	if resolvedNodeName == "" {
		host, hErr := os.Hostname()
		if hErr != nil || strings.TrimSpace(host) == "" {
			host = "node"
		}
		host = strings.ToLower(strings.TrimSpace(strings.Split(host, ".")[0]))
		resolvedNodeName = host + "." + strings.TrimSpace(*meshName)
	}

	cfg := config.DefaultConfig(resolvedNodeName, *meshName)
	cfg.KeyFile = *keyFile
	cfg.DeviceCertFile = resolvedCert
	cfg.Transport = proto
	cfg.EnablePQC = *enablePQC

	if contractAddr != "" {
		cfg.ACL.Mode = config.ACLModeTONContract
		cfg.ACL.ContractAddress = contractAddr
		cfg.ACL.TONNetwork = strings.TrimSpace(*network)
	}

	if bURL := strings.TrimSpace(*bootstrapURL); bURL != "" {
		cfg.Discovery.Mode = config.DiscoveryModeBootstrap
		cfg.Discovery.BootstrapURL = bURL
	} else if contractAddr != "" {
		cfg.Discovery.Mode = config.DiscoveryModeTONDHT
		cfg.Discovery.BootstrapURL = ""
	}

	if rCSV := strings.TrimSpace(*relaysCSV); rCSV != "" {
		for _, part := range strings.Split(rCSV, ",") {
			if p := strings.TrimSpace(part); p != "" {
				cfg.Relays = append(cfg.Relays, p)
			}
		}
	}

	if err := config.Save(*outPath, cfg); err != nil {
		return err
	}

	fmt.Fprintf(stdout, "\nOnboarding complete:\n")
	fmt.Fprintf(stdout, "  Config:      %s\n", *outPath)
	fmt.Fprintf(stdout, "  Node Name:   %s\n", cfg.NodeName)
	fmt.Fprintf(stdout, "  Mesh Name:   %s\n", cfg.MeshName)
	fmt.Fprintf(stdout, "  ADNL ID:     %s\n", id.ADNLID.Hex())
	fmt.Fprintf(stdout, "  Mesh IP:     %s\n", id.MeshIP.String())
	fmt.Fprintf(stdout, "  ACL Mode:    %s\n", cfg.ACL.Mode)
	fmt.Fprintf(stdout, "  Discovery:   %s\n", cfg.Discovery.Mode)
	if resolvedCert != "" {
		fmt.Fprintf(stdout, "  Device Cert: %s\n", resolvedCert)
	}
	fmt.Fprintf(stdout, "\nStart your node:\n  ton-mesh up --config %s\n", *outPath)
	return nil
}
