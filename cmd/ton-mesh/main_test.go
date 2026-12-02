package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Aloeidae/ton-mesh/pkg/acl"
	"github.com/Aloeidae/ton-mesh/pkg/config"
	"github.com/Aloeidae/ton-mesh/pkg/daemon"
	"github.com/Aloeidae/ton-mesh/pkg/discovery"
	"github.com/Aloeidae/ton-mesh/pkg/identity"
)

func TestCLIVersionKeygenAndInit(t *testing.T) {
	var out, errOut bytes.Buffer

	if code := run([]string{"version"}, &out, &errOut); code != 0 {
		t.Fatalf("version exit code = %d, stderr=%s", code, errOut.String())
	}
	if !strings.Contains(out.String(), "ton-mesh v"+appVersion) {
		t.Fatalf("unexpected version output: %s", out.String())
	}

	tmpDir := t.TempDir()
	keyPath := filepath.Join(tmpDir, "node.key")
	out.Reset()
	errOut.Reset()
	if code := run([]string{"keygen", "--out", keyPath}, &out, &errOut); code != 0 {
		t.Fatalf("keygen exit code = %d, stderr=%s", code, errOut.String())
	}
	if !strings.Contains(out.String(), "ADNL ID:") || !strings.Contains(out.String(), "Mesh IP:") {
		t.Fatalf("unexpected keygen output: %s", out.String())
	}
	if _, err := identity.LoadFromFile(keyPath); err != nil {
		t.Fatalf("saved keyfile invalid: %v", err)
	}

	out.Reset()
	errOut.Reset()
	if code := run([]string{"keygen", "--out", keyPath}, &out, &errOut); code == 0 {
		t.Fatalf("expected non-zero exit when overwriting keyfile without --force")
	}

	cfgPath := filepath.Join(tmpDir, "ton-mesh.yaml")
	keyPath2 := filepath.Join(tmpDir, "node2.key")
	out.Reset()
	errOut.Reset()
	if code := run([]string{
		"init",
		"--out", cfgPath,
		"--name", "gpu-1.myteam.ton",
		"--mesh", "myteam.ton",
		"--acl-contract", "EQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAM9c",
		"--key", keyPath2,
		"--gen-key",
	}, &out, &errOut); code != 0 {
		t.Fatalf("init exit code = %d, stderr=%s", code, errOut.String())
	}

	loaded, err := config.Load(cfgPath)
	if err != nil {
		t.Fatalf("config.Load: %v", err)
	}
	if loaded.NodeName != "gpu-1.myteam.ton" || loaded.ACL.Mode != config.ACLModeTONContract {
		t.Fatalf("unexpected initialized config: %+v", loaded)
	}
	if _, err := os.Stat(keyPath2); err != nil {
		t.Fatalf("expected --gen-key to create %s: %v", keyPath2, err)
	}
}

func TestCLIStatusPeersAndPingAgainstLiveDaemons(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	idA, _ := identity.Generate()
	idB, _ := identity.Generate()
	memDisc := discovery.NewMemoryDiscovery()
	openACL := acl.NewStaticACL(acl.WithOpenMode(true))

	dA, err := daemon.New(&config.Config{
		MeshName:    "cli.ton",
		NodeName:    "alpha.cli.ton",
		ListenAddr:  "127.0.0.1:0",
		ControlAddr: "127.0.0.1:0",
	}, daemon.WithIdentity(idA), daemon.WithACLProvider(openACL), daemon.WithDiscoveryProvider(memDisc))
	if err != nil {
		t.Fatalf("New dA: %v", err)
	}
	defer func() { _ = dA.Close() }()

	dB, err := daemon.New(&config.Config{
		MeshName:   "cli.ton",
		NodeName:   "beta.cli.ton",
		ListenAddr: "127.0.0.1:0",
	}, daemon.WithIdentity(idB), daemon.WithACLProvider(openACL), daemon.WithDiscoveryProvider(memDisc))
	if err != nil {
		t.Fatalf("New dB: %v", err)
	}
	defer func() { _ = dB.Close() }()

	if err := dA.Start(ctx); err != nil {
		t.Fatalf("Start dA: %v", err)
	}
	if err := dB.Start(ctx); err != nil {
		t.Fatalf("Start dB: %v", err)
	}
	_ = dA.DiscoverNow(ctx)

	ctrlURL := "http://" + dA.ControlAddr()

	var out, errOut bytes.Buffer
	if code := run([]string{"status", "--control", ctrlURL}, &out, &errOut); code != 0 {
		t.Fatalf("status failed (%d): %s", code, errOut.String())
	}
	if !strings.Contains(out.String(), idA.ADNLID.Hex()) || !strings.Contains(out.String(), "alpha.cli.ton") {
		t.Fatalf("unexpected status output:\n%s", out.String())
	}

	out.Reset()
	errOut.Reset()
	if code := run([]string{"ping", "beta.cli.ton", "--count", "2", "--control", ctrlURL}, &out, &errOut); code != 0 {
		t.Fatalf("ping failed (%d): %s\nstdout:\n%s", code, errOut.String(), out.String())
	}
	if !strings.Contains(out.String(), "2 transmitted, 2 received, 0% packet loss") {
		t.Fatalf("unexpected ping output:\n%s", out.String())
	}

	out.Reset()
	errOut.Reset()
	if code := run([]string{"peers", "--control", ctrlURL}, &out, &errOut); code != 0 {
		t.Fatalf("peers failed (%d): %s", code, errOut.String())
	}
	if !strings.Contains(out.String(), "NAME") || !strings.Contains(out.String(), "beta.cli.ton") || !strings.Contains(out.String(), idB.ADNLID.ShortHex()) {
		t.Fatalf("unexpected peers table:\n%s", out.String())
	}
}
