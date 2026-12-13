package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/Aloeidae/ton-mesh/pkg/acl"
	"github.com/Aloeidae/ton-mesh/pkg/auth"
	"github.com/Aloeidae/ton-mesh/pkg/config"
	"github.com/Aloeidae/ton-mesh/pkg/identity"
	"github.com/Aloeidae/ton-mesh/pkg/relay"
	"github.com/Aloeidae/ton-mesh/pkg/types"
)

type doctorCheck struct {
	Name    string `json:"name"`
	Status  string `json:"status"` // ok | warn | fail | skip
	Detail  string `json:"detail"`
	Hint    string `json:"hint,omitempty"`
}

type doctorReport struct {
	Version string        `json:"version"`
	OS      string        `json:"os"`
	Arch    string        `json:"arch"`
	OK      bool          `json:"ok"`
	Checks  []doctorCheck `json:"checks"`
}

func cmdDoctor(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("config", defaultConfigPath, "Path to ton-mesh YAML config file")
	certPath := fs.String("cert", "", "Path to DeviceCert JSON (defaults to config device_cert_file)")
	keyPath := fs.String("key", "", "Path to node keyfile (defaults to config key_file)")
	ctrlURL := fs.String("control", "", "Daemon control API base URL (defaults to config control_addr)")
	token := fs.String("token", "", "Control API bearer token (defaults to TON_MESH_CONTROL_TOKEN)")
	timeout := fs.Duration("timeout", 5*time.Second, "Timeout per network probe")
	asJSON := fs.Bool("json", false, "Output structured JSON report")
	if err := fs.Parse(args); err != nil {
		return err
	}

	explicitConfig := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "config" {
			explicitConfig = true
		}
	})

	report := doctorReport{
		Version: appVersion,
		OS:      runtime.GOOS,
		Arch:    runtime.GOARCH,
		OK:      true,
	}

	addCheck := func(c doctorCheck) {
		if c.Status == "fail" {
			report.OK = false
		}
		report.Checks = append(report.Checks, c)
	}

	var cfg *config.Config
	if _, statErr := os.Stat(*cfgPath); statErr == nil {
		loaded, err := config.Load(*cfgPath)
		if err != nil {
			addCheck(doctorCheck{
				Name:   "config",
				Status: "fail",
				Detail: fmt.Sprintf("invalid config %s: %v", *cfgPath, err),
			})
		} else {
			cfg = loaded
			addCheck(doctorCheck{
				Name:   "config",
				Status: "ok",
				Detail: fmt.Sprintf("%s (mesh=%s, transport=%s, acl=%s)", *cfgPath, cfg.MeshName, cfg.Transport, cfg.ACL.Mode),
			})
		}
	} else if explicitConfig {
		addCheck(doctorCheck{
			Name:   "config",
			Status: "fail",
			Detail: fmt.Sprintf("config %s not found: %v", *cfgPath, statErr),
		})
	} else {
		addCheck(doctorCheck{
			Name:   "config",
			Status: "warn",
			Detail: fmt.Sprintf("no config file at %s", *cfgPath),
			Hint:   "Run `ton-mesh init` or `ton-mesh join` to generate one.",
		})
	}

	resolvedKey := strings.TrimSpace(*keyPath)
	if resolvedKey == "" && cfg != nil && strings.TrimSpace(cfg.KeyFile) != "" {
		resolvedKey = cfg.KeyFile
	}
	if resolvedKey == "" {
		resolvedKey = config.DefaultKeyFile
	}

	var localADNL types.ADNLID
	if info, err := os.Stat(resolvedKey); err != nil {
		addCheck(doctorCheck{
			Name:   "keyfile",
			Status: "warn",
			Detail: fmt.Sprintf("keyfile %s not found", resolvedKey),
			Hint:   "Run `ton-mesh keygen --out " + resolvedKey + "`.",
		})
	} else {
		id, loadErr := identity.LoadFromFile(resolvedKey)
		if loadErr != nil {
			addCheck(doctorCheck{
				Name:   "keyfile",
				Status: "fail",
				Detail: fmt.Sprintf("failed to load %s: %v", resolvedKey, loadErr),
			})
		} else {
			localADNL = id.ADNLID
			mode := info.Mode().Perm()
			if runtime.GOOS != "windows" && mode&0o077 != 0 {
				addCheck(doctorCheck{
					Name:   "keyfile",
					Status: "warn",
					Detail: fmt.Sprintf("%s permissions %04o are too permissive (adnl=%s ip=%s)", resolvedKey, mode, id.ADNLID.ShortHex(), id.MeshIP.String()),
					Hint:   fmt.Sprintf("Run `chmod 600 %s`.", resolvedKey),
				})
			} else {
				addCheck(doctorCheck{
					Name:   "keyfile",
					Status: "ok",
					Detail: fmt.Sprintf("%s (adnl=%s ip=%s)", resolvedKey, id.ADNLID.ShortHex(), id.MeshIP.String()),
				})
			}
		}
	}

	resolvedCert := strings.TrimSpace(*certPath)
	if resolvedCert == "" && cfg != nil {
		resolvedCert = strings.TrimSpace(cfg.DeviceCertFile)
	}
	if resolvedCert == "" {
		addCheck(doctorCheck{
			Name:   "device_cert",
			Status: "skip",
			Detail: "no device certificate configured",
		})
	} else {
		cert, err := auth.LoadDeviceCert(resolvedCert)
		if err != nil {
			addCheck(doctorCheck{
				Name:   "device_cert",
				Status: "fail",
				Detail: fmt.Sprintf("load %s failed: %v", resolvedCert, err),
			})
		} else {
			now := time.Now().UTC()
			expectedContract := ""
			if cfg != nil {
				expectedContract = strings.TrimSpace(cfg.ACL.ContractAddress)
			}
			if vErr := cert.VerifyCrypto(now, expectedContract, localADNL); vErr != nil {
				addCheck(doctorCheck{
					Name:   "device_cert",
					Status: "fail",
					Detail: fmt.Sprintf("%s failed verification: %v", resolvedCert, vErr),
					Hint:   "Re-run `ton-mesh login` to issue a fresh certificate.",
				})
			} else {
				rem := time.Unix(cert.ExpiresAt, 0).UTC().Sub(now)
				if rem < certExpiryWarnThreshold {
					addCheck(doctorCheck{
						Name:   "device_cert",
						Status: "warn",
						Detail: fmt.Sprintf("%s valid (%s) but expires in %s", resolvedCert, cert.ProofType, rem.Truncate(time.Second)),
						Hint:   "Renew soon with `ton-mesh login`.",
					})
				} else {
					addCheck(doctorCheck{
						Name:   "device_cert",
						Status: "ok",
						Detail: fmt.Sprintf("%s valid (%s, expires in %s)", resolvedCert, cert.ProofType, rem.Truncate(time.Second)),
					})
				}
			}
		}
	}

	tunEnabled := cfg != nil && cfg.TUN.Enabled
	addCheck(checkOSTUNReadiness(tunEnabled))

	contractAddr := ""
	tonNetwork := "mainnet"
	if cfg != nil {
		contractAddr = strings.TrimSpace(cfg.ACL.ContractAddress)
		if strings.TrimSpace(cfg.ACL.TONNetwork) != "" {
			tonNetwork = cfg.ACL.TONNetwork
		}
	}
	if contractAddr == "" {
		addCheck(doctorCheck{
			Name:   "mesh_acl",
			Status: "skip",
			Detail: "no acl.contract_address configured",
		})
	} else {
		ctx, cancel := context.WithTimeout(context.Background(), *timeout)
		target, isFile := config.ResolveTONGlobalConfig(tonNetwork)
		var (
			tonACL *acl.TONContractACL
			err    error
		)
		if isFile {
			tonACL, err = acl.ConnectTONContractACLFromFile(ctx, contractAddr, target, acl.DefaultCacheTTL)
		} else {
			tonACL, err = acl.ConnectTONContractACL(ctx, contractAddr, target, acl.DefaultCacheTTL)
		}
		if err != nil {
			addCheck(doctorCheck{
				Name:   "mesh_acl",
				Status: "fail",
				Detail: fmt.Sprintf("connect %s (%s): %v", contractAddr, tonNetwork, err),
			})
		} else {
			info, infoErr := tonACL.GetMeshInfo(ctx)
			tonACL.Close()
			if infoErr != nil {
				addCheck(doctorCheck{
					Name:   "mesh_acl",
					Status: "fail",
					Detail: fmt.Sprintf("get_mesh_info on %s failed: %v", contractAddr, infoErr),
				})
			} else {
				col := "none"
				if info.NFTCollection != nil && !info.NFTCollection.IsAddrNone() {
					col = info.NFTCollection.String()
				}
				addCheck(doctorCheck{
					Name:   "mesh_acl",
					Status: "ok",
					Detail: fmt.Sprintf("reachable %s (mode=%d, nft_collection=%s)", contractAddr, info.Mode, col),
				})
			}
		}
		cancel()
	}

	if cfg == nil || len(cfg.Relays) == 0 {
		addCheck(doctorCheck{
			Name:   "relays",
			Status: "skip",
			Detail: "no relays configured",
		})
	} else {
		for _, rAddr := range cfg.Relays {
			rAddr = strings.TrimSpace(rAddr)
			if rAddr == "" {
				continue
			}
			ctx, cancel := context.WithTimeout(context.Background(), *timeout)
			rtt, err := relay.ProbeRelay(ctx, rAddr, *timeout)
			cancel()
			if err != nil {
				addCheck(doctorCheck{
					Name:   "relay:" + rAddr,
					Status: "fail",
					Detail: fmt.Sprintf("probe failed: %v", err),
				})
			} else {
				addCheck(doctorCheck{
					Name:   "relay:" + rAddr,
					Status: "ok",
					Detail: fmt.Sprintf("reachable (rtt=%.2fms)", float64(rtt.Microseconds())/1000.0),
				})
			}
		}
	}

	resolvedCtrl := strings.TrimSpace(*ctrlURL)
	if resolvedCtrl == "" && cfg != nil && strings.TrimSpace(cfg.ControlAddr) != "" {
		resolvedCtrl = cfg.ControlAddr
	}
	if resolvedCtrl == "" {
		resolvedCtrl = defaultControlURL
	}
	baseCtrl := normalizeControlURL(resolvedCtrl)
	httpClient := &http.Client{Timeout: *timeout}
	resp, err := doControlRequest(httpClient, http.MethodGet, baseCtrl+"/healthz", resolveControlToken(*token))
	if err != nil {
		addCheck(doctorCheck{
			Name:   "daemon",
			Status: "warn",
			Detail: fmt.Sprintf("control API %s/healthz unreachable (%v)", baseCtrl, err),
			Hint:   "Start the daemon with `ton-mesh up --config " + *cfgPath + "`.",
		})
	} else {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 512))
		_ = resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			addCheck(doctorCheck{
				Name:   "daemon",
				Status: "ok",
				Detail: fmt.Sprintf("%s/healthz returned HTTP 200", baseCtrl),
			})
		} else {
			addCheck(doctorCheck{
				Name:   "daemon",
				Status: "fail",
				Detail: fmt.Sprintf("%s/healthz returned HTTP %d", baseCtrl, resp.StatusCode),
			})
		}
	}

	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(report)
	} else {
		fmt.Fprintf(stdout, "ton-mesh doctor (v%s, %s/%s)\n\n", report.Version, report.OS, report.Arch)
		for _, c := range report.Checks {
			fmt.Fprintf(stdout, "  [%-4s] %-18s %s\n", strings.ToUpper(c.Status), c.Name, c.Detail)
			if c.Hint != "" {
				fmt.Fprintf(stdout, "         hint: %s\n", c.Hint)
			}
		}
		fmt.Fprintln(stdout)
		if report.OK {
			fmt.Fprintf(stdout, "Result: OK\n")
		} else {
			fmt.Fprintf(stdout, "Result: FAILED (one or more checks failed)\n")
		}
	}

	if !report.OK {
		return errors.New("doctor checks failed")
	}
	return nil
}

func checkOSTUNReadiness(tunEnabled bool) doctorCheck {
	failOrWarn := "warn"
	if tunEnabled {
		failOrWarn = "fail"
	}

	switch runtime.GOOS {
	case "linux":
		if _, err := os.Stat("/dev/net/tun"); err != nil {
			return doctorCheck{
				Name:   "os_tun",
				Status: failOrWarn,
				Detail: "/dev/net/tun not available",
				Hint:   "Load the tun kernel module (`modprobe tun`) or pass `--device /dev/net/tun` in Docker.",
			}
		}
		if os.Geteuid() != 0 {
			return doctorCheck{
				Name:   "os_tun",
				Status: "ok",
				Detail: "/dev/net/tun present (non-root: ensure CAP_NET_ADMIN for tun.enabled)",
			}
		}
		return doctorCheck{
			Name:   "os_tun",
			Status: "ok",
			Detail: "/dev/net/tun present (running as root)",
		}

	case "darwin":
		if os.Geteuid() != 0 {
			return doctorCheck{
				Name:   "os_tun",
				Status: failOrWarn,
				Detail: "macOS utun requires root privileges",
				Hint:   "Run with sudo when tun.enabled is true.",
			}
		}
		return doctorCheck{
			Name:   "os_tun",
			Status: "ok",
			Detail: "macOS utun ready (running as root)",
		}

	case "windows":
		candidates := []string{"wintun.dll"}
		if exe, err := os.Executable(); err == nil {
			candidates = append(candidates, filepath.Join(filepath.Dir(exe), "wintun.dll"))
		}
		if sysRoot := os.Getenv("SystemRoot"); sysRoot != "" {
			candidates = append(candidates, filepath.Join(sysRoot, "System32", "wintun.dll"))
		}
		for _, p := range candidates {
			if _, err := os.Stat(p); err == nil {
				return doctorCheck{
					Name:   "os_tun",
					Status: "ok",
					Detail: fmt.Sprintf("wintun.dll found at %s (Administrator required for TUN)", p),
				}
			}
		}
		return doctorCheck{
			Name:   "os_tun",
			Status: failOrWarn,
			Detail: "wintun.dll not found in working directory, binary directory, or System32",
			Hint:   "Place wintun.dll next to ton-mesh.exe if enabling tun.enabled on Windows.",
		}

	default:
		return doctorCheck{
			Name:   "os_tun",
			Status: "skip",
			Detail: fmt.Sprintf("OS TUN not supported on %s", runtime.GOOS),
		}
	}
}
