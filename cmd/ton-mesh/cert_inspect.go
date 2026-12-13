package main

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/Aloeidae/ton-mesh/pkg/acl"
	"github.com/Aloeidae/ton-mesh/pkg/auth"
	"github.com/Aloeidae/ton-mesh/pkg/config"
	"github.com/Aloeidae/ton-mesh/pkg/identity"
	"github.com/Aloeidae/ton-mesh/pkg/types"
)

type certInspectReport struct {
	File                    string `json:"file"`
	Version                 int    `json:"version"`
	ProofType               string `json:"proof_type"`
	MeshContract            string `json:"mesh_contract"`
	DeviceADNLID            string `json:"device_adnl_id"`
	NFTItemAddress          string `json:"nft_item_address"`
	WalletAddress           string `json:"wallet_address"`
	WalletPubKey            string `json:"wallet_pubkey"`
	Domain                  string `json:"domain,omitempty"`
	WalletStateInitPresent  bool   `json:"wallet_state_init_present"`
	WalletStateInitVersion  string `json:"wallet_state_init_version,omitempty"`
	WalletStateInitValid    bool   `json:"wallet_state_init_valid,omitempty"`
	WalletStateInitError    string `json:"wallet_state_init_error,omitempty"`
	IssuedAt                string `json:"issued_at"`
	ExpiresAt               string `json:"expires_at"`
	RemainingSeconds        int64  `json:"remaining_seconds"`
	ExpiringSoon            bool   `json:"expiring_soon"`
	LocalValid              bool   `json:"local_valid"`
	LocalError              string `json:"local_error,omitempty"`
	OnChainChecked          bool   `json:"onchain_checked,omitempty"`
	OnChainAllowed          bool   `json:"onchain_allowed,omitempty"`
	OnChainReason           string `json:"onchain_reason,omitempty"`
	OnChainError            string `json:"onchain_error,omitempty"`
}

func cmdCertInspect(args []string, stdout, stderr io.Writer) error {
	reordered := reorderFlagsBeforePositional(args, map[string]bool{
		"verify-onchain": true,
		"json":           true,
	})

	fs := flag.NewFlagSet("cert-inspect", flag.ContinueOnError)
	fs.SetOutput(stderr)
	certPath := fs.String("cert", "", "Path to device-cert.json")
	keyFile := fs.String("key", "", "Optional device keyfile to verify ADNL binding")
	adnlHex := fs.String("adnl", "", "Optional expected 64-hex device ADNL ID")
	aclContract := fs.String("acl-contract", "", "Optional expected MeshACL contract address")
	verifyOnChain := fs.Bool("verify-onchain", false, "Run live on-chain MeshACL + wallet + TEP-62 NFT verification via TON liteservers")
	network := fs.String("network", "mainnet", "TON network for --verify-onchain (mainnet, testnet, URL, or file path)")
	timeout := fs.Duration("timeout", 15*time.Second, "Timeout for --verify-onchain liteserver queries")
	asJSON := fs.Bool("json", false, "Output structured JSON")
	if err := fs.Parse(reordered); err != nil {
		return err
	}

	path := strings.TrimSpace(*certPath)
	if path == "" && fs.NArg() > 0 {
		path = strings.TrimSpace(fs.Arg(0))
	}
	if path == "" {
		path = "./device-cert.json"
	}

	cert, err := auth.LoadDeviceCert(path)
	if err != nil {
		return err
	}

	var expectedADNL types.ADNLID
	if strings.TrimSpace(*adnlHex) != "" {
		expectedADNL, err = types.ParseADNLID(*adnlHex)
		if err != nil {
			return err
		}
	} else if strings.TrimSpace(*keyFile) != "" {
		id, loadErr := identity.LoadFromFile(*keyFile)
		if loadErr != nil {
			return fmt.Errorf("load key %q: %w", *keyFile, loadErr)
		}
		expectedADNL = id.ADNLID
	}

	now := time.Now().UTC()
	issuedTime := time.Unix(cert.IssuedAt, 0).UTC()
	expiresTime := time.Unix(cert.ExpiresAt, 0).UTC()
	remaining := expiresTime.Sub(now)

	canonMesh := cert.MeshContract
	if c, _, cErr := auth.CanonicalTONAddress(cert.MeshContract); cErr == nil {
		canonMesh = c
	}
	canonNFT := cert.NFTItemAddress
	if c, _, cErr := auth.CanonicalTONAddress(cert.NFTItemAddress); cErr == nil {
		canonNFT = c
	}
	canonWallet := cert.WalletAddress
	var parsedWallet, _ = cert.ParsedWalletAddress()
	if parsedWallet != nil {
		canonWallet = parsedWallet.String()
	}

	rep := certInspectReport{
		File:                   path,
		Version:                cert.Version,
		ProofType:              cert.ProofType,
		MeshContract:           canonMesh,
		DeviceADNLID:           cert.DeviceADNLID,
		NFTItemAddress:         canonNFT,
		WalletAddress:          canonWallet,
		WalletPubKey:           cert.WalletPubKey,
		Domain:                 cert.Domain,
		WalletStateInitPresent: strings.TrimSpace(cert.WalletStateInit) != "",
		IssuedAt:               issuedTime.Format(time.RFC3339),
		ExpiresAt:              expiresTime.Format(time.RFC3339),
		RemainingSeconds:       int64(remaining.Seconds()),
		ExpiringSoon:           remaining > 0 && remaining < certExpiryWarnThreshold,
	}

	if rep.WalletStateInitPresent {
		if parsedWallet == nil {
			rep.WalletStateInitError = "invalid wallet_address"
		} else {
			pub, ver, siErr := auth.VerifyWalletStateInit(parsedWallet, cert.WalletStateInit)
			if siErr != nil {
				rep.WalletStateInitError = siErr.Error()
			} else {
				rep.WalletStateInitVersion = ver.String()
				certPub, pErr := cert.WalletPublicKeyBytes()
				if pErr != nil || subtle.ConstantTimeCompare(pub, certPub) != 1 {
					rep.WalletStateInitError = "state_init pubkey does not match wallet_pubkey"
				} else {
					rep.WalletStateInitValid = true
				}
			}
		}
	}

	if vErr := cert.VerifyCrypto(now, strings.TrimSpace(*aclContract), expectedADNL); vErr != nil {
		rep.LocalValid = false
		rep.LocalError = vErr.Error()
	} else {
		rep.LocalValid = true
	}

	if *verifyOnChain {
		rep.OnChainChecked = true
		contractToUse := strings.TrimSpace(*aclContract)
		if contractToUse == "" {
			contractToUse = canonMesh
		}
		deviceID, idErr := types.ParseADNLID(cert.DeviceADNLID)
		if idErr != nil {
			rep.OnChainError = fmt.Sprintf("invalid device_adnl_id: %v", idErr)
		} else {
			ctx, cancel := context.WithTimeout(context.Background(), *timeout)
			target, isFile := config.ResolveTONGlobalConfig(*network)
			var (
				tonACL *acl.TONContractACL
				cErr   error
			)
			if isFile {
				tonACL, cErr = acl.ConnectTONContractACLFromFile(ctx, contractToUse, target, acl.DefaultCacheTTL)
			} else {
				tonACL, cErr = acl.ConnectTONContractACL(ctx, contractToUse, target, acl.DefaultCacheTTL)
			}
			if cErr != nil {
				rep.OnChainError = cErr.Error()
			} else {
				dec, aErr := tonACL.AuthorizeWithCert(ctx, deviceID, cert)
				tonACL.Close()
				if aErr != nil {
					rep.OnChainError = aErr.Error()
				} else if dec != nil {
					rep.OnChainAllowed = dec.Allowed
					rep.OnChainReason = dec.Reason
				}
			}
			cancel()
		}
	}

	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(rep)
	} else {
		fmt.Fprintf(stdout, "Device Certificate: %s\n", rep.File)
		fmt.Fprintf(stdout, "  Version:           %d\n", rep.Version)
		fmt.Fprintf(stdout, "  Proof Type:        %s\n", rep.ProofType)
		if rep.Domain != "" {
			fmt.Fprintf(stdout, "  Domain:            %s\n", rep.Domain)
		}
		fmt.Fprintf(stdout, "  MeshACL Contract:  %s\n", rep.MeshContract)
		fmt.Fprintf(stdout, "  Device ADNL ID:    %s\n", rep.DeviceADNLID)
		fmt.Fprintf(stdout, "  NFT Item Address:  %s\n", rep.NFTItemAddress)
		fmt.Fprintf(stdout, "  Wallet Address:    %s\n", rep.WalletAddress)
		fmt.Fprintf(stdout, "  Wallet PubKey:     %s\n", rep.WalletPubKey)
		if rep.WalletStateInitPresent {
			if rep.WalletStateInitValid {
				fmt.Fprintf(stdout, "  Wallet StateInit:  present (valid, version=%s)\n", rep.WalletStateInitVersion)
			} else {
				fmt.Fprintf(stdout, "  Wallet StateInit:  present (INVALID: %s)\n", rep.WalletStateInitError)
			}
		} else {
			fmt.Fprintf(stdout, "  Wallet StateInit:  absent\n")
		}
		fmt.Fprintf(stdout, "  Issued (UTC):      %s\n", rep.IssuedAt)
		fmt.Fprintf(stdout, "  Expires (UTC):     %s\n", rep.ExpiresAt)
		if remaining <= 0 {
			fmt.Fprintf(stdout, "  Remaining TTL:     expired (%s ago)\n", (-remaining).Truncate(time.Second))
		} else {
			warn := ""
			if rep.ExpiringSoon {
				warn = " [WARNING: expires in <7d]"
			}
			fmt.Fprintf(stdout, "  Remaining TTL:     %s%s\n", remaining.Truncate(time.Second), warn)
		}
		if rep.LocalValid {
			fmt.Fprintf(stdout, "  Local Crypto:      VALID\n")
		} else {
			fmt.Fprintf(stdout, "  Local Crypto:      INVALID (%s)\n", rep.LocalError)
		}
		if rep.OnChainChecked {
			switch {
			case rep.OnChainError != "":
				fmt.Fprintf(stdout, "  On-Chain Verify:   ERROR (%s)\n", rep.OnChainError)
			case rep.OnChainAllowed:
				fmt.Fprintf(stdout, "  On-Chain Verify:   ALLOWED (%s)\n", rep.OnChainReason)
			default:
				fmt.Fprintf(stdout, "  On-Chain Verify:   DENIED (%s)\n", rep.OnChainReason)
			}
		}
	}

	if !rep.LocalValid {
		return fmt.Errorf("device certificate invalid: %s", rep.LocalError)
	}
	if rep.OnChainChecked && (!rep.OnChainAllowed || rep.OnChainError != "") {
		if rep.OnChainError != "" {
			return fmt.Errorf("on-chain verification error: %s", rep.OnChainError)
		}
		return errors.New("on-chain verification denied: " + rep.OnChainReason)
	}
	return nil
}
