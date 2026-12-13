# ton-mesh

[![CI](https://github.com/Aloeidae/ton-mesh/actions/workflows/ci.yml/badge.svg)](https://github.com/Aloeidae/ton-mesh/actions/workflows/ci.yml)

Peer-to-peer encrypted overlay network and zero-trust tunnel built on TON.

Node identity, discovery, naming, and access control run on TON (ADNL, Kademlia DHT, `.ton` DNS, and a Tolk smart contract) instead of a central coordination server.

[Overview](#overview) | [Quick Start](#quick-start) | [Zero-Config NFT Onboarding (`login`)](#zero-config-nft-gated-onboarding-ton-mesh-login) | [Deployment (Docker & systemd)](#deployment-docker--systemd) | [Point-to-Point Tunnels](#point-to-point-tunnels-expose--connect) | [Blinded MeshACL Privacy](#privacy-preserving-blinded-meshacl) | [Configuration](#configuration) | [MeshACL Contract](#meshacl-contract) | [Architecture](docs/ARCHITECTURE.md) | [Protocol](docs/PROTOCOL.md)

<p align="center">
  <img src="assets/ton-mesh-explainer.gif" alt="ton-mesh explainer animation" width="800" />
</p>

---

## Overview

Traditional mesh VPNs rely on a central coordinator (SaaS or self-hosted) to distribute keys, assign IPs, and enforce ACLs. `ton-mesh` moves that control plane onto TON:

- **Identity**: Standard Ed25519 keypair mapped to a 256-bit TON ADNL ID and a deterministic `10.69.0.0/16` overlay IP.
- **Access Control**: On-chain `MeshACL` smart contract (Tolk 1.5) verified directly via TON liteservers, supporting whitelists, instant revocation, role bitmasks, expiration timestamps, trustless zero-config Wallet -> Device -> NFT authorization (`ton-mesh login`, `DeviceCert`, live `get_public_key` + TEP-62 `get_nft_data` checks in `MODE_NFT_GATED`), optional blinded peer IDs, and static local policies.
- **Discovery**: Self-signed peer endpoint records published to TON DHT, with an HTTP/UDP bootstrap directory option for private or LAN meshes.
- **Transport**: Mutual-authenticated X25519 + Ed25519 handshake (with optional hybrid ML-KEM-768 post-quantum mode via `--pqc`), ChaCha20-Poly1305 AEAD framing with monotonic nonces, and `yamux` stream multiplexing over TCP or QUIC (`--transport quic`).
- **2-Command Tunnels**: Expose any local TCP service with `ton-mesh expose` and dial it with `ton-mesh connect`, reusing the full TCP/QUIC transport and ACL stack without writing a mesh config.
- **NAT Traversal**: Optional zero-knowledge TCP relay (`ton-mesh relay`) that bridges peers behind symmetric NATs without seeing plaintext or session keys, with multi-relay health probing, RTT tracking, exponential cooldown backoff, and automatic failover.
- **Local Interfaces**: Built-in `.ton` / mesh UDP DNS responder, SOCKS5 proxy, TCP port forwarder, HTTP control API + `/metrics`, and L3 TUN router (in-memory + OS-native Linux `/dev/net/tun`, macOS `utun`, and Windows WinTun with optional `tun.auto_configure` IP/route setup) with source-IP anti-spoofing.

---

## Comparison

| | Tailscale | Headscale | ton-mesh |
| :--- | :--- | :--- | :--- |
| **Control Plane** | Tailscale SaaS | Self-hosted server | TON `MeshACL` smart contract (or static YAML) |
| **Identity** | OIDC + WireGuard key | Pre-auth / OIDC + WG key | Ed25519 -> TON ADNL ID |
| **Overlay IPs** | `100.64.0.0/10` | `100.64.0.0/10` | Deterministic `10.69.0.0/16` or on-chain IP |
| **Discovery** | Central API | Central API | TON DHT + optional HTTP/UDP bootstrap |
| **Naming** | MagicDNS (`*.ts.net`) | MagicDNS | `.ton` DNS (TEP-81) + local UDP DNS |
| **NAT Relay** | DERP | DERP | Zero-knowledge TCP relay |
| **Tunnel Crypto** | WireGuard (Noise_IK) | WireGuard (Noise_IK) | X25519 (+ ML-KEM-768) + Ed25519 + ChaCha20-Poly1305 + `yamux` (TCP/QUIC) |

---

## Quick Start

### 1. Install or Build

Download a prebuilt binary from [GitHub Releases](https://github.com/Aloeidae/ton-mesh/releases/latest) (Linux, macOS, Windows `amd64`/`arm64`) and verify against `checksums.txt`:

```bash
curl -fsSLO https://github.com/Aloeidae/ton-mesh/releases/download/v0.4.0/ton-mesh_linux_amd64
curl -fsSLO https://github.com/Aloeidae/ton-mesh/releases/download/v0.4.0/checksums.txt
sha256sum -c --ignore-missing checksums.txt
chmod +x ton-mesh_linux_amd64 && sudo mv ton-mesh_linux_amd64 /usr/local/bin/ton-mesh
```

Or build from source (requires **Go 1.24+**):

```bash
git clone https://github.com/Aloeidae/ton-mesh.git
cd ton-mesh
go build -o bin/ton-mesh ./cmd/ton-mesh
```

On Windows:

```powershell
go build -o bin\ton-mesh.exe .\cmd\ton-mesh
```

### 2. Generate Identity & Config (or One-Command Join)

```bash
# One-command team onboarding (keygen + optional TonConnect NFT login + ready-to-run ton-mesh.yaml)
./bin/ton-mesh join --name laptop.myteam.ton --mesh myteam.ton --acl-contract EQ... --nft EQ...

# Or step by step:
./bin/ton-mesh keygen --out ./ton-mesh.key
./bin/ton-mesh init --name gpu-1.myteam.ton --mesh myteam.ton --out ./ton-mesh.yaml
```

### 3. Optional: Run a Relay or Bootstrap Node

Useful for peers behind symmetric NATs or isolated LAN/CI networks:

```bash
# Zero-knowledge NAT relay (with optional /healthz, /v1/stats, /metrics endpoint)
./bin/ton-mesh relay --listen 0.0.0.0:19445 --metrics-addr 127.0.0.1:19447

# Private HTTP peer directory
./bin/ton-mesh bootstrap --listen 0.0.0.0:19446
```

### 4. Preflight, Start the Daemon & Inspect the Mesh

```bash
# Run preflight diagnostics (key perms, cert expiry, TUN readiness, MeshACL, relays, daemon)
./bin/ton-mesh doctor --config ./ton-mesh.yaml

# Inspect a DeviceCert (add --verify-onchain to check wallet + NFT live)
./bin/ton-mesh cert-inspect --cert ./device-cert.json

# Run the node daemon
./bin/ton-mesh up --config ./ton-mesh.yaml

# Query local node status, peers, or ping (automatically uses TON_MESH_CONTROL_TOKEN or --token)
./bin/ton-mesh status
./bin/ton-mesh peers
./bin/ton-mesh ping db-1.myteam.ton --json
```

---

## Zero-Config NFT-Gated Onboarding (`ton-mesh login`)

In `MODE_NFT_GATED`, servers only need the `MeshACL` contract address (`--acl-contract EQ...`) with zero pre-configured peer YAML. Clients prove NFT ownership during the handshake using a wallet-signed `DeviceCert` (`device-cert.json`).

### 1. Authorize a device with your TON wallet

Run `ton-mesh login` on your laptop or workstation to open a local TonConnect v2 UI (compatible with Tonkeeper, MyTonWallet, Telegram Wallet, and W5) and sign an off-chain `ton_proof_v2` binding your device ADNL key to your TEP-62 NFT (no gas fee):

```bash
./bin/ton-mesh login \
  --key ./client.key \
  --acl-contract EQ... \
  --nft EQ... \
  --ttl 720h
```

This verifies the signature locally and writes `device-cert.json` next to `--key` (override with `--out`). For headless servers or CI pipelines, sign a `direct_ed25519` certificate with `cert-sign`:

```bash
./bin/ton-mesh cert-sign \
  --key ./client.key \
  --acl-contract EQ... \
  --nft EQ... \
  --wallet EQ... \
  --wallet-seed-hex <64-hex-seed> \
  --out ./device-cert.json
```

### 2. Connect without server-side peer YAML

Pass `--cert ./device-cert.json` to `ton-mesh connect` (or set `device_cert_file: ./device-cert.json` in `ton-mesh.yaml`):

```bash
./bin/ton-mesh connect \
  --remote 203.0.113.10:19443 \
  --peer <server-adnl-hex> \
  --listen 127.0.0.1:18080 \
  --key ./client.key \
  --cert ./device-cert.json \
  --pqc
```

During the handshake, the server verifies:
1. `MeshACL` revocation status (revoked devices are always denied).
2. `DeviceCert` Ed25519 signature (`ton_proof_v2` or `direct_ed25519`), expiry, mesh contract binding, and device ADNL ID binding.
3. On-chain `get_public_key` on the wallet contract (with automatic cryptographic `wallet_state_init` fallback for uninitialized or V1-W5 wallets).
4. On-chain TEP-62 `get_nft_data` on `nft_item_address` (proves `wallet_address` currently owns an initialized NFT from the mesh's collection).

Verified decisions are cached for `cache_ttl_seconds` (default 30s). If the NFT is transferred away or the device is revoked in `MeshACL`, active sessions are dropped automatically on re-check.

---

## Deployment (Docker & systemd)

### Docker & Docker Compose

Build the multi-stage container image (Go 1.24 builder -> minimal Alpine runtime running as non-root `tonmesh`):

```bash
docker build -t ton-mesh:latest .
```

Start the bundled relay (`19445/tcp`) and bootstrap peer directory (`19446/tcp`):

```bash
docker compose up -d
```

To also run a mesh node daemon in Docker, place your `ton-mesh.yaml` in `./config/` and uncomment the `ton-mesh-node` service in [`docker-compose.yml`](docker-compose.yml). For native Linux TUN mode inside Docker, uncomment `cap_add: [NET_ADMIN]` and `devices: [/dev/net/tun:/dev/net/tun]`.

### systemd (Linux)

Hardened unit templates live in [`deploy/systemd/`](deploy/systemd/):

- [`deploy/systemd/ton-mesh.service`](deploy/systemd/ton-mesh.service): mesh node daemon (`Restart=on-failure`, `AmbientCapabilities=CAP_NET_ADMIN`, `NoNewPrivileges=true`)
- [`deploy/systemd/ton-mesh-relay.service`](deploy/systemd/ton-mesh-relay.service): standalone zero-knowledge relay (`Restart=on-failure`, `NoNewPrivileges=true`, zero Linux capabilities)
- [`deploy/systemd/ton-mesh-bootstrap.service`](deploy/systemd/ton-mesh-bootstrap.service): standalone HTTP peer bootstrap directory (`Restart=on-failure`, `NoNewPrivileges=true`)

```bash
sudo useradd --system --no-create-home --shell /usr/sbin/nologin tonmesh
sudo install -d -o tonmesh -g tonmesh /etc/ton-mesh /var/lib/ton-mesh
sudo install -m 0755 bin/ton-mesh /usr/local/bin/ton-mesh
sudo install -m 0644 deploy/systemd/ton-mesh.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now ton-mesh.service
```

---

## Point-to-Point Tunnels (`expose` & `connect`)

When you only need to expose a single internal service (SSH, Postgres, an admin API, or a local GPU endpoint) without deploying a full mesh config, use the 2-command tunnel workflow. Both commands run the same Ed25519 + X25519 (+ optional ML-KEM-768 `--pqc`) ChaCha20-Poly1305 + `yamux` transport over TCP (default) or UDP QUIC (`--transport quic`), and verify peers directly against static YAML or TON liteservers.

### 1. Expose a local service

With a static allowlist (`static.yaml`):

```bash
./bin/ton-mesh expose \
  --target 127.0.0.1:8080 \
  --listen :19443 \
  --transport quic \
  --key node.key \
  --acl static.yaml \
  --domain api.myteam.ton \
  --pqc
```

Or backed directly by an on-chain `MeshACL` contract via TON liteservers (fail-closed, periodic revocation checks, optional TEP-62 NFT verification):

```bash
./bin/ton-mesh expose \
  --target 127.0.0.1:8080 \
  --listen :19443 \
  --transport quic \
  --key node.key \
  --acl-contract EQ... \
  --network testnet \
  --acl-blind-salt "my-mesh-secret" \
  --pqc
```

Example `static.yaml` (add `nft_item` and optional `nft_owner` when binding peers to TEP-62 NFTs in `MODE_NFT_GATED`):

```yaml
allowed_peers:
  - adnl_id: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
    name: laptop
    nft_item: EQ...   # optional TEP-62 NFT item address
    nft_owner: EQ...  # optional expected NFT owner wallet
```

### 2. Connect from an authorized client

```bash
./bin/ton-mesh connect \
  --remote 203.0.113.10:19443 \
  --peer <server-adnl-hex-or-ed25519-pubkey> \
  --listen 127.0.0.1:18080 \
  --transport quic \
  --key client.key \
  --cert device-cert.json \
  --pqc
```

Traffic sent to `127.0.0.1:18080` is multiplexed over the encrypted tunnel and forwarded strictly to the exposed `--target` on the remote host. Peers not authorized by the ACL are rejected during the handshake before ephemeral key exchange.

---

## Privacy-Preserving Blinded `MeshACL`

Storing raw peer ADNL IDs on a public TON ledger reveals which node identities belong to the same mesh. Blinded mode keeps the device graph off-chain without modifying the `MeshACL` contract.

When a shared secret salt is configured (`acl.blind_salt` or `mesh_salt` in `ton-mesh.yaml`, or `--acl-blind-salt` on `expose` / `init`), `TONContractACL` hashes every peer ID before querying `get_peer` and `is_authorized`:

```text
blinded_id = SHA256("ton-mesh:acl:v1" || salt || adnl_id)
```

Compute a peer's 256-bit blinded key locally with `acl-hash` and register that hash on-chain (with `pubkey = 0` so raw public keys never touch the ledger):

```bash
./bin/ton-mesh acl-hash --adnl <64-hex-adnl-id> --salt "my-mesh-secret"
# Also accepts --pubkey <64-hex> or --key ./node.key, and --raw for scripts
```

Leaving the salt empty keeps standard raw ADNL ID lookups unchanged.

---

## Configuration

Example `ton-mesh.yaml`:

```yaml
mesh_name: myteam.ton
node_name: gpu-1.myteam.ton
key_file: ./ton-mesh.key
device_cert_file: "" # optional DeviceCert JSON from `ton-mesh login` / `cert-sign`

transport: tcp # tcp | quic
enable_pqc: false # set true to enable hybrid ML-KEM-768 post-quantum handshakes in daemon mode
listen_addr: 0.0.0.0:19443
advertise_endpoints:
  - 203.0.113.10:19443

control_addr: 127.0.0.1:19444
socks5_addr: 127.0.0.1:1080
dns_addr: 127.0.0.1:15353
dns_upstream: 1.1.1.1:53

acl:
  mode: ton-contract # static | ton-contract | composite | open
  contract_address: EQ...
  ton_network: testnet # mainnet | testnet | URL or local global.config.json
  blind_salt: "" # optional secret salt for blinded on-chain MeshACL lookups
  nft_collection: "" # optional TEP-62 NFT collection address for MODE_NFT_GATED
  cache_ttl_seconds: 30
  allowed_peers:
    - adnl_id: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
      name: db-1.myteam.ton
      roles: 1 # 1=Member, 2=Admin, 4=Relay, 8=ExitNode
      nft_item: "" # optional TEP-62 NFT item address
      nft_owner: "" # optional expected TEP-62 NFT owner address

discovery:
  mode: bootstrap # bootstrap | ton-dht | memory
  bootstrap_url: http://127.0.0.1:19446
  announce_interval_seconds: 30
  ttl_seconds: 300

tun:
  enabled: false # set true to open OS-native TUN (Linux /dev/net/tun, macOS utun, Windows WinTun)
  name: ton0
  mtu: 1420
  subnet_cidr: 10.69.0.0/16
  auto_configure: false # set true (with CAP_NET_ADMIN / root / Admin) to auto-assign IP, MTU, and subnet route

relays:
  - relay-1.example.com:19445
  - relay-2.example.com:19445

forwards:
  - name: postgres
    listen_addr: 127.0.0.1:15432
    target_peer: db-1.myteam.ton
    target_addr: 127.0.0.1:5432

allowed_local_targets:
  - "127.0.0.1:"
  - "localhost:"
```

> Setting `listen_addr: ""` runs a node in relay-only mode without opening an inbound port.
>
> **Multi-Relay Failover**: Listing multiple addresses under `relays:` enables automatic relay health probing, RTT measurement, cooldown backoff, and live failover without restarting the daemon. Relay pool health is reported in `GET /v1/status` (`relay_pool`), `ton-mesh status`, and Prometheus `/metrics` (`ton_mesh_relays_healthy`, `ton_mesh_relay_failovers_total`, `ton_mesh_relay_rtt_ms`).
>
> **Automatic TUN IP & Route Setup**: Setting `tun.auto_configure: true` runs OS interface setup after opening the TUN device (`ip addr`/`ip link`/`ip route` on Linux, `ifconfig`/`route` on macOS, `netsh` on Windows). It defaults to `false` so unprivileged runs stay safe.

---

## MeshACL Contract

The on-chain access control contract lives in [`contracts/contracts/mesh_acl.tolk`](contracts/contracts/mesh_acl.tolk) (Tolk 1.5).

Requires **Node.js 20+**:

```bash
cd contracts
npm install
npm test
```

Compile and generate a deterministic `StateInit` BOC + deployment URI:

```bash
# Compile only -> build/mesh_acl.compiled.json
npm run deploy

# Compile + build StateInit for an owner address
npm run deploy -- --owner <OWNER_TON_ADDRESS> --mesh-name myteam.ton --mode 0
```

Modes:
- `0`: Whitelist (explicitly added, non-revoked, unexpired peers)
- `1`: Open with revocation (all peers allowed unless revoked)
- `2`: NFT-gated (binds an `--nft-collection` address; `TONContractACL` calls TEP-62 `get_nft_data` via TON liteservers to verify item initialization, collection match, and owner match while still enforcing on-chain revocation)

---

## Repository Layout

```text
ton-mesh/
├── cmd/ton-mesh/       # CLI (keygen, init, join, up, expose, connect, login, cert-sign, cert-inspect, doctor, acl-hash, status, peers, ping, relay, bootstrap)
├── contracts/          # Tolk MeshACL contract, TS wrappers, deploy script, sandbox tests
├── deploy/systemd/     # Hardened systemd service units for node daemon and relay
├── docs/               # Architecture overview and wire/ABI specification
├── pkg/
│   ├── acl/            # TONContractACL (raw, blinded, TEP-62 NFT, DeviceCert + get_public_key), StaticACL, CompositeACL
│   ├── auth/           # DeviceCert (ton_proof_v2 + direct_ed25519) and local TonConnect login server
│   ├── config/         # YAML schema, defaults, validation
│   ├── daemon/         # Node orchestrator, local HTTP control API, /metrics
│   ├── discovery/      # TON DHT, HTTP/UDP bootstrap, in-memory discovery
│   ├── dns/            # TEP-81 .ton resolver and UDP DNS responder
│   ├── identity/       # Ed25519 keys, ADNL ID, 10.69.0.0/16 IP, signed records
│   ├── proxy/          # SOCKS5 proxy and TCP service forwarder
│   ├── relay/          # Zero-knowledge TCP relay server, client, and health/failover pool
│   ├── transport/      # X25519/Ed25519 + ML-KEM-768 PQC handshake, ChaCha20-Poly1305 AEAD, yamux, TCP & QUIC
│   ├── tun/            # Virtual TUN interface, OS-native Linux/macOS/Windows adapters, auto-route helpers, L3 router
│   ├── tunnel/         # Point-to-point expose/connect tunnel runtime
│   └── types/          # Shared types and provider interfaces
├── tests/integration/  # Multi-node direct, ACL revocation, and NAT-relayed E2E tests
├── Dockerfile          # Multi-stage Go 1.24 -> Alpine non-root container image
├── docker-compose.yml  # Ready-to-run relay + bootstrap stack (and node template)
└── tonconnect-manifest.json # Public TonConnect v2 manifest for `ton-mesh login`
```

---

## Testing

```bash
# Run all Go unit and multi-node integration tests
go test ./...

# Run Tolk smart contract sandbox tests
cd contracts && npm test
```

---

## Documentation

- [Architecture & Security Model](docs/ARCHITECTURE.md)
- [Protocol & Contract Wire Specification](docs/PROTOCOL.md)

---

## Roadmap

### v0.1
- [x] Ed25519 identity, TON ADNL ID derivation, deterministic `10.69.0.0/16` IPs
- [x] Tolk 1.5 `MeshACL` smart contract + `@ton/sandbox` test suite
- [x] TON LiteClient ACL verification with caching and mid-session revocation
- [x] TON DHT + HTTP/UDP bootstrap discovery with signed peer records
- [x] Mutual-auth ChaCha20-Poly1305 encrypted tunnels over `yamux`
- [x] Zero-knowledge TCP NAT relay, SOCKS5 proxy, TCP forwarder, local UDP DNS, virtual TUN router

### v0.2
- [x] Hybrid post-quantum handshake (X25519 + ML-KEM-768 + Ed25519) and QUIC transport primitives
- [x] 2-command point-to-point tunnels (`ton-mesh expose` / `ton-mesh connect`)
- [x] Privacy-preserving blinded `MeshACL` peer ID lookups (`ton-mesh acl-hash`, `acl.blind_salt`)
- [x] Linux `/dev/net/tun` adapter, Prometheus `/metrics`, and optional control API bearer auth

### v0.3
- [x] Live on-chain TEP-62 `get_nft_data` ownership verification for `MODE_NFT_GATED` meshes
- [x] Zero-config Wallet -> Device -> NFT delegation (`ton-mesh login`, `ton-mesh cert-sign`, `DeviceCert`, transcript-bound handshake extension, and on-chain `get_public_key` + `get_nft_data` verification)
- [x] End-to-end QUIC transport wired into daemon, `expose`, and `connect` (`--transport quic`, `transport: quic`)
- [x] OS-native macOS `utun` and Windows WinTun L3 adapters (pure Go, zero CGo)
- [x] Automated cross-platform release workflow (`linux`, `darwin`, `windows` binaries + SHA-256 checksums)
- [x] Multi-stage Docker / Docker Compose stack, hardened systemd units, OS TUN auto-configuration (`tun.auto_configure`), and automatic multi-relay health monitoring & failover

### v0.4 (Current)
- [x] Uninitialized and V1-W5 wallet `wallet_state_init` cryptographic verification fallback in `DeviceCert` and `TONContractACL`
- [x] Local `ton-mesh login` CSRF/Origin/Host hardening, `connectionRestored` fix, light/dark UI refresh, and lightweight static manifest icon
- [x] Bounded `TONContractACL` cache + local signature check prior to liteserver RPCs + `NeedsCert` handling in daemon discovery
- [x] `ton-mesh doctor`, `ton-mesh cert-inspect`, `ton-mesh join`, `enable_pqc` daemon config, `--metrics-addr` on `relay`, and `TON_MESH_CONTROL_TOKEN` CLI auth support

### Next
- [ ] TON payment-channel incentivized relays
- [ ] Multi-hop onion routing across relay nodes
