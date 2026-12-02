# ton-mesh

Peer-to-peer encrypted overlay network built on TON.

Node identity, discovery, naming, and access control run on TON (ADNL, Kademlia DHT, `.ton` DNS, and a Tolk smart contract) instead of a central coordination server.

[Overview](#overview) | [Quick Start](#quick-start) | [Configuration](#configuration) | [MeshACL Contract](#meshacl-contract) | [Architecture](docs/ARCHITECTURE.md) | [Protocol](docs/PROTOCOL.md) | [Roadmap](#roadmap)

<p align="center">
  <a href="https://github.com/Aloeidae/ton-mesh/raw/main/assets/ton-mesh-explainer.mp4">
    <img src="assets/ton-mesh-explainer.gif" alt="ton-mesh explainer animation" width="800" />
  </a>
  <br />
  <sub>Click the animation to watch or download the <a href="https://github.com/Aloeidae/ton-mesh/raw/main/assets/ton-mesh-explainer.mp4">full 1080p MP4 with audio</a>.</sub>
</p>

---

## Overview

Traditional mesh VPNs rely on a central coordinator (SaaS or self-hosted) to distribute keys, assign IPs, and enforce ACLs. `ton-mesh` moves that control plane onto TON:

- **Identity**: Standard Ed25519 keypair mapped to a 256-bit TON ADNL ID and a deterministic `10.69.0.0/16` overlay IP.
- **Access Control**: On-chain `MeshACL` smart contract (Tolk 1.5) supporting whitelists, instant revocation, role bitmasks, expiration timestamps, and NFT-gated modes. Static local policies are also supported.
- **Discovery**: Self-signed peer endpoint records published to TON DHT, with an HTTP/UDP bootstrap directory option for private or LAN meshes.
- **Transport**: Mutual-authenticated X25519 + Ed25519 handshake, ChaCha20-Poly1305 AEAD framing with monotonic nonces, and `yamux` stream multiplexing.
- **NAT Traversal**: Optional zero-knowledge TCP relay (`ton-mesh relay`) that bridges peers behind symmetric NATs without seeing plaintext or session keys.
- **Local Interfaces**: Built-in `.ton` / mesh UDP DNS responder, SOCKS5 proxy, TCP port forwarder, HTTP control API, and an in-memory L3 TUN router with source-IP anti-spoofing.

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
| **Tunnel Crypto** | WireGuard (Noise_IK) | WireGuard (Noise_IK) | X25519 + Ed25519 + ChaCha20-Poly1305 + `yamux` |

---

## Quick Start

### 1. Build

Requires **Go 1.26+**.

```bash
git clone https://github.com/Aloeidae/ton-mesh.git
cd ton-mesh
go build -o bin/ton-mesh ./cmd/ton-mesh
```

On Windows:

```powershell
go build -o bin\ton-mesh.exe .\cmd\ton-mesh
```

### 2. Generate Identity & Config

```bash
# Generate an Ed25519 keypair, ADNL ID, and 10.69.x.y Mesh IP
./bin/ton-mesh keygen --out ./ton-mesh.key

# Create a starter config (pass --acl-contract EQ... to use on-chain ACL)
./bin/ton-mesh init --name gpu-1.myteam.ton --mesh myteam.ton --out ./ton-mesh.yaml
```

### 3. Optional: Run a Relay or Bootstrap Node

Useful for peers behind symmetric NATs or isolated LAN/CI networks:

```bash
# Zero-knowledge NAT relay
./bin/ton-mesh relay --listen 0.0.0.0:19445

# Private HTTP peer directory
./bin/ton-mesh bootstrap --listen 0.0.0.0:19446
```

### 4. Start the Daemon & Inspect the Mesh

```bash
# Run the node daemon
./bin/ton-mesh up --config ./ton-mesh.yaml

# Query local node status
./bin/ton-mesh status

# List connected and discovered peers
./bin/ton-mesh peers

# Measure encrypted tunnel RTT by name, Mesh IP, or ADNL ID
./bin/ton-mesh ping db-1.myteam.ton
```

---

## Configuration

Example `ton-mesh.yaml`:

```yaml
mesh_name: myteam.ton
node_name: gpu-1.myteam.ton
key_file: ./ton-mesh.key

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
  cache_ttl_seconds: 30
  allowed_peers:
    - adnl_id: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
      name: db-1.myteam.ton
      roles: 1 # 1=Member, 2=Admin, 4=Relay, 8=ExitNode

discovery:
  mode: bootstrap # bootstrap | ton-dht | memory
  bootstrap_url: http://127.0.0.1:19446
  announce_interval_seconds: 30
  ttl_seconds: 300

relays:
  - relay.example.com:19445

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
- `2`: NFT-gated (binds an optional `--nft-collection` address with on-chain revocation)

---

## Repository Layout

```text
ton-mesh/
├── cmd/ton-mesh/       # CLI (keygen, init, up, status, peers, ping, relay, bootstrap)
├── contracts/          # Tolk MeshACL contract, TS wrappers, deploy script, sandbox tests
├── docs/               # Architecture overview and wire/ABI specification
├── pkg/
│   ├── acl/            # TONContractACL, StaticACL, CompositeACL
│   ├── config/         # YAML schema, defaults, validation
│   ├── daemon/         # Node orchestrator and local HTTP control API
│   ├── discovery/      # TON DHT, HTTP/UDP bootstrap, in-memory discovery
│   ├── dns/            # TEP-81 .ton resolver and UDP DNS responder
│   ├── identity/       # Ed25519 keys, ADNL ID, 10.69.0.0/16 IP, signed records
│   ├── proxy/          # SOCKS5 proxy and TCP service forwarder
│   ├── relay/          # Zero-knowledge TCP relay server and client
│   ├── transport/      # X25519/Ed25519 handshake, ChaCha20-Poly1305 AEAD, yamux
│   ├── tun/            # Virtual TUN interface and anti-spoofing IPv4 router
│   └── types/          # Shared types and provider interfaces
└── tests/integration/  # Multi-node direct, ACL revocation, and NAT-relayed E2E tests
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

### v0.1 (Current)
- [x] Ed25519 identity, TON ADNL ID derivation, deterministic `10.69.0.0/16` IPs
- [x] Tolk 1.5 `MeshACL` smart contract + `@ton/sandbox` test suite
- [x] TON LiteClient ACL verification with caching and mid-session revocation
- [x] TON DHT + HTTP/UDP bootstrap discovery with signed peer records
- [x] Mutual-auth ChaCha20-Poly1305 encrypted tunnels over `yamux`
- [x] Zero-knowledge TCP NAT relay, SOCKS5 proxy, TCP forwarder, local UDP DNS, virtual TUN router

### v0.2 (Planned)
- [ ] OS-native TUN adapters (WinTun on Windows, `/dev/net/tun` on Linux, `utun` on macOS)
- [ ] TON payment-channel incentivized relays
- [ ] Multi-hop onion routing across relay nodes
- [ ] On-chain NFT item ownership proofs for `MODE_NFT_GATED` meshes
