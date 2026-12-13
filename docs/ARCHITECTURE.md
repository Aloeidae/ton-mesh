# `ton-mesh` System Architecture

`ton-mesh` separates **Identity & Authorization** (TON L1 / Tolk smart contracts / TON DNS / TON DHT) from **Encrypted Data Transport** (direct or relayed mutual-authenticated `yamux` tunnels) and **Local Application Interfaces** (SOCKS5, TCP forwarder, local DNS, virtual L3 TUN router, and control API).

---

## High-Level System Diagram

```mermaid
flowchart TB
    subgraph ControlPlane["Control Plane (Decentralized on TON + Optional Local Fallback)"]
        MeshACL["MeshACL Smart Contract\n(Tolk 1.5 on TON L1)\nget_mesh_info / get_peer / is_authorized"]
        TONDNS["TON DNS (TEP-81)\n.ton -> ADNL ID"]
        TONDHT["TON Kademlia DHT\ndht.UpdateRuleSignature\nSigned EndpointAnnouncements"]
        Bootstrap["HTTP / UDP Bootstrap\n(/v1/announce, /v1/lookup, /v1/peers)\nLAN / Air-Gapped Fallback"]
    end

    subgraph Node["ton-mesh Node Daemon"]
        ACL["pkg/acl\nTONContractACL / StaticACL / CompositeACL\n(Fail-Closed + 30s TTL Cache)"]
        Disc["pkg/discovery\nTONDHTDiscovery / BootstrapClient / MemoryDiscovery"]
        Ident["pkg/identity\nEd25519 Keypair -> ADNLID -> 10.69.x.y"]
        DNSRes["pkg/dns\nMeshResolver + TONDNSClient"]

        subgraph LocalIfaces["Local Interfaces"]
            LocalDNS["LocalDNSServer\n(RFC 1035 UDP)"]
            SOCKS["SOCKS5Server\n(RFC 1928)"]
            TCPFwd["TCPForwarder\n(ServiceForward)"]
            TUNRouter["tun.Router + Device\n(L3 IPv4 + Anti-Spoof)"]
            CtrlAPI["HTTP Control API\n(pkg/daemon)"]
        end

        Transport["pkg/transport.Node\nMutual X25519+Ed25519 Handshake\nHKDF-SHA256 + ChaCha20-Poly1305\nyamux Streams (0x01 Ping, 0x02 TCP, 0x03 L3)"]
        RelayClient["pkg/relay.Client\nControl Conn + Data Bridge"]
    end

    subgraph DataPlane["Data Plane & NAT Traversal"]
        RelaySrv["ton-mesh Relay Server\n(pkg/relay.Server)\nZero-Knowledge TCP Splice\n(0x01..0x07)"]
        RemotePeer["Remote ton-mesh Peer\n(Direct TCP or Relayed Stream)"]
    end

    ACL -->|RunGetMethod| MeshACL
    DNSRes -->|Resolve site/adnl| TONDNS
    Disc <-->|Announce / Lookup| TONDHT
    Disc <-->|Announce / Lookup| Bootstrap

    LocalDNS --> DNSRes
    SOCKS --> DNSRes
    TCPFwd --> DNSRes
    TUNRouter --> DNSRes

    SOCKS -->|DialStream| Transport
    TCPFwd -->|DialStream| Transport
    TUNRouter <-->|SendPacket / PacketHandler| Transport
    CtrlAPI --> Transport
    CtrlAPI --> ACL

    ACL -->|IsAuthorized / EnforceACL| Transport
    Disc -->|Resolve Endpoints| Transport
    Ident -->|PrivateKey / ADNLID| Transport
    Ident -->|PrivateKey / ADNLID| RelayClient

    Transport <-->|Direct Encrypted TCP| RemotePeer
    Transport <-->|Fallback| RelayClient
    RelayClient <-->|Bridged Stream| RelaySrv
    RelaySrv <-->|Bridged Stream| RemotePeer
```

---

## Component-by-Component Breakdown

### Core Primitives (`pkg/types`)
Defines the shared vocabulary and interface boundaries across the entire codebase:
- **Identity & Roles**: `ADNLID` (`[32]byte`), `PeerInfo`, and role bitmask constants (`RoleMember = 1`, `RoleAdmin = 2`, `RoleRelay = 4`, `RoleExitNode = 8`).
- **Signed Reachability**: `EndpointAnnouncement` and `CanonicalSignBytes()`, which produces deterministic JSON bytes signed by the peer's Ed25519 key.
- **Provider Contracts**:
  - `ACLProvider`: `IsAuthorized`, `ListPeers`, `Sync`
  - `DiscoveryProvider`: `Announce`, `Lookup`, `DiscoverPeers`
  - `DNSResolver`: `ResolveName`, `ResolveIP`
  - `TunnelDialer`: `DialStream`, `Ping`, `ConnectedPeers`
- **Service Definitions**: `ServiceForward` and live telemetry `PeerStatus`.

### Identity & Addressing (`pkg/identity`)
Manages node keys, TON ADNL derivation, IP mapping, and announcement authentication:
- **Key Storage**: `KeyFile` JSON persistence (`seed_hex`, `adnl_id`, `mesh_ip`) written atomically with `0600` file permissions (`LoadFromFile`, `SaveToFile`, `LoadOrGenerate`).
- **TON ADNL ID**: `DeriveADNLID` computes `SHA256([0xc6, 0xb4, 0x13, 0x48] || ed25519_pubkey)`, matching TON's `pub.ed25519` TL constructor (`0x4813b4c6`).
- **Mesh IPv4 Allocation**: `DeriveMeshIP` deterministically maps any `ADNLID` into `10.69.0.2`–`10.69.255.254` within `10.69.0.0/16` via `SHA256("ton-mesh:ip:v1:" || adnl_id)`.
- **Self-Signed Announcements**: `SignAnnouncement` / `SignAnnouncementAt` and `VerifyAnnouncement` enforce protocol version `1`, Ed25519 key-to-ADNL binding, `MaxClockSkew` (`2m`), `TTL` expiration, and Ed25519 signature validity.

### Access Control Plane (`pkg/acl` & `contracts/`)
Enforces fail-closed mesh membership and authorization:
- **`contracts/contracts/mesh_acl.tolk`**: Tolk v1.5 smart contract storing `owner`, `meshId`, `mode` (`0=Whitelist`, `1=OpenWithRevocation`, `2=NftGated`), optional `nftCollection`, and `map<uint256, PeerRecord>`. Exposes 6 owner-only admin opcodes (`0x10000001`–`0x10000006`) and 3 read-only TVM getters (`get_mesh_info`, `get_peer`, `is_authorized`).
- **`contracts/wrappers/` & `contracts/scripts/`**: `@ton/core` TypeScript wrapper (`MeshACL.ts`), `@ton/tolk-js` compiler (`compile.ts`), deterministic `StateInit` generator (`deployMeshACL.ts`), and `@ton/sandbox` test suite (`MeshACL.spec.ts`).
- **`TONContractACL` (`pkg/acl/ton_contract.go`)**: Queries TON liteservers via `TONGetterClient` (`ton.APIClientWrapped`). Evaluates `get_peer`, `is_authorized`, and `get_mesh_info` at the latest masterchain block, enforces live TEP-62 `get_nft_data` ownership verification when in `MODE_NFT_GATED` (or when `nft_collection` is configured), supports optional privacy-preserving blinded peer ID lookups (`SHA256("ton-mesh:acl:v1" || salt || adnl_id)`), caches decisions for `DefaultCacheTTL` (`30s`, capped at `PeerInfo.ExpiresAt`), and fails closed (`Allowed = false`) on any RPC or TVM stack error. `Sync()` refreshes `meshInfo` and all cached peers, evicting entries on failure.
- **`StaticACL` (`pkg/acl/static.go`)**: In-memory policy store supporting `AllowPeer`, `RevokePeer` (inserts tombstones even in open mode), `RemovePeer`, and `OpenMode`.
- **`CompositeACL` (`pkg/acl/composite.go`)**: Chains multiple `ACLProvider`s under `PolicyFirstAllow` (explicit revocation from any provider immediately denies) or `PolicyRequireAll`.

### Peer Discovery (`pkg/discovery`)
Publishes and resolves signed `EndpointAnnouncement` records across decoupled backends:
- **`TONDHTDiscovery` (`pkg/discovery/ton_dht.go`)**: Stores JSON announcements in the TON Kademlia DHT under `dht.UpdateRuleSignature{}` keyed by `DHTKeyForPeer(meshID, adnlID)`, and optionally publishes UDP endpoints via `StoreAddress`. Queries tracked peers concurrently (bounded worker semaphore of 8).
- **`MemoryDiscovery` (`pkg/discovery/memory.go`)**: Thread-safe registry validating every announcement with `identity.VerifyAnnouncement`, rejecting timestamp regressions (`ErrStaleAnnouncement`), and pruning expired records.
- **`BootstrapServer` / `BootstrapClient` (`pkg/discovery/bootstrap.go`)**: Lightweight HTTP server (`/healthz`, `/v1/announce`, `/v1/lookup`, `/v1/peers`) and matching `UDPBootstrapServer` / `UDPBootstrapClient` (`announce`, `lookup`, `discover` JSON datagrams) for LAN, CI, or air-gapped meshes. Both clients cryptographically verify every retrieved announcement locally.

### Naming & Local DNS (`pkg/dns`)
Resolves mesh hostnames, `.ton` domains, and `10.69.x.y` reverse lookups:
- **`TONDNSClient` (`pkg/dns/resolver.go`)**: Resolves `.ton` domains against the on-chain TON DNS root contract (config #4), extracting 32-byte ADNL IDs from TEP-81 `"site"` records (`inStorage == false`) or `"adnl"` record cells (`category 0xad01`).
- **`MeshResolver` (`pkg/dns/resolver.go`)**: Bidirectional registry (`byName`, `byIP`, `byADNL`) with optional `DefaultDomain` expansion (e.g., `gpu-1` -> `gpu-1.myteam.ton`) and TTL-cached `.ton` fallback (`DefaultTONDNSCacheTTL = 60s`).
- **`LocalDNSServer` (`pkg/dns/server.go`)**: Pure-Go RFC 1035 UDP server supporting `A`, `AAAA` (returns `NOERROR` with 0 answers for IPv4-only mesh hosts per RFC 4074), `ANY`, and `PTR` (`in-addr.arpa`). Optional upstream forwarding explicitly blocks `.ton` queries from ever leaving the node.

### Encrypted P2P Transport (`pkg/transport`)
Establishes mutual-authenticated, encrypted, multiplexed peer-to-peer sessions:
- **Handshake (`pkg/transport/handshake.go`)**: 3-step mutual-authenticated X25519 + Ed25519 exchange (`ClientHandshake` / `ServerHandshake`), checking `MeshID`, `expectedRemoteID`, Ed25519 signatures over transcript digests, and `ACLProvider` authorization before session establishment.
- **AEAD Framing (`pkg/transport/cipher.go`)**: `EncryptedConn` wraps `net.Conn` with ChaCha20-Poly1305 (`MaxFramePlaintext = 32 KiB`), binding the 4-byte length prefix as AAD and incrementing 64-bit per-direction nonces.
- **Session Multiplexing (`pkg/transport/node.go`, `pkg/transport/quic.go`)**: `Node` maintains one active `yamux` session per remote `ADNLID` (supporting bidirectional stream acceptance on both inbound and outbound connections), runs over direct TCP or UDP QUIC (`transport: quic`) before falling back to `relay://` addresses, multiplexes `StreamTypePing` (`0x01`), `StreamTypeTCPForward` (`0x02`), and `StreamTypePacket` (`0x03`), enforces `AllowedTargetCheck` (loopback-only by default) on remote TCP forwards, and exposes `EnforceACL()` to sever revoked peers mid-session.

### Zero-Knowledge Relay (`pkg/relay`)
Provides TCP NAT traversal without trusting the relay operator with plaintext or keys:
- **`Server` (`pkg/relay/server.go`)**: Accepts Ed25519-authenticated control registrations (`MsgRegister`), pairs incoming dial requests (`MsgConnect`) with target peers via random 64-bit `session_id` notifications (`MsgIncoming` / `MsgAccept`), emits `MsgBridged`, and splices the two TCP streams bidirectionally while tracking `RelayStats` (`RegisteredPeers`, `ActiveSessions`, `TotalSessions`, `BytesRelayed`).
- **`Client` (`pkg/relay/client.go`)**: Maintains the persistent control channel to receive incoming relayed dials (`Accept()`) and initiates outbound bridged connections (`DialPeer()`).

### Local Proxies & Virtual L3 TUN (`pkg/proxy`, `pkg/tun`)
Exposes mesh tunnels to local applications:
- **`ResolvePeer` (`pkg/proxy/resolve.go`)**: Unified target resolution for `<64hex>.adnl`, raw 64-char hex ADNL IDs, `10.69.x.y` IPs, and mesh/host FQDNs.
- **`SOCKS5Server` (`pkg/proxy/socks5.go`)**: RFC 1928 SOCKS5 proxy (`NOAUTH` + `CONNECT` for IPv4 and Domain targets), mapping requested ports to `127.0.0.1:<port>` on the remote peer via `TunnelDialer.DialStream`.
- **`TCPForwarder` (`pkg/proxy/forwarder.go`)**: Binds static local TCP listeners (`types.ServiceForward`) and splices connections through `TunnelDialer.DialStream`.
- **`tun.Device` & `tun.Router` (`pkg/tun/device.go`, `os_linux.go`, `os_darwin.go`, `os_windows.go`, `router.go`)**: `MemoryDevice` (MTU `1420`) provides a cross-platform in-memory L3 TUN interface without root privileges, while `OpenOSDevice` provides pure-Go OS-native adapters for Linux (`/dev/net/tun`), macOS (`utun` kernel control sockets with 4-byte AF framing), and Windows (dynamic `wintun.dll`). `Router` parses outbound IPv4 packets (`ParseIPv4Header`), resolves `dstIP -> ADNLID`, and sends over `StreamTypePacket`; on ingress (`HandleIncoming`), it verifies `srcIP` ownership against `from` before injecting packets into the device.

### Daemon, Configuration & CLI (`pkg/config`, `pkg/daemon`, `cmd/ton-mesh`)
Loads `ton-mesh.yaml` (`pkg/config`), wires identity, ACL, discovery, DNS, transport, SOCKS5, TCP forwarder, and optional TUN router (`pkg/daemon`), runs background announcement, discovery, and ACL enforcement loops, and serves the local HTTP control API (`GET /healthz`, `GET /v1/status`, `GET /v1/peers`, `POST /v1/ping`) queried by `cmd/ton-mesh`.

---

## Peer Dialing & Handshake Flow

```mermaid
sequenceDiagram
    autonumber
    participant App as Local App (SOCKS5 / Forward / TUN)
    participant NodeA as Peer A (transport.Node)
    participant ACL as MeshACL / ACLProvider
    participant Disc as DHT / Bootstrap Discovery
    participant Relay as Zero-Knowledge Relay
    participant NodeB as Peer B (transport.Node)

    App->>NodeA: DialStream(targetID, serviceAddr) or SendPacket
    NodeA->>ACL: IsAuthorized(targetID)
    ACL-->>NodeA: Allowed=true, PeerInfo
    NodeA->>Disc: Lookup(meshID, targetID)
    Disc-->>NodeA: Signed EndpointAnnouncement (verified)

    alt Direct TCP Reachable
        NodeA->>NodeB: TCP Connect (direct endpoint)
    else Symmetric NAT Fallback
        NodeA->>Relay: MsgConnect(targetID, sourceID)
        Relay->>NodeB: MsgIncoming(sourceID, sessionID)
        NodeB->>Relay: MsgAccept(sessionID)
        Relay-->>NodeA: MsgBridged
        Relay-->>NodeB: MsgBridged
    end

    Note over NodeA,NodeB: End-to-End Mutual-Authenticated Handshake (Opaque to Relay)
    NodeA->>NodeB: initHello (meshID, ephPubA, staticPubA, nonceA)
    NodeB->>ACL: IsAuthorized(ADNLID(staticPubA))
    ACL-->>NodeB: Allowed=true
    NodeB-->>NodeA: respHello + Ed25519_Sign(respTranscript)
    NodeA->>ACL: IsAuthorized(ADNLID(staticPubB))
    ACL-->>NodeA: Allowed=true
    NodeA->>NodeB: Ed25519_Sign(initTranscript)

    Note over NodeA,NodeB: Both sides derive directional Tx/Rx keys via HKDF-SHA256
    NodeA->>NodeB: yamux Stream over ChaCha20-Poly1305 EncryptedConn
```

---

## Security & Threat Model

### 1. What an Adversarial Relay Can and Cannot See
`ton-mesh` treats relay operators as **untrusted network infrastructure**:
- **What a relay CAN observe**:
  - The `ADNLID` and Ed25519 public key of peers registering for incoming connections (`MsgRegister`), plus the `source_adnl_id` and `target_adnl_id` of relayed session requests (`MsgConnect` / `MsgIncoming`).
  - Transport metadata: source IP addresses, connection timestamps, duration, and encrypted byte volume (`BytesRelayed`).
- **What a relay CANNOT observe or forge**:
  - **Session keys or traffic plaintext**: Once `MsgBridged` (`0x07`) is sent, the relay merely splices raw TCP bytes. The full X25519+Ed25519 `ClientHandshake`/`ServerHandshake` runs end-to-end inside the bridged stream. A malicious relay attempting a MitM attack cannot forge either peer's Ed25519 signature over the handshake transcript (`initHello || respHello`), causing immediate handshake rejection.
  - **Peer impersonation on registration**: `MsgRegister` requires a fresh Ed25519 signature over `"ton-mesh-relay-register-v1" || adnl_id || pubkey || timestamp` within `±300s`, and the relay checks `SHA256(0xc6b41348 || pubkey) == adnl_id`.

### 2. Replay, Reordering, and Tampering Protection
- **Handshake Replay Resistance**: Both initiator and responder contribute fresh 32-byte CSPRNG nonces and fresh ephemeral X25519 keypairs to every handshake. Both `initHello` and `respHello` are hashed into the HKDF salt (`SHA256("ton-mesh-keys-v1" || initHello || respHello || respSig || initSig)`), binding session keys uniquely to that single handshake.
- **Per-Direction Monotonic AEAD Nonces**: `EncryptedConn` uses distinct 32-byte keys for `initToResp` and `respToInit` and a 96-bit ChaCha20-Poly1305 nonce `[0x00, 0x00, 0x00, 0x00 || uint64_be counter]` starting at `0` and incremented strictly on every frame. Out-of-order, duplicated, or replayed frames fail Poly1305 tag verification (`ErrDecryptFailed`). Reaching `math.MaxUint64` hard-fails with `ErrNonceExhausted` rather than wrapping.
- **Length Prefix Integrity**: Each frame's 4-byte `ctLen` header is passed as Additional Authenticated Data (AAD) into `Seal`/`Open`, preventing length-truncation or framing manipulation.

### 3. Anti-Spoofing in the L3 Virtual TUN Router
Because `transport.Node` binds every `peerSession` to the cryptographically authenticated `RemoteID` (`res.RemoteID`) verified during `ServerHandshake`/`ClientHandshake`, remote peers cannot spoof each other's ADNL IDs.
At Layer 3 (`pkg/tun/router.go`), `Router.HandleIncoming(from, pkt)` enforces source-IP anti-spoofing:
1. Parses the IPv4 header via `ParseIPv4Header(pkt)` (rejecting malformed or non-IPv4 packets).
2. Calls `resolver.ResolveIP(ctx, srcIP)` to look up the authorized `ADNLID` owner of `srcIP`.
3. Drops the packet with `ErrSpoofedSourceIP` (and increments `SpoofedDropped`) if `err != nil` or `expectedOwner != from`.

### 4. Fail-Closed ACL Enforcement & Mid-Session Revocation
- **Fail-Closed Liteserver Queries**: `TONContractACL.IsAuthorized` returns `Allowed = false` on context cancellation, zero ADNL IDs, `CurrentMasterchainInfo` errors, `RunGetMethod` failures, malformed TVM stack responses, expired timestamps, or revoked flags.
- **Bounded Caching**: Positive ACL decisions are cached for `CacheTTL` (default `30s`), never extending past the peer's on-chain `ExpiresAt` timestamp.
- **Pre-Key-Agreement Rejection**: `ServerHandshake` checks `ACLProvider.IsAuthorized` immediately upon reading `initHello`, before generating an ephemeral X25519 keypair or sending `respHello`.
- **Mid-Session Revocation**: Calling `Node.EnforceACL(ctx)` (triggered periodically by the daemon alongside `ACLProvider.Sync`) re-evaluates every active `peerSession` against the ACL. Any peer that is revoked, expired, removed, or fails an ACL check has its `yamux.Session` and `EncryptedConn` closed immediately.

### 5. Additional Defense-in-Depth Controls
- **No Open TCP Proxy Abuse**: `NodeConfig.AllowedTargetCheck` defaults to `defaultAllowedTargetCheck`, allowing remote `StreamTypeTCPForward` dials **only** to loopback addresses (`localhost` or `ip.IsLoopback()`) unless the node operator explicitly configures a broader allowlist.
- **No `.ton` DNS Leakage**: `LocalDNSServer.HandleQuery` explicitly prevents forwarding any domain ending in `.ton` to an upstream public UDP DNS resolver (`!strings.HasSuffix(qname, ".ton")`).
- **Signed Discovery Records**: Every `EndpointAnnouncement` retrieved from TON DHT or HTTP/UDP bootstrap servers is verified locally via `identity.VerifyAnnouncement` before any endpoint is dialed.
