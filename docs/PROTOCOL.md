# `ton-mesh` Wire & Cryptographic Protocol Specification

This document specifies the exact cryptographic constructions, wire formats, smart contract ABI/storage layouts, and multiplexing protocols implemented in `ton-mesh`. All multi-byte integers are **big-endian** unless explicitly noted otherwise.

---

## 1. Cryptographic Identity & Deterministic Mesh Addressing

### 1.1 Ed25519 Keypair & Keyfile Format
Each node holds a standard Ed25519 keypair (32-byte seed, 64-byte private key, 32-byte public key). On disk (`pkg/identity/identity.go`), `KeyFile` is serialized as UTF-8 JSON with `0600` permissions:

```json
{
  "seed_hex": "<64 lowercase hex chars>",
  "adnl_id": "<64 lowercase hex chars>",
  "mesh_ip": "10.69.x.y"
}
```

### 1.2 TON ADNL ID Derivation
Implemented identically in `pkg/identity.DeriveADNLID`, `pkg/transport.DeriveADNLID`, and `pkg/relay.deriveADNLID`:

- **TL Constructor Prefix (`pub.ed25519`, `0x4813b4c6` little-endian)**:
  `TL_PUB_ED25519 = [0xc6, 0xb4, 0x13, 0x48]` (4 bytes)
- **Formula**:
  ```text
  ADNLID = SHA256(0xc6 || 0xb4 || 0x13 || 0x48 || ed25519_public_key[0..32])   (32 bytes)
  ```

### 1.3 Deterministic `10.69.0.0/16` Mesh IPv4 Mapping
Implemented in `pkg/identity.DeriveMeshIP`:

- **Overlay Subnet**: `10.69.0.0/16`
- **Usable Host Range**: `10.69.0.2` through `10.69.255.254` (`65,533` addresses; excludes `10.69.0.0` network, `10.69.0.1` gateway, and `10.69.255.255` broadcast).
- **Formula**:
  ```text
  sum  = SHA256("ton-mesh:ip:v1:" || ADNLID[0..32])
  v    = uint32_be(sum[0..4])
  host = uint16(v % 65533) + 2          // range 0x0002 .. 0xFFFE
  IPv4 = [10, 69, byte(host >> 8), byte(host & 0xff)]
  ```

---

## 2. Signed `EndpointAnnouncement` & Peer Discovery

### 2.1 `EndpointAnnouncement` Schema (`pkg/types/types.go`)
`EndpointAnnouncement` is serialized as JSON when stored in TON DHT or exchanged over HTTP/UDP bootstrap directories:

| Field | Go Type | Description |
| :--- | :--- | :--- |
| `version` | `uint8` | Protocol version (`1`, `AnnouncementVersion`) |
| `mesh_id` | `[32]byte` | 32-byte mesh identifier |
| `adnl_id` | `ADNLID` | 64-char hex ADNL ID (`TextMarshaler`) |
| `public_key` | `[]byte` | 32-byte Ed25519 public key (base64 in outer JSON) |
| `name` | `string` | Optional node hostname / `.ton` FQDN |
| `mesh_ip` | `string` | Optional dotted IPv4 mesh address (`"10.69.x.y"`) |
| `endpoints` | `[]string` | Direct `host:port` TCP endpoints |
| `relays` | `[]string` | Relay `host:port` endpoints |
| `timestamp` | `int64` | Creation time in Unix seconds (UTC) |
| `ttl` | `uint32` | Validity duration in seconds (default `300`) |
| `signature` | `[]byte` | 64-byte Ed25519 signature over `CanonicalSignBytes()` |

### 2.2 Canonical Signing Payload (`CanonicalSignBytes`)
The Ed25519 `signature` signs the compact UTF-8 JSON encoding of the following ordered struct (with `omitempty` on `name`, `mesh_ip`, `endpoints`, and `relays`, and lowercase hex encoding for binary fields):

```json
{
  "version": 1,
  "mesh_id": "<64-char hex>",
  "adnl_id": "<64-char hex>",
  "public_key": "<64-char hex>",
  "name": "...",
  "mesh_ip": "10.69.x.y",
  "endpoints": ["203.0.113.10:19443"],
  "relays": ["relay.example.com:19445"],
  "timestamp": 1700000000,
  "ttl": 300
}
```

### 2.3 Verification Rules (`identity.VerifyAnnouncement`)
A receiver MUST reject any announcement failing any of the following checks:
1. `version == 1`
2. `len(public_key) == 32` and `len(signature) == 64`
3. `DeriveADNLID(public_key) == adnl_id`
4. If `mesh_ip != ""`, `mesh_ip` parses as a valid IP address (`netip.ParseAddr`)
5. `timestamp <= now + 120` seconds (`MaxClockSkew = 2 * time.Minute`)
6. `ttl > 0` and `now <= time.Unix(timestamp, 0) + ttl`
7. `ed25519.Verify(public_key, CanonicalSignBytes(), signature) == true`

### 2.4 TON DHT Key Formula & Storage (`pkg/discovery/memory.go`, `ton_dht.go`)
- **DHT Key Name (`DHTKeyForPeer`)**:
  ```text
  keyName = SHA256("ton-mesh:peer:v1:" || meshID[0..32] || adnlID[0..32])   (32 bytes)
  ```
- **TON DHT Record Parameters**:
  - `id`: `keys.PublicKeyED25519{Key: ownerPub}` (lookup uses `dht.Key{ID: adnlID[:], Name: keyName, Index: 0}`)
  - `name`: `DHTKeyForPeer(meshID, adnlID)`
  - `index`: `0`
  - `value`: JSON-encoded `EndpointAnnouncement`
  - `rule`: `dht.UpdateRuleSignature{}`
  - `ttl`: `time.Duration(rec.TTL) * time.Second`

### 2.5 HTTP & UDP Bootstrap Wire Endpoints (`pkg/discovery/bootstrap.go`)
- **HTTP Endpoints** (max request body `65,536` bytes):
  - `GET /healthz` -> `200 OK` (`ok\n`)
  - `POST /v1/announce` -> JSON `EndpointAnnouncement` body -> `204 No Content`
  - `GET /v1/lookup?mesh_id=<64hex>&adnl_id=<64hex>` -> `200 OK` JSON `EndpointAnnouncement` (or `404`)
  - `GET /v1/peers?mesh_id=<64hex>` -> `200 OK` JSON array `[]*EndpointAnnouncement`
- **UDP JSON Datagrams** (max packet `65,536` bytes):
  - Request: `{"op": "announce"|"lookup"|"discover", "mesh_id": "<hex>", "adnl_id": "<hex>", "announcement": {...}}`
  - Response: `{"ok": bool, "error": "...", "not_found": bool, "announcement": {...}, "peers": [...]}`

---

## 3. `MeshACL` Smart Contract Specification (`contracts/contracts/mesh_acl.tolk`)

Compiled with **Tolk 1.5** (`@ton/tolk-js ^1.5.0`).

### 3.1 Constants

#### Peer Role Bitmask Flags (`uint32`)
| Constant | Value | Bit | Description |
| :--- | :--- | :--- | :--- |
| `ROLE_MEMBER` | `1` | `1 << 0` | Standard mesh peer |
| `ROLE_ADMIN` | `2` | `1 << 1` | Mesh administrator |
| `ROLE_RELAY` | `4` | `1 << 2` | Relay operator |
| `ROLE_EXIT_NODE` | `8` | `1 << 3` | Exit node |

#### Authorization Modes (`uint8`)
| Constant | Value | Behavior in `is_authorized` |
| :--- | :--- | :--- |
| `MODE_WHITELIST` | `0` | Only explicitly stored, non-revoked, unexpired peers return `-1`; unknown peers return `0`. |
| `MODE_OPEN_WITH_REVOCATION` | `1` | Stored peers must be non-revoked and unexpired; unknown peers return `-1`. |
| `MODE_NFT_GATED` | `2` | Stores `nftCollection` address; stored peers must be non-revoked and unexpired; non-blacklisted unknown peers return `-1` for off-chain NFT ownership verification. |

#### Exit / Error Codes
| Constant | Code | Trigger |
| :--- | :--- | :--- |
| `ERR_INVALID_MODE` | `400` | `SetMode` called with `mode > 2` |
| `ERR_UNAUTHORIZED` | `401` | `in.senderAddress != st.owner` on any admin opcode |
| `ERR_PEER_REVOKED` | `403` | `UpdatePeerRoles` targeting a peer with `revoked == true` |
| `ERR_PEER_NOT_FOUND` | `404` | `RemovePeer` or `UpdatePeerRoles` targeting an absent `adnlId` |
| `ERR_UNKNOWN_OP` | `0xFFFF` (`65535`) | Unrecognized non-empty internal message opcode |

### 3.2 Persistent Storage Layout (`c4`)

**`Storage` cell:**
| Field | Tolk Type | Serialization |
| :--- | :--- | :--- |
| `owner` | `address` | `MsgAddressInt` |
| `meshId` | `uint256` | 256-bit unsigned integer |
| `mode` | `uint8` | 8-bit unsigned integer (`0`, `1`, or `2`) |
| `nftCollection` | `address?` | Optional `MsgAddress` (`addr_none` `b{00}` if null) |
| `peers` | `map<uint256, PeerRecord>` | Hashmap dictionary keyed by 256-bit `adnlId` |

**`PeerRecord` dictionary value (`577` bits inline):**
| Field | Tolk Type | Width | Notes |
| :--- | :--- | :--- | :--- |
| `pubkey` | `uint256` | 256 bits | Ed25519 public key |
| `meshIp` | `uint32` | 32 bits | Big-endian IPv4 (`0` if unset) |
| `roles` | `uint32` | 32 bits | Role bitmask |
| `expiresAt` | `uint64` | 64 bits | Unix seconds (`0` = never expires) |
| `revoked` | `bool` | 1 bit | `1` if revoked/blacklisted, `0` otherwise |

### 3.3 Internal Message Opcodes

An **empty body** (`in.body.isEmpty()`) returns immediately to accept storage fee top-ups from any sender. All non-empty messages require `in.senderAddress == st.owner` (otherwise throwing `401`):

| Opcode | Name | Body Layout (after 32-bit `op` + 64-bit `queryId`) | Effect |
| :--- | :--- | :--- | :--- |
| `0x10000001` | `AddPeer` | `adnlId: uint256`, `pubkey: uint256`, `meshIp: uint32`, `roles: uint32`, `expiresAt: uint64` | Inserts or updates `PeerRecord` with `revoked = false`. |
| `0x10000002` | `RevokePeer` | `adnlId: uint256` | Sets `revoked = true` on existing record, or inserts a zeroed blacklist record (`pubkey=0, meshIp=0, roles=0, expiresAt=0, revoked=true`). |
| `0x10000003` | `RemovePeer` | `adnlId: uint256` | Deletes `adnlId` from `peers`; throws `404` if not found. |
| `0x10000004` | `UpdatePeerRoles` | `adnlId: uint256`, `roles: uint32`, `expiresAt: uint64` | Updates `roles` and `expiresAt`; throws `404` if missing, `403` if `revoked`. |
| `0x10000005` | `SetMode` | `mode: uint8`, `nftCollection: address?` | Updates `mode` and `nftCollection`; throws `400` if `mode > 2`. |
| `0x10000006` | `TransferOwnership` | `newOwner: address` | Sets `st.owner = newOwner`. |

### 3.4 TVM Getters

- **`get_mesh_info() -> (address, uint256, uint8, slice)`**
  - Stack output: `(owner, mesh_id, mode, nft_collection)` where `nft_collection` is `addr_none` (`b{00}`) if unset.
- **`get_peer(adnl_id: uint256) -> (int, int, int, int, int, int)`**
  - Stack output: `(found, pubkey, mesh_ip, roles, expires_at, revoked)`
  - TVM booleans: `-1` = true, `0` = false. If not found, returns `(0, 0, 0, 0, 0, 0)`.
- **`is_authorized(adnl_id: uint256, now_ts: int) -> int`**
  - Returns `-1` if authorized at Unix timestamp `now_ts`, or `0` otherwise.
  - Exact evaluation order:
    1. If `st.mode > 2`: return `0`.
    2. Look up `adnl_id` in `st.peers`:
       - If found: if `revoked` return `0`; if `expiresAt > 0 && expiresAt <= now_ts` return `0`; otherwise return `-1`.
       - If not found: if `st.mode == 0` (`MODE_WHITELIST`) return `0`; otherwise return `-1`.

### 3.5 Privacy-Preserving Blinded Lookup Mode (`pkg/acl/ton_contract.go`)
When a mesh secret salt is configured (`acl.blind_salt` or `mesh_salt`, or `TONContractACLConfig.BlindSalt`), `TONContractACL` derives a blinded 256-bit map key before calling `get_peer` or `is_authorized`:

```text
blinded_id = SHA256("ton-mesh:acl:v1" || salt || ADNLID[0..32])   (32 bytes)
```

Operators compute `blinded_id` offline via `ton-mesh acl-hash` and register it as the `adnlId` key in `MeshACL` (optionally setting `pubkey = 0` and `meshIp = 0`) so neither raw ADNL IDs nor public keys appear on-chain. When `BlindSalt` is empty, `TONContractACL` queries the raw `ADNLID` directly.

### 3.6 On-Chain TEP-62 NFT Ownership & `DeviceCert` Verification (`MODE_NFT_GATED`)
When `MeshACL.get_mesh_info()` returns `mode == 2` (`MODE_NFT_GATED`) or `acl.nft_collection` is configured, `TONContractACL` enforces live TEP-62 NFT verification after checking on-chain revocation and `is_authorized`:
1. Resolves the expected collection address from `get_mesh_info().nft_collection` (and verifies consistency with `acl.nft_collection` if both are set).
2. If the connecting peer presents a `DeviceCert` in the handshake (`AuthorizeWithCert`), the server runs zero-YAML trustless verification:
   - Calls `cert.VerifyCrypto(now, meshContract, peerADNLID)` to check version (`1`), expiry (`now <= expires_at`, `issued_at <= now + 5m`), device ADNL binding, mesh contract binding, and Ed25519 signature (`ton_proof_v2` or `direct_ed25519`).
   - Calls standard TON wallet `get_public_key()` on `cert.wallet_address` via TON liteservers and compares the returned `uint256` against `cert.wallet_pubkey` (cached for `CacheTTL`).
   - Calls TEP-62 `get_nft_data()` on `cert.nft_item_address` and verifies `init != 0`, `collection == expectedCollection`, and `owner == cert.wallet_address` (cached for `CacheTTL`).
3. If no `DeviceCert` is presented, falls back to any static `peerNFTs` config binding, or denies fail-closed if none exists.
4. Caches verified decisions for `min(CacheTTL, cert.expires_at - now)` and never caches liteserver RPC errors.

### 3.7 `DeviceCert` Cryptographic Constructions (`pkg/auth/device_cert.go`)
`DeviceCert` is bounded to `MaxDeviceCertBytes = 4096` bytes of JSON and supports two Ed25519 proof formats:

1. **`ton_proof_v2` (TonConnect v2 `ton_proof` specification)**:
   - Payload format (using canonical bounceable non-testnet base64url TON addresses):
     ```text
     payload = "ton-mesh:v1:" || canonical_mesh_contract || ":" || device_adnl_hex || ":" || canonical_nft_item_addr || ":" || expires_unix
     ```
   - Signing hash:
     ```text
     msg         = "ton-proof-item-v2/" || workchain_be32 || addr_hash_32 || domain_len_le32 || domain || timestamp_le64 || payload
     full        = 0xff || 0xff || "ton-connect" || SHA256(msg)
     signingHash = SHA256(full)
     ```
   - Verified with `Ed25519_Verify(wallet_pubkey, signingHash, signature)`.

2. **`direct_ed25519` (Headless CLI/CI signing)**:
   - Domain-separated digest:
     ```text
     digest = SHA256("ton-mesh:device-cert:v1\n" || canonical_mesh_contract || "\n" || device_adnl_hex || "\n" || canonical_nft_item_addr || "\n" || canonical_wallet_addr || "\n" || issued_at || "\n" || expires_at)
     ```
   - Verified with `Ed25519_Verify(wallet_pubkey, digest, signature)`.

---

## 4. Transport Handshake, AEAD Cipher & `yamux` Streams

### 4.1 Handshake Wire Structures (`pkg/transport/handshake.go`)
- **`helloMsg` (`129` bytes)**:
  ```text
  +---------+------------+------------+---------------+------------+
  | version |   meshID   |   ephPub   |   staticPub   |   nonce    |
  |  1 byte |  32 bytes  |  32 bytes  |   32 bytes    |  32 bytes  |
  +---------+------------+------------+---------------+------------+
  version   = 0x01 (v1 classical) or 0x02 (v2 hybrid ML-KEM-768 PQC);
              OR'd with 0x80 (handshakeFlagDeviceCert) when a length-prefixed DeviceCert follows
  ephPub    = X25519 ephemeral public key
  staticPub = Ed25519 static node public key
  nonce     = 32-byte CSPRNG random nonce
  ```
- **Optional `DeviceCert` Extension (when `version & 0x80 != 0`)**:
  ```text
  +----------------+--------------------------------------+
  | certLen (u16)  |  UTF-8 DeviceCert JSON (<= 4096 B)   |
  |    2 bytes     |            certLen bytes             |
  +----------------+--------------------------------------+
  ```
  Appended immediately after `ClientHello` (and after the ML-KEM-768 encapsulation key in v2 PQC), and optionally after `ServerHello` (when the responder holds a `DeviceCert` and the initiator set `0x80`). The full extended `initBytes` / `respBytes` buffers are hashed into `respTranscriptDigest`, `initTranscriptDigest`, and HKDF session key derivation so a MITM cannot strip or substitute certificates. Peers without a `DeviceCert` omit the `0x80` bit and remain wire-compatible with older nodes.
- **Reject Frame (`handshakeReject = 0x00`)**:
  ```text
  +------+------------+------------------+
  | 0x00 |  len (u16) |  UTF-8 reason    |
  |  1B  |   2 bytes  |  <= 512 bytes    |
  +------+------------+------------------+
  ```

### 4.2 3-Step Handshake & Transcripts
Default `HandshakeTimeout` is `10s`.

1. **Initiator -> Responder (`ClientHello`, `129` bytes)**:
   - `initBytes = initHello.marshal()`
   - Responder checks `version == 0x01`, `initMsg.meshID == localMeshID`, computes `remoteID = DeriveADNLID(initMsg.staticPub)`, and invokes `ACLProvider.IsAuthorized(ctx, remoteID)`. Rejects on failure before key generation.
   - Responder generates `(respEphPriv, respEphPub)` and `respNonce`, computes `sharedSecret = X25519(respEphPriv, initMsg.ephPub)`, and builds `respBytes = respHello.marshal()`.
2. **Responder -> Initiator (`ServerHello + Sig`, `193` bytes)**:
   - `respDigest = SHA256("ton-mesh-handshake-v1-resp" || initBytes || respBytes)`
   - `respSig = Ed25519_Sign(respPriv, respDigest)` (64 bytes)
   - Wire message: `respBytes (129B) || respSig (64B)`
   - Initiator checks `version == 0x01`, `respMsg.meshID == localMeshID`, derives `remoteID = DeriveADNLID(respMsg.staticPub)`, verifies `remoteID == expectedRemoteID` (if set), verifies `Ed25519_Verify(respStaticPub, respDigest, respSig)`, checks `ACLProvider.IsAuthorized(ctx, remoteID)`, and computes `sharedSecret = X25519(initEphPriv, respMsg.ephPub)`.
3. **Initiator -> Responder (`ClientFinish`, `65` bytes)**:
   - `initDigest = SHA256("ton-mesh-handshake-v1-init" || initBytes || respBytes || respSig)`
   - `initSig = Ed25519_Sign(initPriv, initDigest)` (64 bytes)
   - Wire message: `0x01 (1B) || initSig (64B)`
   - Responder verifies `Ed25519_Verify(initStaticPub, initDigest, initSig)`.

### 4.3 HKDF-SHA256 Directional Key Derivation
```text
transcriptHash = SHA256("ton-mesh-keys-v1" || initBytes || respBytes || respSig || initSig)
keyMat[0..64]  = HKDF-SHA256(ikm = sharedSecret, salt = transcriptHash, info = "ton-mesh-aead-keys-v1", L = 64)

initToRespKey = keyMat[0..32]    // Initiator TX, Responder RX
respToInitKey = keyMat[32..64]   // Responder TX, Initiator RX
```

### 4.3b Hybrid Post-Quantum Handshake (v2 ML-KEM-768, `pkg/transport/pqc_handshake.go`)
When `--pqc` or `enable_pqc: true` is enabled, `version` uses `0x02` (optionally OR'd with `0x80` for `DeviceCert`):
1. **Initiator -> Responder**: `helloMsg (129B) || ekBytes (1184B ML-KEM-768 encapsulation key) || optional DeviceCert`
2. **Responder -> Initiator**: `helloMsg (129B) || kemCT (1088B ML-KEM-768 ciphertext) || optional DeviceCert || respSig (64B)`
   - `respDigest = SHA256("ton-mesh-handshake-v2-pqc-resp" || initBytes || respBytes)`
3. **Initiator -> Responder**: `0x02 (1B) || initSig (64B)`
   - `initDigest = SHA256("ton-mesh-handshake-v2-pqc-init" || initBytes || respBytes || respSig)`
4. **Key Derivation**:
   ```text
   ikm            = x25519Shared (32B) || mlkemShared (32B)
   transcriptHash = SHA256("ton-mesh-keys-v2-pqc" || initBytes || respBytes || respSig || initSig)
   keyMat[0..64]  = HKDF-SHA256(ikm, salt = transcriptHash, info = "ton-mesh-aead-keys-v2-pqc", L = 64)
   ```

### 4.4 ChaCha20-Poly1305 AEAD Frame Wire Format (`pkg/transport/cipher.go`)
- `MaxFramePlaintext = 32,768` bytes (`32 KiB`); AEAD tag overhead = `16` bytes.
- **Wire Frame**:
  ```text
  +----------------+------------------------------------------+
  | ctLen (u32_be) |  ChaCha20-Poly1305(plaintext) + 16B tag  |
  |    4 bytes     |             ctLen bytes                  |
  +----------------+------------------------------------------+
  ```
- **AAD**: The 4-byte big-endian `ctLen` header (`frame[0:4]`).
- **Nonce (`12` bytes)**:
  ```text
  +-------------------+----------------------+
  |    0x00000000     |  counter (uint64_be) |
  |      4 bytes      |       8 bytes        |
  +-------------------+----------------------+
  ```
  Starts at `0` per direction and increments by `1` per frame. Reaching `math.MaxUint64` returns `ErrNonceExhausted`. Incoming frames with `ctLen < 16` or `ctLen > 32768 + 16` return `ErrFrameTooLarge`.

### 4.5 `yamux` Multiplexing & Stream Protocols (`pkg/transport/node.go`)
Both peers wrap `EncryptedConn` with `hashicorp/yamux` (`EnableKeepAlive = true`, `KeepAliveInterval = 15s`, `ConnectionWriteTimeout = 10s`). Both initiator and responder accept reverse-opened streams. Every stream begins with a 1-byte type header:

#### `0x01`: `StreamTypePing`
- **Request (`9` bytes)**: `[0x01][8-byte random nonce]`
- **Response (`9` bytes)**: `[0x01][8-byte echoed nonce]`

#### `0x02`: `StreamTypeTCPForward`
- **Request**:
  ```text
  +------+--------------+----------------------+
  | 0x02 | addrLen(u16) | targetAddr (UTF-8)   |
  |  1B  |   2 bytes    | <= 512 bytes         |
  +------+--------------+----------------------+
  ```
- **Response Status**:
  - Success: `[0x00]` (`streamStatusOK`), followed immediately by bidirectional raw TCP splice.
  - Error: `[0x01][errLen (u16_be)][UTF-8 error message <= 512B]` (`streamStatusErr`).
- **Default Policy**: `defaultAllowedTargetCheck` rejects any `targetAddr` whose host is not `localhost` or an `ip.IsLoopback()` address unless overridden in `NodeConfig.AllowedTargetCheck`.

#### `0x03`: `StreamTypePacket`
Persistent stream carrying raw L3 IPv4 packets (`maxPacketSize = 65,535` bytes):
- **Stream Header**: `[0x03]` (`1` byte)
- **Repeated Packet Frames**:
  ```text
  +---------------+---------------------------+
  | pktLen(u32_be)|   Raw IPv4 Packet Bytes   |
  |    4 bytes    |       pktLen bytes        |
  +---------------+---------------------------+
  ```

---

## 5. Zero-Knowledge Relay Wire Protocol (`pkg/relay/protocol.go`, `server.go`, `client.go`)

Timeouts: `defaultHandshakeTimeout = 10s`, `defaultAcceptTimeout = 15s`, `maxTimestampSkew = 300s`, `maxErrorMsgLen = 1024`.

### Message Types

| Byte | Constant | Direction | Description |
| :--- | :--- | :--- | :--- |
| `0x01` | `MsgRegister` | Client -> Relay | Authenticate and register persistent control channel |
| `0x02` | `MsgRegisterOK` | Relay -> Client | Registration accepted |
| `0x03` | `MsgError` | Relay -> Client | Error message |
| `0x04` | `MsgConnect` | Initiator -> Relay | Request data bridge to `target_adnl_id` |
| `0x05` | `MsgIncoming` | Relay -> Target | Notify target over control channel of pending dial |
| `0x06` | `MsgAccept` | Target -> Relay | Accept pending `session_id` on a new data connection |
| `0x07` | `MsgBridged` | Relay -> Both | Bridge active; raw bidirectional TCP splicing begins |
| `0x08` | `MsgPing` | Client -> Relay | Health probe carrying an 8-byte nonce (`[0x08][nonce 8B]`) |
| `0x09` | `MsgPong` | Relay -> Client | Echoed 8-byte probe nonce (`[0x09][nonce 8B]`) |

### Packet Layouts

- **`MsgRegister` (`0x01`, `137` bytes)**:
  ```text
  +------+---------+---------------+-----------------+---------------+
  | 0x01 | adnl_id | ed25519_pub   | timestamp(i64)  | ed25519_sig   |
  |  1B  |   32B   |     32B       |       8B        |     64B       |
  +------+---------+---------------+-----------------+---------------+
  ```
  - **Signed Payload (`registerSignPayload`)**:
    `"ton-mesh-relay-register-v1" (26B) || adnl_id (32B) || ed25519_pub (32B) || timestamp_be (8B)` (`98` bytes).
  - Relay verifies `deriveADNLID(ed25519_pub) == adnl_id`, `|now - timestamp| <= 300`, and Ed25519 signature.
- **`MsgRegisterOK` (`0x02`, `1` byte)**: `[0x02]`
- **`MsgError` (`0x03`)**: `[0x03][len (u16_be)][UTF-8 message <= 1024B]`
- **`MsgConnect` (`0x04`, `65` bytes)**:
  ```text
  +------+----------------+----------------+
  | 0x04 | target_adnl_id | source_adnl_id |
  |  1B  |      32B       |      32B       |
  +------+----------------+----------------+
  ```
- **`MsgIncoming` (`0x05`, `41` bytes)**:
  ```text
  +------+----------------+-------------------+
  | 0x05 | source_adnl_id | session_id (u64)  |
  |  1B  |      32B       |        8B         |
  +------+----------------+-------------------+
  ```
- **`MsgAccept` (`0x06`, `9` bytes)**:
  ```text
  +------+-------------------+
  | 0x06 | session_id (u64)  |
  |  1B  |        8B         |
  +------+-------------------+
  ```
- **`MsgBridged` (`0x07`, `1` byte)**: `[0x07]`, followed immediately by raw bidirectional TCP splicing (`io.Copy`) between the initiator's `MsgConnect` socket and the target's `MsgAccept` socket.

---

## 6. Local DNS & Proxy Specifications

### 6.1 TON DNS TEP-81 Resolution (`pkg/dns/resolver.go`)
`TONDNSClient.ResolveADNL` resolves a normalized `.ton` domain against the TON DNS root contract (blockchain config #4) and inspects:
1. Primary TEP-81 `"site"` record (`dom.GetSiteRecord()`): expects `inStorage == false` and a 32-byte ADNL address.
2. Fallback `"adnl"` record cell (`dom.GetRecord("adnl")`): parses (following a single ref if present) a 16-bit category prefix `0xad01` (`categoryADNLSite`) followed by a 256-bit `ADNLID`.

### 6.2 Local RFC 1035 UDP DNS (`pkg/dns/server.go`)
- Supports `ClassIN` queries up to `4096` bytes (`maxDNSPacketSize`).
- `TypePTR` (`12`): parses `*.in-addr.arpa` via `ParseReverseIPv4` and returns the registered FQDN; non-mesh PTRs are forwarded to upstream if configured.
- `TypeA` (`1`), `TypeANY` (`255`): resolves via `MeshResolver.ResolveName` and returns the 4-byte `10.69.x.y` `A` record with `DefaultRecordTTL = 30s`.
- `TypeAAAA` (`28`): if the name resolves in the mesh, returns `NOERROR` (`0`) with `ANCOUNT = 0` per RFC 4074.
- **Anti-Leak Rule**: Queries ending in `.ton` are **never** forwarded to `upstreamAddr`; unresolved `.ton` queries return `NXDOMAIN` (`RCodeNameError = 3`).

### 6.3 SOCKS5 Proxy (`pkg/proxy/socks5.go`)
- Implements RFC 1928 with `10s` handshake timeout (`socks5HandshakeTimeout`).
- Auth negotiation: `NOAUTH` (`0x00`) only (rejects otherwise with `0xFF`).
- Commands: `CONNECT` (`0x01`) only (rejects others with `REP = 0x07`).
- Address types (`ATYP`):
  - `0x01` (IPv4): resolved via `DNSResolver.ResolveIP`
  - `0x03` (Domain): resolved via `ResolvePeer` (`<64hex>.adnl`, raw 64-hex ADNL ID, IPv4, or FQDN / `.ton`)
  - `0x04` (IPv6): rejected with `REP = 0x08`
- Forwards to remote peer service address `fmt.Sprintf("127.0.0.1:%d", port)` over `TunnelDialer.DialStream`.
