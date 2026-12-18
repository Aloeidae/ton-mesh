tolk 1.5

// matches pkg/types/types.go
const ROLE_MEMBER: uint32 = 1;
const ROLE_ADMIN: uint32 = 2;
const ROLE_RELAY: uint32 = 4;
const ROLE_EXIT_NODE: uint32 = 8;

const MODE_WHITELIST: uint8 = 0;
const MODE_OPEN_WITH_REVOCATION: uint8 = 1;
const MODE_NFT_GATED: uint8 = 2;

const ERR_INVALID_MODE = 400;
const ERR_UNAUTHORIZED = 401;
const ERR_PEER_REVOKED = 403;
const ERR_PEER_NOT_FOUND = 404;
const ERR_UNKNOWN_OP = 0xFFFF;
const MIN_STORAGE_RESERVE = ton("0.05");

struct PeerRecord {
    pubkey: uint256
    meshIp: uint32
    roles: uint32
    expiresAt: uint64
    revoked: bool
}

struct Storage {
    owner: address
    meshId: uint256
    mode: uint8
    nftCollection: address?
    peers: map<uint256, PeerRecord> // keyed by 256-bit ADNL ID
}

fun Storage.load(): Storage {
    return Storage.fromCell(contract.getData());
}

fun Storage.save(self) {
    contract.setData(self.toCell());
}

struct (0x10000001) AddPeer {
    queryId: uint64
    adnlId: uint256
    pubkey: uint256
    meshIp: uint32
    roles: uint32
    expiresAt: uint64
}

struct (0x10000002) RevokePeer {
    queryId: uint64
    adnlId: uint256
}

struct (0x10000003) RemovePeer {
    queryId: uint64
    adnlId: uint256
}

struct (0x10000004) UpdatePeerRoles {
    queryId: uint64
    adnlId: uint256
    roles: uint32
    expiresAt: uint64
}

struct (0x10000005) SetMode {
    queryId: uint64
    mode: uint8
    nftCollection: address?
}

struct (0x10000006) TransferOwnership {
    queryId: uint64
    newOwner: address
}

struct (0x10000007) Withdraw {
    queryId: uint64
}

type AllowedMessage =
    | AddPeer
    | RevokePeer
    | RemovePeer
    | UpdatePeerRoles
    | SetMode
    | TransferOwnership
    | Withdraw;

contract MeshACL {
    storage: Storage
    incomingMessages: AllowedMessage
}

fun onInternalMessage(in: InMessage) {
    // empty body = top-up
    if (in.body.isEmpty()) {
        return;
    }

    val msg = lazy AllowedMessage.fromSlice(in.body);
    match (msg) {
        AddPeer => {
            var st = lazy Storage.load();
            assert (in.senderAddress == st.owner) throw ERR_UNAUTHORIZED;

            st.peers.set(msg.adnlId, {
                pubkey: msg.pubkey,
                meshIp: msg.meshIp,
                roles: msg.roles,
                expiresAt: msg.expiresAt,
                revoked: false,
            });
            st.save();
        }
        RevokePeer => {
            var st = lazy Storage.load();
            assert (in.senderAddress == st.owner) throw ERR_UNAUTHORIZED;

            val existing = st.peers.get(msg.adnlId);
            if (existing.isFound) {
                var peer = existing.loadValue();
                peer.revoked = true;
                st.peers.set(msg.adnlId, peer);
            } else {
                // blacklist entry for open/nft modes
                st.peers.set(msg.adnlId, {
                    pubkey: 0,
                    meshIp: 0,
                    roles: 0,
                    expiresAt: 0,
                    revoked: true,
                });
            }
            st.save();
        }
        RemovePeer => {
            var st = lazy Storage.load();
            assert (in.senderAddress == st.owner) throw ERR_UNAUTHORIZED;

            val deleted = st.peers.delete(msg.adnlId);
            assert (deleted) throw ERR_PEER_NOT_FOUND;
            st.save();
        }
        UpdatePeerRoles => {
            var st = lazy Storage.load();
            assert (in.senderAddress == st.owner) throw ERR_UNAUTHORIZED;

            val existing = st.peers.get(msg.adnlId);
            assert (existing.isFound) throw ERR_PEER_NOT_FOUND;

            var peer = existing.loadValue();
            assert (!peer.revoked) throw ERR_PEER_REVOKED;

            peer.roles = msg.roles;
            peer.expiresAt = msg.expiresAt;
            st.peers.set(msg.adnlId, peer);
            st.save();
        }
        SetMode => {
            var st = lazy Storage.load();
            assert (in.senderAddress == st.owner) throw ERR_UNAUTHORIZED;
            assert (msg.mode <= MODE_NFT_GATED) throw ERR_INVALID_MODE;

            st.mode = msg.mode;
            st.nftCollection = msg.nftCollection;
            st.save();
        }
        TransferOwnership => {
            var st = lazy Storage.load();
            assert (in.senderAddress == st.owner) throw ERR_UNAUTHORIZED;

            st.owner = msg.newOwner;
            st.save();
        }
        Withdraw => {
            val st = lazy Storage.load();
            assert (in.senderAddress == st.owner) throw ERR_UNAUTHORIZED;

            reserveToncoinsOnBalance(MIN_STORAGE_RESERVE, RESERVE_MODE_EXACT_AMOUNT);
            val res = createMessage({
                bounce: BounceMode.NoBounce,
                dest: st.owner,
                value: 0,
            });
            res.send(SEND_MODE_CARRY_ALL_BALANCE | SEND_MODE_IGNORE_ERRORS);
        }
        else => {
            throw ERR_UNKNOWN_OP;
        }
    }
}

// nft_collection is addr_none (b{00}) if unset
get fun get_mesh_info(): (address, uint256, uint8, slice) {
    val st = lazy Storage.load();
    val nftSlice = st.nftCollection != null
        ? st.nftCollection as slice
        : createAddressNone() as slice;
    return (st.owner, st.meshId, st.mode, nftSlice);
}

// TVM bools: -1 = true, 0 = false
get fun get_peer(adnl_id: uint256): (int, int, int, int, int, int) {
    val st = lazy Storage.load();
    val r = st.peers.get(adnl_id);
    if (r.isFound) {
        val p = r.loadValue();
        return (-1, p.pubkey, p.meshIp, p.roles, p.expiresAt, p.revoked as int);
    }
    return (0, 0, 0, 0, 0, 0);
}

get fun is_authorized(adnl_id: uint256, now_ts: int): int {
    val st = lazy Storage.load();
    if (st.mode > MODE_NFT_GATED) {
        return 0;
    }

    val r = st.peers.get(adnl_id);
    if (r.isFound) {
        val p = r.loadValue();
        if (p.revoked) {
            return 0;
        }
        if (p.expiresAt > 0 && p.expiresAt <= now_ts) {
            return 0;
        }
        return -1;
    }

    if (st.mode == MODE_WHITELIST) {
        return 0;
    }
    return -1;
}
