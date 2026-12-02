import {
    Address,
    beginCell,
    Builder,
    Cell,
    Contract,
    contractAddress,
    ContractProvider,
    Dictionary,
    DictionaryValue,
    Sender,
    SendMode,
    Slice,
    toNano,
} from '@ton/core';

// matches pkg/types/types.go
export const MeshACLRole = {
    Member: 1 << 0,
    Admin: 1 << 1,
    Relay: 1 << 2,
    ExitNode: 1 << 3,
} as const;

export const MeshACLMode = {
    Whitelist: 0,
    OpenWithRevocation: 1,
    NftGated: 2,
} as const;

export type MeshACLModeValue = (typeof MeshACLMode)[keyof typeof MeshACLMode];

export const MeshACLOpcodes = {
    AddPeer: 0x10000001,
    RevokePeer: 0x10000002,
    RemovePeer: 0x10000003,
    UpdatePeerRoles: 0x10000004,
    SetMode: 0x10000005,
    TransferOwnership: 0x10000006,
} as const;

export const MeshACLErrors = {
    InvalidMode: 400,
    Unauthorized: 401,
    PeerRevoked: 403,
    PeerNotFound: 404,
    UnknownOp: 0xffff,
} as const;

export const DEFAULT_ADMIN_VALUE = toNano('0.05');

export type PeerRecord = {
    pubkey: bigint;
    meshIp: number;
    roles: number;
    expiresAt: bigint;
    revoked: boolean;
};

export type MeshACLConfig = {
    owner: Address;
    meshId: bigint | Buffer;
    mode: number;
    nftCollection?: Address | null;
    peers?: Dictionary<bigint, PeerRecord>;
};

export type MeshInfo = {
    owner: Address;
    meshId: bigint;
    mode: number;
    nftCollection: Address | null;
};

export type MeshPeerState = {
    found: boolean;
    pubkey: bigint;
    meshIp: number;
    roles: number;
    expiresAt: bigint;
    revoked: boolean;
};

export function uint256ToBigInt(value: bigint | Buffer): bigint {
    let result: bigint;
    if (typeof value === 'bigint') {
        result = value;
    } else if (Buffer.isBuffer(value)) {
        if (value.length !== 32) {
            throw new RangeError(`Expected 32-byte Buffer for uint256, got ${value.length}`);
        }
        result = BigInt('0x' + value.toString('hex'));
    } else {
        throw new TypeError('Expected bigint or 32-byte Buffer');
    }

    if (result < 0n || result >= 1n << 256n) {
        throw new RangeError(`Value out of uint256 range: ${result}`);
    }
    return result;
}

export function ipv4ToUint32(ip: string): number {
    const parts = ip.trim().split('.');
    if (parts.length !== 4) {
        throw new RangeError(`Invalid IPv4 address: ${ip}`);
    }
    let out = 0;
    for (const part of parts) {
        if (!/^\d+$/.test(part)) {
            throw new RangeError(`Invalid IPv4 octet "${part}" in ${ip}`);
        }
        const octet = Number(part);
        if (octet < 0 || octet > 255) {
            throw new RangeError(`IPv4 octet out of range "${part}" in ${ip}`);
        }
        out = ((out << 8) | octet) >>> 0;
    }
    return out;
}

export function uint32ToIpv4(value: number): string {
    const u = value >>> 0;
    return [(u >>> 24) & 0xff, (u >>> 16) & 0xff, (u >>> 8) & 0xff, u & 0xff].join('.');
}

export const peerRecordDictionaryValue: DictionaryValue<PeerRecord> = {
    serialize(src: PeerRecord, builder: Builder) {
        builder
            .storeUint(src.pubkey, 256)
            .storeUint(src.meshIp >>> 0, 32)
            .storeUint(src.roles >>> 0, 32)
            .storeUint(src.expiresAt, 64)
            .storeBit(src.revoked);
    },
    parse(src: Slice): PeerRecord {
        return {
            pubkey: src.loadUintBig(256),
            meshIp: src.loadUint(32),
            roles: src.loadUint(32),
            expiresAt: src.loadUintBig(64),
            revoked: src.loadBit(),
        };
    },
};

export function createEmptyPeersDict(): Dictionary<bigint, PeerRecord> {
    return Dictionary.empty(Dictionary.Keys.BigUint(256), peerRecordDictionaryValue);
}

export function meshACLConfigToCell(config: MeshACLConfig): Cell {
    if (!Number.isInteger(config.mode) || config.mode < 0 || config.mode > MeshACLMode.NftGated) {
        throw new RangeError(`Invalid MeshACL mode: ${config.mode}`);
    }
    const peers = config.peers ?? createEmptyPeersDict();
    return beginCell()
        .storeAddress(config.owner)
        .storeUint(uint256ToBigInt(config.meshId), 256)
        .storeUint(config.mode, 8)
        .storeAddress(config.nftCollection ?? null)
        .storeDict(peers)
        .endCell();
}

export class MeshACL implements Contract {
    constructor(
        readonly address: Address,
        readonly init?: { code: Cell; data: Cell },
    ) {}

    static createFromAddress(address: Address): MeshACL {
        return new MeshACL(address);
    }

    static createFromConfig(config: MeshACLConfig, code: Cell, workchain = 0): MeshACL {
        const data = meshACLConfigToCell(config);
        const init = { code, data };
        return new MeshACL(contractAddress(workchain, init), init);
    }

    private async sendBody(
        provider: ContractProvider,
        via: Sender,
        body: Cell,
        value: bigint = DEFAULT_ADMIN_VALUE,
    ): Promise<void> {
        await provider.internal(via, {
            value,
            sendMode: SendMode.PAY_GAS_SEPARATELY,
            body,
        });
    }

    async sendDeploy(provider: ContractProvider, via: Sender, value: bigint): Promise<void> {
        await this.sendBody(provider, via, beginCell().endCell(), value);
    }

    async sendAddPeer(
        provider: ContractProvider,
        via: Sender,
        opts: {
            value?: bigint;
            queryId?: bigint;
            adnlId: bigint | Buffer;
            pubkey: bigint | Buffer;
            meshIp: number;
            roles: number;
            expiresAt?: bigint;
        },
    ): Promise<void> {
        const body = beginCell()
            .storeUint(MeshACLOpcodes.AddPeer, 32)
            .storeUint(opts.queryId ?? 0n, 64)
            .storeUint(uint256ToBigInt(opts.adnlId), 256)
            .storeUint(uint256ToBigInt(opts.pubkey), 256)
            .storeUint(opts.meshIp >>> 0, 32)
            .storeUint(opts.roles >>> 0, 32)
            .storeUint(opts.expiresAt ?? 0n, 64)
            .endCell();
        await this.sendBody(provider, via, body, opts.value);
    }

    async sendRevokePeer(
        provider: ContractProvider,
        via: Sender,
        opts: {
            value?: bigint;
            queryId?: bigint;
            adnlId: bigint | Buffer;
        },
    ): Promise<void> {
        const body = beginCell()
            .storeUint(MeshACLOpcodes.RevokePeer, 32)
            .storeUint(opts.queryId ?? 0n, 64)
            .storeUint(uint256ToBigInt(opts.adnlId), 256)
            .endCell();
        await this.sendBody(provider, via, body, opts.value);
    }

    async sendRemovePeer(
        provider: ContractProvider,
        via: Sender,
        opts: {
            value?: bigint;
            queryId?: bigint;
            adnlId: bigint | Buffer;
        },
    ): Promise<void> {
        const body = beginCell()
            .storeUint(MeshACLOpcodes.RemovePeer, 32)
            .storeUint(opts.queryId ?? 0n, 64)
            .storeUint(uint256ToBigInt(opts.adnlId), 256)
            .endCell();
        await this.sendBody(provider, via, body, opts.value);
    }

    async sendUpdatePeerRoles(
        provider: ContractProvider,
        via: Sender,
        opts: {
            value?: bigint;
            queryId?: bigint;
            adnlId: bigint | Buffer;
            roles: number;
            expiresAt?: bigint;
        },
    ): Promise<void> {
        const body = beginCell()
            .storeUint(MeshACLOpcodes.UpdatePeerRoles, 32)
            .storeUint(opts.queryId ?? 0n, 64)
            .storeUint(uint256ToBigInt(opts.adnlId), 256)
            .storeUint(opts.roles >>> 0, 32)
            .storeUint(opts.expiresAt ?? 0n, 64)
            .endCell();
        await this.sendBody(provider, via, body, opts.value);
    }

    async sendSetMode(
        provider: ContractProvider,
        via: Sender,
        opts: {
            value?: bigint;
            queryId?: bigint;
            mode: number;
            nftCollection?: Address | null;
        },
    ): Promise<void> {
        const body = beginCell()
            .storeUint(MeshACLOpcodes.SetMode, 32)
            .storeUint(opts.queryId ?? 0n, 64)
            .storeUint(opts.mode, 8)
            .storeAddress(opts.nftCollection ?? null)
            .endCell();
        await this.sendBody(provider, via, body, opts.value);
    }

    async sendTransferOwnership(
        provider: ContractProvider,
        via: Sender,
        opts: {
            value?: bigint;
            queryId?: bigint;
            newOwner: Address;
        },
    ): Promise<void> {
        const body = beginCell()
            .storeUint(MeshACLOpcodes.TransferOwnership, 32)
            .storeUint(opts.queryId ?? 0n, 64)
            .storeAddress(opts.newOwner)
            .endCell();
        await this.sendBody(provider, via, body, opts.value);
    }

    async getMeshInfo(provider: ContractProvider): Promise<MeshInfo> {
        const { stack } = await provider.get('get_mesh_info', []);
        const owner = stack.readAddress();
        const meshId = stack.readBigNumber();
        const mode = stack.readNumber();
        const nftCollection = stack.readAddressOpt();
        return { owner, meshId, mode, nftCollection };
    }

    async getPeer(provider: ContractProvider, adnlId: bigint | Buffer): Promise<MeshPeerState> {
        const { stack } = await provider.get('get_peer', [
            { type: 'int', value: uint256ToBigInt(adnlId) },
        ]);
        const found = stack.readBoolean();
        const pubkey = stack.readBigNumber();
        const meshIp = stack.readNumber();
        const roles = stack.readNumber();
        const expiresAt = stack.readBigNumber();
        const revoked = stack.readBoolean();
        return { found, pubkey, meshIp, roles, expiresAt, revoked };
    }

    async getIsAuthorized(
        provider: ContractProvider,
        adnlId: bigint | Buffer,
        nowTs?: bigint | number,
    ): Promise<boolean> {
        const ts =
            nowTs !== undefined ? BigInt(nowTs) : BigInt(Math.floor(Date.now() / 1000));
        const { stack } = await provider.get('is_authorized', [
            { type: 'int', value: uint256ToBigInt(adnlId) },
            { type: 'int', value: ts },
        ]);
        return stack.readBoolean();
    }
}
