import '@ton/test-utils';
import { Address, beginCell, Cell, toNano } from '@ton/core';
import { sha256_sync } from '@ton/crypto';
import { Blockchain, SandboxContract, TreasuryContract } from '@ton/sandbox';
import { compileMeshACL } from '../wrappers/compile';
import {
    createEmptyPeersDict,
    ipv4ToUint32,
    MeshACL,
    MeshACLErrors,
    MeshACLMode,
    MeshACLRole,
    uint256ToBigInt,
    uint32ToIpv4,
} from '../wrappers/MeshACL';
import { buildMeshACLDeployment, deriveMeshIdFromName } from '../scripts/deployMeshACL';

function deterministicUint256(label: string): bigint {
    return uint256ToBigInt(sha256_sync(Buffer.from(label, 'utf-8')));
}

describe('MeshACL', () => {
    let code: Cell;
    let blockchain: Blockchain;
    let owner: SandboxContract<TreasuryContract>;
    let attacker: SandboxContract<TreasuryContract>;
    let newOwner: SandboxContract<TreasuryContract>;
    let nftCollection: SandboxContract<TreasuryContract>;
    let meshACL: SandboxContract<MeshACL>;

    const meshId = deterministicUint256('ton-mesh-prod-1');
    const peer1Adnl = deterministicUint256('peer-1-adnl');
    const peer1Pubkey = deterministicUint256('peer-1-ed25519');
    const peer1Ip = ipv4ToUint32('10.42.0.10');

    const peer2Adnl = deterministicUint256('peer-2-adnl');
    const peer2Pubkey = deterministicUint256('peer-2-ed25519');
    const peer2Ip = ipv4ToUint32('192.168.100.55');

    const unknownAdnl = deterministicUint256('unknown-peer-adnl');

    beforeAll(async () => {
        const compiled = await compileMeshACL();
        code = compiled.code;
    });

    beforeEach(async () => {
        blockchain = await Blockchain.create();
        owner = await blockchain.treasury('owner');
        attacker = await blockchain.treasury('attacker');
        newOwner = await blockchain.treasury('newOwner');
        nftCollection = await blockchain.treasury('nftCollection');

        meshACL = blockchain.openContract(
            MeshACL.createFromConfig(
                {
                    owner: owner.address,
                    meshId,
                    mode: MeshACLMode.Whitelist,
                    nftCollection: null,
                },
                code,
            ),
        );

        const deployResult = await meshACL.sendDeploy(owner.getSender(), toNano('0.2'));
        expect(deployResult.transactions).toHaveTransaction({
            from: owner.address,
            to: meshACL.address,
            deploy: true,
            success: true,
        });
    });

    it('deploys with expected storage and returns accurate get_mesh_info', async () => {
        const info = await meshACL.getMeshInfo();
        expect(info.owner.equals(owner.address)).toBe(true);
        expect(info.meshId).toBe(meshId);
        expect(info.mode).toBe(MeshACLMode.Whitelist);
        expect(info.nftCollection).toBeNull();

        const raw = await blockchain.runGetMethod(meshACL.address, 'get_mesh_info');
        expect(raw.exitCode).toBe(0);
        expect(raw.stack).toHaveLength(4);
        expect(raw.stack[0].type).toBe('slice');
        expect(raw.stack[1]).toEqual({ type: 'int', value: meshId });
        expect(raw.stack[2]).toEqual({ type: 'int', value: 0n });
        expect(raw.stack[3].type).toBe('slice');
    });

    it('supports pre-populated peers in createFromConfig and non-null nftCollection', async () => {
        const peers = createEmptyPeersDict();
        peers.set(peer1Adnl, {
            pubkey: peer1Pubkey,
            meshIp: peer1Ip,
            roles: MeshACLRole.Member | MeshACLRole.Relay,
            expiresAt: 1800000000n,
            revoked: false,
        });

        const preloaded = blockchain.openContract(
            MeshACL.createFromConfig(
                {
                    owner: owner.address,
                    meshId,
                    mode: MeshACLMode.NftGated,
                    nftCollection: nftCollection.address,
                    peers,
                },
                code,
            ),
        );

        const deployRes = await preloaded.sendDeploy(owner.getSender(), toNano('0.2'));
        expect(deployRes.transactions).toHaveTransaction({
            from: owner.address,
            to: preloaded.address,
            deploy: true,
            success: true,
        });

        const info = await preloaded.getMeshInfo();
        expect(info.mode).toBe(MeshACLMode.NftGated);
        expect(info.nftCollection?.equals(nftCollection.address)).toBe(true);

        const peer = await preloaded.getPeer(peer1Adnl);
        expect(peer).toEqual({
            found: true,
            pubkey: peer1Pubkey,
            meshIp: peer1Ip,
            roles: MeshACLRole.Member | MeshACLRole.Relay,
            expiresAt: 1800000000n,
            revoked: false,
        });
    });

    it('accepts empty top-up transfers and rejects unknown opcodes', async () => {
        const topUp = await attacker.send({
            to: meshACL.address,
            value: toNano('0.05'),
            body: beginCell().endCell(),
        });
        expect(topUp.transactions).toHaveTransaction({
            from: attacker.address,
            to: meshACL.address,
            success: true,
        });

        const badOp = await owner.send({
            to: meshACL.address,
            value: toNano('0.05'),
            body: beginCell().storeUint(0xdeadbeef, 32).storeUint(0, 64).endCell(),
        });
        expect(badOp.transactions).toHaveTransaction({
            from: owner.address,
            to: meshACL.address,
            success: false,
            exitCode: MeshACLErrors.UnknownOp,
        });
    });

    it('adds a peer, verifies get_peer, and enforces expiration boundary in is_authorized', async () => {
        const expiresAt = 1700000000n;
        const roles = MeshACLRole.Member | MeshACLRole.Relay;

        const addRes = await meshACL.sendAddPeer(owner.getSender(), {
            queryId: 1n,
            adnlId: peer1Adnl,
            pubkey: peer1Pubkey,
            meshIp: peer1Ip,
            roles,
            expiresAt,
        });
        expect(addRes.transactions).toHaveTransaction({
            from: owner.address,
            to: meshACL.address,
            success: true,
        });

        const peer = await meshACL.getPeer(peer1Adnl);
        expect(peer.found).toBe(true);
        expect(peer.pubkey).toBe(peer1Pubkey);
        expect(peer.meshIp).toBe(peer1Ip);
        expect(uint32ToIpv4(peer.meshIp)).toBe('10.42.0.10');
        expect(peer.roles).toBe(roles);
        expect(peer.expiresAt).toBe(expiresAt);
        expect(peer.revoked).toBe(false);

        const rawFound = await blockchain.runGetMethod(meshACL.address, 'get_peer', [
            { type: 'int', value: peer1Adnl },
        ]);
        expect(rawFound.stack).toEqual([
            { type: 'int', value: -1n },
            { type: 'int', value: peer1Pubkey },
            { type: 'int', value: BigInt(peer1Ip) },
            { type: 'int', value: BigInt(roles) },
            { type: 'int', value: expiresAt },
            { type: 'int', value: 0n },
        ]);

        const rawMissing = await blockchain.runGetMethod(meshACL.address, 'get_peer', [
            { type: 'int', value: unknownAdnl },
        ]);
        expect(rawMissing.stack).toEqual([
            { type: 'int', value: 0n },
            { type: 'int', value: 0n },
            { type: 'int', value: 0n },
            { type: 'int', value: 0n },
            { type: 'int', value: 0n },
            { type: 'int', value: 0n },
        ]);

        expect(await meshACL.getIsAuthorized(peer1Adnl, expiresAt - 1n)).toBe(true);
        const rawBefore = await blockchain.runGetMethod(meshACL.address, 'is_authorized', [
            { type: 'int', value: peer1Adnl },
            { type: 'int', value: expiresAt - 1n },
        ]);
        expect(rawBefore.stack).toEqual([{ type: 'int', value: -1n }]);

        expect(await meshACL.getIsAuthorized(peer1Adnl, expiresAt)).toBe(false);
        const rawAtExpiry = await blockchain.runGetMethod(meshACL.address, 'is_authorized', [
            { type: 'int', value: peer1Adnl },
            { type: 'int', value: expiresAt },
        ]);
        expect(rawAtExpiry.stack).toEqual([{ type: 'int', value: 0n }]);

        expect(await meshACL.getIsAuthorized(peer1Adnl, expiresAt + 1n)).toBe(false);

        expect(await meshACL.getIsAuthorized(unknownAdnl, expiresAt - 1n)).toBe(false);

        await meshACL.sendAddPeer(owner.getSender(), {
            adnlId: peer2Adnl,
            pubkey: peer2Pubkey,
            meshIp: peer2Ip,
            roles: MeshACLRole.Member | MeshACLRole.ExitNode,
            expiresAt: 0n,
        });
        const peer2 = await meshACL.getPeer(peer2Adnl);
        expect(uint32ToIpv4(peer2.meshIp)).toBe('192.168.100.55');
        expect(await meshACL.getIsAuthorized(peer2Adnl, 9999999999n)).toBe(true);
    });

    it('revokes an existing peer and blacklists an unknown peer immediately', async () => {
        await meshACL.sendAddPeer(owner.getSender(), {
            adnlId: peer1Adnl,
            pubkey: peer1Pubkey,
            meshIp: peer1Ip,
            roles: MeshACLRole.Member,
            expiresAt: 0n,
        });
        expect(await meshACL.getIsAuthorized(peer1Adnl, 1700000000n)).toBe(true);

        const revokeRes = await meshACL.sendRevokePeer(owner.getSender(), {
            queryId: 2n,
            adnlId: peer1Adnl,
        });
        expect(revokeRes.transactions).toHaveTransaction({
            from: owner.address,
            to: meshACL.address,
            success: true,
        });

        const revokedPeer = await meshACL.getPeer(peer1Adnl);
        expect(revokedPeer).toEqual({
            found: true,
            pubkey: peer1Pubkey,
            meshIp: peer1Ip,
            roles: MeshACLRole.Member,
            expiresAt: 0n,
            revoked: true,
        });
        expect(await meshACL.getIsAuthorized(peer1Adnl, 1700000000n)).toBe(false);

        const rawRevoked = await blockchain.runGetMethod(meshACL.address, 'get_peer', [
            { type: 'int', value: peer1Adnl },
        ]);
        expect(rawRevoked.stack[5]).toEqual({ type: 'int', value: -1n });

        await meshACL.sendRevokePeer(owner.getSender(), {
            queryId: 3n,
            adnlId: peer2Adnl,
        });
        const blacklisted = await meshACL.getPeer(peer2Adnl);
        expect(blacklisted).toEqual({
            found: true,
            pubkey: 0n,
            meshIp: 0,
            roles: 0,
            expiresAt: 0n,
            revoked: true,
        });

        await meshACL.sendSetMode(owner.getSender(), {
            mode: MeshACLMode.OpenWithRevocation,
        });
        expect(await meshACL.getIsAuthorized(peer1Adnl, 1700000000n)).toBe(false);
        expect(await meshACL.getIsAuthorized(peer2Adnl, 1700000000n)).toBe(false);
        expect(await meshACL.getIsAuthorized(unknownAdnl, 1700000000n)).toBe(true);

        await meshACL.sendAddPeer(owner.getSender(), {
            adnlId: peer1Adnl,
            pubkey: peer1Pubkey,
            meshIp: peer1Ip,
            roles: MeshACLRole.Member | MeshACLRole.Admin,
            expiresAt: 0n,
        });
        expect((await meshACL.getPeer(peer1Adnl)).revoked).toBe(false);
        expect(await meshACL.getIsAuthorized(peer1Adnl, 1700000000n)).toBe(true);
    });

    it('updates peer roles and removes peers with proper error checks', async () => {
        await meshACL.sendAddPeer(owner.getSender(), {
            adnlId: peer1Adnl,
            pubkey: peer1Pubkey,
            meshIp: peer1Ip,
            roles: MeshACLRole.Member,
            expiresAt: 0n,
        });

        const newRoles = MeshACLRole.Member | MeshACLRole.Admin | MeshACLRole.ExitNode;
        const newExpiry = 1900000000n;
        const updateRes = await meshACL.sendUpdatePeerRoles(owner.getSender(), {
            queryId: 10n,
            adnlId: peer1Adnl,
            roles: newRoles,
            expiresAt: newExpiry,
        });
        expect(updateRes.transactions).toHaveTransaction({
            from: owner.address,
            to: meshACL.address,
            success: true,
        });

        const updated = await meshACL.getPeer(peer1Adnl);
        expect(updated).toEqual({
            found: true,
            pubkey: peer1Pubkey,
            meshIp: peer1Ip,
            roles: newRoles,
            expiresAt: newExpiry,
            revoked: false,
        });

        const missingUpdate = await meshACL.sendUpdatePeerRoles(owner.getSender(), {
            adnlId: unknownAdnl,
            roles: MeshACLRole.Member,
            expiresAt: 0n,
        });
        expect(missingUpdate.transactions).toHaveTransaction({
            from: owner.address,
            to: meshACL.address,
            success: false,
            exitCode: MeshACLErrors.PeerNotFound,
        });

        await meshACL.sendRevokePeer(owner.getSender(), { adnlId: peer1Adnl });
        const revokedUpdate = await meshACL.sendUpdatePeerRoles(owner.getSender(), {
            adnlId: peer1Adnl,
            roles: MeshACLRole.Member,
            expiresAt: 0n,
        });
        expect(revokedUpdate.transactions).toHaveTransaction({
            from: owner.address,
            to: meshACL.address,
            success: false,
            exitCode: MeshACLErrors.PeerRevoked,
        });

        const removeRes = await meshACL.sendRemovePeer(owner.getSender(), {
            queryId: 11n,
            adnlId: peer1Adnl,
        });
        expect(removeRes.transactions).toHaveTransaction({
            from: owner.address,
            to: meshACL.address,
            success: true,
        });

        const afterRemove = await meshACL.getPeer(peer1Adnl);
        expect(afterRemove).toEqual({
            found: false,
            pubkey: 0n,
            meshIp: 0,
            roles: 0,
            expiresAt: 0n,
            revoked: false,
        });
        expect(await meshACL.getIsAuthorized(peer1Adnl, 1700000000n)).toBe(false);

        const removeAgain = await meshACL.sendRemovePeer(owner.getSender(), {
            adnlId: peer1Adnl,
        });
        expect(removeAgain.transactions).toHaveTransaction({
            from: owner.address,
            to: meshACL.address,
            success: false,
            exitCode: MeshACLErrors.PeerNotFound,
        });
    });

    it('rejects non-owner calls with 401 on all 6 admin operations', async () => {
        await meshACL.sendAddPeer(owner.getSender(), {
            adnlId: peer1Adnl,
            pubkey: peer1Pubkey,
            meshIp: peer1Ip,
            roles: MeshACLRole.Member,
            expiresAt: 0n,
        });

        const attempts = [
            await meshACL.sendAddPeer(attacker.getSender(), {
                adnlId: peer2Adnl,
                pubkey: peer2Pubkey,
                meshIp: peer2Ip,
                roles: MeshACLRole.Admin,
                expiresAt: 0n,
            }),
            await meshACL.sendRevokePeer(attacker.getSender(), {
                adnlId: peer1Adnl,
            }),
            await meshACL.sendRemovePeer(attacker.getSender(), {
                adnlId: peer1Adnl,
            }),
            await meshACL.sendUpdatePeerRoles(attacker.getSender(), {
                adnlId: peer1Adnl,
                roles: MeshACLRole.Admin,
                expiresAt: 100n,
            }),
            await meshACL.sendSetMode(attacker.getSender(), {
                mode: MeshACLMode.OpenWithRevocation,
                nftCollection: nftCollection.address,
            }),
            await meshACL.sendTransferOwnership(attacker.getSender(), {
                newOwner: attacker.address,
            }),
        ];

        for (const res of attempts) {
            expect(res.transactions).toHaveTransaction({
                from: attacker.address,
                to: meshACL.address,
                success: false,
                exitCode: MeshACLErrors.Unauthorized,
            });
        }

        const info = await meshACL.getMeshInfo();
        expect(info.owner.equals(owner.address)).toBe(true);
        expect(info.mode).toBe(MeshACLMode.Whitelist);
        expect(info.nftCollection).toBeNull();

        const peer1 = await meshACL.getPeer(peer1Adnl);
        expect(peer1.found).toBe(true);
        expect(peer1.revoked).toBe(false);
        expect(peer1.roles).toBe(MeshACLRole.Member);
        expect((await meshACL.getPeer(peer2Adnl)).found).toBe(false);
    });

    it('switches modes (Whitelist -> OpenWithRevocation -> NftGated), validates mode, and transfers ownership', async () => {
        const now = 1700000000n;

        await meshACL.sendAddPeer(owner.getSender(), {
            adnlId: peer1Adnl,
            pubkey: peer1Pubkey,
            meshIp: peer1Ip,
            roles: MeshACLRole.Member,
            expiresAt: 0n,
        });
        await meshACL.sendAddPeer(owner.getSender(), {
            adnlId: peer2Adnl,
            pubkey: peer2Pubkey,
            meshIp: peer2Ip,
            roles: MeshACLRole.Member,
            expiresAt: now,
        });

        expect(await meshACL.getIsAuthorized(peer1Adnl, now)).toBe(true);
        expect(await meshACL.getIsAuthorized(peer2Adnl, now)).toBe(false);
        expect(await meshACL.getIsAuthorized(unknownAdnl, now)).toBe(false);

        const setOpen = await meshACL.sendSetMode(owner.getSender(), {
            mode: MeshACLMode.OpenWithRevocation,
            nftCollection: null,
        });
        expect(setOpen.transactions).toHaveTransaction({
            from: owner.address,
            to: meshACL.address,
            success: true,
        });
        expect((await meshACL.getMeshInfo()).mode).toBe(MeshACLMode.OpenWithRevocation);
        expect(await meshACL.getIsAuthorized(peer1Adnl, now)).toBe(true);
        expect(await meshACL.getIsAuthorized(peer2Adnl, now)).toBe(false);
        expect(await meshACL.getIsAuthorized(unknownAdnl, now)).toBe(true);

        const setNft = await meshACL.sendSetMode(owner.getSender(), {
            mode: MeshACLMode.NftGated,
            nftCollection: nftCollection.address,
        });
        expect(setNft.transactions).toHaveTransaction({
            from: owner.address,
            to: meshACL.address,
            success: true,
        });
        const nftInfo = await meshACL.getMeshInfo();
        expect(nftInfo.mode).toBe(MeshACLMode.NftGated);
        expect(nftInfo.nftCollection?.equals(nftCollection.address)).toBe(true);

        expect(await meshACL.getIsAuthorized(peer1Adnl, now)).toBe(true);
        expect(await meshACL.getIsAuthorized(unknownAdnl, now)).toBe(true);
        expect(await meshACL.getIsAuthorized(peer2Adnl, now)).toBe(false);

        await meshACL.sendRevokePeer(owner.getSender(), { adnlId: unknownAdnl });
        expect(await meshACL.getIsAuthorized(unknownAdnl, now)).toBe(false);

        const badMode = await meshACL.sendSetMode(owner.getSender(), {
            mode: 3,
            nftCollection: null,
        });
        expect(badMode.transactions).toHaveTransaction({
            from: owner.address,
            to: meshACL.address,
            success: false,
            exitCode: MeshACLErrors.InvalidMode,
        });

        const xfer = await meshACL.sendTransferOwnership(owner.getSender(), {
            queryId: 99n,
            newOwner: newOwner.address,
        });
        expect(xfer.transactions).toHaveTransaction({
            from: owner.address,
            to: meshACL.address,
            success: true,
        });
        expect((await meshACL.getMeshInfo()).owner.equals(newOwner.address)).toBe(true);

        const oldOwnerAttempt = await meshACL.sendSetMode(owner.getSender(), {
            mode: MeshACLMode.Whitelist,
            nftCollection: null,
        });
        expect(oldOwnerAttempt.transactions).toHaveTransaction({
            from: owner.address,
            to: meshACL.address,
            success: false,
            exitCode: MeshACLErrors.Unauthorized,
        });

        const newOwnerSetMode = await meshACL.sendSetMode(newOwner.getSender(), {
            mode: MeshACLMode.Whitelist,
            nftCollection: null,
        });
        expect(newOwnerSetMode.transactions).toHaveTransaction({
            from: newOwner.address,
            to: meshACL.address,
            success: true,
        });
        const finalInfo = await meshACL.getMeshInfo();
        expect(finalInfo.mode).toBe(MeshACLMode.Whitelist);
        expect(finalInfo.nftCollection).toBeNull();
    });

    it('supports 32-byte Buffer inputs for meshId, adnlId, and pubkey', async () => {
        const meshBuf = sha256_sync(Buffer.from('buffer-mesh', 'utf-8'));
        const adnlBuf = sha256_sync(Buffer.from('buffer-adnl', 'utf-8'));
        const pubBuf = sha256_sync(Buffer.from('buffer-pub', 'utf-8'));

        const bufContract = blockchain.openContract(
            MeshACL.createFromConfig(
                {
                    owner: owner.address,
                    meshId: meshBuf,
                    mode: MeshACLMode.Whitelist,
                },
                code,
            ),
        );
        await bufContract.sendDeploy(owner.getSender(), toNano('0.2'));
        await bufContract.sendAddPeer(owner.getSender(), {
            adnlId: adnlBuf,
            pubkey: pubBuf,
            meshIp: ipv4ToUint32('10.99.0.2'),
            roles: MeshACLRole.Member | MeshACLRole.Relay,
            expiresAt: 0n,
        });

        const info = await bufContract.getMeshInfo();
        expect(info.meshId).toBe(uint256ToBigInt(meshBuf));

        const peer = await bufContract.getPeer(adnlBuf);
        expect(peer.found).toBe(true);
        expect(peer.pubkey).toBe(uint256ToBigInt(pubBuf));
        expect(uint32ToIpv4(peer.meshIp)).toBe('10.99.0.2');
        expect(await bufContract.getIsAuthorized(adnlBuf, 1700000000)).toBe(true);
    });

    it('builds deterministic deployment StateInit and URI via deployMeshACL helper', async () => {
        const derivedId = deriveMeshIdFromName('ton-mesh-test');
        const { contract, artifact } = await buildMeshACLDeployment({
            owner: owner.address,
            meshId: derivedId,
            mode: MeshACLMode.Whitelist,
        });

        const expected = MeshACL.createFromConfig(
            {
                owner: owner.address,
                meshId: derivedId,
                mode: MeshACLMode.Whitelist,
                nftCollection: null,
            },
            code,
        );

        expect(contract.address.equals(expected.address)).toBe(true);
        expect(artifact.codeHashHex).toBe(code.hash().toString('hex'));
        expect(artifact.meshIdHex).toBe(derivedId.toString(16).padStart(64, '0'));
        expect(artifact.tonTransferUri.startsWith('ton://transfer/')).toBe(true);
    });

    it('allows owner-only Withdraw of excess balance above storage reserve', async () => {
        const opWithdraw = 0x10000007;
        const body = beginCell().storeUint(opWithdraw, 32).storeUint(42, 64).endCell();

        await owner.send({
            to: meshACL.address,
            value: toNano('1.0'),
            body: beginCell().endCell(),
        });

        const attackerAttempt = await attacker.send({
            to: meshACL.address,
            value: toNano('0.05'),
            body,
        });
        expect(attackerAttempt.transactions).toHaveTransaction({
            from: attacker.address,
            to: meshACL.address,
            success: false,
            exitCode: MeshACLErrors.Unauthorized,
        });

        const withdrawRes = await owner.send({
            to: meshACL.address,
            value: toNano('0.05'),
            body,
        });
        expect(withdrawRes.transactions).toHaveTransaction({
            from: owner.address,
            to: meshACL.address,
            success: true,
        });
        expect(withdrawRes.transactions).toHaveTransaction({
            from: meshACL.address,
            to: owner.address,
            success: true,
        });

        const state = await blockchain.getContract(meshACL.address);
        expect(state.balance).toBeGreaterThanOrEqual(toNano('0.049'));
        expect(state.balance).toBeLessThanOrEqual(toNano('0.051'));
    });
});
