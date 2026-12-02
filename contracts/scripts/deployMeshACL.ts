import * as fs from 'fs';
import * as path from 'path';
import { Address, beginCell, storeStateInit, toNano } from '@ton/core';
import { sha256_sync } from '@ton/crypto';
import { compileMeshACL, CompiledContract } from '../wrappers/compile';
import { MeshACL, MeshACLMode, uint256ToBigInt } from '../wrappers/MeshACL';

export type DeployMeshACLParams = {
    owner: Address;
    meshId: bigint | Buffer;
    mode?: number;
    nftCollection?: Address | null;
    workchain?: number;
    amount?: bigint;
    compiled?: CompiledContract;
};

export type MeshACLDeploymentArtifact = {
    contractName: 'MeshACL';
    tolkVersion: string;
    codeHashHex: string;
    codeBoc64: string;
    dataBoc64: string;
    stateInitBoc64: string;
    rawAddress: string;
    address: string;
    testnetAddress: string;
    owner: string;
    meshIdHex: string;
    mode: number;
    nftCollection: string | null;
    tonTransferUri: string;
    abiJson: Record<string, any>;
};

export function deriveMeshIdFromName(name: string): bigint {
    const hash = sha256_sync(Buffer.from(name, 'utf-8'));
    return uint256ToBigInt(hash);
}

export function parseMeshIdArg(meshIdArg?: string, meshNameArg?: string): bigint {
    if (meshIdArg) {
        const clean = meshIdArg.trim().toLowerCase().replace(/^0x/, '');
        if (!/^[0-9a-f]{1,64}$/.test(clean)) {
            throw new Error(`Invalid --mesh-id hex string: ${meshIdArg}`);
        }
        return BigInt('0x' + clean.padStart(64, '0'));
    }
    return deriveMeshIdFromName(meshNameArg ?? 'ton-mesh-default');
}

export async function buildMeshACLDeployment(
    params: DeployMeshACLParams,
): Promise<{ contract: MeshACL; artifact: MeshACLDeploymentArtifact }> {
    const compiled = params.compiled ?? (await compileMeshACL());
    const mode = params.mode ?? MeshACLMode.Whitelist;
    const meshIdBig = uint256ToBigInt(params.meshId);
    const nftCollection = params.nftCollection ?? null;
    const workchain = params.workchain ?? 0;
    const amount = params.amount ?? toNano('0.1');

    const contract = MeshACL.createFromConfig(
        {
            owner: params.owner,
            meshId: meshIdBig,
            mode,
            nftCollection,
        },
        compiled.code,
        workchain,
    );

    const init = contract.init!;
    const stateInitCell = beginCell().store(storeStateInit(init)).endCell();
    const stateInitBoc = stateInitCell.toBoc();
    const stateInitBoc64 = stateInitBoc.toString('base64');
    const stateInitBocUrl = stateInitBoc.toString('base64url');
    const dataBoc64 = init.data.toBoc().toString('base64');

    const bounceable = contract.address.toString({ bounceable: true, testOnly: false });
    const testnetBounceable = contract.address.toString({ bounceable: true, testOnly: true });
    const nonBounceable = contract.address.toString({ bounceable: false, testOnly: false });

    const tonTransferUri = `ton://transfer/${nonBounceable}?amount=${amount.toString()}&init=${stateInitBocUrl}`;

    const artifact: MeshACLDeploymentArtifact = {
        contractName: 'MeshACL',
        tolkVersion: compiled.tolkVersion,
        codeHashHex: compiled.codeHashHex,
        codeBoc64: compiled.codeBoc64,
        dataBoc64,
        stateInitBoc64,
        rawAddress: contract.address.toRawString(),
        address: bounceable,
        testnetAddress: testnetBounceable,
        owner: params.owner.toString({ bounceable: true }),
        meshIdHex: meshIdBig.toString(16).padStart(64, '0'),
        mode,
        nftCollection: nftCollection ? nftCollection.toString({ bounceable: true }) : null,
        tonTransferUri,
        abiJson: compiled.abiJson,
    };

    return { contract, artifact };
}

function getArgValue(args: string[], flag: string): string | undefined {
    const idx = args.indexOf(flag);
    if (idx === -1 || idx + 1 >= args.length) {
        return undefined;
    }
    return args[idx + 1];
}

function hasFlag(args: string[], flag: string): boolean {
    return args.includes(flag);
}

function printUsage(): void {
    console.log(
        [
            'Usage: ts-node scripts/deployMeshACL.ts [options]',
            '',
            'Options:',
            '  --owner <address>           Owner TON address (required to build StateInit)',
            '  --mesh-id <hex>             32-byte hex Mesh ID (optional)',
            '  --mesh-name <name>          Human-readable mesh name hashed via SHA-256 (default: ton-mesh-default)',
            '  --mode <0|1|2>              0=Whitelist, 1=OpenWithRevocation, 2=NftGated (default: 0)',
            '  --nft-collection <address>  Optional NFT collection address for mode 2',
            '  --amount <ton>              Initial TON amount for deployment URI (default: 0.1)',
            '  --workchain <0|-1>          Target workchain (default: 0)',
            '  --out <file>                Output JSON path (default: build/mesh_acl.deploy.json)',
            '  --help                      Show this help text',
        ].join('\n'),
    );
}

async function main(): Promise<void> {
    const args = process.argv.slice(2);
    if (hasFlag(args, '--help') || hasFlag(args, '-h')) {
        printUsage();
        return;
    }

    const compiled = await compileMeshACL();
    const defaultBuildDir = path.resolve(__dirname, '..', 'build');
    fs.mkdirSync(defaultBuildDir, { recursive: true });

    const ownerArg = getArgValue(args, '--owner') ?? process.env.MESH_OWNER;
    if (!ownerArg) {
        const compiledPath = path.join(defaultBuildDir, 'mesh_acl.compiled.json');
        fs.writeFileSync(
            compiledPath,
            JSON.stringify(
                {
                    contractName: 'MeshACL',
                    tolkVersion: compiled.tolkVersion,
                    codeHashHex: compiled.codeHashHex,
                    codeBoc64: compiled.codeBoc64,
                    abiJson: compiled.abiJson,
                },
                null,
                2,
            ),
            'utf-8',
        );
        console.log(`Compiled mesh_acl.tolk (Tolk v${compiled.tolkVersion})`);
        console.log(`Code hash : ${compiled.codeHashHex}`);
        console.log(`Saved     : ${compiledPath}`);
        console.log('');
        console.log('Pass --owner <TON_ADDRESS> to generate StateInit BOC and deployment URI.');
        return;
    }

    const owner = Address.parse(ownerArg);
    const meshId = parseMeshIdArg(
        getArgValue(args, '--mesh-id') ?? process.env.MESH_ID,
        getArgValue(args, '--mesh-name') ?? process.env.MESH_NAME,
    );
    const modeStr = getArgValue(args, '--mode') ?? process.env.MESH_MODE ?? '0';
    const mode = Number(modeStr);
    if (!Number.isInteger(mode) || mode < 0 || mode > 2) {
        throw new Error(`Invalid --mode "${modeStr}": expected 0, 1, or 2`);
    }

    const nftArg = getArgValue(args, '--nft-collection') ?? process.env.MESH_NFT_COLLECTION;
    const nftCollection = nftArg ? Address.parse(nftArg) : null;
    const amount = toNano(getArgValue(args, '--amount') ?? '0.1');
    const workchain = Number(getArgValue(args, '--workchain') ?? '0');

    const { artifact } = await buildMeshACLDeployment({
        owner,
        meshId,
        mode,
        nftCollection,
        workchain,
        amount,
        compiled,
    });

    const outPath = path.resolve(
        getArgValue(args, '--out') ?? path.join(defaultBuildDir, 'mesh_acl.deploy.json'),
    );
    fs.mkdirSync(path.dirname(outPath), { recursive: true });
    fs.writeFileSync(outPath, JSON.stringify(artifact, null, 2), 'utf-8');

    console.log(`Compiled mesh_acl.tolk (Tolk v${artifact.tolkVersion})`);
    console.log(`Code hash       : ${artifact.codeHashHex}`);
    console.log(`Contract (raw)  : ${artifact.rawAddress}`);
    console.log(`Contract (main) : ${artifact.address}`);
    console.log(`Contract (test) : ${artifact.testnetAddress}`);
    console.log(`Mesh ID         : 0x${artifact.meshIdHex}`);
    console.log(`Mode            : ${artifact.mode}`);
    console.log(`Artifact JSON   : ${outPath}`);
    console.log(`Deploy URI      : ${artifact.tonTransferUri}`);
}

if (require.main === module) {
    main().catch((err) => {
        console.error(err);
        process.exit(1);
    });
}
