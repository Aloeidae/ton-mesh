import * as fs from 'fs';
import * as path from 'path';
import { Cell } from '@ton/core';
import { runTolkCompiler, TolkResultSuccess } from '@ton/tolk-js';

export type CompiledContract = {
    code: Cell;
    codeBoc64: string;
    codeHashHex: string;
    fiftCode: string;
    abiJson: Record<string, any>;
    tolkVersion: string;
};

const CONTRACTS_DIR = path.resolve(__dirname, '..', 'contracts');

export async function compileTolkContract(
    entrypointFileName = 'mesh_acl.tolk',
): Promise<CompiledContract> {
    const result = await runTolkCompiler({
        entrypointFileName,
        fsReadCallback: (relPath: string) => {
            const fullPath = path.resolve(CONTRACTS_DIR, relPath);
            return fs.readFileSync(fullPath, 'utf-8');
        },
    });

    if (result.status === 'error') {
        throw new Error(`Tolk compilation failed for ${entrypointFileName}:\n${result.message}`);
    }

    const ok: TolkResultSuccess = result;
    const code = Cell.fromBoc(Buffer.from(ok.codeBoc64, 'base64'))[0];

    return {
        code,
        codeBoc64: ok.codeBoc64,
        codeHashHex: ok.codeHashHex.toLowerCase(),
        fiftCode: ok.fiftCode,
        abiJson: ok.abiJson,
        tolkVersion: ok.tolkVersion,
    };
}

export async function compileMeshACL(): Promise<CompiledContract> {
    return compileTolkContract('mesh_acl.tolk');
}
