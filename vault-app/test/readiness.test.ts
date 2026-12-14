import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { concat, encodeAbiParameters, encodePacked, getCreate2Address, keccak256, type Address, type Hex } from 'viem';

import {
  ACCOUNT_V2_ABI,
  buildHybridEip1271TypedData,
  buildHybridUserOpTypedData,
  buildMultisigConfig,
  computeCounterfactualVaultAddress,
  computePqEip1271Message,
  computePqUserOpMessage,
  CREATE2_DEPLOYER,
  ENTRY_POINT_V07,
  SENDER_CREATOR_V07,
  EXPECTED_CODE_HASHES,
  parseBatchCallsJson,
  V2_CONTRACTS,
  validateEndpointUrl,
  ZERO_ADDRESS,
} from '../src/chains';
import { ZK_ACE_ACCOUNT_V2_CREATION_CODE } from '../src/account-bytecode';
import {
  createCheckingReadiness,
  getVaultAccessPolicy,
  verifyChainReadiness,
  type ReadOnlyRpcClient,
} from '../src/readiness';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, '../..');

function readArtifact(name: string) {
  return JSON.parse(
    fs.readFileSync(path.resolve(repoRoot, process.env.FOUNDRY_OUT || "contracts/out", `${name}.sol/${name}.json`), 'utf8'),
  );
}

function getPatchedFactoryRuntimeCode(): Hex {
  const art = readArtifact('ZkAceAccountFactoryV2');
  const immRefs = art.deployedBytecode.immutableReferences as Record<
    string,
    Array<{ start: number; length: number }>
  >;
  const keys = Object.keys(immRefs).sort((a, b) => Number(a) - Number(b));
  const raw = Buffer.from(art.deployedBytecode.object.slice(2), 'hex');
  const vals = [ENTRY_POINT_V07, V2_CONTRACTS.sphincsC7Validator];
  keys.forEach((k, idx) => {
    const buf = Buffer.from(vals[idx].slice(2).toLowerCase().padStart(64, '0'), 'hex');
    for (const { start } of immRefs[k]) buf.copy(raw, start);
  });
  return `0x${raw.toString('hex')}` as Hex;
}

function getPatchedMultisigRuntimeCode(): Hex {
  const art = readArtifact('PqMultisigValidator');
  const immRefs = art.deployedBytecode.immutableReferences as Record<
    string,
    Array<{ start: number; length: number }>
  >;
  const keys = Object.keys(immRefs).sort((a, b) => Number(a) - Number(b));
  const raw = Buffer.from(art.deployedBytecode.object.slice(2), 'hex');
  const vals = [
    Buffer.from(V2_CONTRACTS.sphincsC7Validator.slice(2).toLowerCase().padStart(64, '0'), 'hex'),
    Buffer.from((3704n).toString(16).padStart(64, '0'), 'hex'),
  ];
  keys.forEach((k, idx) => {
    for (const { start } of immRefs[k]) vals[idx].copy(raw, start);
  });
  return `0x${raw.toString('hex')}` as Hex;
}

// Deterministic mock bytecodes whose hashes we inject via synthetic or real code
const SPHINCS_RUNTIME = readArtifact('SphincsC7Validator').deployedBytecode.object as Hex;
const STARK_RUNTIME = readArtifact('StarkVerifierV2').deployedBytecode.object as Hex;
const MULTISIG_RUNTIME = getPatchedMultisigRuntimeCode();
const FACTORY_RUNTIME = getPatchedFactoryRuntimeCode();

// Helper that checks all 6 fail-closed access booleans are strictly false
function expectStrictlyFailedClosed(
  policy: ReturnType<typeof getVaultAccessPolicy>,
) {
  expect(policy.depositsEnabled).toBe(false);
  expect(policy.canDisplayDepositAddress).toBe(false);
  expect(policy.canRenderQr).toBe(false);
  expect(policy.canReceive).toBe(false);
  expect(policy.canSend).toBe(false);
  expect(policy.canExecuteSecurityTx).toBe(false);
  expect(policy.blockReason.length).toBeGreaterThan(10);
}

function makeMockClient(overrides: {
  chainId?: number;
  codes?: Partial<Record<string, Hex | undefined>>;
  factoryEntryPoint?: Address;
  factoryDefaultValidator?: Address;
  throwRpc?: Error;
}): ReadOnlyRpcClient {
  return {
    getChainId: async () => {
      if (overrides.throwRpc) throw overrides.throwRpc;
      return overrides.chainId ?? 42161;
    },
    getCode: async ({ address }) => {
      if (overrides.throwRpc) throw overrides.throwRpc;
      const key = address.toLowerCase();
      if (overrides.codes && key in overrides.codes) {
        return overrides.codes[key];
      }
      return '0x';
    },
    readContract: async ({ functionName }) => {
      if (overrides.throwRpc) throw overrides.throwRpc;
      if (functionName === 'entryPoint') return overrides.factoryEntryPoint ?? ENTRY_POINT_V07;
      return overrides.factoryDefaultValidator ?? V2_CONTRACTS.sphincsC7Validator;
    },
  };
}

describe('ZK-ACE v2 Compiled Artifact Bytecode Hash Integrity', () => {
  it('matches exact Solc runtime hashes for SphincsC7Validator, StarkVerifierV2, PqMultisigValidator, and immutable-patched FactoryV2', () => {
    expect(keccak256(SPHINCS_RUNTIME)).toBe(EXPECTED_CODE_HASHES.sphincsC7Validator);
    expect(keccak256(STARK_RUNTIME)).toBe(EXPECTED_CODE_HASHES.starkVerifierV2);
    expect(keccak256(MULTISIG_RUNTIME)).toBe(EXPECTED_CODE_HASHES.pqMultisigValidator);
    expect(keccak256(FACTORY_RUNTIME)).toBe(EXPECTED_CODE_HASHES.factoryV2);
  });

  it('embeds exact ZkAceAccountV2 creation code and derives separated Pure-PQ vs 2-of-2 Hybrid CREATE2 addresses', () => {
    const accountArt = readArtifact('ZkAceAccountV2');
    expect(ZK_ACE_ACCOUNT_V2_CREATION_CODE.toLowerCase()).toBe(
      (accountArt.bytecode.object as string).toLowerCase(),
    );

    const sampleIdCom = ('0x' + '11'.repeat(16) + '22'.repeat(16)) as Hex;
    const guardianA = '0x70997970C51812dc3A010C7d01b50e0d17dc79C8' as Address;
    const guardianB = '0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC' as Address;

    const pureAddr = computeCounterfactualVaultAddress(
      V2_CONTRACTS.sphincsC7Validator,
      sampleIdCom,
      0n,
      V2_CONTRACTS.factoryV2,
      ZERO_ADDRESS,
    );
    const hybridAddrA = computeCounterfactualVaultAddress(
      V2_CONTRACTS.sphincsC7Validator,
      sampleIdCom,
      0n,
      V2_CONTRACTS.factoryV2,
      guardianA,
    );
    const hybridAddrB = computeCounterfactualVaultAddress(
      V2_CONTRACTS.sphincsC7Validator,
      sampleIdCom,
      0n,
      V2_CONTRACTS.factoryV2,
      guardianB,
    );

    // Cross-check Pure-PQ CREATE2 formula directly against compiled artifact bytecode
    const expectedSalt = keccak256(
      encodePacked(
        ['address', 'bytes32', 'address', 'uint256'],
        [V2_CONTRACTS.sphincsC7Validator, sampleIdCom, ZERO_ADDRESS, 0n],
      ),
    );
    const expectedInitHash = keccak256(
      concat([
        accountArt.bytecode.object as Hex,
        encodeAbiParameters(
          [{ type: 'address' }, { type: 'address' }, { type: 'bytes32' }, { type: 'address' }],
          [ENTRY_POINT_V07, V2_CONTRACTS.sphincsC7Validator, sampleIdCom, ZERO_ADDRESS],
        ),
      ]),
    );
    expect(pureAddr).toBe(
      getCreate2Address({
        from: V2_CONTRACTS.factoryV2,
        salt: expectedSalt,
        bytecodeHash: expectedInitHash,
      }),
    );

    // Pure-PQ and 2-of-2 Hybrid addresses must be strictly distinct
    expect(hybridAddrA).not.toBe(pureAddr);
    expect(hybridAddrB).not.toBe(hybridAddrA);
    expect(hybridAddrB).not.toBe(pureAddr);

    // Account-scoped PQ UserOp / EIP-1271 context binding & EIP-712 typed data structure
    const sampleOpHash = ('0x' + 'ab'.repeat(32)) as Hex;
    const pqMsg0 = computePqUserOpMessage(hybridAddrA, guardianA, 0n, sampleOpHash);
    const pqMsgAfterSunset = computePqUserOpMessage(hybridAddrA, ZERO_ADDRESS, 1n, sampleOpHash);
    expect(pqMsg0).toBe(
      keccak256(
        encodePacked(
          ['string', 'address', 'address', 'uint64', 'bytes32'],
          ['ZK-ACE:ACCOUNT-OP:v2', hybridAddrA, guardianA, 0n, sampleOpHash],
        ),
      ),
    );
    expect(pqMsgAfterSunset).not.toBe(pqMsg0);
    expect(computePqEip1271Message(guardianA, 0n, sampleOpHash)).not.toBe(
      computePqEip1271Message(ZERO_ADDRESS, 1n, sampleOpHash),
    );

    const typedData = buildHybridUserOpTypedData({
      chainId: 42161,
      vaultAddress: hybridAddrA,
      userOpHash: sampleOpHash,
      zkNonce: 7n,
      authEpoch: 2n,
    });
    expect(typedData.domain.name).toBe('ZK-ACE Vault');
    expect(typedData.domain.version).toBe('2');
    expect(typedData.domain.chainId).toBe(42161);
    expect(typedData.domain.verifyingContract).toBe(hybridAddrA);
    expect(typedData.primaryType).toBe('HybridUserOp');
    expect(typedData.message).toEqual({
      userOpHash: sampleOpHash,
      zkNonce: '7',
      authEpoch: '2',
    });

    const td1271 = buildHybridEip1271TypedData({
      chainId: 42161,
      vaultAddress: hybridAddrA,
      hash: sampleOpHash,
      authEpoch: 2n,
    });
    expect(td1271.primaryType).toBe('HybridEip1271');
    expect(td1271.message).toEqual({ hash: sampleOpHash, authEpoch: '2' });

    const abiNames = ACCOUNT_V2_ABI.map((item) => item.name);
    expect(abiNames).toContain('executeBatch');
    expect(abiNames).toContain('isValidSignature');

    // Multisig sorting & canonical idCom + Safe Transaction Builder batch JSON parsing
    const s0 = ('0x' + '11'.repeat(32)) as Hex;
    const s1 = ('0x' + '22'.repeat(32)) as Hex;
    const s2 = ('0x' + '33'.repeat(32)) as Hex;
    const msCfg = buildMultisigConfig(2, [s2, s0, s1]);
    expect(msCfg.sortedSigners).toEqual([s0, s1, s2]);
    expect(msCfg.multisigIdCom).toHaveLength(66);

    const parsedBatch = parseBatchCallsJson(
      JSON.stringify({
        transactions: [
          { to: '0x2222222222222222222222222222222222222222', value: '0', data: '0x095ea7b3' },
          { to: '0x3333333333333333333333333333333333333333', value: '100', data: '0x' },
        ],
      }),
      pureAddr,
    );
    expect(parsedBatch).toHaveLength(2);
    expect(parsedBatch[1].value).toBe(100n);
    expect(() =>
      parseBatchCallsJson(JSON.stringify([{ to: pureAddr, value: '0', data: '0x' }]), pureAddr),
    ).toThrow('targets the vault itself');

    // Endpoint URL validation rejects remote plain HTTP, javascript:, data:, and embedded creds
    expect(validateEndpointUrl('https://arb1.arbitrum.io/rpc')).toBe('https://arb1.arbitrum.io/rpc');
    expect(validateEndpointUrl('http://127.0.0.1:8545')).toBe('http://127.0.0.1:8545/');
    expect(() => validateEndpointUrl('http://evil.example/rpc')).toThrow();
    expect(() => validateEndpointUrl('javascript:alert(1)')).toThrow();
    expect(() => validateEndpointUrl('https://user:pass@rpc.example')).toThrow();
  });
});

describe('ZK-ACE v2 Fail-Closed On-Chain Readiness Policy', () => {
  it('fails closed during initial checking state for both schemes', () => {
    const checking = createCheckingReadiness(42161);
    expectStrictlyFailedClosed(getVaultAccessPolicy(checking, 'sphincs-c7', 'Arbitrum One'));
    expectStrictlyFailedClosed(getVaultAccessPolicy(checking, 'stark-v2', 'Arbitrum One'));
  });

  it('fails closed when v2 factory and validators are missing (current mainnet state)', async () => {
    const client = makeMockClient({
      chainId: 42161,
      codes: {
        // Only canonical dependencies exist; v2 contracts return '0x'
        [V2_CONTRACTS.factoryV2.toLowerCase()]: '0x',
        [V2_CONTRACTS.sphincsC7Validator.toLowerCase()]: '0x',
        [V2_CONTRACTS.starkVerifierV2.toLowerCase()]: '0x',
      },
    });
    const report = await verifyChainReadiness(client, 42161);
    expect(report.status).toBe('preview-only');
    expectStrictlyFailedClosed(getVaultAccessPolicy(report, 'sphincs-c7', 'Arbitrum One'));
    expectStrictlyFailedClosed(getVaultAccessPolicy(report, 'stark-v2', 'Arbitrum One'));
  });

  it('fails closed when factory bytecode is spoofed or tampered', async () => {
    const tamperedFactory = (FACTORY_RUNTIME.slice(0, -2) + 'ff') as Hex;
    const client = makeMockClient({
      chainId: 42161,
      codes: {
        [V2_CONTRACTS.factoryV2.toLowerCase()]: tamperedFactory,
        [V2_CONTRACTS.sphincsC7Validator.toLowerCase()]: SPHINCS_RUNTIME,
        [V2_CONTRACTS.starkVerifierV2.toLowerCase()]: STARK_RUNTIME,
      },
    });
    const report = await verifyChainReadiness(client, 42161);
    expect(report.factoryV2.hasCode).toBe(true);
    expect(report.factoryV2.bytecodeMatched).toBe(false);
    expect(report.status).toBe('preview-only');
    expectStrictlyFailedClosed(getVaultAccessPolicy(report, 'sphincs-c7', 'Arbitrum One'));
    expectStrictlyFailedClosed(getVaultAccessPolicy(report, 'stark-v2', 'Arbitrum One'));
  });

  it('fails closed when factory immutables do not match expected EntryPoint or defaultValidator', async () => {
    const client = makeMockClient({
      chainId: 42161,
      codes: {
        [V2_CONTRACTS.factoryV2.toLowerCase()]: FACTORY_RUNTIME,
        [V2_CONTRACTS.sphincsC7Validator.toLowerCase()]: SPHINCS_RUNTIME,
      },
      factoryDefaultValidator: '0x000000000000000000000000000000000000dEaD',
    });
    const report = await verifyChainReadiness(client, 42161);
    expect(report.factoryImmutablesVerified).toBe(false);
    expect(report.status).toBe('preview-only');
    expectStrictlyFailedClosed(getVaultAccessPolicy(report, 'sphincs-c7', 'Arbitrum One'));
  });

  it('fails closed on RPC chainId mismatch', async () => {
    const client = makeMockClient({
      chainId: 8453, // Base instead of Arbitrum 42161
      codes: {
        [V2_CONTRACTS.factoryV2.toLowerCase()]: FACTORY_RUNTIME,
        [V2_CONTRACTS.sphincsC7Validator.toLowerCase()]: SPHINCS_RUNTIME,
      },
    });
    const report = await verifyChainReadiness(client, 42161);
    expect(report.chainIdMatched).toBe(false);
    expect(report.status).toBe('preview-only');
    expectStrictlyFailedClosed(getVaultAccessPolicy(report, 'sphincs-c7', 'Arbitrum One'));
  });

  it('fails closed on RPC network error / timeout', async () => {
    const client = makeMockClient({
      throwRpc: new Error('HTTP 503 RPC timeout'),
    });
    const report = await verifyChainReadiness(client, 42161);
    expect(report.status).toBe('preview-only');
    expect(report.rpcError).toContain('HTTP 503');
    expectStrictlyFailedClosed(getVaultAccessPolicy(report, 'sphincs-c7', 'Arbitrum One'));
    expectStrictlyFailedClosed(getVaultAccessPolicy(report, 'stark-v2', 'Arbitrum One'));
  });

  it('fails closed when EntryPoint v0.7 or CREATE2 deployer is missing/mismatched even if v2 contracts match', async () => {
    const client = makeMockClient({
      chainId: 42161,
      codes: {
        [ENTRY_POINT_V07.toLowerCase()]: '0x6000', // mismatched bytecode!
        [CREATE2_DEPLOYER.toLowerCase()]: '0x',   // missing!
        [V2_CONTRACTS.factoryV2.toLowerCase()]: FACTORY_RUNTIME,
        [V2_CONTRACTS.sphincsC7Validator.toLowerCase()]: SPHINCS_RUNTIME,
        [V2_CONTRACTS.starkVerifierV2.toLowerCase()]: STARK_RUNTIME,
      },
    });
    const report = await verifyChainReadiness(client, 42161);
    expect(report.entryPoint.bytecodeMatched).toBe(false);
    expect(report.create2Deployer.bytecodeMatched).toBe(false);
    expect(report.factoryV2.bytecodeMatched).toBe(true);
    expect(report.sphincsC7Validator.bytecodeMatched).toBe(true);
    expect(report.status).toBe('preview-only');
    expectStrictlyFailedClosed(getVaultAccessPolicy(report, 'sphincs-c7', 'Arbitrum One'));
    expectStrictlyFailedClosed(getVaultAccessPolicy(report, 'stark-v2', 'Arbitrum One'));
  });

  it('fails closed for STARK v2 independently when only SPHINCS- C7 passes verification (and vice versa)', () => {
    const partialReport = {
      ...createCheckingReadiness(42161),
      status: 'verified' as const,
      chainIdMatched: true,
      chainIdObserved: 42161,
      entryPoint: {
        address: ENTRY_POINT_V07,
        expectedCodeHash: EXPECTED_CODE_HASHES.entryPointV07,
        observedCodeHash: EXPECTED_CODE_HASHES.entryPointV07,
        hasCode: true,
        bytecodeMatched: true,
      },
      create2Deployer: {
        address: CREATE2_DEPLOYER,
        expectedCodeHash: EXPECTED_CODE_HASHES.create2Deployer,
        observedCodeHash: EXPECTED_CODE_HASHES.create2Deployer,
        hasCode: true,
        bytecodeMatched: true,
      },
      factoryV2: {
        address: V2_CONTRACTS.factoryV2,
        expectedCodeHash: EXPECTED_CODE_HASHES.factoryV2,
        observedCodeHash: EXPECTED_CODE_HASHES.factoryV2,
        hasCode: true,
        bytecodeMatched: true,
      },
      factoryImmutablesVerified: true,
      sphincsC7Validator: {
        address: V2_CONTRACTS.sphincsC7Validator,
        expectedCodeHash: EXPECTED_CODE_HASHES.sphincsC7Validator,
        observedCodeHash: EXPECTED_CODE_HASHES.sphincsC7Validator,
        hasCode: true,
        bytecodeMatched: true,
      },
      schemeVerified: {
        'sphincs-c7': true,
        'stark-v2': false,
        'pq-multisig': false,
      },
      reasons: ['StarkVerifierV2 is not deployed on this chain.'],
    };

    // Default pre-audit release gate MUST keep public mainnets fail-closed EVEN when bytecode matches!
    const preAuditPublicPolicy = getVaultAccessPolicy(partialReport, 'sphincs-c7', 'Arbitrum One');
    expectStrictlyFailedClosed(preAuditPublicPolicy);
    expect(preAuditPublicPolicy.modeLabel).toContain('Pre-Audit Gate');

    // Local developer fork RPC unlocks verified scheme without activating public mainnets
    const localForkPolicy = getVaultAccessPolicy(partialReport, 'sphincs-c7', 'Arbitrum One', {
      isLocalRpc: true,
    });
    expect(localForkPolicy.depositsEnabled).toBe(true);
    expectStrictlyFailedClosed(
      getVaultAccessPolicy(partialReport, 'stark-v2', 'Arbitrum One', { isLocalRpc: true }),
    );

    // Once external audit release gate is explicitly enabled, verified schemes unlock while unverified schemes stay closed
    const sphincsPolicy = getVaultAccessPolicy(partialReport, 'sphincs-c7', 'Arbitrum One', {
      releaseEnabled: true,
    });
    expect(sphincsPolicy.depositsEnabled).toBe(true);
    expect(sphincsPolicy.canDisplayDepositAddress).toBe(true);
    expect(sphincsPolicy.canRenderQr).toBe(true);
    expect(sphincsPolicy.canSend).toBe(true);

    // STARK v2 and PqMultisig MUST still fail closed completely!
    const starkPolicy = getVaultAccessPolicy(partialReport, 'stark-v2', 'Arbitrum One', {
      releaseEnabled: true,
    });
    expectStrictlyFailedClosed(starkPolicy);
    const msPolicy = getVaultAccessPolicy(partialReport, 'pq-multisig', 'Arbitrum One', {
      releaseEnabled: true,
    });
    expectStrictlyFailedClosed(msPolicy);
  });
});

describe('Static HTML Initial Fail-Closed & Preview Copy Guardrails', () => {
  it('vault-app/index.html boots fail-closed with locked Send/Receive, hidden Copy/Explorer, and no deposit prompt', () => {
    const html = fs.readFileSync(path.join(repoRoot, 'vault-app/index.html'), 'utf8');
    expect(html).toContain('id="btn-send" disabled');
    expect(html).toContain('id="btn-receive" disabled');
    expect(html).toContain('id="btn-copy-addr" style="display:none" disabled');
    expect(html).toContain('id="btn-copy-receive" style="display:none" disabled');
    expect(html).toContain('id="modal-eip1271"');
    expect(html).toContain('id="modal-airgap"');
    expect(html).toContain('id="screen-watch"');
    expect(html).toContain('id="send-batch-fields"');
    expect(html).toContain('id="custom-paymaster-input"');
    expect(html).toContain('Do NOT send real funds');
    expect(html).not.toContain('Send any token on Arbitrum One');
    expect(html).not.toContain('Send ETH or ERC-20 tokens on Arbitrum One');
  });

  it('vault-app/index.html enforces strict CSP, zero external font requests, and zero innerHTML across vault-app/src', () => {
    const html = fs.readFileSync(path.join(repoRoot, 'vault-app/index.html'), 'utf8');
    expect(html).toContain('http-equiv="Content-Security-Policy"');
    expect(html).toContain("object-src 'none'");
    expect(html).not.toContain('fonts.googleapis.com');
    expect(html).not.toContain('fonts.gstatic.com');

    const srcDir = path.join(repoRoot, 'vault-app/src');
    for (const file of fs.readdirSync(srcDir)) {
      if (!file.endsWith('.ts')) continue;
      const src = fs.readFileSync(path.join(srcDir, file), 'utf8');
      expect(src, `${file} must not use innerHTML`).not.toContain('innerHTML');
    }
  });

  it('website/index.html clearly labels all 4 mainnet networks as Preview Only with deposits disabled', () => {
    const html = fs.readFileSync(path.join(repoRoot, 'website/index.html'), 'utf8');
    expect(html).toContain('Mainnet networks are currently Preview Only');
    expect(html).toContain('Do Not Send Real Funds Yet');
    expect(html).toContain('Preview Only · Deposits Disabled');
    expect(html).not.toContain('Launch Vault');
    expect(html).not.toContain('Open Vault App');
  });
});

it('requires the actual SenderCreator even when EntryPoint and all v2 components match', async () => {
  const fixture = (file: string) => fs.readFileSync(path.join(repoRoot, 'vault-app/scripts/fixtures', file + '-runtime.hex'), 'utf8').trim() as Hex;
  const codes = {
    [ENTRY_POINT_V07.toLowerCase()]: fixture('entrypoint-v07'),
    [CREATE2_DEPLOYER.toLowerCase()]: fixture('create2-deployer'),
    [V2_CONTRACTS.factoryV2.toLowerCase()]: FACTORY_RUNTIME,
    [V2_CONTRACTS.sphincsC7Validator.toLowerCase()]: SPHINCS_RUNTIME,
    [V2_CONTRACTS.starkVerifierV2.toLowerCase()]: STARK_RUNTIME,
    [V2_CONTRACTS.pqMultisigValidator.toLowerCase()]: MULTISIG_RUNTIME,
  };
  for (const code of [undefined, '0x1234', fixture('sender-creator-v07')]) {
    const client = makeMockClient({ codes: { ...codes, [SENDER_CREATOR_V07.toLowerCase()]: code } });
    const report = await verifyChainReadiness(client, 42161);
    const ok = code === fixture('sender-creator-v07');
    expect(Object.values(report.schemeVerified)).toEqual([ok,ok,ok]);
    expectStrictlyFailedClosed(getVaultAccessPolicy(report, 'sphincs-c7', 'Arbitrum One'));
    expect(getVaultAccessPolicy(report, 'sphincs-c7', 'Arbitrum One', { isLocalRpc: true }).canSend).toBe(ok);
  }
});
