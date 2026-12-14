import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { encodeAbiParameters, keccak256, type Address } from 'viem';
import { readArtifact } from '../scripts/artifacts-v2.mjs';

// @ts-expect-error Pure browser ES module imported directly for unit testing
import {
  assessQuantumReadiness,
  buildPreviewMigrationPlan, builderForReport, exampleSafe, teamSummary, compareBuilder,
  buildSafeTxBuilderPreview,
  decodeAddressArray,
  decodeSafeGuardConfig,
  decodeString,
  decodeUint256,
  EXPECTED_CODE_HASHES,
  extractAddressFromSlot,
  keccak256Hex,
  validateRpcUrl,
  readModules, scanTarget, SELECTORS, SENTINEL_MODULES, SLOTS,
  ZERO_ADDRESS,
  ZK_ACE_V2,
} from '../../website/public/scanner.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, '../..');

describe('Safe & Protocol Quantum X-Ray Scanner (Pure Unit & Security Guardrails)', () => {
  it('enforces strict CSP, zero innerHTML, zero external fonts, and read-only wording in scanner.html / scanner.js', () => {
    const html = fs.readFileSync(path.join(repoRoot, 'website/public/scanner.html'), 'utf8');
    const js = fs.readFileSync(path.join(repoRoot, 'website/public/scanner.js'), 'utf8');

    expect(html).toContain('http-equiv="Content-Security-Policy"');
    expect(html).toContain("script-src 'self'");
    expect(html).toContain("form-action 'none'");
    expect(html).not.toContain('fonts.googleapis.com');
    expect(html).toContain('Pre-Audit');
    expect(html).toContain('Preview Only');

    expect(js).not.toContain('innerHTML');
    expect(js).not.toContain('eth_sendTransaction');
    expect(js).not.toContain('eth_requestAccounts');
  });

  it('decodes real Solidity ABI outputs for getOwners, VERSION, getThreshold, and ZkAceSafeGuard.configs', () => {
    const owners = [
      '0x1111111111111111111111111111111111111111',
      '0x2222222222222222222222222222222222222222',
    ] as const;
    const ownersEncoded = encodeAbiParameters([{ type: 'address[]' }], [owners]);
    expect(decodeAddressArray(ownersEncoded)).toEqual(owners);

    const verEncoded = encodeAbiParameters([{ type: 'string' }], ['1.4.1']);
    expect(decodeString(verEncoded)).toBe('1.4.1');

    const threshEncoded = encodeAbiParameters([{ type: 'uint256' }], [2n]);
    expect(decodeUint256(threshEncoded)).toBe(2n);

    const idCom = ('0x' + 'ab'.repeat(32)) as `0x${string}`;
    const cfgEncoded = encodeAbiParameters(
      [{ type: 'address' }, { type: 'uint64' }, { type: 'bool' }, { type: 'bytes32' }],
      [ZK_ACE_V2.sphincsC7Validator as `0x${string}`, 3n, true, idCom],
    );
    expect(decodeSafeGuardConfig(cfgEncoded)).toEqual({
      validator: ZK_ACE_V2.sphincsC7Validator.toLowerCase(),
      pqEpoch: '3',
      active: true,
      idCom,
    });

    expect(
      extractAddressFromSlot('0x00000000000000000000000029fcb43b46531bca003ddc8fcb67ffe91900c762'),
    ).toBe('0x29fcb43b46531bca003ddc8fcb67ffe91900c762');
  });

  it('grades exposed EOAs, quantum-drainable Safes, module-bypass Safes, hardened Safes, and ERC-1967 proxies accurately', () => {
    // 1. Exposed EOA -> Grade F
    const exposedEoa = assessQuantumReadiness({ kind: 'eoa', txCount: 12 });
    expect(exposedEoa.grade).toBe('F');

    // 2. Dormant EOA -> Grade C
    const dormantEoa = assessQuantumReadiness({ kind: 'eoa', txCount: 0 });
    expect(dormantEoa.grade).toBe('C');

    // 3. Drainable 2-of-3 Safe (2 exposed owners >= threshold 2, no guard) -> Grade F + critical
    const drainableSafe = assessQuantumReadiness({
      kind: 'safe',
      safe: {
        version: '1.4.1', nonce: '3',
        threshold: 2,
        guard: ZERO_ADDRESS,
        modules: [],
        modulesComplete: true,
        zkAceGuardConfig: null,
        owners: [
          { address: '0x1', isContract: false, txCount: 5, pubkeyExposed: true },
          { address: '0x2', isContract: false, txCount: 2, pubkeyExposed: true },
          { address: '0x3', isContract: false, txCount: 0, pubkeyExposed: false },
        ],
      },
    });
    expect(drainableSafe.grade).toBe('F');
    expect(drainableSafe.findings.some((f: any) => f.severity === 'critical')).toBe(true);

    // 4. Hardened Safe with active ZkAceSafeGuard, verified runtime code, and 0 modules -> Grade A+
    const hardenedSafe = assessQuantumReadiness({
      kind: 'safe',
      safe: {
        version: '1.4.1', nonce: '3',
        threshold: 2,
        guard: ZK_ACE_V2.safeGuard,
        modulesComplete: true,
        modules: [],
        guardCodeVerified: true,
        validatorCodeVerified: true,
        baseValidatorCodeVerified: true,
        zkAceGuardConfig: {
          validator: ZK_ACE_V2.pqMultisigValidator,
          pqEpoch: '1',
          active: true,
          idCom: '0x' + 'aa'.repeat(32),
        },
        owners: [
          { address: '0x1', isContract: false, txCount: 5, pubkeyExposed: true },
          { address: '0x2', isContract: false, txCount: 2, pubkeyExposed: true },
        ],
      },
    });
    expect(hardenedSafe.grade).toBe('A+');

    // 4b. Active guard WITHOUT verified bytecode caps at Grade B (never A+!)
    const unverifiedCodeSafe = assessQuantumReadiness({
      kind: 'safe',
      safe: {
        version: '1.4.1', nonce: '3',
        threshold: 2,
        guard: ZK_ACE_V2.safeGuard,
        modulesComplete: true,
        modules: [],
        guardCodeVerified: null,
        validatorCodeVerified: null,
        zkAceGuardConfig: {
          validator: ZK_ACE_V2.pqMultisigValidator,
          pqEpoch: '1',
          active: true,
          idCom: '0x' + 'aa'.repeat(32),
        },
        owners: [{ address: '0x1', isContract: false, txCount: 5, pubkeyExposed: true }],
      },
    });
    expect(unverifiedCodeSafe.grade).toBe('B');

    // 4c. Bytecode mismatch at guard or validator fails closed to Grade F + CRITICAL!
    const spoofedGuardSafe = assessQuantumReadiness({
      kind: 'safe',
      safe: {
        version: '1.4.1', nonce: '3',
        threshold: 2,
        guard: ZK_ACE_V2.safeGuard,
        modulesComplete: true,
        modules: [],
        guardCodeVerified: false,
        validatorCodeVerified: true,
        zkAceGuardConfig: {
          validator: ZK_ACE_V2.sphincsC7Validator,
          pqEpoch: '1',
          active: true,
          idCom: '0x' + 'aa'.repeat(32),
        },
        owners: [{ address: '0x1', isContract: false, txCount: 0, pubkeyExposed: false }],
      },
    });
    expect(spoofedGuardSafe.grade).toBe('F');
    expect(spoofedGuardSafe.findings.some((f: any) => f.severity === 'critical' && f.title.includes('Bytecode Mismatch'))).toBe(true);

    // 5. Hardened Safe WITH a legacy enabled Safe module -> downgraded to D with CRITICAL bypass warning!
    const bypassSafe = assessQuantumReadiness({
      kind: 'safe',
      safe: {
        version: '1.4.1', nonce: '3',
        threshold: 2,
        guard: ZK_ACE_V2.safeGuard,
        modulesComplete: true,
        modules: ['0x9999999999999999999999999999999999999999'],
        zkAceGuardConfig: {
          validator: ZK_ACE_V2.sphincsC7Validator,
          pqEpoch: '1',
          active: true,
          idCom: '0x' + 'aa'.repeat(32),
        },
        owners: [{ address: '0x1', isContract: false, txCount: 0, pubkeyExposed: false }],
      },
    });
    expect(bypassSafe.grade).toBe('D');
    expect(bypassSafe.findings.some((f: any) => f.severity === 'critical' && f.title.includes('Module Bypass'))).toBe(true);

    // 6. ERC-1967 Proxy inherits admin Safe grade
    const proxy = assessQuantumReadiness({
      kind: 'erc1967-proxy',
      proxy: {
        implementation: '0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
        admin: '0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb',
        adminReport: {
          kind: 'eoa',
          txCount: 4,
        },
      },
    });
    expect(proxy.grade).toBe('F');

    // 7. RPC URL validator blocks insecure remote HTTP & non-HTTP schemes
    expect(validateRpcUrl('https://arb1.arbitrum.io/rpc')).toBe('https://arb1.arbitrum.io/rpc');
    expect(validateRpcUrl('http://127.0.0.1:8545')).toBe('http://127.0.0.1:8545/');
    expect(() => validateRpcUrl('http://evil.example/rpc')).toThrow();
    expect(() => validateRpcUrl('javascript:alert(1)')).toThrow();

    // 8. Migration plan preview & Safe Transaction Builder JSON export stay clearly labeled Pre-Audit / Preview Only
    const plan = buildPreviewMigrationPlan('0x4444444444444444444444444444444444444444', 42161, 0);
    expect(plan.status).toContain('PREVIEW_ONLY');
    expect(plan.steps).toHaveLength(3);

    const txBuilder = buildSafeTxBuilderPreview('0x4444444444444444444444444444444444444444', 42161);
    expect(txBuilder.chainId).toBe('42161');
    expect(txBuilder.meta.description).toContain('PREVIEW_ONLY_PRE_AUDIT');
    expect(txBuilder.transactions).toHaveLength(1);
    expect(txBuilder.transactions[0].to).toBe('0x4444444444444444444444444444444444444444');
    expect(txBuilder.transactions[0].value).toBe('0');
    expect(txBuilder.transactions[0].data).toBe(
      `${SELECTORS.setGuard}000000000000000000000000${ZK_ACE_V2.safeGuard.slice(2).toLowerCase()}`,
    );

    const manifest = JSON.parse(fs.readFileSync(path.join(repoRoot, 'website/public/manifest.json'), 'utf8'));
    expect(manifest.start_url).toBe('/scanner.html');
    expect(manifest.iconPath).toBe('favicon.svg');
    expect(manifest.description).toContain('read-only');
  });
});

describe('scanner RPC journeys with local responses', () => {
  afterEach(() => vi.unstubAllGlobals());
  const address = '0x1111111111111111111111111111111111111111';
  const moduleB = '0x2222222222222222222222222222222222222222';
  const page = (items: readonly Address[], next: Address) =>
    encodeAbiParameters([{ type: 'address[]' }, { type: 'address' }], [items, next]);
  const reply = (result: string) => ({ ok: true, json: async () => ({ result }) });
  const safe = {
    version: '1.4.1', nonce: '9', guard: ZK_ACE_V2.safeGuard, threshold: 1, owners: [{ address }], modules: [], modulesComplete: true,
    zkAceGuardConfig: { validator: ZK_ACE_V2.pqMultisigValidator, active: true, pqEpoch: '9' },
  };

  it('requires explicit pagination completion and the multisig base, and keeps admin evidence separate', () => {
    const snapshot = { ...safe, guardCodeVerified: true, validatorCodeVerified: true, baseValidatorCodeVerified: true };
    const report = { kind: 'safe', safe: snapshot };
    expect(assessQuantumReadiness(report).grade).toBe('A+');
    for (const [change, grade] of [[{ modulesComplete: undefined }, 'Incomplete'],
      [{ baseValidatorCodeVerified: null }, 'B'], [{ baseValidatorCodeVerified: false }, 'F']] as const) {
      expect(assessQuantumReadiness({ ...report, safe: { ...snapshot, ...change } }).grade).toBe(grade);
    }
    expect(assessQuantumReadiness({ kind: 'erc1967-proxy', proxy: { admin: address, adminReport: report } }).grade).toBe('B');
  });

  it('reads an entire Safe snapshot with freshly compiled Guard and C7 code, and reports partial or mismatching reads', async () => {
    const guard = ZK_ACE_V2.safeGuard.toLowerCase();
    const validator = ZK_ACE_V2.sphincsC7Validator.toLowerCase();
    let attached = true;
    let guardCode = readArtifact('ZkAceSafeGuard').deployedBytecode.object;
    let code = readArtifact('SphincsC7Validator').deployedBytecode.object;
    const fields: Record<string, string> = {
      [SELECTORS.getOwners]: encodeAbiParameters([{ type: 'address[]' }], [[moduleB]]),
      [SELECTORS.getThreshold]: encodeAbiParameters([{ type: 'uint256' }], [1n]),
      [SELECTORS.nonce]: encodeAbiParameters([{ type: 'uint256' }], [9n]),
      [SELECTORS.VERSION]: encodeAbiParameters([{ type: 'string' }], ['1.4.1']),
      [SELECTORS.getModulesPaginated]: page([], SENTINEL_MODULES),
      [SELECTORS.guardConfigs]: encodeAbiParameters(
        [{ type: 'address' }, { type: 'uint64' }, { type: 'bool' }, { type: 'bytes32' }],
        [ZK_ACE_V2.sphincsC7Validator, 1n, true, '0x' + '11'.repeat(32)]),
    };
    vi.stubGlobal('fetch', vi.fn(async (_url: string, init: RequestInit) => {
      const { method, params } = JSON.parse(String(init.body));
      if (!['eth_chainId','eth_blockNumber'].includes(method)) expect(params.at(-1)).toBe('0x123');
      switch (method) {
        case 'eth_chainId': return reply('0x1');
        case 'eth_blockNumber': return reply('0x123');
        case 'eth_getTransactionCount':
        case 'eth_getBalance': return reply('0x0');
        case 'eth_getCode': {
          const addr = params[0].toLowerCase();
          if (addr === validator && !code) throw new Error('unavailable');
          return reply(addr === validator ? code : addr === guard ? guardCode : addr === address ? '0x6000' : '0x');
        }
        case 'eth_getStorageAt': return reply(attached && params[1] === SLOTS.SAFE_GUARD ? guard : ZERO_ADDRESS);
        case 'eth_call': return reply(fields[params[0].data.slice(0, 10)]);
        default: throw new Error('unexpected method');
      }
    }));
    const scan = () => scanTarget({ chainKey: 'ethereum', address, customRpc: 'http://localhost' });
    const current = await scan();
    expect(current.blockNumber).toBe('291');
    expect(current.assessment.grade).toBe('A+');
    expect(() => builderForReport(current)).toThrow(/already attached/);
    code = null;
    expect((await scan()).assessment.grade).toBe('B');
    code = '0x';
    expect((await scan()).assessment.grade).toBe('F');
    attached = false;
    fields[SELECTORS.guardConfigs] = '0x' + '00'.repeat(128);
    const preview = builderForReport(await scan());
    expect(preview.chainId).toBe('1');
    expect(preview.meta.createdFromSafeAddress).toBe(address);
    guardCode = '0x';
    const unchecked = await scan();
    expect(() => builderForReport(unchecked)).toThrow(/runtime/);
  });

  it('uses the last module as the next cursor and recognizes a completed list', async () => {
    const fetch = vi.fn().mockResolvedValueOnce(reply(page([address], address)))
      .mockResolvedValueOnce(reply(page([moduleB], SENTINEL_MODULES)));
    vi.stubGlobal('fetch', fetch);
    expect(await readModules('http://localhost', address)).toEqual({ modules: [address, moduleB], modulesComplete: true });
    const call = JSON.parse(fetch.mock.calls[1][1].body);
    expect(call.params[0].data).toBe(SELECTORS.getModulesPaginated + address.slice(2).padStart(64, '0') + '14'.padStart(64, '0'));
  });

  it('distinguishes a failed first or subsequent page from an empty list', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValueOnce(reply(page([], SENTINEL_MODULES)))
      .mockResolvedValueOnce(reply(page([address], address))).mockRejectedValue(new Error('offline')));
    expect(await readModules('http://localhost', address)).toEqual({ modules: [], modulesComplete: true });
    expect(await readModules('http://localhost', address)).toEqual({ modules: [address], modulesComplete: false });
    const incomplete = await readModules('http://localhost', address);
    expect(assessQuantumReadiness({ kind: 'safe', safe: { ...safe, ...incomplete } }).grade).toBe('Incomplete');
  });

  it('does not transfer a positive assessment to inactive guards or unreadable admins', () => {
    const inactive = { ...safe, zkAceGuardConfig: { ...safe.zkAceGuardConfig, active: false } };
    expect(assessQuantumReadiness({ kind: 'safe', safe: inactive }).grade).toBe('C');
    expect(assessQuantumReadiness({ kind: 'erc1967-proxy', proxy: { admin: address, adminReport: null } }).grade).toBe('Incomplete');
    expect(buildPreviewMigrationPlan(address, 1, '9007199254740993').steps[1].cliCommand).toContain('9007199254740994');
    expect(buildPreviewMigrationPlan(address, 1, null).steps[1].cliCommand).not.toContain('epoch1');
  });

  it('matches viem keccak256 exactly across block boundaries and compiled ZkAceSafeGuard bytecode', () => {
    const samples: Array<`0x${string}`> = [
      '0x',
      '0x00',
      '0x616263',
      ('0x' + 'ab'.repeat(135)) as `0x${string}`,
      ('0x' + 'cd'.repeat(136)) as `0x${string}`,
      ('0x' + 'ef'.repeat(137)) as `0x${string}`,
      ('0x' + '42'.repeat(272)) as `0x${string}`,
    ];
    for (const s of samples) {
      expect(keccak256Hex(s)).toBe(keccak256(s));
    }
    const guardBytecode = readArtifact('ZkAceSafeGuard').deployedBytecode.object as `0x${string}`;
    expect(keccak256Hex(guardBytecode)).toBe(EXPECTED_CODE_HASHES.safeGuard);
  });

  it('refuses a report for a different chain', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(reply('0x1')));
    await expect(scanTarget({ chainKey: 'base', address, customRpc: 'http://localhost' })).rejects.toThrow(/chain ID mismatch/);
  });
});

it('runs a local treasury handoff, rejects stale/edited previews and shares aggregate data only', () => {
  const snapshot = exampleSafe();
  const file = builderForReport(snapshot);
  expect(file.chainId).toBe('42161');
  expect(file.meta.createdFromSafeAddress).toBe(snapshot.address);
  expect(compareBuilder(snapshot, JSON.parse(JSON.stringify(file)))).toMatch(/Matches/);
  expect(() => compareBuilder(exampleSafe('changed'), file)).toThrow(/snapshot/);
  expect(() => compareBuilder(snapshot, { ...file, chainId: '1' })).toThrow(/network/);
  expect(() => compareBuilder(snapshot, { ...file, transactions: [...file.transactions, ...file.transactions] })).toThrow(/differs/);
  expect(() => compareBuilder(snapshot, { ...file, transactions: [{ ...file.transactions[0], value: '1' }] })).toThrow(/differs/);
  const summary = teamSummary(snapshot);
  expect(summary).toMatchObject({ source: 'example', owners: 3, threshold: 2, reviewRequired: false });
  expect(JSON.stringify(summary)).not.toMatch(/0x|balance|rpc/i);
  for (const scenario of ['attached', 'incomplete']) {
    expect(teamSummary(exampleSafe(scenario)).reviewRequired).toBe(true);
    expect(() => builderForReport(exampleSafe(scenario))).toThrow();
  }
  for (const change of [{ nonce: undefined }, { version: '2.0.0' }, { modules: ['enabled'] },
    { zkAceGuardConfig: null }, { guard: snapshot.address }, { zkAceGuardConfig: { active: true } }]) {
    expect(() => builderForReport({ ...snapshot, safe: { ...snapshot.safe, ...change } })).toThrow();
  }
});

it('retains large nonce indicators exactly and aborts before disclosure on a chain mismatch', async () => {
  const fetch = vi.fn(async (_url, init) => {
    const { method } = JSON.parse(init.body);
    return { ok: true, json: async () => ({ result: {
      eth_chainId: '0x1', eth_blockNumber: '0xabc', eth_getBalance: '0x0',
      eth_getCode: '0x', eth_getTransactionCount: '0x20000000000001',
    }[method] }) };
  });
  vi.stubGlobal('fetch', fetch);
  const address = '0x' + '34'.repeat(20);
  await expect(scanTarget({chainKey:'base', address})).rejects.toThrow('mismatch');
  expect(fetch).toHaveBeenCalledTimes(1);
  expect(JSON.stringify(fetch.mock.calls)).not.toContain(address);
  expect((await scanTarget({chainKey:'ethereum', address})).txCount).toBe('9007199254740993');
  vi.unstubAllGlobals();
});
