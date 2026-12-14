import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import {
  concatHex, encodeAbiParameters, hashTypedData, keccak256, parseAbiParameters,
  stringToHex, toFunctionSelector, type Abi, type Hex,
} from 'viem';
import { CHAINS, V2_CONTRACTS } from '../src/chains';
import {
  buildHybridUserOpTypedData as sdkUserOp,
  buildHybridEip1271TypedData as sdkMessage,
  serializeTypedDataForEip1193,
} from '../../sdk/src/encoding';
import { vectors } from '../scripts/ledger-vectors.mjs';
import { readArtifact } from '../scripts/artifacts-v2.mjs';
import { ZK_ACE_SAFE_GUARD_ADDRESS } from '../../sdk/src/safeguard';
import { buildHybridEip1271TypedData, buildHybridUserOpTypedData } from '../src/chains';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, '../..');
const erc7730Dir = path.join(repoRoot, 'erc7730/registry/zkace');

function loadDescriptor(filename: string) {
  return JSON.parse(fs.readFileSync(path.join(erc7730Dir, filename), 'utf8'));
}

/** Normalize human-readable signature like `enable(address validator,bytes32 idCom,bytes popSig)` to canonical `enable(address,bytes32,bytes)`. */
function canonicalSignature(sig: string): string {
  const open = sig.indexOf('(');
  const close = sig.lastIndexOf(')');
  const name = sig.slice(0, open).trim();
  const body = sig.slice(open + 1, close).trim();
  if (!body) return `${name}()`;
  const parts: string[] = [];
  let depth = 0;
  let cur = '';
  for (const ch of body) {
    if (ch === '(') depth++;
    if (ch === ')') depth--;
    if (ch === ',' && depth === 0) {
      parts.push(cur.trim());
      cur = '';
    } else {
      cur += ch;
    }
  }
  if (cur.trim()) parts.push(cur.trim());
  const types = parts.map((p) => p.replace(/\s+[a-zA-Z_][a-zA-Z0-9_]*$/, '').trim());
  return `${name}(${types.join(',')})`;
}

const chainIds = Object.values(CHAINS).map(chain => chain.id).sort((a, b) => a - b);

type Field = { path: string; visible: string };
type Input = { name?: string; type: string; components?: Input[] };

function checkFields(format: { fields: Field[]; interpolatedIntent: string }, names: string[]) {
  expect(format.fields.map(f => f.path).sort()).toEqual([...names].sort());
  const visible = format.fields.filter(f => f.visible === 'always').map(f => f.path);
  expect(visible.sort()).toEqual(names.filter(p => !['pqSig', 'popSig', 'safeSignatures'].includes(p)).sort());
  for (const [, name] of format.interpolatedIntent.matchAll(/\{(\w+)\}/g)) expect(visible).toContain(name);
}

function checkCalldata(name: string, expected: string[]) {
  const descriptor = loadDescriptor('calldata-' + name + '.json');
  const contract = descriptor.context.contract;
  const deployments = (contract.factory ?? contract).deployments;
  expect(deployments.map((d: { chainId: number }) => d.chainId).sort((a: number, b: number) => a - b)).toEqual(chainIds);
  const abi = readArtifact(name).abi as Abi;
  const signatures = Object.keys(descriptor.display.formats);
  expect(signatures.map(s => s.split('(')[0]).sort()).toEqual(expected.sort());
  for (const sig of signatures) {
    const fn = abi.find(item => item.type === 'function' && item.name === sig.split('(')[0]);
    if (fn?.type !== 'function') throw new Error(sig);
    const args = (fn.inputs as readonly Input[]).map(p => {
      const type = p.type === 'tuple[]' ? '(' + p.components!.map(c => c.type).join(',') + ')[]' : p.type;
      return type + ' ' + p.name;
    });
    expect(sig).toBe(fn.name + '(' + args.join(',') + ')');
    const names = (fn.inputs as readonly Input[]).flatMap(p => p.type === 'tuple[]'
      ? p.components!.map(c => p.name + '.[].' + c.name) : [p.name!]);
    checkFields(descriptor.display.formats[sig], names);
  }
}

describe('Local ERC-7730 drafts (ABI checks only)', () => {
  it('covers the exact action list, deployment event, field paths and visible Safe operation and refund fields', () => {
    checkCalldata('ZkAceAccountV2', ['execute', 'executeBatch', 'setPaused', 'invalidateSignatures',
      ...['IdentityRotation', 'ValidatorUpgrade', 'GuardianUpdate'].flatMap(action =>
        ['propose', 'confirm', 'cancel'].map(verb => verb + action))]);
    checkCalldata('ZkAceSafeGuard', ['enable', 'approveTxHash', 'approveAndExec', 'disable', 'revokeApprovals']);
    const factory = loadDescriptor('calldata-ZkAceAccountV2.json').context.contract.factory;
    const event = (readArtifact('ZkAceAccountFactoryV2').abi as Abi).find(f => f.type === 'event' && f.name === 'AccountCreated');
    if (event?.type !== 'event') throw new Error('Missing deployment event');
    expect(factory.deployEvent).toBe('AccountCreated(' + event.inputs.map(i => i.type).join(',') + ')');
    const guard = loadDescriptor('calldata-ZkAceSafeGuard.json');
    expect(guard.metadata.enums.safeOperation).toEqual({ '0': 'Call', '1': 'DelegateCall (High Risk)' });
    const atomic = Object.keys(guard.display.formats).find(k => k.startsWith('approveAndExec('))!;
    expect(guard.display.formats[atomic].fields.find((f: Field) => f.path === 'operation'))
      .toMatchObject({ format: 'enum', params: { $ref: '$.metadata.enums.safeOperation' } });
  });
  it('validates calldata-ZkAceSafeGuard.json against compiled ZkAceSafeGuard ABI and deployments', () => {
    const desc = loadDescriptor('calldata-ZkAceSafeGuard.json');
    expect(desc.context.contract.deployments).toHaveLength(4);
    for (const dep of desc.context.contract.deployments) {
      expect([1, 10, 8453, 42161]).toContain(dep.chainId);
      expect(dep.address.toLowerCase()).toBe(ZK_ACE_SAFE_GUARD_ADDRESS.toLowerCase());
    }

    const abi = readArtifact('ZkAceSafeGuard').abi as Abi;
    const formats = desc.display.formats as Record<string, { intent: string; fields: Array<{ path: string }> }>;
    const formatKeys = Object.keys(formats);
    expect(formatKeys).toHaveLength(5);

    for (const sig of formatKeys) {
      const selector = toFunctionSelector(canonicalSignature(sig));
      const match = abi.find((item) => item.type === 'function' && toFunctionSelector(item) === selector);
      expect(match?.type, `Selector mismatch for ${sig}`).toBe('function');
      if (match?.type === 'function') {
        const abiInputNames = match.inputs.map((inp) => inp.name);
        for (const f of formats[sig].fields) {
          expect(abiInputNames, `Unknown field path ${f.path} in ${sig}`).toContain(f.path);
        }
      }
    }
  });

  it('validates calldata-ZkAceAccountV2.json against compiled ZkAceAccountV2 ABI and FactoryV2', () => {
    const desc = loadDescriptor('calldata-ZkAceAccountV2.json');
    expect(desc.context.contract.factory.deployments).toHaveLength(4);
    for (const dep of desc.context.contract.factory.deployments) {
      expect([1, 10, 8453, 42161]).toContain(dep.chainId);
      expect(dep.address.toLowerCase()).toBe(V2_CONTRACTS.factoryV2.toLowerCase());
    }

    const abi = readArtifact('ZkAceAccountV2').abi as Abi;
    const formats = desc.display.formats as Record<string, { intent: string; fields: Array<{ path: string }> }>;
    expect(Object.keys(formats).length).toBeGreaterThanOrEqual(12);

    for (const sig of Object.keys(formats)) {
      const selector = toFunctionSelector(canonicalSignature(sig));
      const match = abi.find((item) => item.type === 'function' && toFunctionSelector(item) === selector);
      expect(match?.type, `Selector mismatch for ${sig}`).toBe('function');
    }
  });

  it('validates eip712-ZkAceAccountV2.json domain and schemas against vault EIP-712 builders', () => {
    const desc = loadDescriptor('eip712-ZkAceAccountV2.json');
    const uoTyped = buildHybridUserOpTypedData({
      chainId: 42161,
      vaultAddress: '0x1111111111111111111111111111111111111111',
      userOpHash: ('0x' + 'aa'.repeat(32)) as `0x${string}`,
      zkNonce: 1n,
      authEpoch: 0n,
    });
    const sigTyped = buildHybridEip1271TypedData({
      chainId: 42161,
      vaultAddress: '0x1111111111111111111111111111111111111111',
      hash: ('0x' + 'bb'.repeat(32)) as `0x${string}`,
      authEpoch: 0n,
    });

    expect(desc.context.eip712.domain).toEqual({
      name: uoTyped.domain.name,
      version: uoTyped.domain.version,
    });
    const schemas = desc.context.eip712.schemas as Array<{ primaryType: string; types: Record<string, unknown> }>;
    const uoSchema = schemas.find((s) => s.primaryType === uoTyped.primaryType);
    const sigSchema = schemas.find((s) => s.primaryType === sigTyped.primaryType);
    expect(uoSchema?.types.HybridUserOp).toEqual(uoTyped.types.HybridUserOp);
    expect(sigSchema?.types.HybridEip1271).toEqual(sigTyped.types.HybridEip1271);

    const chains = desc.context.eip712.deployments.map((d: { chainId: number }) => d.chainId);
    expect(chains.sort((a: number, b: number) => a - b)).toEqual(chainIds);
    expect(schemas).toHaveLength(2);
    expect(Object.keys(desc.display.formats)).toHaveLength(2);
    const source = fs.readFileSync(path.join(repoRoot, 'contracts/src/ZkAceAccountV2.sol'), 'utf8');
    const common = { chainId: 42161n, account: uoTyped.domain.verifyingContract, authEpoch: 0n };
    const sdk = [
      sdkUserOp({ ...common, userOpHash: uoTyped.message.userOpHash, zkNonce: 1n }),
      sdkMessage({ ...common, hash: sigTyped.message.hash }),
    ];
    for (const [i, td] of [uoTyped, sigTyped].entries()) {
      expect(JSON.parse(serializeTypedDataForEip1193(sdk[i]))).toEqual(td);
      const fields = td.primaryType === 'HybridUserOp' ? td.types.HybridUserOp : td.types.HybridEip1271;
      const schema = schemas.find(s => s.primaryType === td.primaryType)!;
      expect(schema.types).toEqual(td.types);
      for (const [name, params] of [['EIP712Domain', td.types.EIP712Domain], [td.primaryType, fields]] as const) {
        const type = name + '(' + params.map(p => p.type + ' ' + p.name).join(',') + ')';
        expect(source).toContain('keccak256("' + type + '")');
        if (name === td.primaryType) checkFields(desc.display.formats[type], fields.map(p => p.name));
      }
    }

    // These are offline drafts. Upstream CLI, factory resolution and device rendering still need separate validation.
    for (const file of ['calldata-ZkAceSafeGuard.json', 'calldata-ZkAceAccountV2.json', 'eip712-ZkAceAccountV2.json']) {
      const raw = fs.readFileSync(path.join(erc7730Dir, file), 'utf8');
      expect(raw).not.toMatch(/localhost|127\.0\.0\.1/i);
    }
  });

  it('checks local constraints from the pinned ERC-7730 v2 schema, including negative controls', () => {
    const schema = JSON.parse(
      fs.readFileSync(path.join(repoRoot, 'erc7730/specs/erc7730-v2.schema.json'), 'utf8'),
    );
    const resolveRef = (ref: string) => {
      let cur: any = schema;
      for (const part of ref.slice(2).split('/')) {
        cur = cur[part.replace(/~1/g, '/').replace(/~0/g, '~')];
      }
      return cur;
    };
    const checkType = (val: unknown, t: string | string[]): boolean => {
      if (Array.isArray(t)) return t.some((x) => checkType(val, x));
      if (t === 'object') return typeof val === 'object' && val !== null && !Array.isArray(val);
      if (t === 'array') return Array.isArray(val);
      if (t === 'integer') return typeof val === 'number' && Number.isInteger(val);
      if (t === 'null') return val === null;
      return typeof val === t;
    };
    // Targeted checks for the vendored revision only. No network resolution or format assertions.
    expect(schema.version).toBe('2.1.0');
    const validate = (val: any, rawSch: any, loc: string, evaluated = new Set<string>()): string[] => {
      const sch = rawSch.$ref ? { ...resolveRef(rawSch.$ref), ...rawSch, $ref: undefined } : rawSch;
      const errs: string[] = [];
      if ('const' in sch && val !== sch.const) errs.push(`${loc}: const mismatch`);
      if ('enum' in sch && !sch.enum.includes(val)) errs.push(`${loc}: ${val} not in enum`);
      if ('type' in sch && !checkType(val, sch.type)) return [`${loc}: expected ${sch.type}`];
      if ('pattern' in sch && typeof val === 'string' && !new RegExp(sch.pattern).test(val)) {
        errs.push(`${loc}: pattern mismatch`);
      }
      if (sch.not && !validate(val, sch.not, loc).length) errs.push(loc + ' disallowed combination');
      for (const sub of sch.allOf ?? []) errs.push(...validate(val, sub, loc, evaluated));
      for (const key of ['oneOf', 'anyOf']) {
        if (!sch[key]) continue;
        let matches = 0;
        for (const sub of sch[key]) {
          const keys = new Set<string>();
          if (validate(val, sub, loc, keys).length === 0) {
            matches++;
            keys.forEach(k => evaluated.add(k));
          }
        }
        if (matches === 0 || (key === 'oneOf' && matches !== 1)) errs.push(loc + ' failed ' + key);
      }
      if (sch.if) {
        const keys = new Set<string>();
        const passes = validate(val, sch.if, loc, keys).length === 0;
        if (passes) keys.forEach(k => evaluated.add(k));
        const branch = passes ? sch.then : sch.else;
        if (branch) errs.push(...validate(val, branch, loc, evaluated));
      }
      if (val && typeof val === 'object' && !Array.isArray(val)) {
        for (const req of sch.required ?? []) {
          if (!(req in val)) errs.push(`${loc}: missing required ${req}`);
        }
        if (Object.keys(val).length < (sch.minProperties ?? 0)) errs.push(loc + ' too few properties');
        const props = sch.properties ?? {};
        const patProps = Object.entries(sch.patternProperties ?? {});
        for (const [k, v] of Object.entries(val)) {
          let matched = false;
          if (k in props) {
            matched = true;
            errs.push(...validate(v, props[k], `${loc}.${k}`));
          }
          for (const [pat, psch] of patProps) {
            if (new RegExp(pat).test(k)) {
              matched = true;
              errs.push(...validate(v, psch, `${loc}.${k}`));
            }
          }
          if (sch.propertyNames) errs.push(...validate(k, sch.propertyNames, loc));
          if (matched || sch.additionalProperties !== undefined) evaluated.add(k);
          if (sch.unevaluatedProperties === false && !evaluated.has(k)) errs.push(loc + ' unexpected property ' + k);
          if (!matched) {
            if (sch.additionalProperties === false) errs.push(`${loc}: disallowed additionalProperty ${k}`);
            else if (sch.additionalProperties && typeof sch.additionalProperties === 'object') {
              errs.push(...validate(v, sch.additionalProperties, `${loc}.${k}`));
            }
          }
        }
      }
      if (Array.isArray(val) && val.length < (sch.minItems ?? 0)) errs.push(loc + ' too few entries');
      if (Array.isArray(val) && sch.items) {
        val.forEach((item, i) => errs.push(...validate(item, sch.items, `${loc}[${i}]`)));
      }
      return errs;
    };

    for (const file of ['calldata-ZkAceSafeGuard.json', 'calldata-ZkAceAccountV2.json', 'eip712-ZkAceAccountV2.json']) {
      const unknown = loadDescriptor(file);
      unknown.context.extraField = true;
      expect(validate(unknown, schema, file).length).toBeGreaterThan(0);
      const conflict = loadDescriptor(file);
      const field = Object.values<any>(conflict.display.formats).find(f => f.fields.length)!.fields[0];
      field.value = 'value alongside path';
      expect(validate(conflict, schema, file).length).toBeGreaterThan(0);
      expect(validate(loadDescriptor(file), schema, file), `Schema errors in ${file}`).toEqual([]);
    }
  });
});

// Reconstruct ZkAceAccountV2.sol:187–203 independently of either typed-data builder.
it('preserves both guardian digests through wallet JSON on all four networks with large counters', () => {
  const label = (text: string) => keccak256(stringToHex(text));
  const account = '0x1111111111111111111111111111111111111111';
  const hash = ('0x' + 'aa'.repeat(32)) as Hex;
  const authEpoch = (1n << 64n) - 1n;
  const zkNonce = (1n << 53n) + 7n;
  const op = keccak256(encodeAbiParameters(parseAbiParameters('bytes32,bytes32,uint256,uint64'), [
    label('HybridUserOp(bytes32 userOpHash,uint256 zkNonce,uint64 authEpoch)'), hash, zkNonce, authEpoch,
  ]));
  const message = keccak256(encodeAbiParameters(parseAbiParameters('bytes32,bytes32,uint64'), [
    label('HybridEip1271(bytes32 hash,uint64 authEpoch)'), hash, authEpoch,
  ]));
  for (const { id } of Object.values(CHAINS)) {
    const sdk = { chainId: BigInt(id), account, authEpoch } as const;
    const vault = { chainId: id, vaultAddress: account, authEpoch } as const;
    const domain = keccak256(encodeAbiParameters(parseAbiParameters('bytes32,bytes32,bytes32,uint256,address'), [
      label('EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)'),
      label('ZK-ACE Vault'), label('2'), BigInt(id), account,
    ]));
    for (const [payload, typed, structHash] of [
      [buildHybridUserOpTypedData({ ...vault, userOpHash: hash, zkNonce }),
        sdkUserOp({ ...sdk, userOpHash: hash, zkNonce }), op],
      [buildHybridEip1271TypedData({ ...vault, hash }), sdkMessage({ ...sdk, hash }), message],
    ] as const) {
      const wallet = JSON.parse(serializeTypedDataForEip1193(typed));
      expect(wallet).toEqual(payload);
      expect(hashTypedData(wallet)).toBe(keccak256(concatHex(['0x1901', domain, structHash])));
    }
  }
});

it('exercises all 18 local draft call formats and both typed messages on deterministic sample inputs', () => {
  const { calls, messages, deviceTested } = vectors();
  expect(deviceTested).toBe(false);
  expect(new Set(calls.map(c => c.contract + '.' + c.functionName)).size).toBe(18);
  expect(calls.filter(c => c.functionName === 'executeBatch').map(c => c.args[0].length)).toEqual([2, 0]);
  expect(calls.find(c => c.variant === 'delegate')?.visible).toContain('operation');
  expect(messages.map(m => m.primaryType).sort()).toEqual(['HybridEip1271','HybridUserOp']);
  expect(new Set(messages.map(m => m.digest)).size).toBe(2);
});
