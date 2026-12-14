import { readFileSync } from 'node:fs';
import { wordlist } from '@scure/bip39/wordlists/english';
import { expect, it } from 'vitest';
import { keccak256, toFunctionSelector, toHex, type Abi } from 'viem';
import {
  ACCOUNT_V2_ABI, FACTORY_V2_ABI, V2_CONTRACTS, EXPECTED_CODE_HASHES,
} from '../src/chains';
import {
  SAFE_GUARD_INTERFACE_ID, SAFE_GUARD_STORAGE_SLOT, SAFE_FALLBACK_HANDLER_STORAGE_SLOT,
  ZK_ACE_SAFE_GUARD_ABI, ZK_ACE_SAFE_GUARD_ADDRESS, ZK_ACE_SAFE_GUARD_SALT,
} from '../../sdk/src/safeguard';
import { previewStatus } from '../scripts/contracts-v2.mjs';
import { readArtifact, verifiedArtifacts } from '../scripts/artifacts-v2.mjs';
import { EXPECTED_CODE_HASHES as SCANNER_HASHES, SELECTORS, SLOTS, ZK_ACE_V2 } from '../../website/public/scanner.js';

it('checks client selectors and return types against freshly compiled contract ABIs', () => {
  const surfaces: [string, Abi][] = [
    ['ZkAceSafeGuard', ZK_ACE_SAFE_GUARD_ABI],
    ['ZkAceAccountFactoryV2', FACTORY_V2_ABI],
    ['ZkAceAccountV2', ACCOUNT_V2_ABI],
  ];
  for (const [name, abi] of surfaces) {
    const compiled = readArtifact(name).abi as Abi;
    for (const fn of abi) {
      if (fn.type !== 'function') continue;
      const match = compiled.find(c => c.type === 'function' && toFunctionSelector(c) === toFunctionSelector(fn));
      expect(match?.type, name + '.' + fn.name).toBe('function');
      if (match?.type !== 'function') throw new Error(fn.name);
      expect(match.outputs.map(p => p.type), fn.name).toEqual(fn.outputs.map(p => p.type));
      expect(match.stateMutability === 'payable').toBe(fn.stateMutability === 'payable');
    }
  }
  const { methodIdentifiers } = readArtifact('ZkAceSafeGuard');
  const hooks = Object.keys(methodIdentifiers).filter(key => /^check(Transaction|AfterExecution)\(/.test(key));
  expect(hooks).toHaveLength(2);
  const interfaceId = hooks.reduce((id, key) => id ^ BigInt('0x' + methodIdentifiers[key]), 0n);
  expect(toHex(interfaceId, { size: 4 })).toBe(SAFE_GUARD_INTERFACE_ID);
});

it('keeps the SDK, scanner, vault and CREATE2 predictions aligned', () => {
  const artifacts = verifiedArtifacts();
  for (const { key, address, hash, salt } of artifacts) {
    if (key === 'zkAceSafeGuard') {
      expect(ZK_ACE_SAFE_GUARD_SALT).toBe(salt);
      expect(ZK_ACE_SAFE_GUARD_ADDRESS).toBe(address);
      expect(ZK_ACE_V2.safeGuard).toBe(address);
      expect(SCANNER_HASHES.safeGuard).toBe(hash);
    } else {
      expect(V2_CONTRACTS[key as keyof typeof V2_CONTRACTS]).toBe(address);
      expect(EXPECTED_CODE_HASHES[key as keyof typeof EXPECTED_CODE_HASHES]).toBe(hash);
      if (key in ZK_ACE_V2) expect(ZK_ACE_V2[key]).toBe(address);
      if (key in SCANNER_HASHES) expect(SCANNER_HASHES[key]).toBe(hash);
    }
  }
});

it('derives the scanner selectors and storage slots independently', () => {
  const signatures: Record<string, string> = {
    setGuard: 'setGuard(address)', getModulesPaginated: 'getModulesPaginated(address,uint256)',
    guardConfigs: 'configs(address)',
  };
  for (const [key, selector] of Object.entries(SELECTORS)) {
    expect(selector).toBe(toFunctionSelector(signatures[key] ?? key + '()'));
  }
  expect(SLOTS.SAFE_GUARD).toBe(keccak256(toHex('guard_manager.guard.address')));
  expect(SLOTS.SAFE_FALLBACK).toBe(keccak256(toHex('fallback_manager.handler.address')));
  expect(SAFE_GUARD_STORAGE_SLOT).toBe(SLOTS.SAFE_GUARD);
  expect(SAFE_FALLBACK_HANDLER_STORAGE_SLOT).toBe(SLOTS.SAFE_FALLBACK);
  for (const [key, slot] of [['admin', SLOTS.ERC1967_ADMIN], ['implementation', SLOTS.ERC1967_IMPL]]) {
    expect(BigInt(slot)).toBe(BigInt(keccak256(toHex('eip1967.proxy.' + key))) - 1n);
  }
});

it('keeps the CLI English BIP-39 word indices identical to the vault', () => {
  const source = readFileSync('../crates/zk-ace-signer/src/bip39.rs', 'utf8');
  const words = source.split('pub const ENGLISH_WORDLIST')[1].split('= [')[1].split('];')[0];
  expect([...words.matchAll(/"([a-z]+)"/g)].map(m => m[1])).toEqual(wordlist);
});

it('never interprets component matches as public deposit authorization in the operator report', () => {
  for (const report of [previewStatus(), previewStatus(true, true, true, true), previewStatus(true, false, true, true)]) {
    expect(report.mode).toContain('PREVIEW_ONLY');
    expect(Object.values(report.depositsAllowed)).toEqual([false, false, false, false]);
  }
  expect(previewStatus(true, true, true, true).accountComponentsMatched['pq-multisig']).toBe(true);
  expect(previewStatus(true, false, true, true).accountComponentsMatched['pq-multisig']).toBe(false);
});
