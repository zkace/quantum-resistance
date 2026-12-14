#!/usr/bin/env node
/**
 * Read-only per-chain RPC & exact bytecode verification check for ZK-ACE v2.
 * Uses ZERO private keys and broadcasts ZERO transactions.
 */

import { createPublicClient, getAddress, http, keccak256 } from 'viem';
import { arbitrum, base, mainnet, optimism } from 'viem/chains';

import { SENDER_CREATOR_V07, EXPECTED_SENDER_CREATOR_V07_HASH, ENTRY_POINT_V07, CREATE2_DEPLOYER, V2_CONTRACTS, EXPECTED_CODE_HASHES, previewStatus } from './contracts-v2.mjs';

const FACTORY_ABI = [
  { type: 'function', name: 'entryPoint', inputs: [], outputs: [{ name: '', type: 'address' }], stateMutability: 'view' },
  { type: 'function', name: 'defaultValidator', inputs: [], outputs: [{ name: '', type: 'address' }], stateMutability: 'view' },
];

const CHAINS = [
  { slug: 'arbitrum', name: 'Arbitrum One', chainId: 42161, chain: arbitrum, rpc: 'https://arb1.arbitrum.io/rpc' },
  { slug: 'base', name: 'Base', chainId: 8453, chain: base, rpc: 'https://mainnet.base.org' },
  { slug: 'optimism', name: 'OP Mainnet', chainId: 10, chain: optimism, rpc: 'https://mainnet.optimism.io' },
  { slug: 'ethereum', name: 'Ethereum', chainId: 1, chain: mainnet, rpc: 'https://ethereum-rpc.publicnode.com' },
];

function checkCode(expectedHash, code) {
  const hasCode = Boolean(code && code !== '0x' && code.length > 2);
  if (!hasCode) return { status: 'MISSING', bytes: 0, matched: false, observedHash: null };
  const observedHash = keccak256(code);
  const matched = observedHash.toLowerCase() === expectedHash.toLowerCase();
  return {
    status: matched ? 'VERIFIED' : 'BYTECODE_MISMATCH',
    bytes: (code.length - 2) / 2,
    matched,
    observedHash,
  };
}

async function verifyOne(cfg) {
  const client = createPublicClient({ chain: cfg.chain, transport: http(cfg.rpc, { timeout: 12_000 }) });
  try {
    const observedChainId = await client.getChainId();
    const [epCode, scCode, c2Code, facCode, sphincsCode, starkCode, multisigCode, safeGuardCode] = await Promise.all([
      client.getCode({ address: ENTRY_POINT_V07 }),
      client.getCode({ address: SENDER_CREATOR_V07 }),
      client.getCode({ address: CREATE2_DEPLOYER }),
      client.getCode({ address: V2_CONTRACTS.factoryV2 }),
      client.getCode({ address: V2_CONTRACTS.sphincsC7Validator }),
      client.getCode({ address: V2_CONTRACTS.starkVerifierV2 }),
      client.getCode({ address: V2_CONTRACTS.pqMultisigValidator }),
      client.getCode({ address: V2_CONTRACTS.zkAceSafeGuard }),
    ]);

    const senderCreator = checkCode(EXPECTED_SENDER_CREATOR_V07_HASH, scCode);
    const entryPoint = checkCode(EXPECTED_CODE_HASHES.entryPointV07, epCode);
    const create2Deployer = checkCode(EXPECTED_CODE_HASHES.create2Deployer, c2Code);
    const factoryV2 = checkCode(EXPECTED_CODE_HASHES.factoryV2, facCode);
    const sphincsC7Validator = checkCode(EXPECTED_CODE_HASHES.sphincsC7Validator, sphincsCode);
    const starkVerifierV2 = checkCode(EXPECTED_CODE_HASHES.starkVerifierV2, starkCode);
    const pqMultisigValidator = checkCode(EXPECTED_CODE_HASHES.pqMultisigValidator, multisigCode);
    const zkAceSafeGuard = checkCode(EXPECTED_CODE_HASHES.zkAceSafeGuard, safeGuardCode);

    let factoryImmutablesVerified = false;
    if (factoryV2.matched) {
      const [epAddr, defVal] = await Promise.all([
        client.readContract({ address: V2_CONTRACTS.factoryV2, abi: FACTORY_ABI, functionName: 'entryPoint' }),
        client.readContract({ address: V2_CONTRACTS.factoryV2, abi: FACTORY_ABI, functionName: 'defaultValidator' }),
      ]);
      factoryImmutablesVerified =
        getAddress(epAddr).toLowerCase() === ENTRY_POINT_V07.toLowerCase() &&
        getAddress(defVal).toLowerCase() === V2_CONTRACTS.sphincsC7Validator.toLowerCase();
    }

    const coreReady =
      observedChainId === cfg.chainId &&
      entryPoint.matched &&
      senderCreator.matched &&
      create2Deployer.matched &&
      factoryV2.matched &&
      factoryImmutablesVerified;

    return {
      network: cfg.name,
      slug: cfg.slug,
      rpc: cfg.rpc,
      chainIdExpected: cfg.chainId,
      chainIdObserved: observedChainId,
      ...previewStatus(coreReady, sphincsC7Validator.matched, starkVerifierV2.matched, pqMultisigValidator.matched),
      entryPoint,
      senderCreator,
      create2Deployer,
      factoryV2: { ...factoryV2, immutablesVerified: factoryImmutablesVerified },
      sphincsC7Validator,
      starkVerifierV2,
      pqMultisigValidator,
      zkAceSafeGuard,
      // These are component matches only. A Guard does not accept vault deposits.
      safeGuardComponentsMatched: {
        single: observedChainId === cfg.chainId && zkAceSafeGuard.matched && sphincsC7Validator.matched,
        multisig: observedChainId === cfg.chainId && zkAceSafeGuard.matched && sphincsC7Validator.matched && pqMultisigValidator.matched,
      },
    };
  } catch (err) {
    return {
      network: cfg.name,
      slug: cfg.slug,
      rpc: cfg.rpc,
      chainIdExpected: cfg.chainId,
      ...previewStatus(),
      error: err instanceof Error ? err.message : String(err),
      safeGuardComponentsMatched: { single: false, multisig: false },
    };
  }
}

const results = await Promise.all(CHAINS.map(verifyOne));
console.log(JSON.stringify({ checkedAt: new Date().toISOString(), results }, null, 2));
