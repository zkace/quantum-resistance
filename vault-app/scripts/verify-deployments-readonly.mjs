#!/usr/bin/env node
/**
 * Read-only per-chain RPC & exact bytecode verification check for ZK-ACE v2.
 * Uses ZERO private keys and broadcasts ZERO transactions.
 */

import { createPublicClient, getAddress, http, keccak256 } from 'viem';
import { arbitrum, base, mainnet, optimism } from 'viem/chains';
import { pathToFileURL } from 'node:url';

const ENTRY_POINT_V07 = '0x0000000071727De22E5E9d8BAf0edAc6f37da032';
const CREATE2_DEPLOYER = '0x4e59b44847b379578588920ca78fbf26c0b4956c';

const V2_CONTRACTS = {
  sphincsC7Validator: '0x5509c61adFE7Fe3af7086a8cc3f62189650E1f09',
  starkVerifierV2: '0xC37987EF8ce4C1c76F65AF9E4Ee1bcDF7cC23a6B',
  pqMultisigValidator: '0xa56De45004c9b331D61ef9b467BB8703321c0488',
  factoryV2: '0xb50fd0d82bACf10554884Cf83280457629a089C4',
};

const EXPECTED_CODE_HASHES = {
  entryPointV07: '0x8db5ff695839d655407cc8490bb7a5d82337a86a6b39c3f0258aa6c3b582fc58',
  create2Deployer: '0x2fa86add0aed31f33a762c9d88e807c475bd51d0f52bd0955754b2608f7e4989',
  sphincsC7Validator: '0x0d6e4cc1666517f9c4d8debb13935e9ee2cf282a083884064bc8359d654b5b02',
  starkVerifierV2: '0x2692f292446cf246102f8ea7acaa6bcb3fe4fe849c8df65e096b4331e4d85c54',
  pqMultisigValidator: '0x2bf4f66edea320e5674a3352e3be1b3fcf8ab47e731a7f83f760e165153ebc10',
  factoryV2: '0xad70f27cc4b9c92efcee0ebcef4c81670010381678d2b167859972a7f264cffc',
};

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
    const [epCode, c2Code, facCode, sphincsCode, starkCode, multisigCode] = await Promise.all([
      client.getCode({ address: ENTRY_POINT_V07 }),
      client.getCode({ address: CREATE2_DEPLOYER }),
      client.getCode({ address: V2_CONTRACTS.factoryV2 }),
      client.getCode({ address: V2_CONTRACTS.sphincsC7Validator }),
      client.getCode({ address: V2_CONTRACTS.starkVerifierV2 }),
      client.getCode({ address: V2_CONTRACTS.pqMultisigValidator }),
    ]);

    const entryPoint = checkCode(EXPECTED_CODE_HASHES.entryPointV07, epCode);
    const create2Deployer = checkCode(EXPECTED_CODE_HASHES.create2Deployer, c2Code);
    const factoryV2 = checkCode(EXPECTED_CODE_HASHES.factoryV2, facCode);
    const sphincsC7Validator = checkCode(EXPECTED_CODE_HASHES.sphincsC7Validator, sphincsCode);
    const starkVerifierV2 = checkCode(EXPECTED_CODE_HASHES.starkVerifierV2, starkCode);
    const pqMultisigValidator = checkCode(EXPECTED_CODE_HASHES.pqMultisigValidator, multisigCode);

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
      create2Deployer.matched &&
      factoryV2.matched &&
      factoryImmutablesVerified;

    const sphincsReady = coreReady && sphincsC7Validator.matched;
    const starkReady = coreReady && starkVerifierV2.matched;
    const multisigReady = coreReady && sphincsC7Validator.matched && pqMultisigValidator.matched;

    return {
      network: cfg.name,
      slug: cfg.slug,
      rpc: cfg.rpc,
      chainIdExpected: cfg.chainId,
      chainIdObserved: observedChainId,
      mode: sphincsReady || starkReady || multisigReady ? 'LIVE_VERIFIED' : 'PREVIEW_ONLY_DEPOSITS_DISABLED',
      entryPoint,
      create2Deployer,
      factoryV2: { ...factoryV2, immutablesVerified: factoryImmutablesVerified },
      sphincsC7Validator,
      starkVerifierV2,
      pqMultisigValidator,
      depositsAllowed: {
        'sphincs-c7': sphincsReady,
        'stark-v2': starkReady,
        'pq-multisig': multisigReady,
      },
    };
  } catch (err) {
    return {
      network: cfg.name,
      slug: cfg.slug,
      rpc: cfg.rpc,
      chainIdExpected: cfg.chainId,
      mode: 'PREVIEW_ONLY_DEPOSITS_DISABLED',
      error: err instanceof Error ? err.message : String(err),
      depositsAllowed: { 'sphincs-c7': false, 'stark-v2': false, 'pq-multisig': false },
    };
  }
}

export { ENTRY_POINT_V07, CREATE2_DEPLOYER, V2_CONTRACTS, EXPECTED_CODE_HASHES };
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const results = await Promise.all(CHAINS.map(verifyOne));
  console.log(JSON.stringify({ checkedAt: new Date().toISOString(), results }, null, 2));
}
