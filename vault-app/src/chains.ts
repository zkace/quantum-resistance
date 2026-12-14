// ============================================================
// ZK-ACE v2 — Multi-Chain Config, Deterministic Addresses & ABIs
// ============================================================

import {
  concat,
  encodeAbiParameters,
  encodePacked,
  getCreate2Address,
  keccak256,
  parseUnits,
  type Address,
  type Chain,
  type Hex,
} from 'viem';
import { arbitrum, base, mainnet, optimism } from 'viem/chains';
import { ZK_ACE_ACCOUNT_V2_CREATION_CODE } from './account-bytecode';

export type Scheme = 'sphincs-c7' | 'stark-v2' | 'pq-multisig';

export const SENDER_CREATOR_V07: Address = '0xEFC2c1444eBCC4Db75e7613d20C6a62fF67A167C';
export const ENTRY_POINT_V07: Address = '0x0000000071727De22E5E9d8BAf0edAc6f37da032';
export const CREATE2_DEPLOYER: Address = '0x4e59b44847b379578588920ca78fbf26c0b4956c';

// Universal deterministic CREATE2 addresses (identical on Ethereum, Arbitrum, Base, Optimism)
export const V2_CONTRACTS = {
  sphincsC7Validator: '0x5509c61adFE7Fe3af7086a8cc3f62189650E1f09' as Address,
  starkVerifierV2: '0xC37987EF8ce4C1c76F65AF9E4Ee1bcDF7cC23a6B' as Address,
  pqMultisigValidator: '0xa56De45004c9b331D61ef9b467BB8703321c0488' as Address,
  factoryV2: '0xb50fd0d82bACf10554884Cf83280457629a089C4' as Address,
} as const;

// Exact expected runtime bytecode hashes (keccak256 of eth_getCode)
// Verified against Solc 0.8.28 artifacts + EVM immutable substitution for FactoryV2 & PqMultisigValidator
export const EXPECTED_CODE_HASHES = {
  senderCreatorV07: '0x283c9d14378f5f4c4e24045b87d621d48443fa5b4af7dd7180a599b3756a7689' as Hex,
  entryPointV07: '0x8db5ff695839d655407cc8490bb7a5d82337a86a6b39c3f0258aa6c3b582fc58' as Hex,
  create2Deployer: '0x2fa86add0aed31f33a762c9d88e807c475bd51d0f52bd0955754b2608f7e4989' as Hex,
  sphincsC7Validator: '0x0d6e4cc1666517f9c4d8debb13935e9ee2cf282a083884064bc8359d654b5b02' as Hex,
  starkVerifierV2: '0x2692f292446cf246102f8ea7acaa6bcb3fe4fe849c8df65e096b4331e4d85c54' as Hex,
  pqMultisigValidator: '0x2bf4f66edea320e5674a3352e3be1b3fcf8ab47e731a7f83f760e165153ebc10' as Hex,
  factoryV2: '0xad70f27cc4b9c92efcee0ebcef4c81670010381678d2b167859972a7f264cffc' as Hex,
} as const;

// ZkAceAccountV2 runtime with the canonical v0.7 EntryPoint immutable.
export const ACCOUNT_RUNTIME_HASH: Hex = '0xc2c4ed58c0d19e2acdfd695e7abae76a7499a65358a139c1abc170434974f944';

export const ZERO_BYTES32: Hex = ('0x' + '0'.repeat(64)) as Hex;
export const ZERO_ADDRESS: Address = '0x0000000000000000000000000000000000000000';

export interface TokenInfo {
  address: Address;
  symbol: string;
  name: string;
  decimals: number;
  icon: string;
  coingeckoId: string;
}

export interface ChainConfig {
  id: number;
  slug: 'arbitrum' | 'base' | 'optimism' | 'ethereum';
  name: string;
  shortName: string;
  viemChain: Chain;
  defaultRpc: string;
  fallbackRpcs: string[];
  defaultBundlerRpc: string;
  defaultPaymasterRpc?: string;
  explorerUrl: string;
  tokens: TokenInfo[];
}

// Static references keep unrelated build variables out of client bundles.
const configured: Record<string, string | undefined> = {
  VITE_RPC_ARBITRUM: import.meta.env?.VITE_RPC_ARBITRUM,
  VITE_RPC_BASE: import.meta.env?.VITE_RPC_BASE,
  VITE_RPC_OPTIMISM: import.meta.env?.VITE_RPC_OPTIMISM,
  VITE_RPC_ETHEREUM: import.meta.env?.VITE_RPC_ETHEREUM,
  VITE_BUNDLER_ARBITRUM: import.meta.env?.VITE_BUNDLER_ARBITRUM,
  VITE_BUNDLER_BASE: import.meta.env?.VITE_BUNDLER_BASE,
  VITE_BUNDLER_OPTIMISM: import.meta.env?.VITE_BUNDLER_OPTIMISM,
  VITE_BUNDLER_ETHEREUM: import.meta.env?.VITE_BUNDLER_ETHEREUM,
  VITE_PAYMASTER_ARBITRUM: import.meta.env?.VITE_PAYMASTER_ARBITRUM,
  VITE_PAYMASTER_BASE: import.meta.env?.VITE_PAYMASTER_BASE,
  VITE_PAYMASTER_OPTIMISM: import.meta.env?.VITE_PAYMASTER_OPTIMISM,
  VITE_PAYMASTER_ETHEREUM: import.meta.env?.VITE_PAYMASTER_ETHEREUM,
};

function envHttpsUrl(key: string): string | undefined {
  const raw = configured[key]?.trim();
  if (!raw) return undefined;
  const endpoint = validateEndpointUrl(raw);
  if (!endpoint.startsWith('https://')) throw new Error('Expected public HTTPS for ' + key);
  return endpoint;
}

function buildRpcList(envKey: string, defaults: string[]): { defaultRpc: string; fallbackRpcs: string[] } {
  const override = envHttpsUrl(envKey);
  const ordered = override ? [override, ...defaults.filter((u) => u !== override)] : defaults;
  return { defaultRpc: ordered[0], fallbackRpcs: ordered.slice(1) };
}

const ARB_RPCS = buildRpcList('VITE_RPC_ARBITRUM', [
  'https://arb1.arbitrum.io/rpc',
  'https://arbitrum-one-rpc.publicnode.com',
  'https://1rpc.io/arb',
]);
const BASE_RPCS = buildRpcList('VITE_RPC_BASE', [
  'https://mainnet.base.org',
  'https://base-rpc.publicnode.com',
  'https://1rpc.io/base',
]);
const OP_RPCS = buildRpcList('VITE_RPC_OPTIMISM', [
  'https://mainnet.optimism.io',
  'https://optimism-rpc.publicnode.com',
  'https://1rpc.io/op',
]);
const ETH_RPCS = buildRpcList('VITE_RPC_ETHEREUM', [
  'https://ethereum-rpc.publicnode.com',
  'https://1rpc.io/eth',
  'https://eth.llamarpc.com',
]);

export const CHAINS: Record<ChainConfig['slug'], ChainConfig> = {
  arbitrum: {
    id: 42161,
    slug: 'arbitrum',
    name: 'Arbitrum One',
    shortName: 'Arbitrum',
    viemChain: arbitrum,
    defaultRpc: ARB_RPCS.defaultRpc,
    fallbackRpcs: ARB_RPCS.fallbackRpcs,
    defaultBundlerRpc: envHttpsUrl('VITE_BUNDLER_ARBITRUM') ?? 'https://public.pimlico.io/v2/42161/rpc',
    defaultPaymasterRpc: envHttpsUrl('VITE_PAYMASTER_ARBITRUM'),
    explorerUrl: 'https://arbiscan.io',
    tokens: [
      { address: '0x82aF49447D8a07e3bd95BD0d56f35241523fBab1', symbol: 'WETH', name: 'Wrapped Ether', decimals: 18, icon: 'Ξ', coingeckoId: 'ethereum' },
      { address: '0xaf88d065e77c8cC2239327C5EDb3A432268e5831', symbol: 'USDC', name: 'USD Coin', decimals: 6, icon: '$', coingeckoId: 'usd-coin' },
      { address: '0xFd086bC7CD5C481DCC9C85ebE478A1C0b69FCbb9', symbol: 'USDT', name: 'Tether USD', decimals: 6, icon: '$', coingeckoId: 'tether' },
      { address: '0x912CE59144191C1204E64559FE8253a0e49E6548', symbol: 'ARB', name: 'Arbitrum', decimals: 18, icon: 'A', coingeckoId: 'arbitrum' },
      { address: '0xDA10009cBd5D07dd0CeCc66161FC93D7c9000da1', symbol: 'DAI', name: 'Dai', decimals: 18, icon: 'D', coingeckoId: 'dai' },
      { address: '0x2f2a2543B76A4166549F7aaB2e75Bef0aefC5B0f', symbol: 'WBTC', name: 'Wrapped BTC', decimals: 8, icon: '₿', coingeckoId: 'wrapped-bitcoin' },
    ],
  },
  base: {
    id: 8453,
    slug: 'base',
    name: 'Base',
    shortName: 'Base',
    viemChain: base,
    defaultRpc: BASE_RPCS.defaultRpc,
    fallbackRpcs: BASE_RPCS.fallbackRpcs,
    defaultBundlerRpc: envHttpsUrl('VITE_BUNDLER_BASE') ?? 'https://public.pimlico.io/v2/8453/rpc',
    defaultPaymasterRpc: envHttpsUrl('VITE_PAYMASTER_BASE'),
    explorerUrl: 'https://basescan.org',
    tokens: [
      { address: '0x4200000000000000000000000000000000000006', symbol: 'WETH', name: 'Wrapped Ether', decimals: 18, icon: 'Ξ', coingeckoId: 'ethereum' },
      { address: '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913', symbol: 'USDC', name: 'USD Coin', decimals: 6, icon: '$', coingeckoId: 'usd-coin' },
      { address: '0x50c5725949A6F0c72E6C4a641F24049A917DB0Cb', symbol: 'DAI', name: 'Dai', decimals: 18, icon: 'D', coingeckoId: 'dai' },
      { address: '0xcbB7C0000aB88B473b1f5aFd9ef808440eed33Bf', symbol: 'cbBTC', name: 'Coinbase Wrapped BTC', decimals: 8, icon: '₿', coingeckoId: 'wrapped-bitcoin' },
    ],
  },
  optimism: {
    id: 10,
    slug: 'optimism',
    name: 'OP Mainnet',
    shortName: 'Optimism',
    viemChain: optimism,
    defaultRpc: OP_RPCS.defaultRpc,
    fallbackRpcs: OP_RPCS.fallbackRpcs,
    defaultBundlerRpc: envHttpsUrl('VITE_BUNDLER_OPTIMISM') ?? 'https://public.pimlico.io/v2/10/rpc',
    defaultPaymasterRpc: envHttpsUrl('VITE_PAYMASTER_OPTIMISM'),
    explorerUrl: 'https://optimistic.etherscan.io',
    tokens: [
      { address: '0x4200000000000000000000000000000000000006', symbol: 'WETH', name: 'Wrapped Ether', decimals: 18, icon: 'Ξ', coingeckoId: 'ethereum' },
      { address: '0x0b2C639c533813f4Aa9D7837CAf62653d097Ff85', symbol: 'USDC', name: 'USD Coin', decimals: 6, icon: '$', coingeckoId: 'usd-coin' },
      { address: '0x94b008aA00579c1307B0EF2c499aD98a8ce58e58', symbol: 'USDT', name: 'Tether USD', decimals: 6, icon: '$', coingeckoId: 'tether' },
      { address: '0x4200000000000000000000000000000000000042', symbol: 'OP', name: 'Optimism', decimals: 18, icon: 'O', coingeckoId: 'optimism' },
      { address: '0xDA10009cBd5D07dd0CeCc66161FC93D7c9000da1', symbol: 'DAI', name: 'Dai', decimals: 18, icon: 'D', coingeckoId: 'dai' },
      { address: '0x68f180fcCe6836688e9084f035309E29Bf0A2095', symbol: 'WBTC', name: 'Wrapped BTC', decimals: 8, icon: '₿', coingeckoId: 'wrapped-bitcoin' },
    ],
  },
  ethereum: {
    id: 1,
    slug: 'ethereum',
    name: 'Ethereum',
    shortName: 'Ethereum',
    viemChain: mainnet,
    defaultRpc: ETH_RPCS.defaultRpc,
    fallbackRpcs: ETH_RPCS.fallbackRpcs,
    defaultBundlerRpc: envHttpsUrl('VITE_BUNDLER_ETHEREUM') ?? 'https://public.pimlico.io/v2/1/rpc',
    defaultPaymasterRpc: envHttpsUrl('VITE_PAYMASTER_ETHEREUM'),
    explorerUrl: 'https://etherscan.io',
    tokens: [
      { address: '0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2', symbol: 'WETH', name: 'Wrapped Ether', decimals: 18, icon: 'Ξ', coingeckoId: 'ethereum' },
      { address: '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48', symbol: 'USDC', name: 'USD Coin', decimals: 6, icon: '$', coingeckoId: 'usd-coin' },
      { address: '0xdAC17F958D2ee523a2206206994597C13D831ec7', symbol: 'USDT', name: 'Tether USD', decimals: 6, icon: '$', coingeckoId: 'tether' },
      { address: '0x6B175474E89094C44Da98b954EedeAC495271d0F', symbol: 'DAI', name: 'Dai', decimals: 18, icon: 'D', coingeckoId: 'dai' },
      { address: '0x2260FAC5E5542a773Aa44fBCfeDf7C193bc2C599', symbol: 'WBTC', name: 'Wrapped BTC', decimals: 8, icon: '₿', coingeckoId: 'wrapped-bitcoin' },
    ],
  },
};

export function validatorForScheme(scheme: Scheme): Address {
  if (scheme === 'sphincs-c7') return V2_CONTRACTS.sphincsC7Validator;
  if (scheme === 'pq-multisig') return V2_CONTRACTS.pqMultisigValidator;
  return V2_CONTRACTS.starkVerifierV2;
}

export function schemeLabel(scheme: Scheme): string {
  if (scheme === 'sphincs-c7') return 'SPHINCS⁻ C7 (Keccak-256 · ~106k gas)';
  if (scheme === 'pq-multisig') return 'M-of-N PQ Multisig / Social Recovery (SPHINCS⁻ C7)';
  return 'True-ZK STARK v2 (128-row Poseidon2 · ~3.93M gas)';
}

/** Validate a canonical 32-byte SPHINCS- C7 commitment (non-zero upper & lower 16-byte halves). */
export function isValidSphincsCommitment(com: Hex): boolean {
  if (!/^0x[0-9a-fA-F]{64}$/.test(com)) return false;
  return BigInt(`0x${com.slice(2, 34)}`) !== 0n && BigInt(`0x${com.slice(34, 66)}`) !== 0n;
}

/** Sort & validate 1..16 unique SPHINCS- C7 signer commitments and compute `PqMultisigValidator` idCom. */
export function buildMultisigConfig(
  threshold: number,
  rawSigners: readonly string[],
): { threshold: number; sortedSigners: Hex[]; multisigIdCom: Hex } {
  if (rawSigners.length === 0 || rawSigners.length > 16) {
    throw new Error(`Multisig requires 1..16 signer commitments (got ${rawSigners.length}).`);
  }
  if (!Number.isInteger(threshold) || threshold < 1 || threshold > rawSigners.length) {
    throw new Error(`Threshold ${threshold} must be between 1 and ${rawSigners.length}.`);
  }
  const normalized = rawSigners.map((s, idx) => {
    const trimmed = s.trim().toLowerCase() as Hex;
    if (!isValidSphincsCommitment(trimmed)) {
      throw new Error(`Signer #${idx + 1} is not a valid 32-byte SPHINCS- C7 commitment (0x + 64 hex chars).`);
    }
    return trimmed;
  });
  normalized.sort((a, b) => (BigInt(a) < BigInt(b) ? -1 : BigInt(a) > BigInt(b) ? 1 : 0));
  for (let i = 1; i < normalized.length; i++) {
    if (normalized[i] === normalized[i - 1]) {
      throw new Error(`Duplicate signer commitment: ${normalized[i]}`);
    }
  }
  const multisigIdCom = keccak256(
    encodePacked(
      ['string', 'uint8', 'uint8', ...normalized.map(() => 'bytes32' as const)],
      ['ZK-ACE:PQ-MULTISIG:v1', threshold, normalized.length, ...normalized],
    ),
  );
  return { threshold, sortedSigners: normalized, multisigIdCom };
}

/** viem rounds surplus decimals. Authorization must preserve the input exactly. */
export function parseExactUnits(input: string, decimals: number): bigint {
  if (!/^(?:\d+(?:\.\d*)?|\.\d+)$/.test(input) || (input.split('.')[1]?.length ?? 0) > decimals) {
    throw new Error('Enter a non-negative amount with at most ' + decimals + ' decimal places.');
  }
  const value = parseUnits(input, decimals);
  if (value >= 1n << 256n) throw new Error('Amount exceeds uint256');
  return value;
}

export interface ParsedBatchCall {
  target: Address;
  value: bigint;
  data: Hex;
}

/**
 * Parses either a plain JSON array `[{"to":"0x...","value":"0","data":"0x..."}]` OR
 * a standard Safe Transaction Builder export `{"transactions":[...]}` for atomic `executeBatch`.
 */
export function parseBatchCallsJson(rawJson: string, vaultAddress?: Address, chainId?: number): ParsedBatchCall[] {
  let parsed: unknown;
  try {
    parsed = JSON.parse(rawJson);
  } catch {
    throw new Error('Batch payload must be valid JSON.');
  }
  if (chainId != null && parsed && typeof parsed === 'object' && 'chainId' in parsed &&
      String(parsed.chainId) !== String(chainId)) {
    throw new Error('Batch chainId does not match the selected network.');
  }
  const meta = (parsed as { meta?: { description?: unknown; createdFromSafeAddress?: unknown } } | null)?.meta;
  if (String(meta?.description).includes('PREVIEW_ONLY_PRE_AUDIT')) {
    throw new Error('This file is a Safe review preview. Compare it in the scanner only.');
  }
  const list = Array.isArray(parsed)
    ? parsed
    : parsed && typeof parsed === 'object' && Array.isArray((parsed as { transactions?: unknown }).transactions)
      ? (parsed as { transactions: unknown[] }).transactions
      : null;
  if (!list || list.length === 0) {
    throw new Error('Provide a non-empty JSON array of calls or a Safe Transaction Builder JSON (`transactions`).');
  }
  if (list.length > 32) {
    throw new Error('Batch limited to at most 32 calls per UserOp.');
  }

  return list.map((item, idx) => {
    if (!item || typeof item !== 'object') {
      throw new Error(`Batch call #${idx + 1} must be an object.`);
    }
    const obj = item as Record<string, unknown>;
    const rawTarget = String(obj.to ?? obj.target ?? '').trim();
    if (!/^0x[0-9a-fA-F]{40}$/.test(rawTarget)) {
      throw new Error(`Batch call #${idx + 1} has invalid target address.`);
    }
    if (rawTarget.toLowerCase() === String(meta?.createdFromSafeAddress).toLowerCase()) {
      throw new Error('This call requires the original Safe as sender. It cannot be replayed by a vault.');
    }
    if (vaultAddress && rawTarget.toLowerCase() === vaultAddress.toLowerCase()) {
      throw new Error(`Batch call #${idx + 1} targets the vault itself (use Settings for vault admin controls).`);
    }
    if (obj.value != null && typeof obj.value !== 'string' && !Number.isSafeInteger(obj.value)) {
      throw new Error('Use a quoted integer for the wei value in call #' + (idx + 1) + '.');
    }
    if ((obj.contractMethod || obj.contractInputsValues) && (!obj.data || obj.data === '0x')) {
      throw new Error('Call #' + (idx + 1) + ' needs encoded calldata. Export raw hex data from Safe.');
    }
    if (obj.operation != null && String(obj.operation) !== '0') {
      throw new Error('Only ordinary calls are supported in a batch.');
    }
    if (obj.data != null && typeof obj.data !== 'string') throw new Error('Expected hex calldata.');
    const rawVal = obj.value == null || obj.value === '' ? '0' : String(obj.value).trim();
    let value: bigint;
    try {
      value = BigInt(rawVal);
      if (!rawVal || value < 0n || value >= 1n << 256n) throw new Error('neg');
    } catch {
      throw new Error(`Batch call #${idx + 1} has invalid wei value '${rawVal}'.`);
    }
    const rawData = obj.data == null || obj.data === '' ? '0x' : String(obj.data).trim();
    if (!/^0x([0-9a-fA-F]{2})*$/.test(rawData)) {
      throw new Error(`Batch call #${idx + 1} has invalid even-length hex calldata.`);
    }
    return {
      target: rawTarget as Address,
      value,
      data: rawData as Hex,
    };
  });
}

/**
 * Computes the EXACT deterministic CREATE2 counterfactual address for a ZkAceAccountV2 vault.
 * Identical to `ZkAceAccountFactoryV2.getHybridAddress(validator, idCom, guardian, salt)` across every chain
 * (`guardian = ZERO_ADDRESS` for Pure Post-Quantum mode, non-zero address for 2-of-2 Hybrid Guardian mode).
 */
export function computeCounterfactualVaultAddress(
  validator: Address,
  idCom: Hex,
  salt: bigint = 0n,
  factory: Address = V2_CONTRACTS.factoryV2,
  guardian: Address = ZERO_ADDRESS,
): Address {
  const create2Salt = keccak256(
    encodePacked(['address', 'bytes32', 'address', 'uint256'], [validator, idCom, guardian, salt]),
  );
  const encodedArgs = encodeAbiParameters(
    [{ type: 'address' }, { type: 'address' }, { type: 'bytes32' }, { type: 'address' }],
    [ENTRY_POINT_V07, validator, idCom, guardian],
  );
  const initCodeHash = keccak256(concat([ZK_ACE_ACCOUNT_V2_CREATION_CODE, encodedArgs]));
  return getCreate2Address({
    from: factory,
    salt: create2Salt,
    bytecodeHash: initCodeHash,
  });
}

/**
 * Computes the account-scoped PQ UserOp message matching `ZkAceAccountV2.pqUserOpMessage(userOpHash)`.
 * Binds `(address(this), guardian, authEpoch, userOpHash)` to prevent post-Quantum-Sunset replay.
 */
export function computePqUserOpMessage(
  vaultAddress: Address,
  guardian: Address,
  authEpoch: bigint,
  userOpHash: Hex,
): Hex {
  return keccak256(
    encodePacked(
      ['string', 'address', 'address', 'uint64', 'bytes32'],
      ['ZK-ACE:ACCOUNT-OP:v2', vaultAddress, guardian, authEpoch, userOpHash],
    ),
  );
}

/**
 * Computes the account-scoped PQ EIP-1271 digest matching `ZkAceAccountV2.pqEip1271Message(hash)`.
 */
export function computePqEip1271Message(
  guardian: Address,
  authEpoch: bigint,
  hash: Hex,
): Hex {
  return keccak256(
    encodePacked(
      ['string', 'address', 'uint64', 'bytes32'],
      ['ZK-ACE:ACCOUNT-1271:v2', guardian, authEpoch, hash],
    ),
  );
}

export interface HybridUserOpTypedData {
  domain: {
    name: 'ZK-ACE Vault';
    version: '2';
    chainId: number;
    verifyingContract: Address;
  };
  types: {
    EIP712Domain: Array<{ name: string; type: string }>;
    HybridUserOp: Array<{ name: string; type: string }>;
  };
  primaryType: 'HybridUserOp';
  message: {
    userOpHash: Hex;
    zkNonce: string;
    authEpoch: string;
  };
}

/**
 * Builds the exact EIP-712 structured typed data payload for `eth_signTypedData_v4`
 * matching `ZkAceAccountV2.hybridUserOpDigest(userOpHash, zkNonce)`.
 */
export function buildHybridUserOpTypedData(params: {
  chainId: number;
  vaultAddress: Address;
  userOpHash: Hex;
  zkNonce: bigint;
  authEpoch: bigint;
}): HybridUserOpTypedData {
  return {
    domain: {
      name: 'ZK-ACE Vault',
      version: '2',
      chainId: params.chainId,
      verifyingContract: params.vaultAddress,
    },
    types: {
      EIP712Domain: [
        { name: 'name', type: 'string' },
        { name: 'version', type: 'string' },
        { name: 'chainId', type: 'uint256' },
        { name: 'verifyingContract', type: 'address' },
      ],
      HybridUserOp: [
        { name: 'userOpHash', type: 'bytes32' },
        { name: 'zkNonce', type: 'uint256' },
        { name: 'authEpoch', type: 'uint64' },
      ],
    },
    primaryType: 'HybridUserOp',
    message: {
      userOpHash: params.userOpHash,
      zkNonce: params.zkNonce.toString(),
      authEpoch: params.authEpoch.toString(),
    },
  };
}

export interface HybridEip1271TypedData {
  domain: {
    name: 'ZK-ACE Vault';
    version: '2';
    chainId: number;
    verifyingContract: Address;
  };
  types: {
    EIP712Domain: Array<{ name: string; type: string }>;
    HybridEip1271: Array<{ name: string; type: string }>;
  };
  primaryType: 'HybridEip1271';
  message: {
    hash: Hex;
    authEpoch: string;
  };
}

/**
 * Builds the exact EIP-712 structured typed data payload for `eth_signTypedData_v4`
 * matching `ZkAceAccountV2.hybridEip1271Digest(hash)`.
 */
export function buildHybridEip1271TypedData(params: {
  chainId: number;
  vaultAddress: Address;
  hash: Hex;
  authEpoch: bigint;
}): HybridEip1271TypedData {
  return {
    domain: {
      name: 'ZK-ACE Vault',
      version: '2',
      chainId: params.chainId,
      verifyingContract: params.vaultAddress,
    },
    types: {
      EIP712Domain: [
        { name: 'name', type: 'string' },
        { name: 'version', type: 'string' },
        { name: 'chainId', type: 'uint256' },
        { name: 'verifyingContract', type: 'address' },
      ],
      HybridEip1271: [
        { name: 'hash', type: 'bytes32' },
        { name: 'authEpoch', type: 'uint64' },
      ],
    },
    primaryType: 'HybridEip1271',
    message: {
      hash: params.hash,
      authEpoch: params.authEpoch.toString(),
    },
  };
}

/**
 * Validates custom RPC / Bundler URLs.
 * Strictly permits `https://` or local loopback `http://127.0.0.1` / `http://localhost`.
 */
export function validateEndpointUrl(raw: string): string {
  const trimmed = raw.trim();
  if (!trimmed) return '';
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error('Invalid endpoint URL format.');
  }
  if (parsed.hash) throw new Error('Endpoint URLs must not include fragments.');
  if (parsed.username || parsed.password) {
    throw new Error('Endpoint URLs must not embed credentials.');
  }
  if (parsed.protocol === 'https:') {
    return parsed.toString();
  }
  const host = parsed.hostname.toLowerCase();
  if (
    parsed.protocol === 'http:' &&
    (host === '127.0.0.1' || host === 'localhost')
  ) {
    return parsed.toString();
  }
  throw new Error('Custom RPC/Bundler URLs must use https:// (or http://127.0.0.1 / localhost for local dev).');
}

// ── ABIs ───────────────────────────────────────────────────

export const FACTORY_V2_ABI = [
  {
    type: 'function',
    name: 'entryPoint',
    inputs: [],
    outputs: [{ name: '', type: 'address' }],
    stateMutability: 'view',
  },
  {
    type: 'function',
    name: 'defaultValidator',
    inputs: [],
    outputs: [{ name: '', type: 'address' }],
    stateMutability: 'view',
  },
  {
    type: 'function',
    name: 'getDefaultAddress',
    inputs: [
      { name: 'idCom', type: 'bytes32' },
      { name: 'salt', type: 'uint256' },
    ],
    outputs: [{ name: '', type: 'address' }],
    stateMutability: 'view',
  },
  {
    type: 'function',
    name: 'getAddress',
    inputs: [
      { name: 'validator', type: 'address' },
      { name: 'idCom', type: 'bytes32' },
      { name: 'salt', type: 'uint256' },
    ],
    outputs: [{ name: '', type: 'address' }],
    stateMutability: 'view',
  },
  {
    type: 'function',
    name: 'getHybridAddress',
    inputs: [
      { name: 'validator', type: 'address' },
      { name: 'idCom', type: 'bytes32' },
      { name: 'guardian', type: 'address' },
      { name: 'salt', type: 'uint256' },
    ],
    outputs: [{ name: '', type: 'address' }],
    stateMutability: 'view',
  },
  {
    type: 'function',
    name: 'createDefaultAccount',
    inputs: [
      { name: 'idCom', type: 'bytes32' },
      { name: 'salt', type: 'uint256' },
    ],
    outputs: [{ name: '', type: 'address' }],
    stateMutability: 'nonpayable',
  },
  {
    type: 'function',
    name: 'createAccount',
    inputs: [
      { name: 'validator', type: 'address' },
      { name: 'idCom', type: 'bytes32' },
      { name: 'salt', type: 'uint256' },
    ],
    outputs: [{ name: '', type: 'address' }],
    stateMutability: 'nonpayable',
  },
  {
    type: 'function',
    name: 'createHybridAccount',
    inputs: [
      { name: 'validator', type: 'address' },
      { name: 'idCom', type: 'bytes32' },
      { name: 'guardian', type: 'address' },
      { name: 'salt', type: 'uint256' },
    ],
    outputs: [{ name: '', type: 'address' }],
    stateMutability: 'nonpayable',
  },
] as const;

export const ACCOUNT_V2_ABI = [
  { type: 'function', name: 'validator', inputs: [], outputs: [{ name: '', type: 'address' }], stateMutability: 'view' },
  { type: 'function', name: 'idCom', inputs: [], outputs: [{ name: '', type: 'bytes32' }], stateMutability: 'view' },
  { type: 'function', name: 'guardian', inputs: [], outputs: [{ name: '', type: 'address' }], stateMutability: 'view' },
  { type: 'function', name: 'zkNonce', inputs: [], outputs: [{ name: '', type: 'uint256' }], stateMutability: 'view' },
  { type: 'function', name: 'authEpoch', inputs: [], outputs: [{ name: '', type: 'uint64' }], stateMutability: 'view' },
  { type: 'function', name: 'paused', inputs: [], outputs: [{ name: '', type: 'bool' }], stateMutability: 'view' },
  { type: 'function', name: 'pendingIdCom', inputs: [], outputs: [{ name: '', type: 'bytes32' }], stateMutability: 'view' },
  { type: 'function', name: 'rotationUnlocksAt', inputs: [], outputs: [{ name: '', type: 'uint256' }], stateMutability: 'view' },
  { type: 'function', name: 'pendingValidator', inputs: [], outputs: [{ name: '', type: 'address' }], stateMutability: 'view' },
  { type: 'function', name: 'pendingValidatorIdCom', inputs: [], outputs: [{ name: '', type: 'bytes32' }], stateMutability: 'view' },
  { type: 'function', name: 'validatorUpgradeUnlocksAt', inputs: [], outputs: [{ name: '', type: 'uint256' }], stateMutability: 'view' },
  { type: 'function', name: 'pendingGuardian', inputs: [], outputs: [{ name: '', type: 'address' }], stateMutability: 'view' },
  { type: 'function', name: 'guardianUpdatePending', inputs: [], outputs: [{ name: '', type: 'bool' }], stateMutability: 'view' },
  { type: 'function', name: 'guardianUpdateUnlocksAt', inputs: [], outputs: [{ name: '', type: 'uint256' }], stateMutability: 'view' },
  { type: 'function', name: 'domainSeparator', inputs: [], outputs: [{ name: '', type: 'bytes32' }], stateMutability: 'view' },
  {
    type: 'function',
    name: 'pqUserOpMessage',
    inputs: [{ name: 'userOpHash', type: 'bytes32' }],
    outputs: [{ name: '', type: 'bytes32' }],
    stateMutability: 'view',
  },
  {
    type: 'function',
    name: 'pqEip1271Message',
    inputs: [{ name: 'hash', type: 'bytes32' }],
    outputs: [{ name: '', type: 'bytes32' }],
    stateMutability: 'view',
  },
  {
    type: 'function',
    name: 'hybridUserOpDigest',
    inputs: [
      { name: 'userOpHash', type: 'bytes32' },
      { name: 'nonce_', type: 'uint256' },
    ],
    outputs: [{ name: '', type: 'bytes32' }],
    stateMutability: 'view',
  },
  {
    type: 'function',
    name: 'hybridEip1271Digest',
    inputs: [{ name: 'hash', type: 'bytes32' }],
    outputs: [{ name: '', type: 'bytes32' }],
    stateMutability: 'view',
  },
  {
    type: 'function',
    name: 'execute',
    inputs: [
      { name: 'dest', type: 'address' },
      { name: 'value', type: 'uint256' },
      { name: 'func', type: 'bytes' },
    ],
    outputs: [],
    stateMutability: 'nonpayable',
  },
  {
    type: 'function',
    name: 'executeBatch',
    inputs: [
      {
        name: 'calls',
        type: 'tuple[]',
        components: [
          { name: 'target', type: 'address' },
          { name: 'value', type: 'uint256' },
          { name: 'data', type: 'bytes' },
        ],
      },
    ],
    outputs: [],
    stateMutability: 'nonpayable',
  },
  {
    type: 'function',
    name: 'isValidSignature',
    inputs: [
      { name: 'hash', type: 'bytes32' },
      { name: 'signature', type: 'bytes' },
    ],
    outputs: [{ name: 'magicValue', type: 'bytes4' }],
    stateMutability: 'view',
  },
  { type: 'function', name: 'setPaused', inputs: [{ name: '_paused', type: 'bool' }], outputs: [], stateMutability: 'nonpayable' },
  { type: 'function', name: 'proposeIdentityRotation', inputs: [{ name: 'newIdCom', type: 'bytes32' }], outputs: [], stateMutability: 'nonpayable' },
  { type: 'function', name: 'confirmIdentityRotation', inputs: [], outputs: [], stateMutability: 'nonpayable' },
  { type: 'function', name: 'cancelIdentityRotation', inputs: [], outputs: [], stateMutability: 'nonpayable' },
  {
    type: 'function',
    name: 'proposeValidatorUpgrade',
    inputs: [
      { name: 'newValidator', type: 'address' },
      { name: 'newIdCom', type: 'bytes32' },
    ],
    outputs: [],
    stateMutability: 'nonpayable',
  },
  { type: 'function', name: 'confirmValidatorUpgrade', inputs: [], outputs: [], stateMutability: 'nonpayable' },
  { type: 'function', name: 'cancelValidatorUpgrade', inputs: [], outputs: [], stateMutability: 'nonpayable' },
  { type: 'function', name: 'proposeGuardianUpdate', inputs: [{ name: 'newGuardian', type: 'address' }], outputs: [], stateMutability: 'nonpayable' },
  { type: 'function', name: 'confirmGuardianUpdate', inputs: [], outputs: [], stateMutability: 'nonpayable' },
  { type: 'function', name: 'cancelGuardianUpdate', inputs: [], outputs: [], stateMutability: 'nonpayable' },
  { type: 'function', name: 'invalidateSignatures', inputs: [], outputs: [], stateMutability: 'nonpayable' },
] as const;

export const ERC20_ABI = [
  { type: 'function', name: 'balanceOf', inputs: [{ name: 'account', type: 'address' }], outputs: [{ name: '', type: 'uint256' }], stateMutability: 'view' },
  {
    type: 'function',
    name: 'transfer',
    inputs: [
      { name: 'to', type: 'address' },
      { name: 'amount', type: 'uint256' },
    ],
    outputs: [{ name: '', type: 'bool' }],
    stateMutability: 'nonpayable',
  },
] as const;

export const ENTRY_POINT_ABI = [
  {
    type: 'function',
    name: 'getNonce',
    inputs: [
      { name: 'sender', type: 'address' },
      { name: 'key', type: 'uint192' },
    ],
    outputs: [{ name: '', type: 'uint256' }],
    stateMutability: 'view',
  },
  {
    type: 'function',
    name: 'getUserOpHash',
    inputs: [
      {
        name: 'userOp',
        type: 'tuple',
        components: [
          { name: 'sender', type: 'address' },
          { name: 'nonce', type: 'uint256' },
          { name: 'initCode', type: 'bytes' },
          { name: 'callData', type: 'bytes' },
          { name: 'accountGasLimits', type: 'bytes32' },
          { name: 'preVerificationGas', type: 'uint256' },
          { name: 'gasFees', type: 'bytes32' },
          { name: 'paymasterAndData', type: 'bytes' },
          { name: 'signature', type: 'bytes' },
        ],
      },
    ],
    outputs: [{ name: '', type: 'bytes32' }],
    stateMutability: 'view',
  },
] as const;
