import { encodeAbiParameters, isAddress, encodeFunctionData, encodePacked, keccak256, type Address, type Hex } from 'viem';
import type {
  AccountCall,
  HybridEip1271TypedData,
  HybridUserOpTypedData,
  PackedUserOperationV07,
  UserOperationV07,
  ValidatorScheme,
} from './types.js';

const ACCOUNT_EXECUTION_ABI = [
  {
    name: 'execute',
    type: 'function',
    stateMutability: 'nonpayable',
    inputs: [
      { name: 'target', type: 'address' },
      { name: 'value', type: 'uint256' },
      { name: 'data', type: 'bytes' },
    ],
    outputs: [],
  },
  {
    name: 'executeBatch',
    type: 'function',
    stateMutability: 'nonpayable',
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
  },
] as const;

/** Encode calldata for `ZkAceAccountV2.execute(target, value, data)`. */
export function encodeExecute(target: Address, value: bigint, data: Hex = '0x'): Hex {
  return encodeFunctionData({
    abi: ACCOUNT_EXECUTION_ABI,
    functionName: 'execute',
    args: [target, value, data],
  });
}

/** Encode calldata for atomic multi-call `ZkAceAccountV2.executeBatch(Call[])`. */
export function encodeExecuteBatch(calls: readonly AccountCall[]): Hex {
  if (calls.length === 0) {
    throw new Error('executeBatch requires at least one call.');
  }
  return encodeFunctionData({
    abi: ACCOUNT_EXECUTION_ABI,
    functionName: 'executeBatch',
    args: [calls.map((c) => ({ target: c.target, value: c.value, data: c.data }))],
  });
}

export const ENTRYPOINT_V07: Address = '0x0000000071727De22E5E9d8BAf0edAc6f37da032';
export const ZERO_ADDRESS: Address = '0x0000000000000000000000000000000000000000';

export function packUint128Pair(high: bigint, low: bigint): Hex {
  const limit = 1n << 128n;
  if (typeof high !== 'bigint' || typeof low !== 'bigint' || high < 0n || low < 0n || high >= limit || low >= limit) {
    throw new Error('Packed uint128 value out of range');
  }
  return ('0x' + high.toString(16).padStart(32, '0') + low.toString(16).padStart(32, '0')) as Hex;
}

export function checkFactory(op: Pick<UserOperationV07, 'factory' | 'factoryData'>) {
  if (op.factory == null && op.factoryData == null) return;
  if (!op.factory || !isAddress(op.factory) || op.factory === ZERO_ADDRESS ||
      !op.factoryData || !/^0x(?:[0-9a-f]{2})+$/i.test(op.factoryData)) {
    throw new Error('Provide both a valid factory and factoryData or neither.');
  }
}

function validateOperation(op: UserOperationV07) {
  checkFactory(op);
  if (!isAddress(op.sender) || op.sender === ZERO_ADDRESS) throw new Error('Invalid UserOperation sender.');
  const bytes = (data: unknown) => typeof data === 'string' && /^0x(?:[0-9a-f]{2})*$/i.test(data);
  if (!bytes(op.callData) || !bytes(op.signature)) throw new Error('Expected byte-aligned callData and signature.');
  for (const n of [op.nonce, op.preVerificationGas]) {
    if (typeof n !== 'bigint' || n < 0n || n >= 1n << 256n) throw new Error('UserOperation uint256 out of range.');
  }
  if (op.maxPriorityFeePerGas > op.maxFeePerGas) throw new Error('Priority fee exceeds maximum fee.');
  const gas = [op.callGasLimit, op.verificationGasLimit, op.maxPriorityFeePerGas, op.maxFeePerGas];
  if (op.paymaster != null) {
    if (!isAddress(op.paymaster) || op.paymaster === ZERO_ADDRESS || !bytes(op.paymasterData ?? '0x')) {
      throw new Error('Invalid paymaster address or data.');
    }
    gas.push(op.paymasterVerificationGasLimit ?? 0n, op.paymasterPostOpGasLimit ?? 0n);
  } else if (op.paymasterData != null || op.paymasterVerificationGasLimit != null || op.paymasterPostOpGasLimit != null) {
    throw new Error('Paymaster fields require a paymaster.');
  }
  if (gas.some(n => typeof n !== 'bigint' || n < 0n || n >= 1n << 128n)) throw new Error('Gas uint128 out of range.');
}

/** EntryPoint v0.7 getUserOpHash for the finalized fields, without a provider. */
export function computeUserOpHashV07(op: UserOperationV07, chainId: bigint, entryPoint: Address = ENTRYPOINT_V07): Hex {
  if (typeof chainId !== 'bigint' || chainId <= 0n || chainId >= 1n << 256n) throw new Error('Invalid chainId.');
  const p = packUserOperation(op);
  const inner = keccak256(encodeAbiParameters(
    [{ type: 'address' }, { type: 'uint256' }, { type: 'bytes32' }, { type: 'bytes32' },
      { type: 'bytes32' }, { type: 'uint256' }, { type: 'bytes32' }, { type: 'bytes32' }],
    [p.sender, p.nonce, keccak256(p.initCode), keccak256(p.callData), p.accountGasLimits,
      p.preVerificationGas, p.gasFees, keccak256(p.paymasterAndData)],
  ));
  return keccak256(encodeAbiParameters([{ type: 'bytes32' }, { type: 'address' }, { type: 'uint256' }],
    [inner, entryPoint, chainId]));
}

/** Convert an unpacked v0.7 UserOperation into the PackedUserOperation struct for EntryPoint.getUserOpHash. */
export function packUserOperation(op: UserOperationV07): PackedUserOperationV07 {
  validateOperation(op);
  const initCode: Hex =
    op.factory && op.factoryData
      ? (`${op.factory}${op.factoryData.slice(2)}` as Hex)
      : '0x';

  let paymasterAndData: Hex = '0x';
  if (op.paymaster) {
    const limits = packUint128Pair(op.paymasterVerificationGasLimit ?? 0n, op.paymasterPostOpGasLimit ?? 0n);
    const pmData = op.paymasterData ? op.paymasterData.slice(2) : '';
    paymasterAndData = `${op.paymaster}${limits.slice(2)}${pmData}` as Hex;
  }

  return {
    sender: op.sender,
    nonce: op.nonce,
    initCode,
    callData: op.callData,
    accountGasLimits: packUint128Pair(op.verificationGasLimit, op.callGasLimit),
    preVerificationGas: op.preVerificationGas,
    gasFees: packUint128Pair(op.maxPriorityFeePerGas, op.maxFeePerGas),
    paymasterAndData,
    signature: op.signature,
  };
}

/** Serialize an unpacked v0.7 UserOperation for ERC-4337 bundler JSON-RPC calls. */
export function serializeUserOpV07(op: UserOperationV07): Record<string, string | null> {
  validateOperation(op);
  const toHex = (n: bigint) => `0x${n.toString(16)}`;
  const obj: Record<string, string | null> = {
    sender: op.sender,
    nonce: toHex(op.nonce),
    callData: op.callData,
    callGasLimit: toHex(op.callGasLimit),
    verificationGasLimit: toHex(op.verificationGasLimit),
    preVerificationGas: toHex(op.preVerificationGas),
    maxFeePerGas: toHex(op.maxFeePerGas),
    maxPriorityFeePerGas: toHex(op.maxPriorityFeePerGas),
    signature: op.signature,
  };
  if (op.factory && op.factoryData) {
    obj.factory = op.factory;
    obj.factoryData = op.factoryData;
  }
  if (op.paymaster) {
    obj.paymaster = op.paymaster;
    obj.paymasterVerificationGasLimit = toHex(op.paymasterVerificationGasLimit ?? 0n);
    obj.paymasterPostOpGasLimit = toHex(op.paymasterPostOpGasLimit ?? 0n);
    obj.paymasterData = op.paymasterData ?? '0x';
  }
  return obj;
}

/** Dummy signature of the exact canonical length for `eth_estimateUserOperationGas` simulations. */
export function dummySignatureForScheme(scheme: ValidatorScheme, hybrid: boolean = false): Hex {
  const ecSuffix = hybrid ? '11'.repeat(65) : '';
  if (scheme === 'sphincs-c7') {
    return (`0x${'11'.repeat(3704)}${ecSuffix}`) as Hex;
  }
  // Typical compact STARK v2 proof length (~25 KB)
  return (`0x${'11'.repeat(25_000)}${ecSuffix}`) as Hex;
}

/**
 * Computes the account-scoped PQ UserOp message matching `ZkAceAccountV2.pqUserOpMessage(userOpHash)`.
 * Binds `(address(this), guardian, authEpoch, userOpHash)` so signatures harvested prior to
 * Quantum Sunset or `invalidateSignatures()` can never replay.
 */
export function computePqUserOpMessage(
  account: Address,
  guardian: Address,
  authEpoch: bigint,
  userOpHash: Hex,
): Hex {
  return keccak256(
    encodePacked(
      ['string', 'address', 'address', 'uint64', 'bytes32'],
      ['ZK-ACE:ACCOUNT-OP:v2', account, guardian, authEpoch, userOpHash],
    ),
  );
}

/**
 * Computes the account-scoped PQ EIP-1271 digest matching `ZkAceAccountV2.pqEip1271Message(hash)`.
 * Binds `(guardian, authEpoch, hash)` so pre-sunset or revoked EIP-1271 signatures can never replay.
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

/**
 * Builds standard EIP-712 structured typed data matching `ZkAceAccountV2.hybridUserOpDigest(userOpHash, zkNonce)`.
 * Displayed human-readably on Ledger / MetaMask / Rabby hardware wallets via `eth_signTypedData_v4`.
 */
export function buildHybridUserOpTypedData(params: {
  chainId: bigint;
  account: Address;
  userOpHash: Hex;
  zkNonce: bigint;
  authEpoch: bigint;
}): HybridUserOpTypedData {
  return {
    domain: {
      name: 'ZK-ACE Vault',
      version: '2',
      chainId: params.chainId,
      verifyingContract: params.account,
    },
    types: {
      HybridUserOp: [
        { name: 'userOpHash', type: 'bytes32' },
        { name: 'zkNonce', type: 'uint256' },
        { name: 'authEpoch', type: 'uint64' },
      ],
    },
    primaryType: 'HybridUserOp',
    message: {
      userOpHash: params.userOpHash,
      zkNonce: params.zkNonce,
      authEpoch: params.authEpoch,
    },
  };
}

/**
 * Builds standard EIP-712 structured typed data matching `ZkAceAccountV2.hybridEip1271Digest(hash)`.
 */
export function buildHybridEip1271TypedData(params: {
  chainId: bigint;
  account: Address;
  hash: Hex;
  authEpoch: bigint;
}): HybridEip1271TypedData {
  return {
    domain: {
      name: 'ZK-ACE Vault',
      version: '2',
      chainId: params.chainId,
      verifyingContract: params.account,
    },
    types: {
      HybridEip1271: [
        { name: 'hash', type: 'bytes32' },
        { name: 'authEpoch', type: 'uint64' },
      ],
    },
    primaryType: 'HybridEip1271',
    message: {
      hash: params.hash,
      authEpoch: params.authEpoch,
    },
  };
}

/**
 * Serializes a ZK-ACE EIP-712 typed-data payload to the exact JSON string required by EIP-1193 `eth_signTypedData_v4`.
 */
export function serializeTypedDataForEip1193(
  typedData: HybridUserOpTypedData | HybridEip1271TypedData,
): string {
  const eip712Domain = [
    { name: 'name', type: 'string' },
    { name: 'version', type: 'string' },
    { name: 'chainId', type: 'uint256' },
    { name: 'verifyingContract', type: 'address' },
  ];
  return JSON.stringify(
    {
      domain: {
        name: typedData.domain.name,
        version: typedData.domain.version,
        chainId: typedData.domain.chainId <= BigInt(Number.MAX_SAFE_INTEGER)
          ? Number(typedData.domain.chainId) : typedData.domain.chainId.toString(),
        verifyingContract: typedData.domain.verifyingContract,
      },
      types: {
        EIP712Domain: eip712Domain,
        ...typedData.types,
      },
      primaryType: typedData.primaryType,
      message: typedData.message,
    },
    (_key, value) => (typeof value === 'bigint' ? value.toString() : value),
  );
}

const SECP256K1_N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
const SECP256K1_HALF_N = 0x7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0n;

/**
 * Validates a 65-byte ECDSA guardian signature for EIP-2 low-s canonicality
 * (matching OpenZeppelin ECDSA.tryRecoverCalldata in ZkAceAccountV2.sol) and
 * normalizes v in {0, 1} -> {27, 28}.
 */
export function normalizeGuardianSignature(ecdsaSignature: Hex): Hex {
  if (!/^0x[0-9a-fA-F]{130}$/.test(ecdsaSignature)) {
    throw new Error('Hybrid ECDSA guardian signature must be strictly 65 bytes (130 hex chars).');
  }
  const r = BigInt('0x' + ecdsaSignature.slice(2, 66));
  const s = BigInt('0x' + ecdsaSignature.slice(66, 130));
  const v = parseInt(ecdsaSignature.slice(130, 132), 16);
  if (r === 0n || r >= SECP256K1_N) {
    throw new Error('Invalid guardian signature r value.');
  }
  if (s === 0n || s > SECP256K1_HALF_N) {
    throw new Error('Guardian signature has invalid or high-s value (EIP-2 malleable).');
  }
  if (![0, 1, 27, 28].includes(v)) {
    throw new Error('Invalid guardian recovery byte.');
  }
  return (ecdsaSignature.slice(0, -2) + (v < 2 ? v + 27 : v).toString(16)) as Hex;
}

/** Packs a 2-of-2 Hybrid signature as `pqSignature || ecdsaSignature (strictly 65 bytes)`. */
export function packHybridSignature(pqSignature: Hex, ecdsaSignature: Hex): Hex {
  if (!/^0x(?:[0-9a-fA-F]{2})+$/.test(pqSignature)) {
    throw new Error('Hybrid PQ signature must be non-empty 0x-prefixed hex.');
  }
  const normalizedEcdsa = normalizeGuardianSignature(ecdsaSignature);
  return (pqSignature + normalizedEcdsa.slice(2)) as Hex;
}
