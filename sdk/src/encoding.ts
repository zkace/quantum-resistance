import { encodeFunctionData, encodePacked, keccak256, type Address, type Hex } from 'viem';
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
  if (high < 0n || low < 0n || high >= limit || low >= limit) {
    throw new Error('Packed uint128 value out of range');
  }
  return ('0x' + high.toString(16).padStart(32, '0') + low.toString(16).padStart(32, '0')) as Hex;
}

/** Convert an unpacked v0.7 UserOperation into the PackedUserOperation struct for EntryPoint.getUserOpHash. */
export function packUserOperation(op: UserOperationV07): PackedUserOperationV07 {
  const initCode: Hex =
    op.factory && op.factoryData
      ? (`${op.factory}${op.factoryData.slice(2)}` as Hex)
      : '0x';

  let paymasterAndData: Hex = '0x';
  if (op.paymaster) {
    const pmVer = (op.paymasterVerificationGasLimit ?? 0n).toString(16).padStart(32, '0');
    const pmPost = (op.paymasterPostOpGasLimit ?? 0n).toString(16).padStart(32, '0');
    const pmData = op.paymasterData ? op.paymasterData.slice(2) : '';
    paymasterAndData = `${op.paymaster}${pmVer}${pmPost}${pmData}` as Hex;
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
  const ecSuffix = hybrid ? '00'.repeat(65) : '';
  if (scheme === 'sphincs-c7') {
    return (`0x${'00'.repeat(3704)}${ecSuffix}`) as Hex;
  }
  // Typical compact STARK v2 proof length (~25 KB)
  return (`0x${'00'.repeat(25_000)}${ecSuffix}`) as Hex;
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
        chainId: Number(typedData.domain.chainId),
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

/** Packs a 2-of-2 Hybrid signature as `pqSignature || ecdsaSignature (strictly 65 bytes)`. */
export function packHybridSignature(pqSignature: Hex, ecdsaSignature: Hex): Hex {
  if (!/^0x[0-9a-fA-F]{130}$/.test(ecdsaSignature)) {
    throw new Error('Hybrid ECDSA guardian signature must be strictly 65 bytes (130 hex chars).');
  }
  if (!/^0x[0-9a-fA-F]+$/.test(pqSignature) || pqSignature.length <= 2) {
    throw new Error('Hybrid PQ signature must be non-empty 0x-prefixed hex.');
  }
  return (`${pqSignature}${ecdsaSignature.slice(2)}`) as Hex;
}
