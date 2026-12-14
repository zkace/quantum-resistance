import type { Address, Hex } from 'viem';

export type ValidatorScheme = 'sphincs-c7' | 'stark-v2';

/** Single call entry for `ZkAceAccountV2.executeBatch(Call[])` (inherited from BaseAccount). */
export interface AccountCall {
  target: Address;
  value: bigint;
  data: Hex;
}

export interface Erc7677PaymasterResult {
  paymaster?: Address;
  paymasterData?: Hex;
  paymasterVerificationGasLimit?: Hex | bigint;
  paymasterPostOpGasLimit?: Hex | bigint;
  callGasLimit?: Hex | bigint;
  verificationGasLimit?: Hex | bigint;
  preVerificationGas?: Hex | bigint;
  isFinal?: boolean;
}

export interface ZkAceWitnessV2 {
  /** 256-bit secret key material (0x-prefixed 32-byte hex for STARK v2, or 64-byte master seed for SPHINCS- C7). */
  secret: Hex;
  /** Chain ID (block.chainid). */
  chainId: bigint;
  /** Monotonic account-local zkNonce. */
  nonce: bigint;
  /** Validator scheme. Defaults to 'sphincs-c7' (~106k gas, 3,704 B, pure Keccak-256). */
  scheme?: ValidatorScheme;
  /** Required by authorizeUserOp. Higher-level builders supply the account to scope `pqUserOpMessage(account, guardian, authEpoch, userOpHash)`. */
  account?: Address;
  /** Active hardware ECDSA guardian (`0x000...000` for Pure Post-Quantum mode). */
  guardian?: Address;
  /** Current on-chain `authEpoch` (starts at 0; increments on rotation/upgrade/guardian update/invalidateSignatures). */
  authEpoch?: bigint;
}

/** Witness required for v2 UserOperation authorization (`account` is mandatory at compile time). */
export type ZkAceUserOpWitnessV2 = ZkAceWitnessV2 & { account: Address };

/** Witness required for v2 EIP-1271 authorization (`account` is mandatory at compile time). */
export type ZkAceEip1271WitnessV2 = Omit<ZkAceWitnessV2, 'nonce'> & { account: Address };

export interface HybridEip712Domain {
  name: 'ZK-ACE Vault';
  version: '2';
  chainId: bigint;
  verifyingContract: Address;
}

export interface HybridUserOpTypedData {
  domain: HybridEip712Domain;
  types: {
    HybridUserOp: readonly [
      { readonly name: 'userOpHash'; readonly type: 'bytes32' },
      { readonly name: 'zkNonce'; readonly type: 'uint256' },
      { readonly name: 'authEpoch'; readonly type: 'uint64' },
    ];
  };
  primaryType: 'HybridUserOp';
  message: {
    userOpHash: Hex;
    zkNonce: bigint;
    authEpoch: bigint;
  };
}

export interface HybridEip1271TypedData {
  domain: HybridEip712Domain;
  types: {
    HybridEip1271: readonly [
      { readonly name: 'hash'; readonly type: 'bytes32' },
      { readonly name: 'authEpoch'; readonly type: 'uint64' },
    ];
  };
  primaryType: 'HybridEip1271';
  message: {
    hash: Hex;
    authEpoch: bigint;
  };
}

export interface ProofResultV2 {
  scheme: ValidatorScheme;
  /** 32-byte canonical identity commitment stored by ZkAceAccountV2. */
  idCom: Hex;
  /** Raw signature/proof bytes passed directly as ERC-4337 `userOp.signature` (zero ABI-decode overhead). */
  signature: Hex;
  /** Byte length of the authorization payload. */
  byteLength: number;
}

/** ERC-4337 v0.7 unpacked UserOperation RPC payload expected by Pimlico / Alchemy / Alto bundlers. */
export interface UserOperationV07 {
  sender: Address;
  nonce: bigint;
  factory?: Address | null;
  factoryData?: Hex | null;
  callData: Hex;
  callGasLimit: bigint;
  verificationGasLimit: bigint;
  preVerificationGas: bigint;
  maxFeePerGas: bigint;
  maxPriorityFeePerGas: bigint;
  paymaster?: Address | null;
  paymasterVerificationGasLimit?: bigint | null;
  paymasterPostOpGasLimit?: bigint | null;
  paymasterData?: Hex | null;
  signature: Hex;
}

/** Packed struct matching EntryPoint v0.7 `getUserOpHash(PackedUserOperation)`. */
export interface PackedUserOperationV07 {
  sender: Address;
  nonce: bigint;
  initCode: Hex;
  callData: Hex;
  accountGasLimits: Hex;
  preVerificationGas: bigint;
  gasFees: Hex;
  paymasterAndData: Hex;
  signature: Hex;
}
