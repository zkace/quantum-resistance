import type { Address, Hex } from 'viem';
import {
  buildHybridEip1271TypedData,
  buildHybridUserOpTypedData,
  dummySignatureForScheme,
  checkFactory,
  ENTRYPOINT_V07,
  packHybridSignature,
} from './encoding.js';
import type { ZkAceProver } from './prover.js';
import type {
  HybridEip1271TypedData,
  HybridUserOpTypedData,
  UserOperationV07,
  ValidatorScheme,
  ZkAceWitnessV2,
} from './types.js';

function checkCustody(account: Address, witness: Omit<ZkAceWitnessV2, 'nonce'>, hybrid: boolean) {
  if (witness.account && witness.account.toLowerCase() !== account.toLowerCase()) {
    throw new Error('Witness account mismatch');
  }
  if ((BigInt(witness.guardian ?? 0) !== 0n) !== hybrid) {
    throw new Error('Hybrid vaults require both guardian and hybridGuardianSigner.');
  }
}

export const DEFAULT_VERIFICATION_GAS: Record<ValidatorScheme, bigint> = {
  'sphincs-c7': 250_000n,
  'stark-v2': 4_000_000n,
};

export const DEFAULT_PRE_VERIFICATION_GAS: Record<ValidatorScheme, bigint> = {
  'sphincs-c7': 120_000n,
  'stark-v2': 800_000n,
};

/**
 * Build a complete ERC-4337 v0.7 UserOperation authorized with ZK-ACE v2.
 * The caller must supply the hash of these exact final fields, including gas and factory data.
 * Automatically scopes PQ authorization to `ZkAceAccountV2.pqUserOpMessage(sender, guardian, authEpoch, userOpHash)`.
 * Pass `hybridGuardianSigner` (signing standard EIP-712 `HybridUserOp` via `eth_signTypedData_v4` / `signTypedData`)
 * when authorizing a 2-of-2 Hybrid Guardian vault.
 */
export async function buildZkAceUserOp(params: {
  sender: Address;
  callData: Hex;
  userOpHash: Hex;
  witness: ZkAceWitnessV2;
  prover: ZkAceProver;
  hybridGuardianSigner?: (typedData: HybridUserOpTypedData) => Promise<Hex>;
  nonce?: bigint;
  factory?: Address | null;
  factoryData?: Hex | null;
  callGasLimit?: bigint;
  verificationGasLimit?: bigint;
  preVerificationGas?: bigint;
  maxFeePerGas?: bigint;
  maxPriorityFeePerGas?: bigint;
}): Promise<UserOperationV07> {
  checkFactory(params);
  const scheme: ValidatorScheme = params.witness.scheme ?? 'sphincs-c7';
  const authEpoch = params.witness.authEpoch ?? 0n;
  checkCustody(params.sender, params.witness, Boolean(params.hybridGuardianSigner));
  const scopedWitness = {
    ...params.witness,
    account: params.sender,
    authEpoch,
  };
  const proofResult = await params.prover.authorizeUserOp(scopedWitness, params.userOpHash);

  let signature = proofResult.signature;
  if (params.hybridGuardianSigner) {
    const typedData = buildHybridUserOpTypedData({
      chainId: params.witness.chainId,
      account: params.sender,
      userOpHash: params.userOpHash,
      zkNonce: params.witness.nonce,
      authEpoch,
    });
    const ecSig = await params.hybridGuardianSigner(typedData);
    signature = packHybridSignature(proofResult.signature, ecSig);
  }

  return {
    sender: params.sender,
    nonce: params.nonce ?? 0n,
    factory: params.factory ?? null,
    factoryData: params.factoryData ?? null,
    callData: params.callData,
    callGasLimit: params.callGasLimit ?? 200_000n,
    verificationGasLimit: params.verificationGasLimit ?? (DEFAULT_VERIFICATION_GAS[scheme] + (params.factory ? 2_200_000n : 0n)),
    preVerificationGas: params.preVerificationGas ?? DEFAULT_PRE_VERIFICATION_GAS[scheme],
    maxFeePerGas: params.maxFeePerGas ?? 1_000_000_000n,
    maxPriorityFeePerGas: params.maxPriorityFeePerGas ?? 100_000_000n,
    signature,
  };
}

/** Build an unsigned v0.7 UserOperation with a scheme-appropriate dummy signature for gas estimation. */
export function buildUnsignedUserOp(params: {
  sender: Address;
  callData: Hex;
  nonce: bigint;
  scheme?: ValidatorScheme;
  hybrid?: boolean;
  factory?: Address | null;
  factoryData?: Hex | null;
  maxFeePerGas: bigint;
  maxPriorityFeePerGas: bigint;
}): UserOperationV07 {
  checkFactory(params);
  const scheme: ValidatorScheme = params.scheme ?? 'sphincs-c7';
  return {
    sender: params.sender,
    nonce: params.nonce,
    factory: params.factory ?? null,
    factoryData: params.factoryData ?? null,
    callData: params.callData,
    callGasLimit: 200_000n,
    verificationGasLimit: DEFAULT_VERIFICATION_GAS[scheme] + (params.factory ? 2_200_000n : 0n),
    preVerificationGas: DEFAULT_PRE_VERIFICATION_GAS[scheme],
    maxFeePerGas: params.maxFeePerGas,
    maxPriorityFeePerGas: params.maxPriorityFeePerGas,
    signature: dummySignatureForScheme(scheme, params.hybrid ?? false),
  };
}

export { ENTRYPOINT_V07 };

/**
 * Build a complete EIP-1271 signature for `ZkAceAccountV2.isValidSignature(hash, signature)`.
 * Supports Pure-PQ mode and 2-of-2 Hybrid EIP-712 mode (`pqSig || ecSig(65B)`).
 */
export async function buildEip1271Signature(params: {
  account: Address;
  hash: Hex;
  witness: Omit<ZkAceWitnessV2, 'nonce'>;
  prover: ZkAceProver;
  hybridGuardianSigner?: (typedData: HybridEip1271TypedData) => Promise<Hex>;
}): Promise<{ signature: Hex; idCom: Hex; scheme: ValidatorScheme; byteLength: number }> {
  const authEpoch = params.witness.authEpoch ?? 0n;
  checkCustody(params.account, params.witness, Boolean(params.hybridGuardianSigner));
  const pqResult = await params.prover.signEip1271(
    { ...params.witness, account: params.account, authEpoch },
    params.hash,
  );

  let signature = pqResult.signature;
  if (params.hybridGuardianSigner) {
    const typedData = buildHybridEip1271TypedData({
      chainId: params.witness.chainId,
      account: params.account,
      hash: params.hash,
      authEpoch,
    });
    const ecSig = await params.hybridGuardianSigner(typedData);
    signature = packHybridSignature(pqResult.signature, ecSig);
  }

  return {
    signature,
    idCom: pqResult.idCom,
    scheme: pqResult.scheme,
    byteLength: (signature.length - 2) / 2,
  };
}
