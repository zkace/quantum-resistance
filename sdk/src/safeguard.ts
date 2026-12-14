import { computeMultisigCommitment, sortAndValidateSigners } from './multisig.js';
import {
  encodeFunctionData,
  isAddress,
  encodePacked,
  keccak256,
  parseAbi,
  type Address,
  type Hex,
} from 'viem';

/** Universal CREATE2 deployment address of `ZkAceSafeGuard` across Ethereum, Arbitrum, Base, Optimism. */
export const ZK_ACE_SAFE_GUARD_ADDRESS: Address = '0x16EAb710228C84051Bb1edA6d6E683DFC4A7794D';

/** Canonical CREATE2 salt: `keccak256("ZK-ACE:v2:ZkAceSafeGuard")`. */
export const ZK_ACE_SAFE_GUARD_SALT: Hex =
  '0xdc002a40dba9c5b93ceaedccf6ace4f40b78e64510faedcbfe42ded59c13ec62';

/** Safe v1.3.0 / v1.4.1 / v1.5.0 `ITransactionGuard` ERC-165 interface ID. */
export const SAFE_GUARD_INTERFACE_ID: Hex = '0xe6d7a83a';

/** Safe `GuardManager.GUARD_STORAGE_SLOT = keccak256("guard_manager.guard.address")`. */
export const SAFE_GUARD_STORAGE_SLOT: Hex =
  '0x4a204f620c8c5ccdca3fd54d003badd85ba500436a431f0cbda4f558c93c34c8';

/** Safe `FallbackManager.FALLBACK_HANDLER_STORAGE_SLOT = keccak256("fallback_manager.handler.address")`. */
export const SAFE_FALLBACK_HANDLER_STORAGE_SLOT: Hex =
  '0x6c9a6c4a39284e37ed1cf53d337577d14212a4870fb976a4366c693b939918d5';

export const ZK_ACE_SAFE_GUARD_ABI = parseAbi([
  'function SAFE_GUARD_INTERFACE_ID() view returns (bytes4)',
  'function supportsInterface(bytes4 interfaceId) view returns (bool)',
  'function configs(address safe) view returns (address validator, uint64 pqEpoch, bool active, bytes32 idCom)',
  'function approvedTxHashes(address safe, uint64 epoch, bytes32 safeTxHash) view returns (bool)',
  'function isApproved(address safe, bytes32 safeTxHash) view returns (bool)',
  'function pqSafeApprovalMessage(address safe, uint64 pqEpoch, bytes32 safeTxHash) view returns (bytes32)',
  'function pqProofOfPossessionMessage(address safe, uint64 nextEpoch, address validator, bytes32 idCom) view returns (bytes32)',
  'function enable(address validator, bytes32 idCom, bytes popSig)',
  'function disable()',
  'function revokeApprovals()',
  'function approveTxHash(address safe, bytes32 safeTxHash, bytes pqSig)',
  'function approveAndExec(address safe, address to, uint256 value, bytes data, uint8 operation, uint256 safeTxGas, uint256 baseGas, uint256 gasPrice, address gasToken, address refundReceiver, bytes safeSignatures, bytes pqSig) payable returns (bool)',
]);

const SAFE_SET_GUARD_ABI = parseAbi(['function setGuard(address guard)']);

/**
 * Exact match to `ZkAceSafeGuard.pqSafeApprovalMessage(safe, pqEpoch, safeTxHash)`:
 * `keccak256(abi.encodePacked("ZK-ACE:SAFE-GUARD:v1", uint256(chainId), guard, safe, uint64(pqEpoch), safeTxHash))`
 */
export function computeSafeApprovalMessage(params: {
  chainId: bigint;
  guard: Address;
  safe: Address;
  pqEpoch: bigint;
  safeTxHash: Hex;
}): Hex {
  return keccak256(
    encodePacked(
      ['string', 'uint256', 'address', 'address', 'uint64', 'bytes32'],
      ['ZK-ACE:SAFE-GUARD:v1', params.chainId, params.guard, params.safe, params.pqEpoch, params.safeTxHash],
    ),
  );
}

/**
 * Exact match to `ZkAceSafeGuard.pqProofOfPossessionMessage(safe, nextEpoch, validator, idCom)`:
 * `keccak256(abi.encodePacked("ZK-ACE:SAFE-POP:v1", uint256(chainId), guard, safe, uint64(nextEpoch), validator, idCom))`
 */
export function computeSafePopMessage(params: {
  chainId: bigint;
  guard: Address;
  safe: Address;
  nextEpoch: bigint;
  validator: Address;
  idCom: Hex;
}): Hex {
  return keccak256(
    encodePacked(
      ['string', 'uint256', 'address', 'address', 'uint64', 'address', 'bytes32'],
      [
        'ZK-ACE:SAFE-POP:v1',
        params.chainId,
        params.guard,
        params.safe,
        params.nextEpoch,
        params.validator,
        params.idCom,
      ],
    ),
  );
}

export function encodeSafeSetGuard(guard: Address): Hex {
  return encodeFunctionData({
    abi: SAFE_SET_GUARD_ABI,
    functionName: 'setGuard',
    args: [guard],
  });
}

export function encodeSafeGuardEnable(validator: Address, idCom: Hex, popSig: Hex): Hex {
  return encodeFunctionData({
    abi: ZK_ACE_SAFE_GUARD_ABI,
    functionName: 'enable',
    args: [validator, idCom, popSig],
  });
}

export function encodeSafeGuardDisable(): Hex {
  return encodeFunctionData({
    abi: ZK_ACE_SAFE_GUARD_ABI,
    functionName: 'disable',
    args: [],
  });
}

export function encodeSafeGuardRevoke(): Hex {
  return encodeFunctionData({
    abi: ZK_ACE_SAFE_GUARD_ABI,
    functionName: 'revokeApprovals',
    args: [],
  });
}

export function encodeApproveTxHash(safe: Address, safeTxHash: Hex, pqSig: Hex): Hex {
  return encodeFunctionData({
    abi: ZK_ACE_SAFE_GUARD_ABI,
    functionName: 'approveTxHash',
    args: [safe, safeTxHash, pqSig],
  });
}

export interface SafeApproveAndExecParams {
  safe: Address;
  to: Address;
  value: bigint;
  data: Hex;
  operation: 0 | 1;
  safeTxGas: bigint;
  baseGas: bigint;
  gasPrice: bigint;
  gasToken: Address;
  refundReceiver: Address;
  safeSignatures: Hex;
  pqSig: Hex;
}

export function encodeApproveAndExec(p: SafeApproveAndExecParams): Hex {
  return encodeFunctionData({
    abi: ZK_ACE_SAFE_GUARD_ABI,
    functionName: 'approveAndExec',
    args: [
      p.safe,
      p.to,
      p.value,
      p.data,
      p.operation,
      p.safeTxGas,
      p.baseGas,
      p.gasPrice,
      p.gasToken,
      p.refundReceiver,
      p.safeSignatures,
      p.pqSig,
    ],
  });
}

export interface OfflineSafeGuardSigningRequest {
  schema: 'zkace-signing-request/2';
  kind: 'safeguard-approve' | 'safeguard-pop';
  chainId: number;
  vaultAddress: Address;
  guardAddress: Address;
  validatorAddress?: Address;
  authEpoch: number | string;
  digest: Hex;
  summary?: string;
  multisig?: {
    threshold: number;
    signers: Hex[];
  };
}

function validateGuardRequest(chainId: number, digest: Hex, ...addresses: Address[]) {
  if (!Number.isSafeInteger(chainId) || chainId < 1) throw new Error('Invalid chainId');
  if (!/^0x[0-9a-f]{64}$/i.test(digest)) throw new Error('Expected a bytes32 digest.');
  if (addresses.some(a => !isAddress(a) || BigInt(a) === 0n)) throw new Error('Invalid Guard request address.');
}

function exactEpoch(value: bigint | number) {
  if ((typeof value === 'number' && !Number.isSafeInteger(value)) || value < 0 || value >= (1n << 64n)) {
    throw new Error('Expected an exact uint64 epoch. Use bigint above the safe integer range.');
  }
  return typeof value === 'bigint' ? value.toString() : value;
}

function requestSigners(ms: OfflineSafeGuardSigningRequest['multisig'], idCom?: Hex) {
  if (!ms) return {};
  const signers = sortAndValidateSigners(ms.signers);
  const commitment = computeMultisigCommitment(ms.threshold, signers);
  if (idCom && commitment.toLowerCase() !== idCom.toLowerCase()) {
    throw new Error('Safe enrollment commitment does not match the signer configuration.');
  }
  return { multisig: { threshold: ms.threshold, signers } };
}

/** Builds a JSON signing request compatible with `zk-ace-signer sign-request` for SafeGuard enrollment PoP. */
export function buildSafeGuardPopRequest(params: {
  chainId: number;
  safe: Address;
  guard?: Address;
  validator: Address;
  nextEpoch: number | bigint;
  idCom: Hex;
  summary?: string;
  multisig?: { threshold: number; signers: Hex[] };
}): OfflineSafeGuardSigningRequest {
  validateGuardRequest(params.chainId, params.idCom, params.safe, params.guard ?? ZK_ACE_SAFE_GUARD_ADDRESS, params.validator);
  return {
    schema: 'zkace-signing-request/2',
    kind: 'safeguard-pop',
    chainId: params.chainId,
    vaultAddress: params.safe,
    guardAddress: params.guard ?? ZK_ACE_SAFE_GUARD_ADDRESS,
    validatorAddress: params.validator,
    authEpoch: exactEpoch(params.nextEpoch),
    digest: params.idCom,
    ...(params.summary ? { summary: params.summary } : {}),
    ...requestSigners(params.multisig, params.idCom),
  };
}

/** Builds a JSON signing request compatible with `zk-ace-signer sign-request` for SafeGuard tx approval. */
export function buildSafeGuardApproveRequest(params: {
  chainId: number;
  safe: Address;
  guard?: Address;
  pqEpoch: number | bigint;
  safeTxHash: Hex;
  summary?: string;
  multisig?: { threshold: number; signers: Hex[] };
}): OfflineSafeGuardSigningRequest {
  validateGuardRequest(params.chainId, params.safeTxHash, params.safe, params.guard ?? ZK_ACE_SAFE_GUARD_ADDRESS);
  return {
    schema: 'zkace-signing-request/2',
    kind: 'safeguard-approve',
    chainId: params.chainId,
    vaultAddress: params.safe,
    guardAddress: params.guard ?? ZK_ACE_SAFE_GUARD_ADDRESS,
    authEpoch: exactEpoch(params.pqEpoch),
    digest: params.safeTxHash,
    ...(params.summary ? { summary: params.summary } : {}),
    ...requestSigners(params.multisig),
  };
}
