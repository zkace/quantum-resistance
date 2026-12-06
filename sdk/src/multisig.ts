import { concat, encodePacked, keccak256, type Hex } from 'viem';

export const MAX_MULTISIG_SIGNERS = 16;
export const SPHINCS_C7_SIG_SIZE = 3704;

export interface PartialMultisigSignature {
  signerIndex: number;
  signature: Hex;
}

/** Check whether a 32-byte commitment has non-zero upper 16 bytes (pkSeed) and lower 16 bytes (pkRoot). */
export function isValidSphincsCommitment(com: Hex): boolean {
  if (!/^0x[0-9a-fA-F]{64}$/.test(com)) return false;
  const hi = BigInt(`0x${com.slice(2, 34)}`);
  const lo = BigInt(`0x${com.slice(34, 66)}`);
  return hi !== 0n && lo !== 0n;
}

/**
 * Validates and canonically sorts 1..16 SPHINCS- C7 signer commitments in strictly ascending order
 * (matching `PqMultisigValidator.sol` and `zk-ace-signer`).
 */
export function sortAndValidateSigners(commitments: readonly Hex[]): Hex[] {
  if (commitments.length === 0 || commitments.length > MAX_MULTISIG_SIGNERS) {
    throw new Error(`Multisig requires 1..${MAX_MULTISIG_SIGNERS} signers (got ${commitments.length}).`);
  }
  const normalized = commitments.map((c, i) => {
    const lower = c.toLowerCase() as Hex;
    if (!isValidSphincsCommitment(lower)) {
      throw new Error(`Signer commitment at index ${i} is not a canonical 32-byte SPHINCS- C7 commitment.`);
    }
    return lower;
  });
  normalized.sort((a, b) => (BigInt(a) < BigInt(b) ? -1 : BigInt(a) > BigInt(b) ? 1 : 0));
  for (let i = 1; i < normalized.length; i++) {
    if (normalized[i] === normalized[i - 1]) {
      throw new Error(`Duplicate signer commitment detected: ${normalized[i]}`);
    }
  }
  return normalized;
}

/**
 * Computes the canonical 32-byte `PqMultisigValidator` `idCom`:
 * `keccak256(abi.encodePacked("ZK-ACE:PQ-MULTISIG:v1", uint8(threshold), uint8(N), sortedSigners))`.
 */
export function computeMultisigCommitment(threshold: number, sortedSigners: readonly Hex[]): Hex {
  const n = sortedSigners.length;
  if (n === 0 || n > MAX_MULTISIG_SIGNERS) {
    throw new Error(`Multisig requires 1..${MAX_MULTISIG_SIGNERS} signers.`);
  }
  if (!Number.isInteger(threshold) || threshold < 1 || threshold > n) {
    throw new Error(`Invalid multisig threshold ${threshold} for ${n} signers.`);
  }
  for (let i = 0; i < n; i++) {
    if (!isValidSphincsCommitment(sortedSigners[i])) {
      throw new Error(`Invalid signer commitment at index ${i}.`);
    }
    if (i > 0 && BigInt(sortedSigners[i]) <= BigInt(sortedSigners[i - 1])) {
      throw new Error('Signer commitments must be strictly ascending (call sortAndValidateSigners first).');
    }
  }
  return keccak256(
    encodePacked(
      ['string', 'uint8', 'uint8', ...sortedSigners.map(() => 'bytes32' as const)],
      ['ZK-ACE:PQ-MULTISIG:v1', threshold, n, ...sortedSigners],
    ),
  );
}

/** Exact match to `PqMultisigValidator.multisigUserOpMessage(idCom, acctScopedMsg)`. */
export function computeMultisigUserOpMessage(multisigIdCom: Hex, acctScopedMsg: Hex): Hex {
  return keccak256(
    encodePacked(['string', 'bytes32', 'bytes32'], ['ZK-ACE:PQ-MSIG-OP:v1', multisigIdCom, acctScopedMsg]),
  );
}

/** Exact match to `PqMultisigValidator.multisigEip1271Message(idCom, acctScopedDigest)`. */
export function computeMultisigEip1271Message(multisigIdCom: Hex, acctScopedDigest: Hex): Hex {
  return keccak256(
    encodePacked(['string', 'bytes32', 'bytes32'], ['ZK-ACE:PQ-MSIG-1271:v1', multisigIdCom, acctScopedDigest]),
  );
}

/**
 * Encodes `M` verified partial signatures into the exact zero-copy calldata expected by `PqMultisigValidator.sol`:
 * `[M, N, sortedSigners[0..N-1], sortedIndices[0..M-1], sigs[0..M-1]]`.
 */
export function encodeMultisigSignature(params: {
  threshold: number;
  sortedSigners: readonly Hex[];
  partials: readonly PartialMultisigSignature[];
  sigSize?: number;
}): Hex {
  const sigSize = params.sigSize ?? SPHINCS_C7_SIG_SIZE;
  const n = params.sortedSigners.length;
  // Validates threshold + strictly ascending signers
  computeMultisigCommitment(params.threshold, params.sortedSigners);

  if (params.partials.length !== params.threshold) {
    throw new Error(`Expected exactly ${params.threshold} partial signatures (got ${params.partials.length}).`);
  }

  const ordered = [...params.partials].sort((a, b) => a.signerIndex - b.signerIndex);
  for (let i = 0; i < ordered.length; i++) {
    const idx = ordered[i].signerIndex;
    if (!Number.isInteger(idx) || idx < 0 || idx >= n) {
      throw new Error(`Signer index ${idx} out of bounds for ${n} signers.`);
    }
    if (i > 0 && idx === ordered[i - 1].signerIndex) {
      throw new Error(`Duplicate partial signature for signer index ${idx}.`);
    }
    const sig = ordered[i].signature;
    if (!/^0x[0-9a-fA-F]+$/.test(sig) || (sig.length - 2) / 2 !== sigSize) {
      throw new Error(`Partial signature for index ${idx} must be exactly ${sigSize} bytes.`);
    }
  }

  const header = encodePacked(['uint8', 'uint8'], [params.threshold, n]);
  const indices = encodePacked(
    ordered.map(() => 'uint8' as const),
    ordered.map((p) => p.signerIndex),
  );
  return concat([header, ...params.sortedSigners, indices, ...ordered.map((p) => p.signature)]);
}

/**
 * Builds a properly-framed dummy multisig signature for ERC-4337 `eth_estimateUserOperationGas`
 * so `PqMultisigValidator` runs all `M` sub-verifiers without early header rejection.
 */
export function dummyMultisigSignature(
  threshold: number,
  sortedSigners: readonly Hex[],
  sigSize = SPHINCS_C7_SIG_SIZE,
  hybrid = false,
): Hex {
  const partials: PartialMultisigSignature[] = [];
  const dummyLeaf = (`0x${'11'.repeat(sigSize)}`) as Hex;
  for (let i = 0; i < threshold; i++) {
    partials.push({ signerIndex: i, signature: dummyLeaf });
  }
  const pq = encodeMultisigSignature({ threshold, sortedSigners, partials, sigSize });
  return hybrid ? (`${pq}${'22'.repeat(65)}` as Hex) : pq;
}
