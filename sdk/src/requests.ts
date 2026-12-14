import { isAddress, type Address, type Hex } from 'viem';
import { ZERO_ADDRESS } from './encoding.js';
import { computeMultisigCommitment, sortAndValidateSigners } from './multisig.js';

export type AccountRequestInput = {
  chainId: number;
  vaultAddress: Address;
  guardian?: Address;
  digest: Hex;
  authEpoch: bigint;
  summary?: string;
  multisig?: { threshold: number; signers: Hex[] };
} & ({ kind: 'userop'; zkNonce: bigint } | { kind: 'eip1271'; zkNonce?: never });

function counter(n: bigint) {
  if (typeof n !== 'bigint' || n < 0n || n >= 1n << 64n) throw new Error('Expected a uint64 counter.');
  return n.toString();
}

/** Serialize the account signing contract used by zk-ace-signer. Supply the raw digest before scoping. */
export function buildAccountSigningRequest(input: AccountRequestInput) {
  const guardian = input.guardian ?? ZERO_ADDRESS;
  if (!Number.isSafeInteger(input.chainId) || input.chainId < 1) throw new Error('Invalid chainId.');
  if (!isAddress(input.vaultAddress) || input.vaultAddress === ZERO_ADDRESS || !isAddress(guardian)) {
    throw new Error('Invalid account or guardian address.');
  }
  if (input.kind !== 'userop' && input.kind !== 'eip1271') throw new Error('Unsupported account request.');
  if (!/^0x[0-9a-f]{64}$/i.test(input.digest)) throw new Error('Expected a bytes32 digest.');
  let multisig;
  if (input.multisig) {
    const { threshold, signers } = input.multisig;
    const sorted = sortAndValidateSigners(signers);
    computeMultisigCommitment(threshold, sorted);
    multisig = { threshold, signers: sorted };
  }
  return {
    schema: 'zkace-signing-request/2' as const, kind: input.kind, chainId: input.chainId,
    vaultAddress: input.vaultAddress, guardian, digest: input.digest, authEpoch: counter(input.authEpoch),
    ...(input.kind === 'userop' ? { zkNonce: counter(input.zkNonce) } : {}),
    ...(multisig ? { multisig } : {}), ...(input.summary ? { summary: input.summary } : {}),
  };
}
