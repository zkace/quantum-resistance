// This is a consumer of the package's public API. No wallet, RPC, WASM or keys.
import {
  buildAccountSigningRequest, buildSafeGuardApproveRequest, buildSafeGuardPopRequest,
  buildUnsignedUserOp, computePqUserOpMessage, computePqEip1271Message,
  computeSafeApprovalMessage, computeSafePopMessage, computeUserOpHashV07, encodeExecute,
  computeMultisigCommitment, computeMultisigUserOpMessage, ZK_ACE_SAFE_GUARD_ADDRESS, ZERO_ADDRESS,
} from '@zkace/sdk';
import type { Hex } from 'viem';

const safe = '0x4444444444444444444444444444444444444444';
const validator = '0x5555555555555555555555555555555555555555';
const digest = ('0x' + '12'.repeat(32)) as Hex;
const authEpoch = 9007199254740993n;
const chainId = 42161;
const account = { chainId, vaultAddress: safe, authEpoch } as const;
const userOp = buildUnsignedUserOp({
  sender: safe, callData: encodeExecute(validator, 0n), nonce: 9n, maxFeePerGas: 2n, maxPriorityFeePerGas: 1n,
});
const hash = computeUserOpHashV07(userOp, BigInt(chainId));
const nonce = authEpoch + 2n;
const common = { safe, chainId: BigInt(chainId), guard: ZK_ACE_SAFE_GUARD_ADDRESS } as const;
const ms = { threshold: 2, signers: [digest, ('0x' + '34'.repeat(32)) as Hex] };
const scoped = computePqUserOpMessage(safe, ZERO_ADDRESS, authEpoch, hash);
const cases = [
  [buildAccountSigningRequest({ ...account, digest: hash, kind: 'userop', zkNonce: nonce }), scoped],
  [buildAccountSigningRequest({ ...account, digest, kind: 'eip1271' }),
    computePqEip1271Message(ZERO_ADDRESS, authEpoch, digest)],
  [buildAccountSigningRequest({ ...account, digest: hash, kind: 'userop', zkNonce: nonce, multisig: ms }),
    computeMultisigUserOpMessage(computeMultisigCommitment(ms.threshold, ms.signers), scoped)],
  [buildSafeGuardApproveRequest({ safe, chainId, safeTxHash: digest, pqEpoch: authEpoch }),
    computeSafeApprovalMessage({ ...common, safeTxHash: digest, pqEpoch: authEpoch })],
  [buildSafeGuardPopRequest({ safe, validator, chainId, idCom: digest, nextEpoch: authEpoch }),
    computeSafePopMessage({ ...common, validator, idCom: digest, nextEpoch: authEpoch })],
];
console.log(JSON.stringify(cases.map(([request, signerInput]) => ({ request, signerInput }))));
