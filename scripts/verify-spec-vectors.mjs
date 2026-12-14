#!/usr/bin/env node
/**
 * Cross-language conformance check for docs/SPECIFICATION.md and docs/zkace-v2-vectors.json.
 * Verifies canonical vectors against @zkace/sdk, the bundled C7 WASM verifier, and (when present
 * or --require-signer is passed) the Rust zk-ace-signer CLI. 100% offline.
 */
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { hashTypedData, keccak256, encodePacked } from '../sdk/node_modules/viem/_esm/index.js';
import {
  buildUnsignedUserOp,
  computeUserOpHashV07,
  computePqUserOpMessage,
  computePqEip1271Message,
  buildHybridUserOpTypedData,
  buildHybridEip1271TypedData,
  sortAndValidateSigners,
  computeMultisigCommitment,
  computeMultisigUserOpMessage,
  computeMultisigEip1271Message,
  computeSafePopMessage,
  computeSafeApprovalMessage,
} from '../sdk/dist/index.js';
import initSphincs, { verify_sphincs_user_op } from '../vault-app/public/wasm/sphincs/zk_ace_sphincs_wasm.js';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const requireSigner = process.argv.includes('--require-signer');
const vectors = JSON.parse(fs.readFileSync(path.join(ROOT, 'docs/zkace-v2-vectors.json'), 'utf8'));
assert.equal(vectors.schema, 'zkace-v2-spec-vectors/1');

// 1. SPHINCS- C7 public fixture + real WASM verification
const fx = vectors.sphincsC7PublicFixture;
const sigHex = fs.readFileSync(path.join(ROOT, fx.signatureFile), 'utf8').trim();
assert.equal((sigHex.length - 2) / 2, fx.signatureByteLength);
assert.equal(keccak256(sigHex), fx.signatureKeccak256);
assert.equal(
  keccak256(encodePacked(['string', 'uint256', 'uint256', 'bytes32'], ['ZK-ACE:SPHINCS-C7:v2', BigInt(fx.chainId), BigInt(fx.zkNonce), fx.messageHash])),
  fx.domainMsg,
);
const wasmBytes = fs.readFileSync(path.join(ROOT, 'vault-app/public/wasm/sphincs/zk_ace_sphincs_wasm_bg.wasm'));
await initSphincs({ module_or_path: wasmBytes });
assert.equal(verify_sphincs_user_op(fx.commitment, BigInt(fx.chainId), 0n, fx.messageHash, sigHex), fx.expectedValidAtNonce0);
assert.equal(verify_sphincs_user_op(fx.commitment, BigInt(fx.chainId), 1n, fx.messageHash, sigHex), fx.expectedValidAtNonce1);

// 2. EntryPoint v0.7 getUserOpHash
const ep = vectors.entryPointV07UserOpHash;
const op = buildUnsignedUserOp({
  sender: ep.sender,
  callData: ep.callData,
  nonce: BigInt(ep.nonce),
  callGasLimit: BigInt(ep.callGasLimit),
  verificationGasLimit: BigInt(ep.verificationGasLimit),
  preVerificationGas: BigInt(ep.preVerificationGas),
  maxFeePerGas: BigInt(ep.maxFeePerGas),
  maxPriorityFeePerGas: BigInt(ep.maxPriorityFeePerGas),
});
assert.equal(computeUserOpHashV07(op, BigInt(ep.chainId), ep.entryPoint), ep.expectedUserOpHash);

// 3. ZkAceAccountV2 domains + EIP-712 digests (> 2^53 counters)
const acc = vectors.accountV2Domains;
assert.equal(computePqUserOpMessage(acc.account, acc.guardian, BigInt(acc.largeCounter), acc.userOpHash), acc.expectedPqUserOpMessage);
assert.equal(computePqEip1271Message(acc.guardian, BigInt(acc.largeCounter), acc.eip1271Hash), acc.expectedPqEip1271Message);
assert.equal(
  hashTypedData(buildHybridUserOpTypedData({
    chainId: BigInt(acc.chainId),
    account: acc.account,
    userOpHash: acc.userOpHash,
    zkNonce: BigInt(acc.largeCounter),
    authEpoch: BigInt(acc.hybridUserOpAuthEpoch),
  })),
  acc.expectedHybridUserOpDigest,
);
assert.equal(
  hashTypedData(buildHybridEip1271TypedData({
    chainId: BigInt(acc.chainId),
    account: acc.account,
    hash: acc.eip1271Hash,
    authEpoch: BigInt(acc.largeCounter),
  })),
  acc.expectedHybridEip1271Digest,
);

// 4. PqMultisigValidator commitment & sub-message domains
const ms = vectors.pqMultisigV1;
const sorted = sortAndValidateSigners(ms.unsortedSigners);
assert.deepEqual(sorted, ms.sortedSigners);
const msCom = computeMultisigCommitment(ms.threshold, sorted);
assert.equal(msCom, ms.expectedCommitment);
assert.equal(computeMultisigUserOpMessage(msCom, acc.expectedPqUserOpMessage), ms.expectedOpSubMessage);
assert.equal(computeMultisigEip1271Message(msCom, acc.expectedPqEip1271Message), ms.expectedEip1271SubMessage);

// 5. ZkAceSafeGuard PoP & approval digests
const sg = vectors.safeGuardV1;
assert.equal(
  computeSafePopMessage({
    chainId: BigInt(sg.chainId),
    guard: sg.guardAddress,
    safe: sg.safe,
    nextEpoch: BigInt(sg.epoch),
    validator: sg.validator,
    idCom: sg.idCom,
  }),
  sg.expectedPopMessage,
);
assert.equal(
  computeSafeApprovalMessage({
    chainId: BigInt(sg.chainId),
    guard: sg.guardAddress,
    safe: sg.safe,
    pqEpoch: BigInt(sg.epoch),
    safeTxHash: sg.safeTxHash,
  }),
  sg.expectedApprovalMessage,
);

// 6. Optional/required Rust zk-ace-signer CLI parity on all 4 signingRequests
const targetDir = path.resolve(ROOT, process.env.CARGO_TARGET_DIR || 'target');
const signerBin = path.join(targetDir, 'release/zk-ace-signer');
let signerChecked = 0;
if (fs.existsSync(signerBin)) {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'zkace-spec-vec-'));
  try {
    for (const item of vectors.signingRequests) {
      const reqPath = path.join(tmpDir, `${item.label}.json`);
      fs.writeFileSync(reqPath, JSON.stringify(item.request));
      const out = JSON.parse(execFileSync(signerBin, ['inspect-request', reqPath], { encoding: 'utf8', timeout: 10_000 }));
      assert.equal(out.schema, 'zkace-request-inspection/1');
      assert.equal(out.signed, false);
      assert.equal(out.signerInput.toLowerCase(), item.expectedSignerInput.toLowerCase(), `Rust signerInput mismatch for ${item.label}`);
      signerChecked++;
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
} else if (requireSigner) {
  throw new Error(`Missing compiled zk-ace-signer at ${signerBin}`);
}

console.log(
  `PASS specification vectors: SDK + C7 WASM verified (${vectors.signingRequests.length} request schemas` +
    (signerChecked ? `, ${signerChecked}/4 Rust zk-ace-signer parity verified).` : ', Rust signer skipped — pass --require-signer with built binary).'),
);
