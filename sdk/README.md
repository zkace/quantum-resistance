# @zkace/sdk preview

ESM preview for v2 accounts, the Safe Guard draft and ERC-4337 v0.7.
No funds or real credentials. Publication, supported hardware and deployed
components have not been established. Use the local package version from
`package.json` with the locked viem version in the repository.

## First integration

From a prepared source tree with the locked SDK dependencies available, run

```sh
cargo build --locked --offline --release -j 2 -p zk-ace-signer
python3 -B scripts/check-sdk-package.py
```

The checker packs a clean copy, exposes only the tarball and preinstalled viem
to an external consumer, compiles [the example](examples/offline.mts) with
strict NodeNext settings and compares five requests to the Rust CLI. For a
separate local app, pass `--output zkace-sdk-preview.tgz` to the checker.
It writes a new local tarball only after all checks pass. Compare the printed
SHA-256 between builds with the same tools. The checker uses a new build
directory and normalizes package file permissions on temporary copies.
Running npm pack directly can include stale files or different permissions.
Import by package name in the consuming ESM project.

```ts
import { buildUnsignedUserOp, computeUserOpHashV07, encodeExecute } from '@zkace/sdk';
const op = buildUnsignedUserOp({
  sender: '0x4444444444444444444444444444444444444444',
  callData: encodeExecute('0x5555555555555555555555555555555555555555', 0n),
  nonce: 9n, maxFeePerGas: 2n, maxPriorityFeePerGas: 1n,
});
const digest = computeUserOpHashV07(op, 42161n);
```

Use final gas, factory and paymaster fields. A field change requires a new
digest. The signature is excluded. Keep EntryPoint nonce, vault zkNonce,
account authEpoch and Guard pqEpoch separate. Supply bigint counters.
`buildAccountSigningRequest`, `buildSafeGuardPopRequest` and
`buildSafeGuardApproveRequest` produce `zkace-signing-request/2` JSON.
`zk-ace-signer inspect-request request.json` returns
`zkace-request-inspection/1` with the scoped signer input, without signing.
It cannot authenticate intent, decode a digest or verify on-chain state.
Never treat request summaries as authoritative.

The single-account provider delegates verification of sender state and
authorization to the integrator. Use fresh nonce and epoch callbacks when
sharing a vault, compare deployed code and confirm a dropped operation before
resetting tracking. A bundler acknowledgement is provisional. A successful
bundle may contain a failed UserOperation. The bundler API retains the outer
receipt, while wallet call status reflects individual execution.
On an ambiguous submission, the provider throws `SubmissionUncertain` and blocks
further sends. Retain `pendingSubmissionHash` outside the provider before reload.
Query `wallet_getCallsStatus` with that hash. Confirmed inclusion consumes both
counters even on an inner revert. Only after independently establishing a drop
call `confirmSubmissionDropped(hash)`. A null receipt does not establish a drop.
This tracking is per provider instance. Custom adapters must signal ambiguous
replies with the same error type. The provider does not bundle a wallet,
account discovery or a signer.

## Load the prover assets

The package does not embed the binary pairs. Copy the matching
`vault-app/public/wasm/` folders unchanged under your static root, including
the JS modules. Run `bash scripts/verify-wasm.sh` to compare source and assets.
After building the SDK, use the [second example](examples/verify.mjs) with
Node 24 from the repository root.

```sh
node sdk/examples/verify.mjs vault-app/public contracts/test/fixtures/sphincs
```

The example loads local bytes, registers both interfaces and verifies a public
C7 signature and a negative control. It does not sign or prove. In a browser
worker, import the matching same-origin glue module, await `glue.default()`
to initialize WASM, then `await prover.init(glue)`. Serve the binary with
`application/wasm`. `isReady` checks for JS exports only.
