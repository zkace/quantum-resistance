# Evaluate the preview without custody

Public deposits, receive addresses, QR codes and transfers stay locked. Use public
fixtures and invented data only. No device, wallet, server account or funding is
needed for the two trials. Loading a hosted page still contacts its host.

## Try it with a colleague

1. Open `/scanner.html#trial` on the website. Use the synthetic 2-of-3 Safe at nonce
   17. Check the chain, threshold, owner activity, modules and Guard. Download the
   aggregate summary. The full report includes addresses and configuration.
2. Download the Transaction Builder preview. It contains executable calldata.
   Keep it offline. Do not submit it. The sole zero-value call sets the predicted
   Guard on the Safe. It neither enrolls a validator nor proves readiness.
3. Have the second reviewer open the same example and paste the file. Check
   the destination, amount and calldata independently. Compare again at nonce
   18 and expect a mismatch. Missing module pages and an attached Guard should
   withhold the attachment file. Repeat after any state change. Comparison checks
   this export format and selected state, without authenticating either reviewer.
4. For a separate, authorized address review, confirm network and provider first.
   The RPC sees queried addresses. Reads are pinned to one block number, subject
   to provider correctness and reorgs. A link or preset only fills the form. A
   nonzero owner nonce is an indicator. A zero nonce cannot establish key history.
   Check the singleton, module permissions, fallback handler and actual hooks
   separately. Cancel, change the input or retry to discard old results.

A standalone review is the first Safe pilot. Do not rely on a directory listing.
Treat new listings as paused for planning until Safe confirms otherwise. The
metadata file alone provides no host session, origin negotiation, Safe SDK,
proposal queue or approval workflow. A later custom-app pilot needs Safe owner
consent, host and origin review, explicit chain and account confirmation and
Safe-specific testing of the full lifecycle. Keep a standalone route available.

## Try the vault and recover an interruption

- On the vault, choose **Verify sample signature**. Expect the C7 public vector
  to pass at counter 0 and fail at counter 1. This runs the bundled WebAssembly
  verifier. The receipt selector separately uses simulated responses.
- Try all four outcomes. Only a matching individual success with inclusion
  evidence counts as confirmed. A failed inner call can consume gas and counters.
  A missing receipt, mismatched response or failed bundle leaves the result open.
  The clients accept omitted outer status for compatibility. A present value must
  be a supported numeric encoding of one. These are bundler reports, not proofs
  of finality.
- **Network settings, receipts and support** works before unlock. Save settings
  before checking. Build overrides are public HTTPS values. Never bundle tokens.
  The primary RPC may fall back after a read failure. Each candidate starts over
  with chain ID and runtime checks. Custom URLs are stored locally and have no
  public fallback. Unsupported saved endpoints block provider use until you
  review and save or reset the settings. If storage is unavailable the trials
  remain available. Bundler and sponsor never use read failover. Disable sponsorship
  explicitly to override a configured default. Use loopback endpoints together for
  isolated simulations. The reported node name cannot prove isolation.
- **Check later** stops polling only. Reopen the same vault, network and tab to
  reconcile a saved operation. Keep its hash separately before locking, closing
  the tab or losing storage. Paste that hash into the one-time support lookup
  after reopening. This discloses the hash to the selected bundler and leaves
  tracking unchanged. Check independent state before forgetting or retrying.
- For a simulated recovery, retain network and original address with the current
  backup. After rotation, validator or guardian changes, explicitly enter that
  deployed address. Watch-only recovery needs the current public commitments
  and threshold. An unavailable identity, unknown validator or wrong chain
  requires correction or a compatible client. There is no support override.
- Copy only the reviewed `zkace-support/1` summary plus steps, browser version
  and expected outcome. The owner should identify a private support contact
  before a pilot. Never attach words, credentials, provider URLs, raw errors,
  signatures, screenshots or full account exports. Review even aggregate details
  for linkability. No automatic telemetry or upload is required.

## Integrate and reproduce

Start with [the protocol specification](SPECIFICATION.md), [the SDK example](../sdk/README.md), [testnet inventory](testnet-demo.md)
and [Ledger display inputs](ledger-integration.md). See [offline prerequisites
and commands](../README.md#testing--verification). The suite needs matching
submodules, Python with tarfile data filtering, the pinned compilers and cached
dependencies. From the root of a clean copy with fresh Foundry artifacts run

```sh
bash scripts/build-preview.sh candidate
WEBSITE_DIST=candidate/website VAULT_DIST=candidate/vault node scripts/release-manifest.mjs --check candidate/manifest.json
```

Choose a new output directory each time. A failed build has no final manifest.
The script checks only static candidates. Run the independent proof, SDK, Rust
and WASM regeneration suites too. Rebuild at a different fresh path. Both
surface inventories must match. Manifest paths may differ. Record the exact
source snapshot, submodules, dependency locks, tool versions, public configuration,
test results and approved manifest SHA-256 outside the served directories.

## Promotion and recovery criteria

| Stage | Responsible party | Evidence required before advancing |
|---|---|---|
| Local preview | Maintainer and independent reviewer | Both offline trials, exported file comparison, full public proof inventory, clean builds and exact hashes. Public lock exercised in the built client. |
| Static staging | Operator and QA | Approval of that pair of roots. Test HTTPS, routes, MIME, CSP, cache transitions, mobile layouts, keyboard and screen reader access, worker loading, refresh and rollback. No custody. |
| Limited evaluation | Safe owners, integration and support leads | Consented test-only scope. Independently compare supported Safe versions, enrollment, normal calls, module paths, revocation, failure and recovery. Record per-chain infrastructure, bundler and sponsor results, interruption drills and support response. |
| Custody decision | Owner, independent auditors and operations | Independent cryptography, contracts, client and operational review, resolved findings, audited builds, exact runtime and immutable verification, provider and recovery drills, limits, escalation, incident response and explicit release authority. A separate decision is required to change the public gate. |
| Broad adoption | Ecosystem and product owners | Independent implementations reproduce fixtures, versioned compatibility and migration commitments, sustained support and incident evidence. Record device, registry and Safe distribution decisions separately. |

For an authorized staging exercise, compare each directory to the approved
reference before and after promotion. Keep the previous pair intact. Use an
atomic two-root switch or a controlled maintenance window. Retain earlier
hashed chunks until cached clients have drained. On a policy, integrity, worker
or navigation failure stop promotion and restore both previously approved roots.
Verify the older pair offline with

```sh
WEBSITE_DIST=prior/website VAULT_DIST=prior/vault node scripts/release-manifest.mjs --rollback prior/manifest.json --expect-sha256 "$REVIEWED_SHA256"
```

Use an independently retained digest. A rollback match checks historical bytes
and a preview marker only. Reassess current publication policy and rerun the
staging checks. Never restore withheld material or infer current approval from
an older manifest. The commands here change no service.
