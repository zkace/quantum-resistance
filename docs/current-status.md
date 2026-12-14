# Current Status — ZK-ACE v2

**Status** — Local preview, pre-audit. Mainnet deposits are outside the release scope.

> **CRITICAL WARNING REGARDING MAY 2026 v1 DEPLOYMENTS & PREVIEW-ONLY STATUS:**
> - Treat Ethereum, Arbitrum One, Base and OP Mainnet as preview only. Local tests check expected bytes and mocked behavior. No current on-chain state is asserted here.
> - The May 2026 v1 contracts are retired and unsafe. Do not deposit funds into v1 vaults.
> - Caddy static staging and the legacy Vercel project mappings are historical records. Confirm hosting with the owner. This document does not verify DNS, production content or release approval.

---

## Implementation and historical benchmarks

Fork, gas, timing and external comparisons below are previously reported figures. The local checks listed below do not repeat fork tests.

1. **SPHINCS⁻ C7 Default Validator (`crates/zk-ace-sphincs`, `contracts/src/SphincsC7Validator.sol`):**
   - Pure Keccak-256 WOTS+C / FORS+C (`n=16, h=24, d=2, a=16, k=8, w=8, l=43, swn=151`), stateless **Category 1 design target** (128-bit classical / 64-bit Grover query depth matching FIPS 205 `SLH-DSA-128` & AES-128; recommended up to ~2¹⁵ signatures per key before rotation).
   - Pairwise-disjoint 32-byte `H_msg` protocol domains (`0xFF..FF` raw ERC-7913, `0xFF..FF01` ZK-ACE UserOp, `0xFF..FF02` ZK-ACE EIP-1271) preventing ERC-7913 signing oracle confusion at zero extra gas; dedicated zeroized `sk_prf` separated from `sk_seed`.
   - **106,055 gas** standalone verify, **258,913 gas** fork EntryPoint v0.7 steady-state `handleOps`, **1,993,943 gas** Pure-PQ counterfactual deploy + transfer, **2,020,803 gas** 2-of-2 EIP-712 Hybrid deploy + transfer (`3,769 B` = `3,704 B + 65 B`), **134,440 bytes** for the browser WASM binary before compression.
2. **True-ZK STARK v2 Optional Validator (`crates/zk-ace-stark`, `contracts/src/StarkVerifierV2.sol`):**
   - 128-row trace (32 Poseidon2 + **96 CSPRNG blinding rows**), full 256-bit secret, strict `< P` 8B BE canonicality, `friCom1 == keccak256(rem_le)`, 64 KiB proof-size DoS cap, ≥ 28 unique-query floor, non-reverting `_drawExt`, radix-4 FRI folding, Montgomery batch inversion, deduplicated batch Merkle siblings, exact string `u64` WASM witness decoding.
   - **3,925,716 gas** verify, **6,143,550 gas** counterfactual deploy + transfer (273 ms WASM prove, 24,392 B proof), **613,505 bytes** for the browser WASM binary before compression.
3. **Hardened Modular Smart Account, EIP-712 2-of-2 Hybrid Guardian & `authEpoch` (`ZkAceAccountV2`, `ZkAceAccountFactoryV2`):**
   - ERC-4337 v0.7 `BaseAccount`, `IERC1271`, `ERC721Holder`, `ERC1155Holder`, full ERC-165 `supportsInterface`, arbitrary DeFi `execute()` and atomic `executeBatch(Call[])`.
   - Slot-0 packed `uint64 public authEpoch` (zero extra storage slots) bound into `pqUserOpMessage(address(this), guardian, authEpoch, userOpHash)` and `pqEip1271Message(guardian, authEpoch, hash)` — automatically bumped on identity rotation, validator upgrade, guardian update / Quantum Sunset, or explicit `invalidateSignatures()` (allowed even while paused!), eliminating post-Quantum-Sunset replay of harvested PQ signatures.
   - Optional **2-of-2 Hybrid Guardian** requires both PQ verification and an ECDSA signature over EIP-712 typed hashes and counters. A browser wallet may use hardware. See the [Ledger limits](ledger-integration.md). Both factors are needed to propose and confirm guardian sunset after the 48-hour delay.
   - Non-reverting `try/catch` signature validation returning `SIG_VALIDATION_FAILED (1)` for clean bundler gas estimation.
   - Identical factory, validator, identity, guardian and salt inputs produce the same CREATE2 address on each target network. State changes remain chain-specific.
4. **Safe transaction Guard and read-only scanner**
   - The Guard targets Safe v1.3, v1.4 and v1.5 transaction hooks. Active configurations require an extra PQ approval for transactions reaching the hook. The Guard cannot establish the behavior of enabled modules or a specific Safe installation.
   - `enable` requires proof of possession. Persistent approval and atomic execution use separate flows. In the earlier Safe v1.4.1 Arbitrum One fork sample, `approveTxHash` used 213,380 gas and `execTransaction` used 89,916. Atomic `approveAndExec` used 265,843 gas with a single signer and 437,717 for 2 of 3. These measurements were not repeated.
   - The read-only scanner supports a synthetic team review, aggregate export and a comparison of unsigned files. For RPC reads it shows owner nonce and delegation indicators, paginated modules, selected Guard configuration, proxy slots, and verifies attached `ZkAceSafeGuard` + recognized validator runtime bytecode locally via pure-JS Keccak-256 (capping unverified snapshots at `B` and failing mismatches to `F`). Multisig checks include the underlying C7 runtime. Unavailable module pages produce incomplete results. A Safe A+ is a configuration indicator, with singleton code still unverified. Proxies cannot inherit an A+ from an admin.
   - Three ERC-7730 drafts and the compact C7 Rust primitive have offline tests. Hardware signing, registry checks, submission and acceptance remain unconfirmed. See [Ledger status](ledger-integration.md).
5. **M-of-N Post-Quantum Multisig & Social Recovery (`contracts/src/PqMultisigValidator.sol`):**
   - Stateless `IPqValidator` wrapping `SphincsC7Validator` (`1 ≤ M ≤ N ≤ 16` signers, zero changes to `ZkAceAccountV2` or `FactoryV2`, pairs with `ZkAceSafeGuard` or optional EIP-712 guardian). Universal CREATE2: `0xa56De45004c9b331D61ef9b467BB8703321c0488`.
6. **Two-Layer Formal Verification + Source-to-Model Sync Gate (`formal/lean/`, `formal/check-correspondence.py`, `contracts/test/ZkAceV2.sym.t.sol`, `docs/formal-verification.md`):**
   - **Layer 1 — Lean 4.36.0 (pure core, 3,543 LOC):** **56/56** top-level theorems proved with **ZERO `sorryAx`**, **ZERO `Lean.ofReduceBool`**, and **ZERO custom axioms** (`#print axioms` strictly `{propext, Classical.choice, Quot.sound}`). Covers `SphincsC7Validator`, `ZkAceAccountV2`, `GoldilocksField`/`StarkVerifierV2`, `PqMultisigValidator`, and `ZkAceSafeGuard`.
   - **Source checks** — 37 selected literal and structural checks. Some assert only source patterns. No compiler or source-equivalence proof is implied.
   - **Layer 2** — 25 Halmos 0.3.3 symbolic checks with Z3 4.12.6 on compiled Prague harnesses. See the proof report for assumptions.
   - **Layer 3 — Stateful Invariant Fuzzing (`ZkAceAccountV2.invariant.t.sol` & `ZkAceSafeGuard.invariant.t.sol`):** **256,000 stateful calls** (128k `ZkAceAccountV2` + 128k `ZkAceSafeGuard`, 0 reverts, 0 discards).
   - One-command reproducible verifier: [`./formal/verify-all.sh`](../formal/verify-all.sh). External auditor handoff: [`docs/audit-scope.md`](audit-scope.md).
7. **Zero-Network Air-Gapped Signer (`crates/zk-ace-signer`), Hardened Vault App (`vault-app/`), & SDK (`sdk/`):**
   - **Offline signer** — Accepts `zkace-signing-request/2` and assembles threshold signatures locally. Enforces English BIP-39 wordlist and SHA-256 checksum validation by default (`--allow-legacy-phrase` opts out) and stops before interactive input if it cannot suppress terminal echo. Compare the digest against independently reconstructed transaction data.
   - **Vault** — Phrase and watch-only workflows, multisig, EIP-1271, batch calls, sponsorship, `sessionStorage`-backed pending-op recovery, deployed-address recovery, and an explicit pre-audit release gate (`PUBLIC_LIVE_RELEASE_ENABLED = false`) blocking public mainnet deposits even if bytecode is deployed permissionlessly. Keep the original address and network with the current credentials. See [preview workflows](../README.md#preview-workflows-and-limitations).
   - **TypeScript SDK** — The local 0.3.0-preview.1 includes the prover, bundler, paymaster, Guard and threshold helpers, plus selected provider methods and discovery. Host applications manage consent, fees, nonce reconciliation and RPC policy.
   - `node scripts/release-manifest.mjs --preview` checks the release marker and copied public files. Supply `--check` with an independently reviewed JSON manifest to compare all files across both surfaces.

---

## Predicted CREATE2 addresses and historical deployment gas

Deploying through Nick's universal CREATE2 deployer (`0x4e59b44847b379578588920ca78fbf26c0b4956c`) produces identical addresses on **Ethereum, Arbitrum One, Base, and OP Mainnet**:

| Contract | Universal CREATE2 Address | Expected Runtime Codehash | Deploy Gas |
|---|---|---|---|
| `SphincsC7Validator` (ERC-7913) | `0x5509c61adFE7Fe3af7086a8cc3f62189650E1f09` | `0x0d6e4cc1666517f9c4d8debb13935e9ee2cf282a083884064bc8359d654b5b02` | 1,165,172 |
| `StarkVerifierV2` | `0xC37987EF8ce4C1c76F65AF9E4Ee1bcDF7cC23a6B` | `0x2692f292446cf246102f8ea7acaa6bcb3fe4fe849c8df65e096b4331e4d85c54` | 3,829,254 |
| `PqMultisigValidator` (M-of-N) | `0xa56De45004c9b331D61ef9b467BB8703321c0488` | `0x2bf4f66edea320e5674a3352e3be1b3fcf8ab47e731a7f83f760e165153ebc10` | 785,595 |
| `ZkAceSafeGuard` (Safe Guard) | `0x16EAb710228C84051Bb1edA6d6E683DFC4A7794D` | `0xe711bfec738d91203d2533dbbb8dc2ef97b1ead367c24f54fc743d60888f7bf0` | 1,106,156 |
| `ZkAceAccountFactoryV2` | `0xb50fd0d82bACf10554884Cf83280457629a089C4` | `0xad70f27cc4b9c92efcee0ebcef4c81670010381678d2b167859972a7f264cffc` | 2,277,150 |
| `EntryPoint v0.7` (canonical) | `0x0000000071727De22E5E9d8BAf0edAc6f37da032` | `0x8db5ff695839d655407cc8490bb7a5d82337a86a6b39c3f0258aa6c3b582fc58` | External dependency |

Use `npm --prefix vault-app run verify:offline` after compilation to compare the five local predictions and runtime hashes with the expected values. This check uses no RPC. No transactions are required.

## Local verification summary

- Lean checked 56 public theorem dependencies, including eight Goldilocks helpers previously missing from the inventory. The allowlist contains only `propext`, `Classical.choice` and `Quot.sound`. The source gate passed 37 selected checks plus four regression tests. Halmos passed 25 checks with explicit Z3.
- Foundry ran 17 offline suites with 120 passes and two chain-dependent skips. The v2 account and Guard invariant suites each exercised 128,000 calls against local harnesses.
- Earlier Arbitrum fork reports cover a SafeL2 1.4.1 sample. Earlier Chrome reports describe an older preview. Neither establishes the current client build, other Safe versions, hardware or public deployments.
- [Offline checks](../README.md#testing--verification) cover the Rust workspace, a no-default-features fixture, both pinned WASM packages, a packed SDK consumer, browser entry points with adapters and a mock testnet preflight. The [evaluation guide](preview.md) distinguishes these from device and staging evidence.
- Live mainnet deployments, real third-party bundlers/paymasters, non-Chromium browsers (Safari/Firefox), physical Ledger / Speculos hardware rendering, and an independent third-party security audit remain unperformed. No local or fork result here certifies mainnet readiness.

## Remaining blockers before production custody

1. Choose the hosting and release targets. Verify that reviewed assets, including both WASM pairs, match the intended release manifest.
2. Review the exact chain configuration, addresses, independent validator and module policy, real Safe compatibility, hardware wallet and bundler behavior. Require independent evidence before any live operation.
3. **Independent external security audit:** Complete a third-party cryptographic and smart-contract audit of `SphincsC7Validator.sol`, `StarkVerifierV2.sol`, `ZkAceAccountV2.sol`, `ZkAceAccountFactoryV2.sol`, the multisig validator, Safe Guard, signer, SDK and Rust/WASM crates before any custody use.
4. Require fresh evidence for each supported environment and a rehearsed rollback.
