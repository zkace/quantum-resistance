# Current Status — ZK-ACE v2

**Status:** Hardened Post-Adversarial Audit · Pre-Audit (No External Third-Party Audit Yet) · Preview Only on All Mainnet Networks (v2 Contracts Not Yet Deployed · Deposits Disabled)

> **CRITICAL WARNING REGARDING MAY 2026 v1 DEPLOYMENTS & PREVIEW-ONLY STATUS:**
> - **All four mainnet networks (Arbitrum One, Base, OP Mainnet, Ethereum) are currently Preview Only.** Live read-only RPC checks (`vault-app/scripts/verify-deployments-readonly.mjs`) confirm `EntryPoint v0.7` and the universal CREATE2 deployer are live with matching bytecode, while `ZkAceAccountFactoryV2`, `SphincsC7Validator`, and `StarkVerifierV2` have **not yet been deployed on mainnet**. The vault app fails closed (hiding deposit addresses, blocking QR codes, and disabling Receive/Send/Security UserOps) until exact runtime bytecode is verified on-chain.
> - Earlier May 2026 v1 contracts (Arbitrum `0x7b57...2809`, Base `0x4EfA...DaB1`, Optimism `0x85C9...57A8`) are **DEPRECATED AND UNSAFE**. See [`docs/security-audit-v1-to-v2.md`](security-audit-v1-to-v2.md). Do not deposit funds into v1 vaults.
> - **Public HTTPS Preview Hosting (Verified on VPS `74.50.113.222`):** Namecheap publishes `74.50.113.222` for `zkace.io`, `www.zkace.io`, and `vault.zkace.io`. Read-only HTTPS checks against `74.50.113.222:443` confirm valid Let's Encrypt TLS (`SAN: vault.zkace.io, www.zkace.io, zkace.io`, valid through `2027-03-05`, auto-renewal dry run passed) served by Docker Caddy. Note: Caddy serves a separately staged static snapshot; `/srv/zkace/website/dist` and `/srv/zkace/vault-app/dist` contain the latest hardened build ready to sync into Caddy's static root. Legacy Vercel hosting remains intact.

---

## What ZK-ACE v2 (Hardened) Delivers

1. **SPHINCS⁻ C7 Default Validator (`crates/zk-ace-sphincs`, `contracts/src/SphincsC7Validator.sol`):**
   - Pure Keccak-256 WOTS+C / FORS+C (`n=16, h=24, d=2, a=16, k=8, w=8, l=43, swn=151`), stateless **NIST PQ Category 1** (128-bit classical / 64-bit Grover query depth matching FIPS 205 `SLH-DSA-128` & AES-128; recommended up to ~2¹⁵ signatures per key before rotation).
   - Pairwise-disjoint 32-byte `H_msg` protocol domains (`0xFF..FF` raw ERC-7913, `0xFF..FF01` ZK-ACE UserOp, `0xFF..FF02` ZK-ACE EIP-1271) preventing ERC-7913 signing oracle confusion at zero extra gas; dedicated zeroized `sk_prf` separated from `sk_seed`.
   - **106,055 gas** standalone verify, **258,913 gas** fork EntryPoint v0.7 steady-state `handleOps`, **1,993,943 gas** Pure-PQ counterfactual deploy + transfer, **2,020,803 gas** 2-of-2 EIP-712 Hybrid deploy + transfer (`3,769 B` = `3,704 B + 65 B`), **141 KB** browser WASM bundle.
2. **True-ZK STARK v2 Optional Validator (`crates/zk-ace-stark`, `contracts/src/StarkVerifierV2.sol`):**
   - 128-row trace (32 Poseidon2 + **96 CSPRNG blinding rows**), full 256-bit secret, strict `< P` 8B BE canonicality, `friCom1 == keccak256(rem_le)`, 64 KiB proof-size DoS cap, ≥ 28 unique-query floor, non-reverting `_drawExt`, radix-4 FRI folding, Montgomery batch inversion, deduplicated batch Merkle siblings, exact string `u64` WASM witness decoding.
   - **3,925,716 gas** verify, **6,143,550 gas** counterfactual deploy + transfer (273 ms WASM prove, 24,392 B proof), **793 KB** browser WASM bundle.
3. **Hardened Modular Smart Account, EIP-712 2-of-2 Hybrid Guardian & `authEpoch` (`ZkAceAccountV2`, `ZkAceAccountFactoryV2`):**
   - ERC-4337 v0.7 `BaseAccount`, `IERC1271`, `ERC721Holder`, `ERC1155Holder`, full ERC-165 `supportsInterface`, arbitrary DeFi `execute()` and atomic `executeBatch(Call[])`.
   - Slot-0 packed `uint64 public authEpoch` (zero extra storage slots) bound into `pqUserOpMessage(address(this), guardian, authEpoch, userOpHash)` and `pqEip1271Message(guardian, authEpoch, hash)` — automatically bumped on identity rotation, validator upgrade, guardian update / Quantum Sunset, or explicit `invalidateSignatures()` (allowed even while paused!), eliminating post-Quantum-Sunset replay of harvested PQ signatures.
   - Optional **2-of-2 Hybrid Guardian** (`guardian != address(0)`): requires BOTH PQ verification AND non-malleable OpenZeppelin `ECDSA.tryRecoverCalldata` over human-readable **EIP-712** structured typed data (`HybridUserOp` / `HybridEip1271`), with self-brick guards (`guardian != address(this)`, `validator ∉ {0, address(this), entryPoint}`) and 48-hour timelocked **Quantum Sunset** back to `address(0)` (Pure PQ).
   - Non-reverting `try/catch` signature validation returning `SIG_VALIDATION_FAILED (1)` for clean bundler gas estimation.
   - Idempotent CREATE2 factory producing the **exact same vault address** across Ethereum, Arbitrum One, Base, and OP Mainnet.
4. **M-of-N Post-Quantum Multisig & Social Recovery (`contracts/src/PqMultisigValidator.sol`):**
   - Stateless `IPqValidator` wrapping `SphincsC7Validator` (`1 ≤ M ≤ N ≤ 16` signers, zero changes to `ZkAceAccountV2` or `FactoryV2`, pairs with optional EIP-712 Hardware Guardian for 3-factor custody).
   - Strictly ascending canonical signer commitments & indices (zero duplicate-signer inflation), non-short-circuiting ERC-4337 gas estimation, cross-vault & UserOp↔EIP-1271 domain separation. Universal CREATE2: `0xa56De45004c9b331D61ef9b467BB8703321c0488`.
5. **Two-Layer Formal Verification + Source-to-Model Sync Gate (`formal/lean/`, `formal/check-correspondence.py`, `contracts/test/ZkAceV2.sym.t.sol`, `docs/formal-verification.md`):**
   - **Layer 1 — Lean 4.36.0 (pure core, 2,830 LOC):** **42/42** top-level theorems proved with **ZERO `sorryAx`**, **ZERO `Lean.ofReduceBool`**, and **ZERO custom axioms** (`#print axioms` strictly `{propext, Classical.choice, Quot.sound}`). Covers `SphincsC7Validator`, `ZkAceAccountV2`, `GoldilocksField`/`StarkVerifierV2`, and `PqMultisigValidator`.
   - **Automated Source-to-Model Sync Gate (`formal/check-correspondence.py`):** 25 mechanical checks ensuring Solidity/Yul constants, SWAR masks, domain tags, and bounds match Lean 4 verbatim.
   - **Layer 2 — Halmos 0.3.3 + Z3 4.12.6 (685 LOC):** **20/20 `[PASS]`** in **10.92s** directly on compiled Solc 0.8.28 Cancun deployment bytecode (`contracts/out`, zero timeouts, zero bounds), including 4 `PqMultisigValidator` bytecode proofs.
   - **Layer 3 — Stateful V2 Invariant Fuzzing (`contracts/test/ZkAceAccountV2.invariant.t.sol`):** 256 runs × 500 calls (**128,000 stateful calls, 0 reverts, 0 discards**) directly on unmodified `ZkAceAccountV2`.
   - One-command reproducible verifier: [`./formal/verify-all.sh`](../formal/verify-all.sh). External auditor handoff: [`docs/audit-scope.md`](audit-scope.md).
6. **Zero-Network Air-Gapped Signer (`crates/zk-ace-signer`), Hardened Vault App (`vault-app/`), & SDK (`sdk/`):**
   - **Air-Gapped Offline Signer CLI (`zk-ace-signer`):** Zero networking crates; derives public `idCom` from stdin (zeroized immediately), signs `zkace-signing-request/2` offline, and assembles M-of-N `PqMultisigValidator` signatures locally with cryptographic self-verification.
   - **Vault App (`vault-app/`):** 4 runtime dependencies, strict CSP, **zero `innerHTML`**, **zero external fonts**, Canvas QR, Web Worker isolation, **Watch-Only / Air-Gapped / M-of-N Multisig Mode** (zero online PQ keys!), **Atomic Batch (`executeBatch`) + Safe Transaction Builder JSON Import**, **ERC-7677 Paymaster** sponsorship, **EIP-1271 signing modal** with live on-chain `isValidSignature` check, EIP-712 `eth_signTypedData_v4` hardware cosigning, and fail-closed bytecode gating across all 4 chains.
   - **TypeScript SDK (`sdk/`):** `ZkAceProver` (`authorizeUserOp` + `signEip1271`), `ZkAceBundlerClient`, ERC-7677 `ZkAcePaymaster`, `ZkAceEip1193Provider` (**EIP-1193 + EIP-5792 `wallet_sendCalls` + EIP-6963**), `encodeExecuteBatch`, and M-of-N multisig helpers.
   - Deterministic SHA-256 static build manifest generator (`node scripts/release-manifest.mjs`) for tamper-evident Caddy static-root syncing.

---

## Universal Deterministic CREATE2 Addresses (Fork-Verified)

Deploying through Nick's universal CREATE2 deployer (`0x4e59b44847b379578588920ca78fbf26c0b4956c`) produces identical addresses on **Ethereum, Arbitrum One, Base, and OP Mainnet**:

| Contract | Universal CREATE2 Address | Expected Runtime Codehash | Deploy Gas |
|---|---|---|---|
| `SphincsC7Validator` (ERC-7913) | `0x5509c61adFE7Fe3af7086a8cc3f62189650E1f09` | `0x0d6e4cc1666517f9c4d8debb13935e9ee2cf282a083884064bc8359d654b5b02` | 1,165,172 |
| `StarkVerifierV2` | `0xC37987EF8ce4C1c76F65AF9E4Ee1bcDF7cC23a6B` | `0x2692f292446cf246102f8ea7acaa6bcb3fe4fe849c8df65e096b4331e4d85c54` | 3,829,254 |
| `PqMultisigValidator` (M-of-N) | `0xa56De45004c9b331D61ef9b467BB8703321c0488` | `0x2bf4f66edea320e5674a3352e3be1b3fcf8ab47e731a7f83f760e165153ebc10` | ~960,000 |
| `ZkAceAccountFactoryV2` | `0xb50fd0d82bACf10554884Cf83280457629a089C4` | `0xad70f27cc4b9c92efcee0ebcef4c81670010381678d2b167859972a7f264cffc` | 2,277,150 |
| `EntryPoint v0.7` (canonical) | `0x0000000071727De22E5E9d8BAf0edAc6f37da032` | `0x8db5ff695839d655407cc8490bb7a5d82337a86a6b39c3f0258aa6c3b582fc58` | Live |

For testnet deployment and a real post-quantum UserOperation, see the
[testnet demo guide](testnet-demo.md). A read-only availability check needs no private key:

```bash
node vault-app/scripts/testnet-demo.mjs check arbitrum
```

---

## Verification Summary

- **Lean 4.36.0 formal proofs (`formal/lean/`):** **42/42** top-level theorems proved (2,830 LOC, pure Lean 4 core), **0 `sorryAx`**, **0 `Lean.ofReduceBool`**, **0 custom axioms** verified via kernel `#print axioms` + **25-check automated Source-to-Model Sync Gate** (`formal/check-correspondence.py`).
- **Halmos 0.3.3 + Z3 4.12.6 symbolic EVM bytecode proofs (`contracts/test/ZkAceV2.sym.t.sol`):** **20/20 `[PASS]`** in **10.92s** directly on compiled Solc 0.8.28 Cancun deployment bytecode (`contracts/out`).
- **Rust & WASM workspace:** **36 passed, 0 failed, 0 warnings** (`zk-ace-sphincs`, `zk-ace-sphincs-wasm`, `zk-ace-signer`, `zk-ace-stark`, `zk-ace-stark-wasm`).
- **Foundry contracts:** 15 suites, **114 passed, 0 failed, 2 skipped (116 total)** — incl. 13/13 `SphincsAndAccountV2Test`, 5/5 `PqMultisigValidatorTest`, 5/5 `StarkV2Test`, **5/5 `ZkAceAccountV2InvariantTest` (256 runs · 128,000 stateful calls · 0 reverts)**, legacy invariant fuzzing, and regressions.
- **Live Arbitrum One Fork EntryPoint v0.7 E2E:** Counterfactual Pure-PQ SPHINCS⁻ C7 deploy+transfer (`1,993,943 gas`), steady-state transfer (`258,913 gas`), 2-of-2 EIP-712 Hybrid deploy+transfer (`2,020,803 gas`, `3,769 B` sig), 7 adversarial rejections, and True-ZK STARK v2 deploy+transfer (`6,143,550 gas`, 273ms WASM prove, 24,392 B proof) all passed with real compiled browser WASM bundles.
- **TypeScript SDK (`sdk/`):** `npm run build` clean, **10/10 Vitest tests passed** (incl. `ZkAceEip1193Provider` EIP-1193/EIP-5792/EIP-6963, M-of-N multisig helpers, `computePqUserOpMessage`, EIP-712 `HybridUserOp`/`HybridEip1271`, `signEip1271`, `encodeExecuteBatch`, ERC-7677 `ZkAcePaymaster`).
- **Vault App (`vault-app/`) & Website (`website/`):** 13/13 fail-closed readiness, CSP/zero-`innerHTML`/zero-external-fonts, airgap/multisig/batch/EIP-1271/Paymaster, artifact-hash (incl. `PqMultisigValidator`), and CREATE2 Vitest tests passed; Typecheck clean; Vite production builds clean.
- **Read-Only Live 4-Chain RPC Check (`npm --prefix vault-app run verify:readonly`):** Confirmed `EntryPoint v0.7` and universal `CREATE2` bytecode verified on Arbitrum One, Base, OP Mainnet, and Ethereum, while `ZkAceAccountFactoryV2`, `SphincsC7Validator`, and `StarkVerifierV2` are missing (`0x`), keeping all four chains strictly in `PREVIEW_ONLY_DEPOSITS_DISABLED` mode.

---

## Remaining Blockers Before Production Custody

1. **Re-sync Caddy static staging root:** Public DNS for `zkace.io`, `www.zkace.io`, and `vault.zkace.io` points to `74.50.113.222` (Docker Caddy), which serves a static snapshot staged separately from `/srv/zkace`. Sync `/srv/zkace/website/dist` and `/srv/zkace/vault-app/dist` into Caddy's staged static root to publish this hardened build (including `/verification.html`, strict CSP vault, EIP-712 2-of-2 Hybrid UI, and refreshed CREATE2 addresses).
2. **Mainnet v2 contract deployment & verification:** Broadcast universal deterministic CREATE2 deployments (`SphincsC7Validator`, `StarkVerifierV2`, `ZkAceAccountFactoryV2`) on target mainnet chain(s) and verify source code on block explorers; until exact runtime bytecode is live on-chain, the vault stays fail-closed (`Preview Only · Deposits Disabled`).
3. **Independent external security audit:** Complete a third-party cryptographic and smart-contract audit of `SphincsC7Validator.sol`, `StarkVerifierV2.sol`, `ZkAceAccountV2.sol`, `ZkAceAccountFactoryV2.sol`, and the Rust/WASM crates before storing serious funds.
4. **Optional post-cutover cleanup:** Once the refreshed static outputs are synced and git changes are reviewed/committed, optionally retire the legacy Vercel projects.
