# ZK-ACE v2 — External Security Audit Scope & Invariant Handoff

**Purpose:** Concise, self-contained technical handoff for an independent third-party cryptographic and smart-contract security audit prior to mainnet CREATE2 deployment.  
**Current Status:** Pre-Audit · Preview Only (Mainnet Deployments Pending · Deposits Disabled).  
**One-Command Reproduction:** [`./formal/verify-all.sh`](../formal/verify-all.sh)

---

## 1. Exact In-Scope Assets

### 1.1 Solidity / Yul Smart Contracts (Solc `0.8.28`, `via_ir = true`, `optimizer_runs = 200`, Prague EVM)

| Contract | Role | Universal CREATE2 Address | Expected Runtime Codehash |
|---|---|---|---|
| [`contracts/src/SphincsC7Validator.sol`](../contracts/src/SphincsC7Validator.sol) | Default pure-Yul Keccak-256 SPHINCS⁻ C7 verifier (`IPqValidator` + finalized ERC-7913 `0x024ad318`) | `0x5509c61adFE7Fe3af7086a8cc3f62189650E1f09` | `0x0d6e4cc1666517f9c4d8debb13935e9ee2cf282a083884064bc8359d654b5b02` |
| [`contracts/src/PqMultisigValidator.sol`](../contracts/src/PqMultisigValidator.sol) | Stateless M-of-N post-quantum threshold & social-recovery validator (`1 ≤ M ≤ N ≤ 16`) wrapping `SphincsC7Validator` | `0xa56De45004c9b331D61ef9b467BB8703321c0488` | `0x2bf4f66edea320e5674a3352e3be1b3fcf8ab47e731a7f83f760e165153ebc10` |
| [`contracts/src/ZkAceSafeGuard.sol`](../contracts/src/ZkAceSafeGuard.sol) | Immutable, adminless Safe v1.3.0 / v1.4.1 / v1.5.0 Post-Quantum `ITransactionGuard` (`0xe6d7a83a`) enforcing BOTH Safe ECDSA + PQ (`SphincsC7Validator` 1-of-1 or `PqMultisigValidator` M-of-N), mandatory Proof-of-Possession, unconfigured pass-through, 2-tx UI + 1-tx Cancun `TSTORE` atomic `approveAndExec` | `0x16EAb710228C84051Bb1edA6d6E683DFC4A7794D` | `0xe711bfec738d91203d2533dbbb8dc2ef97b1ead367c24f54fc743d60888f7bf0` |
| [`contracts/src/ZkAceAccountV2.sol`](../contracts/src/ZkAceAccountV2.sol) | Modular ERC-4337 v0.7 smart account (`BaseAccount`, `IERC1271`, `ERC721Holder`, `ERC1155Holder`, ERC-165, 2-of-2 EIP-712 Guardian, `authEpoch`, 48h timelocks, `execute` / `executeBatch`) | Per-user CREATE2 | Deployed via `ZkAceAccountFactoryV2` |
| [`contracts/src/ZkAceAccountFactoryV2.sol`](../contracts/src/ZkAceAccountFactoryV2.sol) | Idempotent deterministic CREATE2 factory (`EntryPoint v0.7`, `SphincsC7Validator` immutables) | `0xb50fd0d82bACf10554884Cf83280457629a089C4` | `0xad70f27cc4b9c92efcee0ebcef4c81670010381678d2b167859972a7f264cffc` |
| [`contracts/src/StarkVerifierV2.sol`](../contracts/src/StarkVerifierV2.sol) | Optional True-ZK Poseidon2 STARK verifier (128-row trace, 96 blinding rows, 64 KiB cap, ≥28 unique queries) | `0xC37987EF8ce4C1c76F65AF9E4Ee1bcDF7cC23a6B` | `0x2692f292446cf246102f8ea7acaa6bcb3fe4fe849c8df65e096b4331e4d85c54` |
| [`contracts/src/GoldilocksField.sol`](../contracts/src/GoldilocksField.sol) | Goldilocks `F_p` (`p = 2^64 - 2^32 + 1`) + Winterfell `F_p[t]/(t^2 - t + 2)` quadratic extension | Internal library | Inlined into `StarkVerifierV2` |
| [`contracts/src/IPqValidator.sol`](../contracts/src/IPqValidator.sol) & [`IERC7913SignatureVerifier.sol`](../contracts/src/IERC7913SignatureVerifier.sol) | Minimal interfaces | Interfaces | — |

**Retired deployments** are excluded from v2 release scope. Do not use them.

### 1.2 Rust / WASM Cryptographic Crates & Client Surfaces
- [`crates/zk-ace-sphincs/`](../crates/zk-ace-sphincs/) — Pure Keccak-256 SPHINCS⁻ C7 signer/verifier (`ZeroizeOnDrop`, dedicated `sk_prf`, disjoint `H_msg` domains, `O(A)` stack TreeHash).
- [`crates/zk-ace-signer/`](../crates/zk-ace-signer/) — Zero-network air-gapped offline CLI signer & M-of-N multisig assembler (`zk-ace-signer`, supporting UserOp, EIP-1271, SafeGuard PoP & SafeGuard tx approvals).
- [`crates/zk-ace-sphincs-wasm/`](../crates/zk-ace-sphincs-wasm/) & [`crates/zk-ace-stark/`](../crates/zk-ace-stark/) & [`crates/zk-ace-stark-wasm/`](../crates/zk-ace-stark-wasm/) — Browser WASM bindings and True-ZK STARK v2 prover.
- [`sdk/`](../sdk/) — TypeScript SDK (`ZkAceProver`, `ZkAceBundlerClient`, ERC-7677 `ZkAcePaymaster`, `ZkAceEip1193Provider` [EIP-1193 + EIP-5792 + EIP-6963], M-of-N multisig & `ZkAceSafeGuard` helpers).
- [`vault-app/`](../vault-app/) & [`website/public/scanner.html`](../website/public/scanner.html) — Client-side multi-chain wallet UI + 100% read-only Safe & Protocol Quantum X-Ray Scanner (strict CSP, zero `innerHTML`, zero external fonts, zero wallet access in scanner, fail-closed bytecode gating in vault).

---

## 2. Core Security Invariants & Pre-Audit Machine Verification

Use the following bounded evidence from [`./formal/verify-all.sh`](../formal/verify-all.sh) (exit 0 required):

The Lean statements below concern hand-written models. Hash functions, validity predicates and Safe behavior are abstract inputs. Audit the correspondence with production code separately.

1. **Lean 4.36.0 (`formal/lean/ZkAceFormal/`):** **56/56 theorems proven** (3,543 LOC) with **0 `sorryAx`**, **0 `Lean.ofReduceBool`**, **0 custom axioms** (`#print axioms` strictly `{propext, Classical.choice, Quot.sound}`):
   - `SphincsC7.lean` (13 theorems): exact 3,704 B layout, non-aliasing Yul memory, universal 256-bit SWAR digit-sum, FIPS 205 ADRS injectivity & type separation, pairwise-disjoint `H_msg` domains (`RAW` / `USEROP` / `EIP1271`), end-to-end Yul-to-abstract-spec refinement, ERC-7913 return soundness.
   - `AccountV2.lean` (10 theorems): 2-of-2 Hybrid soundness, Pure-PQ independence from ECDSA, non-reverting failed validation, multi-step trace induction on `StateInv` (zero self-bricking) & monotonic `zkNonce`/`authEpoch`, 48h timelock enforcement, pause vs. recovery anti-lockout, Quantum Sunset reachability & post-sunset replay immunity, EIP-1271 soundness.
   - `GoldilocksStarkV2.lean` (21 theorems) covers canonical v2 field values, overflow bounds, extension arithmetic and numerical blinding bounds.
   - `PqMultisig.lean` (5 theorems): strictly ascending indices & commitments ⇒ pairwise distinct signers (`List.Nodup`), exact zero-copy layout bounds (`2 + 32*N + M + M*sigSize`), full `verifyMultisig` soundness iff, cross-vault & UserOp↔EIP-1271 domain separation.
   - `SafeGuard.lean` (7 theorems): active PQ enforcement & single-use consumption, zero attach-before-enable bricking, mandatory live Proof-of-Possession on `enable`, strict cross-Safe isolation, checked `uint64` monotonic `pqEpoch` invalidating stale approvals, modeled `nonce - 1` recovery assuming the expected Safe ordering, and cross-protocol/cross-chain/cross-Safe domain disjointness.
2. **Source gate** — 37 selected source, literal and structural checks. Four tests exercise missing tags, comments, numeric drift and account labels. This cannot establish equivalence.
3. **Halmos 0.3.3 and Z3 4.12.6** — 25 symbolic checks passed on local Solc 0.8.28 Prague artifacts. These use assumptions, mocks and selected input lengths. No reported loop bounds or timeouts.
4. **Stateful Foundry Invariant Fuzzing (`ZkAceAccountV2.invariant.t.sol` & `ZkAceSafeGuard.invariant.t.sol`):** **256,000 stateful calls** (128,000 on `ZkAceAccountV2` + 128,000 on `ZkAceSafeGuard`, 0 reverts) with a separate, previously reported Arbitrum One Safe v1.4.1 fork test outside this offline suite.

---

## 3. Priority Audit Focus Areas

Auditors should pay particular attention to areas outside or at the boundary of formal proofs:

1. **Solc 0.8.28 (`via_ir`) Yul Assembly in `SphincsC7Validator.sol`:** Memory scratch hygiene (`0x00..0x5DF`), calldata pointer arithmetic across FORS+C & WOTS+C loops, and exact fidelity between `SphincsC7Validator.sol` and `SphincsC7.lean`'s Yul interpreter model.
2. **Cryptographic Parameter Margin of SPHINCS⁻ C7 (`n = 16`, `h = 24`, `d = 2`, `a = 16`, `k = 8`, `w = 8`, `l = 43`, `swn = 151`):** Verify Category 1 design target multi-target security, FORS+C forced-zero grinding distribution, WOTS+C target-sum-151 rejection sampling, and safe signature count ceiling (~2¹⁵ signatures per key before rotation).
3. **`ZkAceSafeGuard.sol` Safe v1.3/v1.4/v1.5 Integration & Cancun `TSTORE` Hygiene:** Verify Safe `nonce() - 1` assumption across Safe v1.3.0 / v1.4.1 / v1.5.0, post-`execTransaction` transient slot zeroing in `approveAndExec`, reentrancy/nested `execTransaction` edge cases, and the explicit Safe v1.3/v1.4 module bypass boundary (`execTransactionFromModule` does not invoke `TransactionGuard`).
4. **`PqMultisigValidator.sol` Calldata Parsing & Gas Estimation:** Verify zero-copy `calldataload` offsets, non-short-circuiting `verify` loop for ERC-4337 gas estimation, strict ascending checks on both commitments and signer indices, and non-reverting behavior under adversarial `baseValidator` reverts.
5. **ERC-4337 v0.7 Mempool / Bundler Rules (ERC-7562):** Verify `ZkAceAccountV2._validateSignature` (with both `SphincsC7Validator` and `PqMultisigValidator`) obeys ERC-7562 storage access rules (only reads own Slot 0/1/2/3 storage and pure/immutable validator code — zero external storage reads!).
6. **`StarkVerifierV2.sol` Algebraic Soundness (Optional Module):** Audit AIR transition constraints, DEEP composition quotient, radix-4 FRI folding, query deduplication (`MIN_UNIQUE_QUERIES = 28`), and Fiat-Shamir transcript binding.
7. **Client Key Derivation, Air-Gapped Protocol & Hardware Clear Signing (`crates/zk-ace-signer`, `vault-app/src/crypto-worker.ts`, `erc7730/`):** Verify PBKDF2-SHA512 parity across Rust/TS, BIP-39 wordlist/checksum enforcement, memory zeroization paths, EIP-1193 chain-ID checks, air-gapped JSON signing request validation, and the local ERC-7730 drafts. Evaluate factory resolution, dynamic vault binding, schema conformance, real device rendering, memory fit and interoperability separately. See [Ledger status](ledger-integration.md).

---

## 4. Explicit Non-Goals & External Trust Boundaries

- **Single-key browser RAM exposure** is mitigated by optional 2-of-2 EIP-712 Hardware Guardian *and* by **Watch-Only / Air-Gapped Mode + `zk-ace-signer`** (zero online PQ key material); however, a user choosing to enter a 24-word mnemonic directly into a compromised browser OS remains vulnerable to host malware.
- **Ethereum L1 BLS consensus, L2 sequencers, ERC-4337 bundlers, paymasters, and RPC endpoints** are outside smart-contract control.
- **Static build verification:** Build a fresh preview with `bash scripts/build-preview.sh dist/rN` (replace rN with a new release ID). Check both reviewed directories with `WEBSITE_DIST=dist/rN/website VAULT_DIST=dist/rN/vault node scripts/release-manifest.mjs --check dist/rN/manifest.json --preview`, then compare every hosted file to its digest. The default local paths may still contain an older build.
