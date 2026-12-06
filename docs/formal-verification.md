# ZK-ACE v2 — Formal Verification Certificate & Technical Report

> Public proof set: 41 of the 42 theorems in the original internal report. The omitted historical regression concerns retired v1 contracts, not a v2 guarantee. The public axiom gate checks all 41 supplied theorems. The counts below describe the original report.

**Status:** Mechanically Verified (Two-Layer Proof Stack) · **Pre-Audit** (No External Third-Party Audit Yet)  
**Reproduce in one command:** [`./formal/verify-all.sh`](../formal/verify-all.sh)

---

## 1. Executive Summary

ZK-ACE v2 is verified across **two complementary formal layers** that together cover both **unbounded mathematical correctness** (bit-exact Yul verification semantics, cross-protocol `H_msg` domain disjointness, state-machine invariants with `authEpoch` replay immunity and self-brick guards over arbitrary-length traces, and exact Winterfell `F_p[t]/(t^2 - t + 2)` Goldilocks/STARK arithmetic) and **compiled EVM bytecode execution** (directly on the exact Solc 0.8.28 Cancun deployment bytecode emitted into `contracts/out/`):

| Layer | Engine & Toolchain | Scope Verified | Result | Trust Assumptions |
|---|---|---|---|---|
| **Layer 1: Interactive Theorem Proving** | **Lean 4** (`leanprover/lean4:v4.36.0`, pure Lean 4 core — zero Mathlib, zero external proof dependencies) | **42 top-level theorems** (2,830 LOC) across `SphincsC7Validator`, `ZkAceAccountV2`, `GoldilocksField` (`F_p[t]/(t^2 - t + 2)`) / `StarkVerifierV2`, and `PqMultisigValidator` (M-of-N threshold & social recovery) | **42 / 42 Proven** (`lake build` clean) | **ZERO `sorryAx`**, **ZERO `Lean.ofReduceBool`**, **ZERO custom axioms** — strictly `{propext, Classical.choice, Quot.sound}` + **25-check automated Source-to-Model Sync Gate** (`formal/check-correspondence.py`) |
| **Layer 2: Symbolic EVM Bytecode Verification** | **Halmos 0.3.3** + **Z3 4.12.6** SMT Solver (native Cancun `MCOPY`/`TSTORE`/`TLOAD`) | **20 symbolic EVM bytecode theorems** (685 LOC in `ZkAceV2.sym.t.sol`) executed directly on compiled Solc 0.8.28 `contracts/out` deployment bytecode (incl. 4 `PqMultisigValidator` proofs) | **20 / 20 `[PASS]`** in **10.92s** (0 failures, 0 timeouts, 0 counterexamples) | Exact deployed EVM bytecode (no compiler profile divergence) |
| **Layer 3: Concrete, Fuzz & Fork Verification** | **Foundry** + **Rust/WASM (`cargo test`)** + **Arbitrum One Anvil Fork E2E** | Differential Rust ↔ Solidity tests, `PqMultisigValidator` 2-of-3 & 3-factor hybrid tests, cross-protocol ERC-7913 oracle & post-sunset replay regressions, **128,000-call stateful `ZkAceAccountV2` invariant fuzzing**, Lagrange key-extraction defense, CRT forgery regressions, offline `zk-ace-signer` tests, EntryPoint v0.7 live-fork UserOps | **100% Pass** (36 Rust/WASM/Signer, 114/116 Foundry [2 skipped, 0 failed], 10 SDK, 13 Vault tests, live fork E2E) | Concrete test vectors + bounded randomized fuzzing |

> [!IMPORTANT]
> **Pre-Audit Honesty Disclosure:** Formal verification mathematically proves the exact theorems stated in Lean 4 and Halmos under the Trusted Computing Base (TCB) documented in [Section 7](#7-trusted-computing-base-tcb--non-goals). Formal verification is **not** a substitute for an independent third-party cryptographic and smart-contract security audit, nor does it authorize mainnet deposits before deployment and bytecode verification. All four mainnet networks remain **Preview Only (Deposits Disabled)**.

---

## 2. Two-Layer Verification Architecture

```mermaid
flowchart TD
    A["Mathematical Specifications<br/>(FIPS 205 SPHINCS- C7, AccountV2 State Machine, PqMultisig M-of-N, Goldilocks F_p / F_p[t]/(t^2-t+2))"] -->|"Layer 1: Lean 4.36.0<br/>42 Theorems · 0 sorry · 0 custom axioms"| B["Executable Yul & Contract Semantics<br/>(SWAR, ADRS, Disjoint H_msg, authEpoch, M-of-N Nodup, Karatsuba + Norm + Euler)"]
    C["Solidity / Yul Source Contracts<br/>(SphincsC7Validator, PqMultisigValidator, ZkAceAccountV2, FactoryV2, GoldilocksField, StarkVerifierV2)"] -->|"Solc 0.8.28 (Cancun)<br/>contracts/out/*.json + 25-Check Sync Gate"| D["Exact Compiled EVM Bytecode"]
    D -->|"Layer 2: Halmos 0.3.3 + Z3 4.12.6<br/>20 Symbolic Bytecode Checks · 0 timeouts"| E["Bytecode-Level Security Guarantees<br/>(Auth, M-of-N Nodup, Nonce, authEpoch, executeBatch, EIP-712 Domain, Self-Brick, Timelocks, Pause, Anti-CRT, ERC-7913, CREATE2)"]
    B -.->|"Cross-checked by differential Rust <-> EVM tests<br/>& Arbitrum One EntryPoint v0.7 fork E2E"| E
```

Why both layers matter:
1. **Lean 4 alone** proves universal mathematical properties over unbounded inputs and arbitrary-length execution traces (e.g., 129-bit SWAR bit-packing over all `2^256` digests, full end-to-end Yul-to-abstract-spec refinement for arbitrary hash functions `H` and all `H_msg` domain tags, pairwise cross-protocol preimage disjointness, multi-step reachability invariants with `authEpoch` monotonicity over arbitrary-length traces, and exact `GoldilocksField.sol` Karatsuba / Frobenius norm / Euler irreducibility proofs where SMT bitvector solvers time out).
2. **Halmos 0.3.3 + Z3 directly on `contracts/out`** eliminates the "verified model vs. deployed bytecode" gap for every critical security boundary — proving properties directly against the **exact Solc 0.8.28 Cancun deployment bytecode** (including `MCOPY`, Slot 0 storage packing, calldata slicing, `try/catch` non-reverting validation, OpenZeppelin `ECDSA.tryRecoverCalldata` malleability rejection, `HMSG_DOMAIN_*` disjointness, `StarkVerifierV2` 64 KiB proof bounds, `authEpoch` context separation, self-brick guards, ERC-165, and CREATE2 address separation).

---

## 3. Layer 1 — Complete Lean 4 Theorem Inventory (42 Theorems)

Source root: [`formal/lean/ZkAceFormal/`](../formal/lean/ZkAceFormal/) (`leanprover/lean4:v4.36.0`, zero Mathlib, pure Lean 4 core, **2,830 LOC**).

### 3.1 `SphincsC7.lean` — Pure-Yul SPHINCS⁻ C7 Verifier Refinement (13 Top-Level Theorems, 1,621 LOC)

Models the exact Yul memory layout (`0x00..0x5C0`), calldata offsets (`0..3704`), 3-stage SWAR digit-sum bit-hack, FIPS 205 §4.2 ADRS bit-packing, pairwise-disjoint `H_msg` protocol domains (`RAW`, `USEROP`, `EIP1271`), `xor` sibling swap, FORS+C (7 Merkle trees + forced-zero 8th tree), WOTS+C (43 base-8 chains, target sum 151), 2-layer hypertree Merkle climbing, and ERC-7913 return-value discipline of [`contracts/src/SphincsC7Validator.sol`](../contracts/src/SphincsC7Validator.sol).

| # | Theorem | Formal Guarantee |
|---|---|---|
| 1 | `sig_layout_exact` | Calldata layout (`R`: 16 B, FORS 8×SK + 7×16 auth: 1,920 B, 2 hypertree layers × `(4B count + 43×16B WOTS + 12×16B auth)`: 1,768 B) partitions `[0, 3704)` with zero overlap and zero unvalidated gaps. |
| 2 | `yul_memory_non_aliasing` | Scratch slots `0..3` (`0x00..0x7F`), FORS accumulator slots `4..11` (`0x80..0x17F`), and WOTS endpoint slots `4..46` (`0x80..0x5DF`) never alias during any FORS, WOTS, or hypertree phase. |
| 3 | `swar_block12_exact` | For every 12-bit block `x < 2^12`, the Yul 2-stage SWAR bit-hack `((x & 0x1C7) + ((x >> 3) & 0x1C7))` followed by 6-bit folding equals the exact sum of its four 3-bit octal digits. |
| 4 | `swar_tail9_exact` | For every 9-bit tail block `x < 2^9` (digits 40..42), the same SWAR formula equals the exact sum of its three 3-bit octal digits with zero carry bleed. |
| 5 | `swar_step3_exact` | The Yul multiply-by-`0x001001001001001001001001001001001` horizontal reduction extracts the exact sum of all eleven 12-bit lanes (`≤ 301 < 4096`) in bits `[120..131]` with zero overflow. |
| 6 | `swar_digit_sum_exact` | **Main SWAR Theorem:** For **all** `d : BitVec 256` (`2^256` inputs), `(swarDigitSum d).toNat = exactSum43 d` (the exact mathematical sum of the 43 base-8 digits of `d`). |
| 7 | `yulPackAdrs_eq_packAdrs` | For all in-bounds FIPS 205 §4.2 ADRS fields `(layer, tree, type, kp, f4, f5)`, the Yul `or(shl(...))` bit-packing equals the canonical positional polynomial `packAdrs`. |
| 8 | `adrs_injective` | `packAdrs` is strictly injective over its entire domain — two distinct ADRS tuples can never collide in the 256-bit EVM word. |
| 9 | `adrs_types_disjoint` | Distinct FIPS 205 ADRS types (`WOTS_HASH=0`, `WOTS_PK=1`, `TREE=2`, `FORS_TREE=3`, `FORS_ROOTS=4`) produce strictly disjoint 256-bit words, guaranteeing full internal domain separation. |
| 10 | `hmsg_domains_pairwise_disjoint` | **Cross-Protocol Oracle Defense:** `HMSG_DOMAIN_RAW (0xFF..FF)`, `HMSG_DOMAIN_USEROP (0xFF..FF01)`, and `HMSG_DOMAIN_EIP1271 (0xFF..FF02)` are pairwise distinct, and their 160-byte (5-word) `H_msg` Keccak preimages can **never** collide for ANY `(pkSeed, pkRoot, R, msg1, msg2)`. |
| 11 | `yul_xor_swap_exact` | Yul's branchless `xor(0x40, shl(5, bit))` / `xor(0x60, shl(5, bit))` selects `(slot 2, slot 3)` for `bit = 0` and `(slot 3, slot 2)` for `bit = 1` without branching. |
| 12 | `yul_c7_refines_abstract_spec` | **Main End-to-End Refinement Theorem:** For **every** hash function `H`, public key `(pkSeed, pkRoot)`, message `msg`, `H_msg` domain tag `hmsgDomain`, and parsed C7 signature `sig`, the executable Yul memory interpreter `yulVerifyC7` returns the **exact same boolean verdict** as `abstractSphincsC7Spec`. |
| 13 | `erc7913_return_soundness` | `verifyERC7913` returns `0x024ad318` **if and only if** `keyLen = 32 ∧ sigLen = 3704 ∧ isValidCommitment commitment ∧ abstractSphincsC7Spec ... HMSG_DOMAIN_RAW ... = true`, and otherwise always returns `0xffffffff`. |

### 3.2 `AccountV2.lean` — `ZkAceAccountV2` State Machine, `authEpoch` & 2-of-2 Hybrid Proofs (10 Top-Level Theorems, 438 LOC)

Models the full hardened state transition system of [`contracts/src/ZkAceAccountV2.sol`](../contracts/src/ZkAceAccountV2.sol) over arbitrary-length traces, including Pure-PQ mode (`guardian = 0`), 2-of-2 EIP-712 Hybrid mode (`guardian ≠ 0`), monotonic `authEpoch`, `invalidateSignatures()`, self-brick guards (`guardian ≠ selfAddr`, `validator ∉ {0, selfAddr, entryPointAddr}`), EIP-1271 signatures, emergency pause, and all three 48-hour timelocks.

| # | Theorem | Formal Guarantee |
|---|---|---|
| 14 | `hybrid_2of2_requires_both` | When `guardian ≠ 0`, `validateUserOp` succeeds **if and only if** BOTH `pqValid = true` AND `ecdsaValid = true` (a broken classical ECDSA key alone OR a single-factor PQ compromise alone cannot authorize a UserOp). |
| 15 | `pure_pq_independent_of_ecdsa` | When `guardian = 0`, `validateUserOp` depends exclusively on `pqValid` — classical ECDSA compromise has zero effect. |
| 16 | `failed_validation_preserves_state` | Any failed validation returns `SIG_VALIDATION_FAILED (1)` and leaves the entire account state (`zkNonce`, `authEpoch`, storage) strictly unchanged. |
| 17 | `step_preserves_inv_and_monotone` | Every valid transition preserves `StateInv` (`validator ∉ {0, selfAddr, entryPointAddr}`, `guardian ≠ selfAddr`, `idCom ≠ 0`) and enforces monotonic `zkNonce`, `authEpoch`, and `lastTimestamp`. |
| 18 | `reachable_preserves_inv_and_nonce` | **Multi-Step Induction Theorem:** Across **every** reachable state from any valid constructor state over arbitrary-length traces, `StateInv` holds (zero self-bricking) and `zkNonce`, `authEpoch`, and `lastTimestamp` never decrease. |
| 19 | `timelocks_cannot_bypass` | Confirming an identity rotation, validator upgrade, or guardian update strictly fails whenever `now < unlocksAt` (48-hour `172,800s` timelock cannot be bypassed). |
| 20 | `pause_blocks_execution_allows_recovery` | While `paused = true`, `execute`, all three `confirm*` operations, and `isValidSignature` are strictly blocked, while `setPaused(false)`, `invalidateSignatures()`, and all three `cancel*` recovery operations remain executable. |
| 21 | `quantum_sunset_reachable` | Starting from any unpaused 2-of-2 Hybrid vault (`guardian ≠ 0`, `selfAddr ≠ 0`), `proposeGuardianUpdate(0)` → wait `≥ 48h` → `confirmGuardianUpdate()` transitions atomically to Pure-PQ mode (`guardian = 0`) and increments `authEpoch` by `+1`. |
| 22 | `quantum_sunset_invalidates_prior_epoch` | **Post-Quantum-Sunset Replay Immunity:** After any confirmed guardian update (including Quantum Sunset) OR explicit `invalidateSignatures()`, in **every** subsequent reachable state `sFuture`, `s.authEpoch < sFuture.authEpoch` and `(guardian, authEpoch)` can **never** match `s` — proving no pre-harvested PQ EIP-1271 or future-nonce UserOp signature can ever replay. |
| 23 | `eip1271_hybrid_requires_both` | `isValidSignature` returns `0x1626ba7e` in 2-of-2 Hybrid mode **if and only if** BOTH PQ and ECDSA EIP-1271 signatures verify; in Pure-PQ mode it depends solely on PQ. |

### 3.3 `GoldilocksStarkV2.lean` — Goldilocks Field, Exact `F_p[t]/(t^2 - t + 2)` Extension & Anti-CRT Proofs (14 Top-Level Theorems, 477 LOC)

Formalizes the exact Winterfell quadratic extension `F_p[t]/(t^2 - t + 2)` implemented in [`contracts/src/GoldilocksField.sol`](../contracts/src/GoldilocksField.sol) (lines 64–135), proves its Karatsuba multiplication, Frobenius norm, discriminant identity, square-and-multiply exponentiation soundness, and Euler irreducibility certificate, alongside the v1 CRT exploit proof and v2's canonical anti-CRT and blinding bounds for [`contracts/src/StarkVerifierV2.sol`](../contracts/src/StarkVerifierV2.sol).

| # | Theorem | Formal Guarantee |
|---|---|---|
| 25 | `v2_canonical_eliminates_crt` | Under v2's canonical `< P` check (`a < P ∧ b < P`), equal field residues (`a % P = b % P`) strictly imply identical raw values (`a = b`) and identical 8-byte encodings (`a % 2^64 = b % 2^64`). |
| 26 | `gSub_eq_addmod` | Proves mathematical `gSub a b` equals `GoldilocksField.sol:24` (`addmod(a, P - b, P)`) for all canonical `a, b < P`. |
| 27 | `gMul_no_uint256_overflow` | For all canonical `a, b < P`, `a * b < 2^128 < 2^256` — `GoldilocksField.mul` can never overflow EVM `uint256`. |
| 28 | `gSub_add_cancel` | For all canonical `a, b < P`, `gAdd (gSub a b) b = a`. |
| 29 | `gAdd_sub_cancel` | For all canonical `a, b < P`, `gSub (gAdd a b) b = a`. |
| 30 | `fp2Mul_canonical` | Multiplication in `F_p[t]/(t^2 - t + 2)` always produces canonical `< P` limb pairs. |
| 31 | `fp2Mul_comm` | `fp2Mul` is strictly commutative across all `F_p[t]/(t^2 - t + 2)` elements. |
| 32 | `fp2Mul_sol_karatsuba_exact` | **Exact Solidity Karatsuba Equivalence:** For ALL `x, y : Fp2`, `GoldilocksField.sol:75-86` (`mulExt`) computes the exact mathematical product `(a0*b0 - 2*a1*b1, a0*b1 + a1*b0 + a1*b1) mod P`. |
| 33 | `fp2Norm_exact` | **Exact Frobenius Norm Cancellation:** For ALL `a : Fp2`, `fp2Mul a (fp2Frob a) = ⟨fp2Norm a, 0⟩` matching `GoldilocksField.sol:116-135` (`invExt`). |
| 34 | `fp2Norm_discriminant_identity` | For ALL `a : Fp2`, `4 * fp2Norm a ≡ (2*a0 + a1)^2 + 7 * a1^2 (mod P)`. |
| 35 | `powMod_eq_natPow` | **Modular Exponentiation Soundness:** For ALL `base, m` and ALL 64-bit exponents `exp < 2^64` (including `P - 2` in `inv`), the binary square-and-multiply loop matching `GoldilocksField.sol:34-44` equals `(base ^ exp) % m`. |
| 36 | `fp2_irreducible_euler` | **Euler's Criterion Irreducibility Certificate:** Proves `((P - 7)^((P-1)/2)) % P = P - 1`, `(7^((P-1)/2)) % P = P - 1`, and `(7^(P-1)) % P = 1` — certifying `-7` is a quadratic non-residue mod `P` so `t^2 - t + 2` is irreducible over `F_P` (`invExt` never hits zero norm on any non-zero element). |
| 37 | `v2_zk_blinding_exceeds_queries` | Proves `BLINDING_ROWS (96) > NUM_QUERIES (36) > MIN_UNIQUE_QUERIES (28)` and `TRACE_LENGTH (128) = 32 + 96` (leaving 91 degrees of freedom against Lagrange interpolation). |

### 3.4 `PqMultisig.lean` — `PqMultisigValidator` M-of-N Threshold & Social Recovery Proofs (5 Top-Level Theorems, 232 LOC)

Formalizes [`contracts/src/PqMultisigValidator.sol`](../contracts/src/PqMultisigValidator.sol) (`1 ≤ M ≤ N ≤ 16`, strictly ascending signer commitments & indices, zero-copy calldata partitioning, non-short-circuiting verification fold, and cross-vault domain separation).

| # | Theorem | Formal Guarantee |
|---|---|---|
| 38 | `strictly_increasing_indices_nodup` | Strictly ascending `signerIndices` guarantees all `M` participating signers are pairwise distinct (`List.Nodup`) — zero duplicate-signer signature inflation. |
| 39 | `strictly_increasing_commitments_nodup` | Strictly ascending `signerCommitments` guarantees all `N` commitments are pairwise distinct (`List.Nodup`) and distinct indices map to distinct keys. |
| 40 | `msig_exact_layout_bounds` | Calldata layout `2 + 32*N + M + M*sigSize` strictly bounds every commitment, index, and sub-signature slice with zero overlap or trailing bytes (exact `7,508 B` for 2-of-3 SPHINCS⁻ C7). |
| 41 | `msig_verify_soundness_iff` | `verifyMultisig` accepts **if and only if** `idCom ≠ 0`, `1 ≤ M ≤ N ≤ 16`, exact byte length, canonical strictly ascending commitments matching `idCom`, `M` distinct in-bounds indices, and all `M` signers verify. |
| 42 | `msig_domain_separation_disjoint` | Multisig UserOp (`ZK-ACE:PQ-MSIG-OP:v1`) and EIP-1271 (`ZK-ACE:PQ-MSIG-1271:v1`) preimages are strictly disjoint, and distinct multisig `idCom`s always yield distinct signing preimages (zero cross-vault replay). |

---

## 4. Verbatim Lean 4 Kernel `#print axioms` Audit Output

Generated by `cd formal/lean && lake env lean ZkAceFormal/AxiomAudit.lean` on `leanprover/lean4:v4.36.0`:

```text
'ZkAceFormal.SphincsC7.sig_layout_exact' does not depend on any axioms
'ZkAceFormal.SphincsC7.yul_memory_non_aliasing' depends on axioms: [propext, Classical.choice, Quot.sound]
'ZkAceFormal.SphincsC7.swar_block12_exact' depends on axioms: [propext, Classical.choice, Quot.sound]
'ZkAceFormal.SphincsC7.swar_tail9_exact' depends on axioms: [propext, Classical.choice, Quot.sound]
'ZkAceFormal.SphincsC7.swar_step3_exact' depends on axioms: [propext, Quot.sound]
'ZkAceFormal.SphincsC7.swar_digit_sum_exact' depends on axioms: [propext, Classical.choice, Quot.sound]
'ZkAceFormal.SphincsC7.yulPackAdrs_eq_packAdrs' depends on axioms: [propext, Quot.sound]
'ZkAceFormal.SphincsC7.adrs_injective' depends on axioms: [propext, Quot.sound]
'ZkAceFormal.SphincsC7.adrs_types_disjoint' depends on axioms: [propext, Quot.sound]
'ZkAceFormal.SphincsC7.hmsg_domains_pairwise_disjoint' depends on axioms: [propext]
'ZkAceFormal.SphincsC7.yul_xor_swap_exact' depends on axioms: [propext, Quot.sound]
'ZkAceFormal.SphincsC7.yul_c7_refines_abstract_spec' depends on axioms: [propext, Classical.choice, Quot.sound]
'ZkAceFormal.SphincsC7.erc7913_return_soundness' depends on axioms: [propext, Classical.choice, Quot.sound]
'ZkAceFormal.AccountV2.hybrid_2of2_requires_both' depends on axioms: [propext, Quot.sound]
'ZkAceFormal.AccountV2.pure_pq_independent_of_ecdsa' depends on axioms: [propext]
'ZkAceFormal.AccountV2.failed_validation_preserves_state' depends on axioms: [propext]
'ZkAceFormal.AccountV2.step_preserves_inv_and_monotone' depends on axioms: [propext, Quot.sound]
'ZkAceFormal.AccountV2.reachable_preserves_inv_and_nonce' depends on axioms: [propext, Quot.sound]
'ZkAceFormal.AccountV2.timelocks_cannot_bypass' depends on axioms: [propext]
'ZkAceFormal.AccountV2.pause_blocks_execution_allows_recovery' depends on axioms: [propext]
'ZkAceFormal.AccountV2.quantum_sunset_reachable' depends on axioms: [propext, Quot.sound]
'ZkAceFormal.AccountV2.quantum_sunset_invalidates_prior_epoch' depends on axioms: [propext, Quot.sound]
'ZkAceFormal.AccountV2.eip1271_hybrid_requires_both' depends on axioms: [propext, Quot.sound]
'ZkAceFormal.Goldilocks.v2_canonical_eliminates_crt' depends on axioms: [propext]
'ZkAceFormal.Goldilocks.gSub_eq_addmod' depends on axioms: [propext, Quot.sound]
'ZkAceFormal.Goldilocks.gMul_no_uint256_overflow' does not depend on any axioms
'ZkAceFormal.Goldilocks.gSub_add_cancel' depends on axioms: [propext, Quot.sound]
'ZkAceFormal.Goldilocks.gAdd_sub_cancel' depends on axioms: [propext, Quot.sound]
'ZkAceFormal.Goldilocks.fp2Mul_canonical' does not depend on any axioms
'ZkAceFormal.Goldilocks.fp2Mul_comm' depends on axioms: [propext, Quot.sound]
'ZkAceFormal.Goldilocks.fp2Mul_sol_karatsuba_exact' depends on axioms: [propext, Quot.sound]
'ZkAceFormal.Goldilocks.fp2Norm_exact' depends on axioms: [propext, Quot.sound]
'ZkAceFormal.Goldilocks.fp2Norm_discriminant_identity' depends on axioms: [propext, Quot.sound]
'ZkAceFormal.Goldilocks.powMod_eq_natPow' depends on axioms: [propext, Classical.choice, Quot.sound]
'ZkAceFormal.Goldilocks.fp2_irreducible_euler' depends on axioms: [propext, Classical.choice, Quot.sound]
'ZkAceFormal.Goldilocks.v2_zk_blinding_exceeds_queries' does not depend on any axioms
'ZkAceFormal.PqMultisig.strictly_increasing_indices_nodup' depends on axioms: [propext]
'ZkAceFormal.PqMultisig.strictly_increasing_commitments_nodup' depends on axioms: [propext]
'ZkAceFormal.PqMultisig.msig_exact_layout_bounds' depends on axioms: [propext, Classical.choice, Quot.sound]
'ZkAceFormal.PqMultisig.msig_verify_soundness_iff' depends on axioms: [propext, Quot.sound]
'ZkAceFormal.PqMultisig.msig_domain_separation_disjoint' does not depend on any axioms
```

**Audit verification:** All 42 theorems depend **exclusively** on Lean 4's three standard mathematical foundations (`propext`, `Classical.choice`, `Quot.sound`) — **0 `sorryAx`**, **0 `Lean.ofReduceBool` / `Lean.trustCompiler`**, and **0 custom axioms**.

---

## 5. Layer 2 — Halmos 0.3.3 + Z3 4.12.6 Symbolic EVM Bytecode Verification (20 / 20 `[PASS]`)

Executed directly on the exact compiled **Solc 0.8.28 Cancun** deployment bytecode (`contracts/out`) via:

```bash
halmos --forge-build-out contracts/out --contract ZkAceV2SymTest --solver-timeout-assertion 30000
```

Source: [`contracts/test/ZkAceV2.sym.t.sol`](../contracts/test/ZkAceV2.sym.t.sol) (685 LOC).

| # | Symbolic Bytecode Check | Paths | Time | Verified Bytecode Property |
|---|---|---|---|---|
| 1 | `check_accountV2_eip1271PureAndHybridRejectsInvalid` | 4 | 0.43s | EIP-1271 rejects invalid PQ signatures in Pure-PQ mode and rejects short/invalid/malleable ECDSA cosignatures in 2-of-2 Hybrid mode without reverting. |
| 2 | `check_accountV2_executeBatchGuardAndEip712Domain` | 4 | 0.07s | Inherited `BaseAccount.executeBatch(Call[])` reverts for any unauthorized caller AND reverts while paused even from EntryPoint; `domainSeparator()` matches exact EIP-712 domain formula and isolates distinct vaults. |
| 3 | `check_accountV2_hybridRejectsShortOrMalleableEcdsaEvenIfPqPasses` | 2 | 0.08s | Even if the PQ validator unconditionally returns `true`, 2-of-2 Hybrid `validateUserOp` returns `SIG_VALIDATION_FAILED (1)` and preserves `zkNonce` for short signatures (`≤ 65 B`) or high-`s` malleable ECDSA signatures (`s > secp256k1n/2`). |
| 4 | `check_accountV2_hybridRejectsWhenPqFailsEvenWithAnyEcdsa` | 8 | 0.31s | When PQ fails, 2-of-2 Hybrid `validateUserOp` returns `1` and preserves `zkNonce` for **all** possible 65-byte ECDSA tails `(r, s, v)`. |
| 5 | `check_accountV2_pausedBlocksExecuteAndConfirmsAllowsRecovery` | 2 | 0.18s | In bytecode, `paused == true` reverts `execute` and all three `confirm*` functions and rejects EIP-1271, while still allowing `invalidateSignatures()`, all three `cancel*`, and `setPaused(false)`. |
| 6 | `check_accountV2_purePqFailureNeverAdvancesNonce` | 3 | 0.05s | Failed Pure-PQ validation (including reverting validators caught by `try/catch`) returns `1` and never mutates `zkNonce`. |
| 7 | `check_accountV2_purePqSuccessAdvancesNonceByOne` | 1 | 0.03s | Valid Pure-PQ `validateUserOp` returns `0` and advances `zkNonce` by strictly `+1`. |
| 8 | `check_accountV2_quantumSunsetRestoresPurePqAndBumpsAuthEpoch` | 6 | 0.45s | `proposeGuardianUpdate(address(0))` → `vm.warp(≥ 48h)` → `confirmGuardianUpdate()` sets `guardian == address(0)`, increments `authEpoch` by `+1`, and strictly changes `pqUserOpMessage`, `pqEip1271Message`, `hybridUserOpDigest`, and `hybridEip1271Digest`. |
| 9 | `check_accountV2_selfBrickGuardsAndErc165` | 1 | 0.07s | Self-bricking proposals (`guardian == address(this)`, `validator == address(this)`, `validator == ENTRY_POINT`) strictly revert; ERC-165 declares `IERC1271`, `IERC721Receiver`, `IERC1155Receiver`, and `IERC165`. |
| 10 | `check_accountV2_timelocksCannotBeBypassed` | 1 | 0.07s | For any symbolic `dt < 48 hours`, `confirmIdentityRotation`, `confirmValidatorUpgrade`, and `confirmGuardianUpdate` strictly revert. |
| 11 | `check_accountV2_unauthorizedCallerBlocked` | 4 | 0.06s | For any symbolic caller `caller ≠ ENTRY_POINT`, `execute`, `setPaused`, `propose*`, and `invalidateSignatures` strictly revert. |
| 12 | `check_factoryV2_addressSeparationAndZeroCommitmentGuard` | 2 | 0.31s | `ZkAceAccountFactoryV2` reverts on zero `idCom` and derives distinct CREATE2 addresses for Pure-PQ (`guardian = 0`) vs. 2-of-2 Hybrid (`guardian ≠ 0`). |
| 13 | `check_goldilocks_addSubCanonicalAndAntiCrt` | 8 | 7.53s | Over all symbolic `uint64` inputs `< P`, `Goldilocks.add`/`sub` return strictly canonical `< P` outputs, satisfy cancellation laws, and preserve exact `uint64` anti-CRT injectivity. |
| 14 | `check_pqMultisig_2of3RequiresBaseAndDomainSeparates` | 10 | 0.44s | Compiled `PqMultisigValidator` bytecode accepts 2-of-3 iff `baseValidator` accepts without reverting, and strictly domain-separates UserOp vs. EIP-1271 multisig digests. |
| 15 | `check_pqMultisig_commitmentMismatchAlwaysRejects` | 2 | 0.07s | Any commitment mismatch or zero commitment unconditionally returns `false` without reverting. |
| 16 | `check_pqMultisig_rejectsBadThresholdLengthOrDuplicateCommitments` | 1 | 0.04s | Rejects `threshold == 0`, `threshold > N`, trailing bytes, and duplicate commitments without reverting. |
| 17 | `check_pqMultisig_rejectsDuplicateOrUnsortedIndices` | 6 | 0.16s | Rejects any duplicate (`idx0 == idx1`), descending (`idx1 < idx0`), or out-of-bounds signer indices on both `verify` and `verifyEip1271` without reverting. |
| 18 | `check_sphincs_badLengthReturnsFalseAndErc7913Invalid` | 1 | 0.03s | Non-3704-byte signatures and non-32-byte ERC-7913 keys never revert — returning `false` / `0xffffffff` in bytecode. |
| 19 | `check_sphincs_canonicalCommitmentGuard` | 2 | 0.01s | `SphincsC7Validator.isValidCommitment` rejects any commitment with zero upper 128-bit `pk_seed` or zero lower 128-bit `pk_root` across all symbolic `bytes32` inputs. |
| 20 | `check_validators_domainDisjointnessAndStarkBounds` | 14 | 0.43s | `HMSG_DOMAIN_RAW`, `HMSG_DOMAIN_USEROP`, and `HMSG_DOMAIN_EIP1271` are pairwise distinct on deployed bytecode; `StarkVerifierV2` cleanly returns `false` on short AND oversized (`> 64 KiB`) proofs without reverting. |

**Total Halmos Runtime:** `10.92s` · `20 passed; 0 failed`.

---

## 6. Comparison vs. Industry Reference (`lfglabs-dev/SPHINCS-` / VerityLabs)

| Dimension | `lfglabs-dev/SPHINCS-` (VerityLabs Lean 4) | **ZK-ACE v2** |
|---|---|---|
| SPHINCS⁻ Parameter Set | C13 (`~105k–127k` gas verify) | **C7 (`~106k` gas verify, ERC-7913, disjoint `H_msg` domains)** |
| Lean 4 Custom Axioms on `main` | 3 residual axioms (at latest public audit) | **0 custom axioms · 0 `sorryAx` · 0 `Lean.ofReduceBool`** |
| End-to-End Yul Memory & SWAR Refinement | Yes (Verity EDSL → Yul) | **Yes (`yul_c7_refines_abstract_spec`, `swar_digit_sum_exact`, `adrs_injective`, `hmsg_domains_pairwise_disjoint`)** |
| Smart Account State Machine, `authEpoch`, M-of-N Multisig & 2-of-2 Hybrid Verified | No (verifier contract only) | **Yes (15 Lean 4 theorems + 15 Halmos bytecode checks + 128k-call stateful invariant suite on `ZkAceAccountV2`, `PqMultisigValidator` & `FactoryV2`)** |
| Compiled Cancun Solc 0.8.28 Bytecode SMT Replay | No | **Yes (Halmos 0.3.3 + Z3, 20/20 `[PASS]` directly on `contracts/out` + 25-check Source-to-Model Sync Gate)** |
| Exact `F_p[t]/(t^2 - t + 2)` Goldilocks & STARK Anti-CRT Proofs | No | **Yes (14 Lean 4 theorems incl. Karatsuba, Frobenius norm, Euler irreducibility + Halmos bytecode checks)** |

---

## 7. Trusted Computing Base (TCB) & Non-Goals

A serious formal verification report must state **exactly** what is proved and what remains inside the Trusted Computing Base:

1. **Cryptographic Hardness Assumptions (Outside Formal Proof):**
   - Security of SPHINCS⁻ C7 (`n = 16`, `h = 24`) assumes Keccak-256 behaves as a second-preimage-resistant, multi-target-resistant PRF / hash function at **NIST Post-Quantum Category 1** (128-bit classical / 64-bit sequential Grover query depth, matching FIPS 205 `SLH-DSA-128` and AES-128; recommended up to ~2¹⁵ signatures per key before rotating).
   - Security of optional True-ZK STARK v2 assumes Poseidon2 over Goldilocks and Keccak-256 Merkle/FRI soundness under the Fiat-Shamir heuristic (256-bit secret / 128-bit Grover preimage margin).
   - 2-of-2 Hybrid mode assumes that at least one of `{Keccak-256 SPHINCS⁻ C7, Hardware secp256k1 ECDSA}` remains uncompromised by the adversary.
2. **Model-to-Source Correspondence in Lean 4:**
   - In Layer 1 (`SphincsC7.lean`), `yulVerifyC7` is a faithful hand-transcribed Lean 4 semantics of `SphincsC7Validator.sol` (word-indexed EVM memory, exact SWAR constants, exact `HMSG_DOMAIN_*` tags, exact ADRS bit shifts, exact calldata slice offsets). Unlike a verified compiler (e.g., CompCert or Verity's full codegen), Lean 4 does not itself parse `SphincsC7Validator.sol` or verify Solc 0.8.28's Yul→EVM compilation.
   - **Mitigation:** `formal/check-correspondence.py` mechanically cross-checks 25 critical Solidity/Yul constants, masks, domain tags, and bounds against Lean 4 in CI; Layer 2 (Halmos 0.3.3 + Z3) executes directly on the compiled Solc 0.8.28 Cancun bytecode for 20 core invariants; and Foundry runs differential Rust ↔ compiled EVM tests plus 128,000-call stateful v2 invariant fuzzing.
3. **Client-Side Rust/WASM, Air-Gapped Signer & Browser Execution:**
   - The Rust/WASM crates (`zk-ace-sphincs`, `zk-ace-signer`, `zk-ace-stark`), Web Worker (`crypto-worker.ts`), browser JS engine, OS memory isolation, and EIP-1193 hardware wallet firmware are **not** formally verified in Lean 4 (they are hardened with strict CSP, zero `innerHTML`, zero external vault fonts, 15m idle auto-lock, and an optional zero-network air-gapped CLI signer `zk-ace-signer` + Watch-Only vault mode so PQ keys never need to touch an online browser; tested by 36 Rust/WASM/Signer tests, 10 SDK tests, 13 Vault tests, and live Arbitrum fork E2E).
4. **Protocol & Infrastructure Layers:**
   - Ethereum L1 validator consensus (BLS), L2 sequencers, ERC-4337 v0.7 bundlers, RPC providers, and TLS transport are outside the proof boundary.
5. **External Security Audit Still Required:**
   - Independent third-party cryptographic and smart-contract review is still required before deploying mainnet contracts or enabling real-fund custody.

---

## 8. Independent Reproduction

Anyone with Lean 4 (`elan`), Foundry (`forge`), and Halmos (`halmos >= 0.3.3` with `z3-solver`) can reproduce every single Lean 4 theorem, `#print axioms` check, Halmos Z3 bytecode proof, and Foundry test from scratch:

```bash
git clone https://github.com/zkace/quantum-resistance.git
cd quantum-resistance
./formal/verify-all.sh
```

The script exits with a non-zero status code if **any** Lean 4 proof fails, if **any** theorem depends on `sorryAx`, `Lean.ofReduceBool`, or any custom axiom, if **any** Halmos bytecode check fails or times out, or if **any** Foundry test fails.
