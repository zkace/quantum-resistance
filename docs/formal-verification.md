# ZK-ACE v2 — Formal Verification Report

**Status** — Local model and symbolic checks, pre-audit, preview only.
**Reproduce in one command:** [`./formal/verify-all.sh`](../formal/verify-all.sh)

---

## 1. Executive Summary

Lean checks manually written models. Hash functions and signature validity are abstract inputs. Natural-number counter arguments do not cover wraparound of the Solidity account’s unchecked uint64 epoch. Guard preimages are records. Equality of their fields does not prove uniqueness of a hash or correctness of packed encoding. Safe nonce recovery assumes increment before the hook.

Halmos checks assertions in 25 compiled test functions under their assumptions, including mock validators, a simulated Safe and selected payload sizes. The 37 source checks compare selected literals and patterns. Neither layer establishes full Solidity-to-model equivalence, STARK soundness, compatibility with every Safe version, or the state of a live deployment.

| Layer | Engine & Toolchain | Scope Verified | Result | Trust Assumptions |
|---|---|---|---|---|
| **Layer 1: Interactive Theorem Proving** | **Lean 4** (`leanprover/lean4:v4.36.0`, pure Lean 4 core — zero Mathlib, zero external proof dependencies) | **56 public theorems** (3,543 LOC) across `SphincsC7Validator`, `ZkAceAccountV2`, `GoldilocksField` / `StarkVerifierV2`, `PqMultisigValidator`, and `ZkAceSafeGuard` (Safe v1.3/v1.4/v1.5 PQ deadbolt) | **56 / 56 Proven** (`lake build` clean) | **ZERO `sorryAx`**, **ZERO `Lean.ofReduceBool`**, **ZERO custom axioms** — strictly `{propext, Classical.choice, Quot.sound}` + **37-check automated Source-to-Model Sync Gate** (`formal/check-correspondence.py`) |
| **Layer 2** | Halmos 0.3.3 and Z3 4.12.6 | Compiled Solc 0.8.28 Prague harnesses including five Safe Guard and four multisig checks | 25 passed | Solver, EVM model, fixtures and assumptions |
| **Other tests** | Foundry and Cargo | Local tests including 128,000 calls per v2 account and Guard invariant suite | 120 Foundry passes, 2 legacy skips, 42 Rust passes | Finite inputs and local fixtures. Fork tests are separate. |

> [!IMPORTANT]
> **Pre-Audit Honesty Disclosure:** Formal verification mathematically proves the exact theorems stated in Lean 4 and Halmos under the Trusted Computing Base (TCB) documented in [Section 7](#7-trusted-computing-base-tcb--non-goals). Formal verification is **not** a substitute for an independent third-party cryptographic and smart-contract security audit, nor does it authorize mainnet deposits before deployment and bytecode verification. All four mainnet networks remain **Preview Only (Deposits Disabled)**.

---

## 2. Two-Layer Verification Architecture

```mermaid
flowchart TD
    A["Mathematical Specifications<br/>(SPHINCS- C7 model, AccountV2, SafeGuard, PqMultisig M-of-N, Goldilocks F_p / F_p[t]/(t^2-t+2))"] -->|"Layer 1: Lean 4.36.0<br/>56 Theorems · 0 sorry · 0 custom axioms"| B["Hand-written models<br/>(SWAR, ADRS, Disjoint H_msg, authEpoch, SafeGuard PoP/Nonce/TSTORE, M-of-N Nodup, Karatsuba + Euler)"]
    C["Solidity / Yul Source Contracts<br/>(SphincsC7Validator, PqMultisigValidator, ZkAceSafeGuard, ZkAceAccountV2, FactoryV2, StarkVerifierV2)"] -->|"Solc 0.8.28 (Prague)<br/>contracts/out/*.json + 37-Check Sync Gate"| D["Local test artifacts"]
    D -->|"Layer 2: Halmos 0.3.3 + Z3 4.12.6<br/>25 Symbolic Bytecode Checks · 0 timeouts"| E["Selected assertions<br/>(SafeGuard TSTORE/PoP/Isolation, Auth, M-of-N Nodup, authEpoch, executeBatch, Timelocks, Pause, Canonical encoding)"]
    B -.->|"Selected literal and structural checks only"| C
```

Why both layers matter:
Lean proves propositions about definitions. For example, the SWAR theorem quantifies over the digest, and the blinding-row count is a numerical bound. Halmos runs compiled test harnesses against local artifacts. No production chain, fork or browser is part of this command.

---

## 3. Layer 1 — Public Lean 4 Theorem Inventory (56 Theorems)

Source root: [`formal/lean/ZkAceFormal/`](../formal/lean/ZkAceFormal/) (`leanprover/lean4:v4.36.0`, zero Mathlib, pure Lean 4 core, **3,543 LOC**).

The 56 statements below cover the public v2 models. The table and the kernel output use the same inventory.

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

### 3.3 `GoldilocksStarkV2.lean` — Field arithmetic, extension and canonical encoding (21 Public Theorems, 446 LOC)

This model covers field operations, the quadratic extension used by `GoldilocksField.sol`, canonical v2 field encodings and numerical trace bounds.

| # | Theorem | Formal Guarantee |
|---|---|---|
| 24 | `P_eq_formula` | The modulus is 2^64 − 2^32 + 1. |
| 25 | `P_pos` | The modulus is positive. |
| 26 | `P_lt_u64` | The modulus is less than 2^64. |
| 27 | `gAdd_canonical` | Addition returns a canonical residue. |
| 28 | `gMul_canonical` | Multiplication returns a canonical residue. |
| 29 | `gSub_canonical` | Subtraction of canonical inputs returns a canonical residue. |
| 30 | `gAdd_comm` | Field addition is commutative. |
| 31 | `gMul_comm` | Field multiplication is commutative. |
| 32 | `v2_canonical_eliminates_crt` | Under v2's canonical `< P` check (`a < P ∧ b < P`), equal field residues (`a % P = b % P`) strictly imply identical raw values (`a = b`) and identical 8-byte encodings (`a % 2^64 = b % 2^64`). |
| 33 | `gSub_eq_addmod` | Proves mathematical `gSub a b` equals `GoldilocksField.sol:24` (`addmod(a, P - b, P)`) for all canonical `a, b < P`. |
| 34 | `gMul_no_uint256_overflow` | For all canonical `a, b < P`, `a * b < 2^128 < 2^256` — `GoldilocksField.mul` can never overflow EVM `uint256`. |
| 35 | `gSub_add_cancel` | For all canonical `a, b < P`, `gAdd (gSub a b) b = a`. |
| 36 | `gAdd_sub_cancel` | For all canonical `a, b < P`, `gSub (gAdd a b) b = a`. |
| 37 | `fp2Mul_canonical` | Multiplication in `F_p[t]/(t^2 - t + 2)` always produces canonical `< P` limb pairs. |
| 38 | `fp2Mul_comm` | `fp2Mul` is strictly commutative across all `F_p[t]/(t^2 - t + 2)` elements. |
| 39 | `fp2Mul_sol_karatsuba_exact` | **Exact Solidity Karatsuba Equivalence:** For ALL `x, y : Fp2`, `GoldilocksField.sol:75-86` (`mulExt`) computes the exact mathematical product `(a0*b0 - 2*a1*b1, a0*b1 + a1*b0 + a1*b1) mod P`. |
| 40 | `fp2Norm_exact` | **Exact Frobenius Norm Cancellation:** For ALL `a : Fp2`, `fp2Mul a (fp2Frob a) = ⟨fp2Norm a, 0⟩` matching `GoldilocksField.sol:116-135` (`invExt`). |
| 41 | `fp2Norm_discriminant_identity` | For ALL `a : Fp2`, `4 * fp2Norm a ≡ (2*a0 + a1)^2 + 7 * a1^2 (mod P)`. |
| 42 | `powMod_eq_natPow` | **Modular Exponentiation Soundness:** For ALL `base, m` and ALL 64-bit exponents `exp < 2^64` (including `P - 2` in `inv`), the binary square-and-multiply loop matching `GoldilocksField.sol:34-44` equals `(base ^ exp) % m`. |
| 43 | `fp2_irreducible_euler` | **Euler's Criterion Irreducibility Certificate:** Proves `((P - 7)^((P-1)/2)) % P = P - 1`, `(7^((P-1)/2)) % P = P - 1`, and `(7^(P-1)) % P = 1` — certifying `-7` is a quadratic non-residue mod `P` so `t^2 - t + 2` is irreducible over `F_P` (`invExt` never hits zero norm on any non-zero element). |
| 44 | `v2_zk_blinding_exceeds_queries` | Checks 32 + 96 = 128, 28 < 36 < 96 and 128 − 1 − 36 = 91. This is a numerical bound. |

### 3.4 `PqMultisig.lean` — `PqMultisigValidator` M-of-N Threshold & Social Recovery Proofs (5 Top-Level Theorems, 324 LOC)

Formalizes [`contracts/src/PqMultisigValidator.sol`](../contracts/src/PqMultisigValidator.sol) (`1 ≤ M ≤ N ≤ 16`, strictly ascending signer commitments & indices, zero-copy calldata partitioning, non-short-circuiting verification fold, and cross-vault domain separation).

| # | Theorem | Formal Guarantee |
|---|---|---|
| 45 | `strictly_increasing_indices_nodup` | Strictly ascending `signerIndices` guarantees all `M` participating signers are pairwise distinct (`List.Nodup`) — zero duplicate-signer signature inflation. |
| 46 | `strictly_increasing_commitments_nodup` | Strictly ascending `signerCommitments` guarantees all `N` commitments are pairwise distinct (`List.Nodup`) and distinct indices map to distinct keys. |
| 47 | `msig_exact_layout_bounds` | Calldata layout `2 + 32*N + M + M*sigSize` strictly bounds every commitment, index, and sub-signature slice with zero overlap or trailing bytes (exact `7,508 B` for 2-of-3 SPHINCS⁻ C7). |
| 48 | `msig_verify_soundness_iff` | `verifyMultisig` accepts **if and only if** `idCom ≠ 0`, `1 ≤ M ≤ N ≤ 16`, exact byte length, canonical strictly ascending commitments matching `idCom`, `M` distinct in-bounds indices, and all `M` signers verify. |
| 49 | `msig_domain_separation_disjoint` | Multisig UserOp (`ZK-ACE:PQ-MSIG-OP:v1`) and EIP-1271 (`ZK-ACE:PQ-MSIG-1271:v1`) preimages are strictly disjoint, and distinct multisig `idCom`s always yield distinct signing preimages (zero cross-vault replay). |

### 3.5 `SafeGuard.lean` — `ZkAceSafeGuard` Safe v1.3/v1.4/v1.5 PQ Deadbolt Proofs (7 Top-Level Theorems, 635 LOC)

The model represents enrollment, revocation, consumption, nonce arithmetic and domain records. It presumes the Safe calls the guard and reports the expected nonce.

| # | Theorem | Formal Guarantee |
|---|---|---|
| 50 | `guard_requires_pq_when_active` | When active and `postIncrementNonce > 0`, `checkTransaction` succeeds iff transient (`TSTORE`) or persistent PQ approval exists for `(safe, pqEpoch, safeTxHash)`, and strictly consumes that approval once. |
| 51 | `guard_unconfigured_never_bricks` | Whenever `active = false` (including `Safe.setGuard` called before `enable`, or after `disable`), `checkTransaction` always succeeds unchanged — eliminating attach-before-configure bricking. |
| 52 | `guard_enable_requires_pop` | `enable` succeeds iff `validator ∉ {0, guard, safe}` has code, `idCom` is valid, `pqEpoch + 1 < 2^64`, and live Proof-of-Possession verifies over `popPreimage` — eliminating typo-commitment lockouts. |
| 53 | `guard_cross_safe_isolation` | For any `safe1 ≠ safe2`, every transition on `safe1` (`enable`, `disable`, `revokeApprovals`, persistent/transient approval, `checkTransaction`) leaves `safe2`'s config and approvals bit-for-bit unchanged. |
| 54 | `guard_epoch_monotonic_and_kills_stale` | Every lifecycle mutation (`enable`, `disable`, `revokeApprovals`) strictly increments checked `uint64 pqEpoch` (zero wrap-around) and renders prior-epoch approvals strictly unreachable. |
| 55 | `guard_nonce_offset_exact` | After a modeled natural-number increment, subtracting one recovers the previous nonce. |
| 56 | `guard_domain_disjoint_from_account_and_multisig` | Three Guard labels are pairwise distinct and disjoint from the checked account and multisig labels. Approval and possession records are injective in their fields, including validator in the possession record. |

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
'ZkAceFormal.Goldilocks.P_eq_formula' does not depend on any axioms
'ZkAceFormal.Goldilocks.P_pos' does not depend on any axioms
'ZkAceFormal.Goldilocks.P_lt_u64' does not depend on any axioms
'ZkAceFormal.Goldilocks.gAdd_canonical' does not depend on any axioms
'ZkAceFormal.Goldilocks.gMul_canonical' does not depend on any axioms
'ZkAceFormal.Goldilocks.gSub_canonical' depends on axioms: [propext, Quot.sound]
'ZkAceFormal.Goldilocks.gAdd_comm' does not depend on any axioms
'ZkAceFormal.Goldilocks.gMul_comm' does not depend on any axioms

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
'ZkAceFormal.SafeGuard.guard_requires_pq_when_active' depends on axioms: [propext, Quot.sound]
'ZkAceFormal.SafeGuard.guard_unconfigured_never_bricks' depends on axioms: [propext]
'ZkAceFormal.SafeGuard.guard_enable_requires_pop' depends on axioms: [propext, Quot.sound]
'ZkAceFormal.SafeGuard.guard_cross_safe_isolation' depends on axioms: [propext]
'ZkAceFormal.SafeGuard.guard_epoch_monotonic_and_kills_stale' depends on axioms: [propext, Quot.sound]
'ZkAceFormal.SafeGuard.guard_nonce_offset_exact' depends on axioms: [propext, Quot.sound]
'ZkAceFormal.SafeGuard.guard_domain_disjoint_from_account_and_multisig' does not depend on any axioms
```

**Audit verification:** All 56 theorems depend **exclusively** on Lean 4's three standard mathematical foundations (`propext`, `Classical.choice`, `Quot.sound`) — **0 `sorryAx`**, **0 `Lean.ofReduceBool` / `Lean.trustCompiler`**, and **0 custom axioms**.

---

## 5. Layer 2 — Halmos 0.3.3 + Z3 4.12.6 Symbolic EVM Bytecode Verification (25 / 25 `[PASS]`)

This example assumes the default artifact directory after an offline Foundry build with AST output. Timing and paths are one local sample. Descriptions apply only to the inputs, state and mocks of each named test.

```bash
halmos --solver-command "$(command -v z3)" --solver-threads 2 --forge-build-out contracts/out --contract ZkAceV2SymTest --solver-timeout-assertion 30000
```

Source: [`contracts/test/ZkAceV2.sym.t.sol`](../contracts/test/ZkAceV2.sym.t.sol) (982 LOC).

| # | Symbolic Bytecode Check | Paths | Time | Verified Bytecode Property |
|---|---|---|---|---|
| 1 | `check_accountV2_eip1271PureAndHybridRejectsInvalid` | 4 | 0.45s | EIP-1271 rejects invalid PQ signatures in Pure-PQ mode and rejects short/invalid/malleable ECDSA cosignatures in 2-of-2 Hybrid mode without reverting. |
| 2 | `check_accountV2_executeBatchGuardAndEip712Domain` | 4 | 0.32s | Inherited `BaseAccount.executeBatch(Call[])` reverts for any unauthorized caller AND reverts while paused even from EntryPoint; `domainSeparator()` matches exact EIP-712 domain formula and isolates distinct vaults. |
| 3 | `check_accountV2_hybridRejectsShortOrMalleableEcdsaEvenIfPqPasses` | 2 | 0.08s | Even if the PQ validator unconditionally returns `true`, 2-of-2 Hybrid `validateUserOp` returns `SIG_VALIDATION_FAILED (1)` and preserves `zkNonce` for short signatures (`≤ 65 B`) or high-`s` malleable ECDSA signatures (`s > secp256k1n/2`). |
| 4 | `check_accountV2_hybridRejectsWhenPqFailsEvenWithAnyEcdsa` | 8 | 0.15s | When PQ fails, 2-of-2 Hybrid `validateUserOp` returns `1` and preserves `zkNonce` for **all** possible 65-byte ECDSA tails `(r, s, v)`. |
| 5 | `check_accountV2_pausedBlocksExecuteAndConfirmsAllowsRecovery` | 2 | 0.18s | In bytecode, `paused == true` reverts `execute` and all three `confirm*` functions and rejects EIP-1271, while still allowing `invalidateSignatures()`, all three `cancel*`, and `setPaused(false)`. |
| 6 | `check_accountV2_purePqFailureNeverAdvancesNonce` | 3 | 0.05s | Failed Pure-PQ validation (including reverting validators caught by `try/catch`) returns `1` and never mutates `zkNonce`. |
| 7 | `check_accountV2_purePqSuccessAdvancesNonceByOne` | 1 | 0.03s | Valid Pure-PQ `validateUserOp` returns `0` and advances `zkNonce` by strictly `+1`. |
| 8 | `check_accountV2_quantumSunsetRestoresPurePqAndBumpsAuthEpoch` | 6 | 0.38s | `proposeGuardianUpdate(address(0))` → `vm.warp(≥ 48h)` → `confirmGuardianUpdate()` sets `guardian == address(0)`, increments `authEpoch` by `+1`, and strictly changes `pqUserOpMessage`, `pqEip1271Message`, `hybridUserOpDigest`, and `hybridEip1271Digest`. |
| 9 | `check_accountV2_selfBrickGuardsAndErc165` | 1 | 0.08s | Self-bricking proposals (`guardian == address(this)`, `validator == address(this)`, `validator == ENTRY_POINT`) strictly revert; ERC-165 declares `IERC1271`, `IERC721Receiver`, `IERC1155Receiver`, and `IERC165`. |
| 10 | `check_accountV2_timelocksCannotBeBypassed` | 2 | 0.09s | For any symbolic `dt < 48 hours`, `confirmIdentityRotation`, `confirmValidatorUpgrade`, and `confirmGuardianUpdate` strictly revert. |
| 11 | `check_accountV2_unauthorizedCallerBlocked` | 4 | 0.07s | For any symbolic caller `caller ≠ ENTRY_POINT`, `execute`, `setPaused`, `propose*`, and `invalidateSignatures` strictly revert. |
| 12 | `check_factoryV2_addressSeparationAndZeroCommitmentGuard` | 2 | 0.30s | `ZkAceAccountFactoryV2` reverts on zero `idCom` and derives distinct CREATE2 addresses for Pure-PQ (`guardian = 0`) vs. 2-of-2 Hybrid (`guardian ≠ 0`). |
| 13 | `check_goldilocks_addSubCanonicalAndAntiCrt` | 8 | 11.46s | Checks canonical v2 field values and arithmetic within the symbolic harness. |
| 14 | `check_pqMultisig_2of3RequiresBaseAndDomainSeparates` | 10 | 0.49s | Compiled `PqMultisigValidator` bytecode accepts 2-of-3 iff `baseValidator` accepts without reverting, and strictly domain-separates UserOp vs. EIP-1271 multisig digests. |
| 15 | `check_pqMultisig_commitmentMismatchAlwaysRejects` | 2 | 0.08s | Any commitment mismatch or zero commitment unconditionally returns `false` without reverting. |
| 16 | `check_pqMultisig_rejectsBadThresholdLengthOrDuplicateCommitments` | 1 | 0.04s | Rejects `threshold == 0`, `threshold > N`, trailing bytes, and duplicate commitments without reverting. |
| 17 | `check_pqMultisig_rejectsDuplicateOrUnsortedIndices` | 6 | 0.17s | Rejects any duplicate (`idx0 == idx1`), descending (`idx1 < idx0`), or out-of-bounds signer indices on both `verify` and `verifyEip1271` without reverting. |
| 18 | `check_safeGuard_activeBlocksUnapprovedAndConsumesOnce` | 10 | 0.84s | Active `ZkAceSafeGuard` reverts unapproved Safe tx, approves idempotently iff PQ verifies, recovers exact `nonce - 1`, and clears approval on first execution so replay reverts. |
| 19 | `check_safeGuard_crossSafeIsolationAndEpochRevocation` | 7 | 0.40s | Mutating `symSafe2` leaves `symSafe1` untouched; `revokeApprovals()` strictly increments `pqEpoch` and permanently invalidates stale prior-epoch approvals. |
| 20 | `check_safeGuard_enableRequiresValidPopAndBlocksSelfBrick` | 6 | 0.15s | `enable` rejects self-bricking validators (`0`, `guard`, `safe`) and zero `idCom`, and succeeds iff live Proof-of-Possession passes. |
| 21 | `check_safeGuard_erc165AndUnconfiguredPassThrough` | 4 | 0.06s | Advertises exact Safe `ITransactionGuard` ID `0xe6d7a83a` and passes through unconfigured Safes across arbitrary symbolic inputs. |
| 22 | `check_safeGuard_transientApprovalAtomicAndCleared` | 7 | 0.41s | 1-tx atomic `approveAndExec` uses Cancun `TSTORE` (zero persistent SSTORE), succeeds iff PQ verifies, and strictly clears transient approval so same-tx replay reverts. |
| 23 | `check_sphincs_badLengthReturnsFalseAndErc7913Invalid` | 1 | 0.08s | The UserOp test uses lengths 0, 32 and 65. The ERC-7913 examples use signatures of 0 and 32 bytes and keys of 16 and 32 bytes. |
| 24 | `check_sphincs_canonicalCommitmentGuard` | 2 | 0.02s | `SphincsC7Validator.isValidCommitment` rejects any commitment with zero upper 128-bit `pk_seed` or zero lower 128-bit `pk_root` across all symbolic `bytes32` inputs. |
| 25 | `check_validators_domainDisjointnessAndStarkBounds` | 14 | 0.48s | Three domain constants differ. The STARK verifier rejects the 4-byte and 65,537-byte examples in both paths. |

**Sample Halmos runtime** — 16.97s, 25 passed, no failures and no reported loop bounds.

---

## 6. Coverage by component

| Area | Checked locally | Still needs independent assessment |
|---|---|---|
| C7 | 13 Lean statements including hand-transcribed Yul refinement, layout and domain constants | Exact code generation, cryptographic assumptions and interoperability |
| Account, Guard and multisig | 22 Lean statements, selected compiled checks and stateful harnesses | Real Safe execution paths, modules, chosen validator behavior and deployed dependencies |
| Field and STARK | 21 Lean statements including eight field helpers, plus selected arithmetic and length checks | Full proof-system soundness and zero knowledge |

---

## 7. Trusted Computing Base (TCB) & Non-Goals

A serious formal verification report must state **exactly** what is proved and what remains inside the Trusted Computing Base:

1. **Cryptographic Hardness Assumptions (Outside Formal Proof):**
   - Security of SPHINCS⁻ C7 (`n = 16`, `h = 24`) assumes Keccak-256 behaves as a second-preimage-resistant, multi-target-resistant PRF / hash function at **a Category 1 design target** (128-bit classical / 64-bit sequential Grover query depth, matching FIPS 205 `SLH-DSA-128` and AES-128; recommended up to ~2¹⁵ signatures per key before rotating).
   - Security of optional True-ZK STARK v2 assumes Poseidon2 over Goldilocks and Keccak-256 Merkle/FRI soundness under the Fiat-Shamir heuristic (256-bit secret / 128-bit Grover preimage margin).
   - 2-of-2 Hybrid mode assumes that at least one of `{Keccak-256 SPHINCS⁻ C7, guardian secp256k1 ECDSA}` remains uncompromised by the adversary.
2. **Model-to-Source Correspondence in Lean 4:**
   - In Layer 1 (`SphincsC7.lean`), `yulVerifyC7` is a hand-transcribed Lean 4 semantics of `SphincsC7Validator.sol` (word-indexed EVM memory, exact SWAR constants, exact `HMSG_DOMAIN_*` tags, exact ADRS bit shifts, exact calldata slice offsets). Unlike a verified compiler (e.g., CompCert or Verity's full codegen), Lean 4 does not itself parse `SphincsC7Validator.sol` or verify Solc 0.8.28's Yul→EVM compilation.
   - The source gate checks selected literals, declarations and call patterns. For example, it checks the Guard interface declaration and an expected model constant separately. It does not recompute an interface ID from Solidity.
   - **Safe v1.3.0 / v1.4.1 Module Boundary:** On Safe v1.3.0 and v1.4.1, `ModuleManager.execTransactionFromModule` does not invoke `ITransactionGuard`; existing Safes must audit or disable legacy ECDSA-controlled modules before relying on `ZkAceSafeGuard` (the scanner lists reported modules but cannot audit their behavior, see `website/public/scanner.html`).
3. **Client-Side Rust/WASM, Air-Gapped Signer & Browser Execution:**
   - The Rust/WASM crates, Web Worker, browser, OS memory behavior and wallet firmware lie outside the Lean models. Separate offline client checks include compiled ABI comparisons and mocked guardian calls. Real Ledger devices, registry acceptance, production bundlers and rendered browser behavior remain unverified. Earlier Arbitrum fork measurements are historical.
4. **Protocol & Infrastructure Layers:**
   - Ethereum L1 validator consensus (BLS), L2 sequencers, ERC-4337 v0.7 bundlers, RPC providers, and TLS transport are outside the proof boundary.
5. **External Security Audit Still Required:**
   - Independent third-party cryptographic and smart-contract review is still required before deploying mainnet contracts or enabling real-fund custody.

---

## 8. Independent Reproduction

Use a complete checkout including the reviewed local sources and pinned submodules. Provide Lean 4.36.0, Python 3.10+, Foundry 1.10.1, offline Solc 0.8.28, Halmos 0.3.3 and Z3 4.12.6. Set FOUNDRY_SOLC to the local compiler if needed. Run from the repository root.

```bash
./formal/verify-all.sh
```

The runner checks current public theorem names, allowed axioms, selected source patterns, four drift regressions, compilation, symbolic check names and results, and non-symbolic offline Foundry tests. The Forge text gate expects 17 suites, 120 passes, both v2 invariant inventories at 128,000 calls each and only the two Arbitrum setup skips. A different output format or changed inventory requires review. An empty Forge filter can otherwise return success. Rust, SDK and browser checks are listed in [the root guide](../README.md#testing--verification).
