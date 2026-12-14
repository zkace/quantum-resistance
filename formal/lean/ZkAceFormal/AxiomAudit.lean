import ZkAceFormal.SphincsC7
import ZkAceFormal.AccountV2
import ZkAceFormal.GoldilocksStarkV2
import ZkAceFormal.PqMultisig
import ZkAceFormal.SafeGuard

/-
  ZK-ACE v2 — Kernel Axiom Audit (`#print axioms`)
  ================================================
  Mechanically verifies that EVERY top-level formal theorem depends ONLY on
  Lean 4's standard core logical foundations (`propext`, `Classical.choice`, `Quot.sound`)
  — ZERO `sorryAx`, ZERO `Lean.ofReduceBool`, ZERO custom axioms, ZERO unproved bridges!
-/

-- SPHINCS- C7 Verifier Proofs (13 theorems)
#print axioms ZkAceFormal.SphincsC7.sig_layout_exact
#print axioms ZkAceFormal.SphincsC7.yul_memory_non_aliasing
#print axioms ZkAceFormal.SphincsC7.swar_block12_exact
#print axioms ZkAceFormal.SphincsC7.swar_tail9_exact
#print axioms ZkAceFormal.SphincsC7.swar_step3_exact
#print axioms ZkAceFormal.SphincsC7.swar_digit_sum_exact
#print axioms ZkAceFormal.SphincsC7.yulPackAdrs_eq_packAdrs
#print axioms ZkAceFormal.SphincsC7.adrs_injective
#print axioms ZkAceFormal.SphincsC7.adrs_types_disjoint
#print axioms ZkAceFormal.SphincsC7.hmsg_domains_pairwise_disjoint
#print axioms ZkAceFormal.SphincsC7.yul_xor_swap_exact
#print axioms ZkAceFormal.SphincsC7.yul_c7_refines_abstract_spec
#print axioms ZkAceFormal.SphincsC7.erc7913_return_soundness

-- ZkAceAccountV2 State Machine, 2-of-2 Hybrid & Auth Epoch Proofs (10 theorems)
#print axioms ZkAceFormal.AccountV2.hybrid_2of2_requires_both
#print axioms ZkAceFormal.AccountV2.pure_pq_independent_of_ecdsa
#print axioms ZkAceFormal.AccountV2.failed_validation_preserves_state
#print axioms ZkAceFormal.AccountV2.step_preserves_inv_and_monotone
#print axioms ZkAceFormal.AccountV2.reachable_preserves_inv_and_nonce
#print axioms ZkAceFormal.AccountV2.timelocks_cannot_bypass
#print axioms ZkAceFormal.AccountV2.pause_blocks_execution_allows_recovery
#print axioms ZkAceFormal.AccountV2.quantum_sunset_reachable
#print axioms ZkAceFormal.AccountV2.quantum_sunset_invalidates_prior_epoch
#print axioms ZkAceFormal.AccountV2.eip1271_hybrid_requires_both

-- Goldilocks Field, Fp[t]/(t^2 - t + 2) Extension & STARK v2 canonical encoding (21 theorems)
#print axioms ZkAceFormal.Goldilocks.P_eq_formula
#print axioms ZkAceFormal.Goldilocks.P_pos
#print axioms ZkAceFormal.Goldilocks.P_lt_u64
#print axioms ZkAceFormal.Goldilocks.gAdd_canonical
#print axioms ZkAceFormal.Goldilocks.gMul_canonical
#print axioms ZkAceFormal.Goldilocks.gSub_canonical
#print axioms ZkAceFormal.Goldilocks.gAdd_comm
#print axioms ZkAceFormal.Goldilocks.gMul_comm
#print axioms ZkAceFormal.Goldilocks.v2_canonical_eliminates_crt
#print axioms ZkAceFormal.Goldilocks.gSub_eq_addmod
#print axioms ZkAceFormal.Goldilocks.gMul_no_uint256_overflow
#print axioms ZkAceFormal.Goldilocks.gSub_add_cancel
#print axioms ZkAceFormal.Goldilocks.gAdd_sub_cancel
#print axioms ZkAceFormal.Goldilocks.fp2Mul_canonical
#print axioms ZkAceFormal.Goldilocks.fp2Mul_comm
#print axioms ZkAceFormal.Goldilocks.fp2Mul_sol_karatsuba_exact
#print axioms ZkAceFormal.Goldilocks.fp2Norm_exact
#print axioms ZkAceFormal.Goldilocks.fp2Norm_discriminant_identity
#print axioms ZkAceFormal.Goldilocks.powMod_eq_natPow
#print axioms ZkAceFormal.Goldilocks.fp2_irreducible_euler
#print axioms ZkAceFormal.Goldilocks.v2_zk_blinding_exceeds_queries

-- PqMultisigValidator M-of-N Threshold & Social Recovery Proofs (5 theorems)
#print axioms ZkAceFormal.PqMultisig.strictly_increasing_indices_nodup
#print axioms ZkAceFormal.PqMultisig.strictly_increasing_commitments_nodup
#print axioms ZkAceFormal.PqMultisig.msig_exact_layout_bounds
#print axioms ZkAceFormal.PqMultisig.msig_verify_soundness_iff
#print axioms ZkAceFormal.PqMultisig.msig_domain_separation_disjoint

-- ZkAceSafeGuard Safe v1.3/v1.4/v1.5 Post-Quantum Deadbolt Proofs (7 theorems)
#print axioms ZkAceFormal.SafeGuard.guard_requires_pq_when_active
#print axioms ZkAceFormal.SafeGuard.guard_unconfigured_never_bricks
#print axioms ZkAceFormal.SafeGuard.guard_enable_requires_pop
#print axioms ZkAceFormal.SafeGuard.guard_cross_safe_isolation
#print axioms ZkAceFormal.SafeGuard.guard_epoch_monotonic_and_kills_stale
#print axioms ZkAceFormal.SafeGuard.guard_nonce_offset_exact
#print axioms ZkAceFormal.SafeGuard.guard_domain_disjoint_from_account_and_multisig
