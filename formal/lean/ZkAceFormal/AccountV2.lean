/-
  ZK-ACE v2 — Machine-Checked Lean 4 Formal Verification of `ZkAceAccountV2.sol`
  ==============================================================================
  Models the complete hardened state machine of `ZkAceAccountV2.sol`:
    - 2-of-2 Hybrid Hardware Guardian (EIP-712) & Quantum Sunset back to Pure PQ
    - Monotonic `authEpoch` bound into PQ UserOp/EIP-1271 contexts + `invalidateSignatures()`
    - Self-brick guards (`guardian ≠ address(this)`, `validator ∉ {0, address(this), entryPoint}`)
    - 48-hour timelocks across identity rotation, validator upgrade, and guardian updates
    - Emergency Pause + anti-lockout recovery (cancel + unpause + mass-revoke while paused)
  Proves universal trace invariants over ALL reachable execution traces of arbitrary
  length with ZERO `sorry` and ZERO custom axioms.
-/

namespace ZkAceFormal.AccountV2

def TIMELOCK_DELAY : Nat := 172800 -- 2 days in seconds
def ECDSA_SIG_LEN  : Nat := 65
def SIG_VALID      : Nat := 0
def SIG_FAILED     : Nat := 1
def EIP1271_MAGIC  : Nat := 0x1626ba7e
def EIP1271_FAIL   : Nat := 0xffffffff

/-- Exact storage state of `ZkAceAccountV2.sol` (plus immutable account/EntryPoint identities). -/
structure AccountState where
  selfAddr                  : Nat  -- immutable `address(this)` (non-zero on EVM)
  entryPointAddr            : Nat  -- immutable `address(_entryPoint)` (non-zero)
  validator                 : Nat  -- active `IPqValidator` contract address
  idCom                     : Nat  -- 32-byte commitment (canonical, non-zero)
  guardian                  : Nat  -- 0 = Pure PQ; non-zero = 2-of-2 Hybrid
  zkNonce                   : Nat  -- strictly monotonic replay nonce
  authEpoch                 : Nat  -- monotonic epoch bound into PQ & EIP-712 digests
  paused                    : Bool
  pendingIdCom              : Nat  -- 0 = none pending
  rotationUnlocksAt         : Nat
  pendingValidator          : Nat  -- 0 = none pending
  pendingValidatorIdCom     : Nat
  validatorUpgradeUnlocksAt : Nat
  pendingGuardian           : Nat  -- may be 0 (Quantum Sunset back to Pure PQ!)
  guardianUpdatePending     : Bool
  guardianUpdateUnlocksAt   : Nat
  lastTimestamp             : Nat  -- monotonic block.timestamp ghost clock
deriving DecidableEq, Repr

/-- Every external state-changing action on `ZkAceAccountV2`. -/
inductive Action where
  | validateUserOp (fromEntryPoint : Bool) (sigLen : Nat) (pqValid ecValid : Bool)
  | execute (fromEntryPoint : Bool)
  | setPaused (fromEntryPoint : Bool) (p : Bool)
  | invalidateSignatures (fromEntryPoint : Bool)
  | proposeIdentityRotation (fromEntryPoint : Bool) (newIdCom : Nat) (validCom : Bool) (now : Nat)
  | confirmIdentityRotation (fromEntryPoint : Bool) (validCom : Bool) (now : Nat)
  | cancelIdentityRotation (fromEntryPoint : Bool)
  | proposeValidatorUpgrade (fromEntryPoint : Bool) (newVal newIdCom : Nat) (valHasCode validCom : Bool) (now : Nat)
  | confirmValidatorUpgrade (fromEntryPoint : Bool) (valHasCode validCom : Bool) (now : Nat)
  | cancelValidatorUpgrade (fromEntryPoint : Bool)
  | proposeGuardianUpdate (fromEntryPoint : Bool) (newGuardian : Nat) (now : Nat)
  | confirmGuardianUpdate (fromEntryPoint : Bool) (now : Nat)
  | cancelGuardianUpdate (fromEntryPoint : Bool)

/-- Exact ERC-4337 `_validateSignature` semantics (non-reverting, returns `(validationData, nextState)`). -/
def validateUserOpFn (s : AccountState) (sigLen : Nat) (pqValid ecValid : Bool) : Nat × AccountState :=
  if s.guardian = 0 then
    if pqValid then (SIG_VALID, { s with zkNonce := s.zkNonce + 1 })
    else (SIG_FAILED, s)
  else
    if sigLen ≤ ECDSA_SIG_LEN then (SIG_FAILED, s)
    else if pqValid && ecValid then (SIG_VALID, { s with zkNonce := s.zkNonce + 1 })
    else (SIG_FAILED, s)

/-- Exact EIP-1271 `isValidSignature` semantics. -/
def isValidSignatureFn (s : AccountState) (sigLen : Nat) (pqValid ecValid : Bool) : Nat :=
  if s.paused then EIP1271_FAIL
  else if s.guardian = 0 then
    if pqValid then EIP1271_MAGIC else EIP1271_FAIL
  else
    if sigLen ≤ ECDSA_SIG_LEN then EIP1271_FAIL
    else if pqValid && ecValid then EIP1271_MAGIC else EIP1271_FAIL

/-- Account-scoped PQ authorization context `(guardian, authEpoch)` hashed into BOTH
    `pqUserOpMessage` and `pqEip1271Message` in `ZkAceAccountV2.sol:173-184`. -/
def pqAuthContext (s : AccountState) : Nat × Nat :=
  (s.guardian, s.authEpoch)

/-- Transition relation `step s a` (`none` = EVM revert; `some s'` = committed state). -/
def step (s : AccountState) (a : Action) : Option AccountState :=
  match a with
  | .validateUserOp fromEP sigLen pqOk ecOk =>
      if !fromEP then none
      else some (validateUserOpFn s sigLen pqOk ecOk).2
  | .execute fromEP =>
      if !fromEP || s.paused then none else some s
  | .setPaused fromEP p =>
      if !fromEP then none else some { s with paused := p }
  | .invalidateSignatures fromEP =>
      if !fromEP then none else some { s with authEpoch := s.authEpoch + 1 }
  | .proposeIdentityRotation fromEP newIdCom validCom now =>
      if !fromEP || s.paused || !validCom || newIdCom = s.idCom || newIdCom = 0 || now < s.lastTimestamp then none
      else some { s with pendingIdCom := newIdCom, rotationUnlocksAt := now + TIMELOCK_DELAY, lastTimestamp := now }
  | .confirmIdentityRotation fromEP validCom now =>
      if !fromEP || s.paused || s.pendingIdCom = 0 || now < s.rotationUnlocksAt || !validCom || now < s.lastTimestamp then none
      else some { s with
        idCom := s.pendingIdCom,
        pendingIdCom := 0,
        rotationUnlocksAt := 0,
        authEpoch := s.authEpoch + 1,
        lastTimestamp := now }
  | .cancelIdentityRotation fromEP =>
      if !fromEP then none
      else some { s with pendingIdCom := 0, rotationUnlocksAt := 0 }
  | .proposeValidatorUpgrade fromEP newVal newIdCom hasCode validCom now =>
      if !fromEP || s.paused || newVal = 0 || newVal = s.selfAddr || newVal = s.entryPointAddr ||
         !hasCode || !validCom || newIdCom = 0 || now < s.lastTimestamp then none
      else some { s with
        pendingValidator := newVal,
        pendingValidatorIdCom := newIdCom,
        validatorUpgradeUnlocksAt := now + TIMELOCK_DELAY,
        lastTimestamp := now }
  | .confirmValidatorUpgrade fromEP hasCode validCom now =>
      if !fromEP || s.paused || s.pendingValidator = 0 || s.pendingValidator = s.selfAddr ||
         s.pendingValidator = s.entryPointAddr || now < s.validatorUpgradeUnlocksAt ||
         !hasCode || !validCom || now < s.lastTimestamp then none
      else some { s with
        validator := s.pendingValidator,
        idCom := s.pendingValidatorIdCom,
        pendingValidator := 0,
        pendingValidatorIdCom := 0,
        validatorUpgradeUnlocksAt := 0,
        pendingIdCom := 0,
        rotationUnlocksAt := 0,
        authEpoch := s.authEpoch + 1,
        lastTimestamp := now }
  | .cancelValidatorUpgrade fromEP =>
      if !fromEP then none
      else some { s with pendingValidator := 0, pendingValidatorIdCom := 0, validatorUpgradeUnlocksAt := 0 }
  | .proposeGuardianUpdate fromEP newG now =>
      if !fromEP || s.paused || newG = s.selfAddr || newG = s.guardian || now < s.lastTimestamp then none
      else some { s with
        pendingGuardian := newG,
        guardianUpdatePending := true,
        guardianUpdateUnlocksAt := now + TIMELOCK_DELAY,
        lastTimestamp := now }
  | .confirmGuardianUpdate fromEP now =>
      if !fromEP || s.paused || !s.guardianUpdatePending || s.pendingGuardian = s.selfAddr ||
         now < s.guardianUpdateUnlocksAt || now < s.lastTimestamp then none
      else some { s with
        guardian := s.pendingGuardian,
        pendingGuardian := 0,
        guardianUpdatePending := false,
        guardianUpdateUnlocksAt := 0,
        authEpoch := s.authEpoch + 1,
        lastTimestamp := now }
  | .cancelGuardianUpdate fromEP =>
      if !fromEP then none
      else some { s with pendingGuardian := 0, guardianUpdatePending := false, guardianUpdateUnlocksAt := 0 }

/-- Reflexive-transitive reachability over arbitrary finite traces of actions. -/
inductive Reachable : AccountState → AccountState → Prop where
  | refl (s : AccountState) : Reachable s s
  | trans {s0 s1 s2 : AccountState} (a : Action) :
      Reachable s0 s1 → step s1 a = some s2 → Reachable s0 s2

/-- Core state invariant preserved across EVERY reachable trace (including self-brick immunity). -/
def StateInv (s : AccountState) : Prop :=
  s.selfAddr ≠ 0 ∧
  s.validator ≠ 0 ∧
  s.validator ≠ s.selfAddr ∧
  s.validator ≠ s.entryPointAddr ∧
  s.idCom ≠ 0 ∧
  s.guardian ≠ s.selfAddr ∧
  (s.pendingValidator ≠ 0 →
    s.pendingValidator ≠ s.selfAddr ∧
    s.pendingValidator ≠ s.entryPointAddr ∧
    s.pendingValidatorIdCom ≠ 0) ∧
  (s.guardianUpdatePending = true → s.pendingGuardian ≠ s.selfAddr)

-- ============================================================
-- Security Theorems (All Zero-Sorry, Pure Lean 4 Core)
-- ============================================================

/-- THEOREM 1 (2-of-2 Hybrid Authorization Soundness):
    When `guardian ≠ 0`, `validateUserOp` accepts (returns `0`) IFF BOTH the PQ validator
    AND the classical ECDSA hardware cosigner succeed AND signature length > 65.
    Breaking ECDSA alone (Shor) OR breaking PQ alone NEVER authorizes a transaction! -/
theorem hybrid_2of2_requires_both (s : AccountState) (hg : s.guardian ≠ 0)
    (sigLen : Nat) (pqValid ecValid : Bool) :
    (validateUserOpFn s sigLen pqValid ecValid).1 = SIG_VALID ↔
      (sigLen > ECDSA_SIG_LEN ∧ pqValid = true ∧ ecValid = true) := by
  unfold validateUserOpFn
  simp only [hg, ↓reduceIte]
  by_cases hlen : sigLen ≤ ECDSA_SIG_LEN
  · simp [hlen, SIG_FAILED, SIG_VALID]
    omega
  · cases pqValid <;> cases ecValid <;> simp [hlen, SIG_FAILED, SIG_VALID] <;> omega

/-- THEOREM 2 (Pure Post-Quantum Zero-ECDSA Independence):
    When `guardian = 0`, `validateUserOp` depends strictly on `pqValid` (zero ECDSA influence). -/
theorem pure_pq_independent_of_ecdsa (s : AccountState) (hpq : s.guardian = 0)
    (sigLen : Nat) (pqValid ec1 ec2 : Bool) :
    validateUserOpFn s sigLen pqValid ec1 = validateUserOpFn s sigLen pqValid ec2 := by
  unfold validateUserOpFn; simp [hpq]

/-- THEOREM 3 (Failed Validation Never Mutates State, Nonce, or Auth Epoch):
    Whenever `validateUserOp` returns `SIG_FAILED (1)`, state is 100% unchanged. -/
theorem failed_validation_preserves_state (s : AccountState) (sigLen : Nat) (pqValid ecValid : Bool)
    (hfail : (validateUserOpFn s sigLen pqValid ecValid).1 = SIG_FAILED) :
    (validateUserOpFn s sigLen pqValid ecValid).2 = s := by
  unfold validateUserOpFn at hfail ⊢
  by_cases hg : s.guardian = 0
  · cases pqValid <;> simp [hg, SIG_VALID, SIG_FAILED] at hfail ⊢
  · by_cases hlen : sigLen ≤ ECDSA_SIG_LEN
    · simp [hg, hlen]
    · cases pqValid <;> cases ecValid <;> simp [hg, hlen, SIG_VALID, SIG_FAILED] at hfail ⊢

/-- THEOREM 4 (Single-Step State Invariant, Self-Brick Immunity & Nonce/Epoch Monotonicity):
    No action can EVER decrease `zkNonce`, `authEpoch`, or `lastTimestamp`, nor set
    `guardian = selfAddr` or `validator ∈ {0, selfAddr, entryPointAddr}`! -/
theorem step_preserves_inv_and_monotone {s s' : AccountState} {a : Action}
    (hinv : StateInv s) (hstep : step s a = some s') :
    StateInv s' ∧ s.zkNonce ≤ s'.zkNonce ∧ s.authEpoch ≤ s'.authEpoch ∧ s.lastTimestamp ≤ s'.lastTimestamp := by
  rcases hinv with ⟨hself, hv0, hvSelf, hvEP, hi, hgSelf, hpv, hpg⟩
  cases a with
  | validateUserOp fromEP sigLen pqOk ecOk =>
    simp only [step] at hstep
    by_cases hEP : fromEP = true
    · simp only [hEP, Bool.not_true, Bool.false_eq_true, ↓reduceIte, Option.some.injEq] at hstep
      rw [← hstep]
      unfold validateUserOpFn
      by_cases hg : s.guardian = 0
      · cases pqOk <;> (simp [hg, StateInv, hself, hv0, hvSelf, hvEP, hi]; exact ⟨Ne.symm hself, hpv, hpg⟩)
      · by_cases hlen : sigLen ≤ ECDSA_SIG_LEN
        · simp [hg, hlen, StateInv, hself, hv0, hvSelf, hvEP, hi, hgSelf]; exact ⟨hpv, hpg⟩
        · cases pqOk <;> cases ecOk <;> (simp [hg, hlen, StateInv, hself, hv0, hvSelf, hvEP, hi, hgSelf]; exact ⟨hpv, hpg⟩)
    · simp [hEP] at hstep
  | execute fromEP =>
    simp only [step] at hstep
    split at hstep
    · cases hstep
    · cases hstep; exact ⟨⟨hself, hv0, hvSelf, hvEP, hi, hgSelf, hpv, hpg⟩, Nat.le_refl _, Nat.le_refl _, Nat.le_refl _⟩
  | setPaused fromEP p =>
    simp only [step] at hstep
    split at hstep
    · cases hstep
    · cases hstep; exact ⟨⟨hself, hv0, hvSelf, hvEP, hi, hgSelf, hpv, hpg⟩, Nat.le_refl _, Nat.le_refl _, Nat.le_refl _⟩
  | invalidateSignatures fromEP =>
    simp only [step] at hstep
    split at hstep
    · cases hstep
    · cases hstep; exact ⟨⟨hself, hv0, hvSelf, hvEP, hi, hgSelf, hpv, hpg⟩, Nat.le_refl _, Nat.le_succ _, Nat.le_refl _⟩
  | proposeIdentityRotation fromEP newIdCom validCom now =>
    simp only [step] at hstep
    split at hstep
    · cases hstep
    · cases hstep
      rename_i hcond
      dsimp only [StateInv]
      simp only [Bool.or_eq_true, Bool.not_eq_true', decide_eq_true_eq] at hcond
      exact ⟨⟨hself, hv0, hvSelf, hvEP, hi, hgSelf, hpv, hpg⟩, Nat.le_refl _, Nat.le_refl _, by omega⟩
  | confirmIdentityRotation fromEP validCom now =>
    simp only [step] at hstep
    split at hstep
    · cases hstep
    · cases hstep
      rename_i hcond
      dsimp only [StateInv]
      simp only [Bool.or_eq_true, Bool.not_eq_true', decide_eq_true_eq] at hcond
      exact ⟨⟨hself, hv0, hvSelf, hvEP, by omega, hgSelf, hpv, hpg⟩, Nat.le_refl _, Nat.le_succ _, by omega⟩
  | cancelIdentityRotation fromEP =>
    simp only [step] at hstep
    split at hstep
    · cases hstep
    · cases hstep; exact ⟨⟨hself, hv0, hvSelf, hvEP, hi, hgSelf, hpv, hpg⟩, Nat.le_refl _, Nat.le_refl _, Nat.le_refl _⟩
  | proposeValidatorUpgrade fromEP newVal newIdCom hasCode validCom now =>
    simp only [step] at hstep
    split at hstep
    · cases hstep
    · cases hstep
      rename_i hcond
      dsimp only [StateInv]
      simp only [Bool.or_eq_true, Bool.not_eq_true', decide_eq_true_eq] at hcond
      exact ⟨⟨hself, hv0, hvSelf, hvEP, hi, hgSelf, fun _ => ⟨by omega, by omega, by omega⟩, hpg⟩,
             Nat.le_refl _, Nat.le_refl _, by omega⟩
  | confirmValidatorUpgrade fromEP hasCode validCom now =>
    simp only [step] at hstep
    split at hstep
    · cases hstep
    · cases hstep
      rename_i hcond
      dsimp only [StateInv]
      simp only [Bool.or_eq_true, Bool.not_eq_true', decide_eq_true_eq] at hcond
      have hnz : s.pendingValidator ≠ 0 := by omega
      have hpv' := hpv hnz
      exact ⟨⟨hself, hnz, hpv'.1, hpv'.2.1, hpv'.2.2, hgSelf, fun h0 => absurd rfl h0, hpg⟩,
             Nat.le_refl _, Nat.le_succ _, by omega⟩
  | cancelValidatorUpgrade fromEP =>
    simp only [step] at hstep
    split at hstep
    · cases hstep
    · cases hstep
      exact ⟨⟨hself, hv0, hvSelf, hvEP, hi, hgSelf, fun h0 => absurd rfl h0, hpg⟩,
             Nat.le_refl _, Nat.le_refl _, Nat.le_refl _⟩
  | proposeGuardianUpdate fromEP newG now =>
    simp only [step] at hstep
    split at hstep
    · cases hstep
    · cases hstep
      rename_i hcond
      dsimp only [StateInv]
      simp only [Bool.or_eq_true, Bool.not_eq_true', decide_eq_true_eq] at hcond
      exact ⟨⟨hself, hv0, hvSelf, hvEP, hi, hgSelf, hpv, fun _ => by omega⟩,
             Nat.le_refl _, Nat.le_refl _, by omega⟩
  | confirmGuardianUpdate fromEP now =>
    simp only [step] at hstep
    split at hstep
    · cases hstep
    · cases hstep
      rename_i hcond
      dsimp only [StateInv]
      simp only [Bool.or_eq_true, Bool.not_eq_true', decide_eq_true_eq] at hcond
      exact ⟨⟨hself, hv0, hvSelf, hvEP, hi, by omega, hpv, fun hf => Bool.noConfusion hf⟩,
             Nat.le_refl _, Nat.le_succ _, by omega⟩
  | cancelGuardianUpdate fromEP =>
    simp only [step] at hstep
    split at hstep
    · cases hstep
    · cases hstep
      exact ⟨⟨hself, hv0, hvSelf, hvEP, hi, hgSelf, hpv, fun hf => Bool.noConfusion hf⟩,
             Nat.le_refl _, Nat.le_refl _, Nat.le_refl _⟩

/-- THEOREM 5 (Universal Multi-Step Trace Invariant):
    Over ANY reachable execution trace of arbitrary length, `StateInv` holds (no self-bricking
    or zero validator/commitment) and `zkNonce`, `authEpoch`, and `lastTimestamp` never decrease. -/
theorem reachable_preserves_inv_and_nonce {s0 s : AccountState}
    (hinv0 : StateInv s0) (hreach : Reachable s0 s) :
    StateInv s ∧ s0.zkNonce ≤ s.zkNonce ∧ s0.authEpoch ≤ s.authEpoch ∧ s0.lastTimestamp ≤ s.lastTimestamp := by
  induction hreach with
  | refl => exact ⟨hinv0, Nat.le_refl _, Nat.le_refl _, Nat.le_refl _⟩
  | trans a _ hstep ih =>
    have hs := step_preserves_inv_and_monotone ih.1 hstep
    exact ⟨hs.1, Nat.le_trans ih.2.1 hs.2.1, Nat.le_trans ih.2.2.1 hs.2.2.1, Nat.le_trans ih.2.2.2 hs.2.2.2⟩

/-- THEOREM 6 (48-Hour Timelock Enforcement Across All Three Upgrade Paths):
    No identity rotation, validator upgrade, or guardian change can confirm before `unlocksAt`. -/
theorem timelocks_cannot_bypass (s : AccountState) (now : Nat) (fromEP validCom hasCode : Bool) :
    (now < s.rotationUnlocksAt → step s (.confirmIdentityRotation fromEP validCom now) = none) ∧
    (now < s.validatorUpgradeUnlocksAt → step s (.confirmValidatorUpgrade fromEP hasCode validCom now) = none) ∧
    (now < s.guardianUpdateUnlocksAt → step s (.confirmGuardianUpdate fromEP now) = none) := by
  refine ⟨?_, ?_, ?_⟩
  · intro h; unfold step; simp [h]
  · intro h; unfold step; simp [h]
  · intro h; unfold step; simp [h]

/-- THEOREM 7 (Emergency Pause Safety, Mass-Revocation & Anti-Lockout Guarantee):
    While paused:
      - `execute`, all `confirm*`, and `isValidSignature` are strictly BLOCKED.
      - `setPaused false`, `invalidateSignatures`, `cancelIdentityRotation`,
        `cancelValidatorUpgrade`, and `cancelGuardianUpdate` ALWAYS succeed for the EntryPoint. -/
theorem pause_blocks_execution_allows_recovery (s : AccountState) (hp : s.paused = true)
    (now : Nat) (validCom hasCode : Bool) (sigLen : Nat) (pqOk ecOk : Bool) :
    step s (.execute true) = none ∧
    step s (.confirmIdentityRotation true validCom now) = none ∧
    step s (.confirmValidatorUpgrade true hasCode validCom now) = none ∧
    step s (.confirmGuardianUpdate true now) = none ∧
    isValidSignatureFn s sigLen pqOk ecOk = EIP1271_FAIL ∧
    (step s (.setPaused true false) = some { s with paused := false }) ∧
    (step s (.invalidateSignatures true) = some { s with authEpoch := s.authEpoch + 1 }) ∧
    (step s (.cancelIdentityRotation true) = some { s with pendingIdCom := 0, rotationUnlocksAt := 0 }) ∧
    (step s (.cancelValidatorUpgrade true) = some { s with pendingValidator := 0, pendingValidatorIdCom := 0, validatorUpgradeUnlocksAt := 0 }) ∧
    (step s (.cancelGuardianUpdate true) = some { s with pendingGuardian := 0, guardianUpdatePending := false, guardianUpdateUnlocksAt := 0 }) := by
  simp [step, isValidSignatureFn, hp]

/-- THEOREM 8 (Quantum Sunset Liveness):
    Any unpaused 2-of-2 Hybrid vault (`guardian ≠ 0`, `selfAddr ≠ 0`) can cleanly schedule and
    complete a transition back to Pure Post-Quantum mode (`guardian = 0`) after 48 hours. -/
theorem quantum_sunset_reachable (s : AccountState)
    (hself : s.selfAddr ≠ 0) (hnp : s.paused = false) (hg : s.guardian ≠ 0) (t0 : Nat) (ht0 : s.lastTimestamp ≤ t0) :
    ∃ s1 s2 : AccountState,
      step s (.proposeGuardianUpdate true 0 t0) = some s1 ∧
      step s1 (.confirmGuardianUpdate true (t0 + TIMELOCK_DELAY)) = some s2 ∧
      s2.guardian = 0 ∧
      s2.guardianUpdatePending = false ∧
      s2.authEpoch = s.authEpoch + 1 := by
  have hneqSelf : (0 : Nat) ≠ s.selfAddr := Ne.symm hself
  have hneq : (0 : Nat) ≠ s.guardian := Ne.symm hg
  have hnotlt0 : ¬ (t0 < s.lastTimestamp) := by omega
  have hnotlt1 : ¬ (t0 + TIMELOCK_DELAY < t0 + TIMELOCK_DELAY) := by omega
  have hnotlt2 : ¬ (t0 + TIMELOCK_DELAY < t0) := by unfold TIMELOCK_DELAY; omega
  refine ⟨{ s with pendingGuardian := 0, guardianUpdatePending := true, guardianUpdateUnlocksAt := t0 + TIMELOCK_DELAY, lastTimestamp := t0 },
          { s with guardian := 0, pendingGuardian := 0, guardianUpdatePending := false, guardianUpdateUnlocksAt := 0, authEpoch := s.authEpoch + 1, lastTimestamp := t0 + TIMELOCK_DELAY },
          ?_, ?_, rfl, rfl, rfl⟩
  · unfold step; simp [hnp, hneqSelf, hneq, hnotlt0]
  · unfold step; simp [hnp, hneqSelf, hnotlt1, hnotlt2]

/-- THEOREM 9 (Post-Quantum-Sunset & Mass-Revocation Replay Immunity):
    Any confirmed guardian transition (including Quantum Sunset) OR explicit `invalidateSignatures()`
    strictly increments `authEpoch`, so in EVERY subsequent reachable state `s_future`, the PQ
    authorization context `(guardian, authEpoch)` can NEVER match the pre-transition context `s`!
    Therefore NO pre-harvested PQ EIP-1271 or future-nonce UserOp signature can EVER replay. -/
theorem quantum_sunset_invalidates_prior_epoch {s s1 sFuture : AccountState} (now : Nat)
    (hinv : StateInv s)
    (hstep : step s (.confirmGuardianUpdate true now) = some s1 ∨
             step s (.invalidateSignatures true) = some s1)
    (hreach : Reachable s1 sFuture) :
    s.authEpoch < sFuture.authEpoch ∧ pqAuthContext sFuture ≠ pqAuthContext s := by
  have h1 : StateInv s1 ∧ s.authEpoch + 1 = s1.authEpoch := by
    rcases hstep with hg | hi
    · have hpres := step_preserves_inv_and_monotone hinv hg
      simp only [step] at hg
      split at hg
      · cases hg
      · simp only [Option.some.injEq] at hg
        exact ⟨hpres.1, congrArg AccountState.authEpoch hg⟩
    · have hpres := step_preserves_inv_and_monotone hinv hi
      simp only [step] at hi
      split at hi
      · cases hi
      · simp only [Option.some.injEq] at hi
        exact ⟨hpres.1, congrArg AccountState.authEpoch hi⟩
  have hr := reachable_preserves_inv_and_nonce h1.1 hreach
  have hlt : s.authEpoch < sFuture.authEpoch := by omega
  refine ⟨hlt, ?_⟩
  intro heq
  unfold pqAuthContext at heq
  simp only [Prod.mk.injEq] at heq
  omega

/-- THEOREM 10 (EIP-1271 Hybrid Soundness):
    When unpaused and `guardian ≠ 0`, `isValidSignature` returns `0x1626ba7e` IFF BOTH PQ and ECDSA succeed. -/
theorem eip1271_hybrid_requires_both (s : AccountState) (hnp : s.paused = false) (hg : s.guardian ≠ 0)
    (sigLen : Nat) (pqValid ecValid : Bool) :
    isValidSignatureFn s sigLen pqValid ecValid = EIP1271_MAGIC ↔
      (sigLen > ECDSA_SIG_LEN ∧ pqValid = true ∧ ecValid = true) := by
  unfold isValidSignatureFn
  simp only [hnp, Bool.false_eq_true, ↓reduceIte, hg]
  by_cases hlen : sigLen ≤ ECDSA_SIG_LEN
  · simp [hlen, EIP1271_FAIL, EIP1271_MAGIC]; omega
  · cases pqValid <;> cases ecValid <;> simp [hlen, EIP1271_FAIL, EIP1271_MAGIC] <;> omega

end ZkAceFormal.AccountV2
