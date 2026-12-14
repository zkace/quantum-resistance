/-
  ZK-ACE v2 — Machine-Checked Lean 4 Formal Verification of `ZkAceSafeGuard.sol`
  ==============================================================================
  Proves (with ZERO `sorry`, ZERO `Lean.ofReduceBool`, and ZERO custom axioms — pure Lean 4 core):
    1. `guard_requires_pq_when_active`:
       When a Safe's guard config is active (`cfg.active = true`) and `postIncrementNonce > 0`,
       `checkTransaction` succeeds IF AND ONLY IF either the transient (`TSTORE`) or persistent
       (`approvedTxHashes`) PQ approval exists for `(safe, cfg.pqEpoch, safeTxHash)` — and
       strictly consumes that approval on use (preventing single-approval replay).
    2. `guard_unconfigured_never_bricks`:
       Whenever `(s.configs safe).active = false` (including `Safe.setGuard(guard)` called
       before `enable(...)`, or after `disable()`), `checkTransaction` ALWAYS succeeds without
       mutating state — eliminating attach-before-configure bricking.
    3. `guard_enable_requires_pop`:
       `enableStep` succeeds IF AND ONLY IF `validator` is a valid non-zero/non-self/non-safe
       contract, `idCom` is valid, `pqEpoch + 1 < 2^64` (checked uint64), AND live Proof-of-Possession
       verification succeeds over `popPreimage` — eliminating typo-commitment Safe lockouts.
    4. `guard_cross_safe_isolation`:
       For any two distinct Safes (`safe1 ≠ safe2`), EVERY operation on `safe1` (`enable`, `disable`,
       `revokeApprovals`, `approveTxHash`, transient approval, `checkTransaction`) leaves `safe2`'s
       configuration, persistent approvals, and transient approvals bit-for-bit unchanged.
    5. `guard_epoch_monotonic_and_kills_stale`:
       Every lifecycle mutation (`enable`, `disable`, `revokeApprovals`) strictly increments
       `pqEpoch` (`oldEpoch < newEpoch < 2^64`, zero wrap-around!), making every prior-epoch
       approval strictly unreachable under the new epoch.
    6. `guard_nonce_offset_exact`:
       Models Safe v1.3.0 / v1.4.1 / v1.5.0 `execTransaction` post-increment semantics
       (`nonce++` BEFORE `guard.checkTransaction`): proves `postIncrementNonce > 0` ALWAYS holds
       and `postIncrementNonce - 1 = preNonce` recovers the exact signed Safe transaction hash
       for all `preNonce : Nat`.
    7. `guard_domain_disjoint_from_account_and_multisig`:
       Proves pairwise disjointness of `ZK-ACE:SAFE-GUARD:v1`, `ZK-ACE:SAFE-POP:v1`,
       `ZK-ACE:SAFE-TSTORE:v1` from each other AND from `PqMultisigValidator` / `ZkAceAccountV2`
       domains, plus strict injectivity of approval and PoP preimages across `(chainId, guard, safe, epoch, hash)`.
-/

import ZkAceFormal.PqMultisig

namespace ZkAceFormal.SafeGuard

def SAFE_GUARD_INTERFACE_ID : Nat := 0xe6d7a83a
def ERC165_INTERFACE_ID     : Nat := 0x01ffc9a7
def UINT64_LIMIT            : Nat := 18446744073709551616 -- 2^64

def DOMAIN_SAFE_GUARD  : String := "ZK-ACE:SAFE-GUARD:v1"
def DOMAIN_SAFE_POP    : String := "ZK-ACE:SAFE-POP:v1"
def DOMAIN_SAFE_TSTORE : String := "ZK-ACE:SAFE-TSTORE:v1"

-- Cross-contract domain tags from ZkAceAccountV2.sol
def DOMAIN_ACCOUNT_OP   : String := "ZK-ACE:ACCOUNT-OP:v2"
def DOMAIN_ACCOUNT_1271 : String := "ZK-ACE:ACCOUNT-1271:v2"

-- ============================================================
-- 1. Domain-Separated Preimage Tuples
-- ============================================================

structure ApprovalPreimage where
  domain     : String
  chainId    : Nat
  guardAddr  : Nat
  safe       : Nat
  pqEpoch    : Nat
  safeTxHash : Nat
deriving DecidableEq, Repr

structure PopPreimage where
  domain    : String
  chainId   : Nat
  guardAddr : Nat
  safe      : Nat
  nextEpoch : Nat
  validator : Nat
  idCom     : Nat
deriving DecidableEq, Repr

def approvalPreimage (chainId guardAddr safe pqEpoch safeTxHash : Nat) : ApprovalPreimage :=
  { domain := DOMAIN_SAFE_GUARD
  , chainId := chainId
  , guardAddr := guardAddr
  , safe := safe
  , pqEpoch := pqEpoch
  , safeTxHash := safeTxHash }

def popPreimage (chainId guardAddr safe nextEpoch validator idCom : Nat) : PopPreimage :=
  { domain := DOMAIN_SAFE_POP
  , chainId := chainId
  , guardAddr := guardAddr
  , safe := safe
  , nextEpoch := nextEpoch
  , validator := validator
  , idCom := idCom }

-- ============================================================
-- 2. Exact On-Chain Storage & Transient State Model
-- ============================================================

structure SafeConfig where
  validator : Nat
  pqEpoch   : Nat
  active    : Bool
  idCom     : Nat
deriving DecidableEq, Repr

def SafeConfig.empty : SafeConfig :=
  { validator := 0, pqEpoch := 0, active := false, idCom := 0 }

structure GuardState where
  configs    : Nat → SafeConfig
  persistent : Nat → Nat → Nat → Bool   -- safe → epoch → safeTxHash → bool
  transient  : Nat → Nat → Nat → Bool   -- safe → epoch → safeTxHash → bool

def GuardState.setConfig (s : GuardState) (safe : Nat) (cfg : SafeConfig) : GuardState :=
  { s with configs := fun x => if x = safe then cfg else s.configs x }

def GuardState.setPersistent (s : GuardState) (safe epoch txHash : Nat) (v : Bool) : GuardState :=
  { s with persistent := fun a e h =>
      if a = safe ∧ e = epoch ∧ h = txHash then v else s.persistent a e h }

def GuardState.setTransient (s : GuardState) (safe epoch txHash : Nat) (v : Bool) : GuardState :=
  { s with transient := fun a e h =>
      if a = safe ∧ e = epoch ∧ h = txHash then v else s.transient a e h }

-- ============================================================
-- 3. Exact Transition Semantics Matching `ZkAceSafeGuard.sol`
-- ============================================================

/-- Models `enable(validator, idCom, popSig)` called by `safe` (`msg.sender == safe`). -/
def enableStep
    (s : GuardState)
    (guardAddr chainId safe validator idCom : Nat)
    (hasCode : Nat → Bool)
    (isValidCom : Nat → Nat → Bool)
    (verifyPop : Nat → Nat → PopPreimage → Nat → Nat → Bool) : Option GuardState :=
  let cfg := s.configs safe
  let nextEpoch := cfg.pqEpoch + 1
  if validator = 0 ∨ validator = guardAddr ∨ validator = safe ∨ hasCode validator = false then
    none
  else if isValidCom validator idCom = false then
    none
  else if nextEpoch ≥ UINT64_LIMIT then
    none
  else if verifyPop validator idCom (popPreimage chainId guardAddr safe nextEpoch validator idCom) nextEpoch chainId = false then
    none
  else
    let newCfg : SafeConfig := { validator := validator, pqEpoch := nextEpoch, active := true, idCom := idCom }
    some (s.setConfig safe newCfg)

/-- Models `disable()` called by `safe`. -/
def disableStep (s : GuardState) (safe : Nat) : Option GuardState :=
  let cfg := s.configs safe
  let nextEpoch := cfg.pqEpoch + 1
  if nextEpoch ≥ UINT64_LIMIT then
    none
  else
    some (s.setConfig safe { cfg with active := false, pqEpoch := nextEpoch })

/-- Models `revokeApprovals()` called by `safe`. -/
def revokeStep (s : GuardState) (safe : Nat) : Option GuardState :=
  let cfg := s.configs safe
  let nextEpoch := cfg.pqEpoch + 1
  if nextEpoch ≥ UINT64_LIMIT then
    none
  else
    some (s.setConfig safe { cfg with pqEpoch := nextEpoch })

/-- Models `approveTxHash(safe, safeTxHash, pqSig)` (idempotent persistent approval). -/
def approvePersistentStep
    (s : GuardState)
    (guardAddr chainId safe safeTxHash : Nat)
    (verifySig : Nat → Nat → ApprovalPreimage → Nat → Nat → Bool) : Option GuardState :=
  let cfg := s.configs safe
  if cfg.active = false then
    none
  else if s.persistent safe cfg.pqEpoch safeTxHash = true then
    some s
  else if verifySig cfg.validator cfg.idCom (approvalPreimage chainId guardAddr safe cfg.pqEpoch safeTxHash) cfg.pqEpoch chainId = false then
    none
  else
    some (s.setPersistent safe cfg.pqEpoch safeTxHash true)

/-- Models the transient approval write inside `approveAndExec`. -/
def approveTransientStep
    (s : GuardState)
    (guardAddr chainId safe safeTxHash : Nat)
    (verifySig : Nat → Nat → ApprovalPreimage → Nat → Nat → Bool) : Option GuardState :=
  let cfg := s.configs safe
  if cfg.active = false then
    none
  else if s.persistent safe cfg.pqEpoch safeTxHash = true then
    some s
  else if verifySig cfg.validator cfg.idCom (approvalPreimage chainId guardAddr safe cfg.pqEpoch safeTxHash) cfg.pqEpoch chainId = false then
    none
  else
    some (s.setTransient safe cfg.pqEpoch safeTxHash true)

/-- Models `checkTransaction(...)` called by `safe` (`msg.sender == safe`) after Safe's `nonce++`. -/
def checkTransactionStep
    (s : GuardState)
    (safe postIncrementNonce : Nat)
    (getTxHash : Nat → Nat) : Option GuardState :=
  let cfg := s.configs safe
  if cfg.active = false then
    some s
  else if postIncrementNonce = 0 then
    none
  else
    let usedNonce := postIncrementNonce - 1
    let safeTxHash := getTxHash usedNonce
    let ep := cfg.pqEpoch
    if s.transient safe ep safeTxHash = true then
      some (s.setTransient safe ep safeTxHash false)
    else if s.persistent safe ep safeTxHash = true then
      some (s.setPersistent safe ep safeTxHash false)
    else
      none

-- ============================================================
-- 4. Seven Core Formal Security Theorems
-- ============================================================

/-- Theorem 1 (Active PQ Enforcement & Single-Use Consumption):
    When `safe` has an active guard and `postIncrementNonce > 0`, `checkTransactionStep` succeeds
    IF AND ONLY IF either the transient or persistent approval is set for `(safe, epoch, txHash)`.
    Moreover, if ONLY transient (or ONLY persistent) was set, the resulting state strictly clears
    it and an immediate repeat call with the same hash fails! -/
theorem guard_requires_pq_when_active
    (s : GuardState) (safe postIncrementNonce : Nat) (getTxHash : Nat → Nat)
    (hAct : (s.configs safe).active = true)
    (hNz : postIncrementNonce > 0) :
    let ep := (s.configs safe).pqEpoch
    let h := getTxHash (postIncrementNonce - 1)
    ((∃ s', checkTransactionStep s safe postIncrementNonce getTxHash = some s') ↔
      (s.transient safe ep h = true ∨ s.persistent safe ep h = true)) ∧
    (∀ s', checkTransactionStep s safe postIncrementNonce getTxHash = some s' →
      (s.transient safe ep h = true → s'.transient safe ep h = false) ∧
      (s.transient safe ep h = false → s.persistent safe ep h = true →
        s'.persistent safe ep h = false ∧
        checkTransactionStep s' safe postIncrementNonce getTxHash = none)) := by
  have hNe0 : postIncrementNonce ≠ 0 := Nat.ne_of_gt hNz
  dsimp only
  constructor
  · constructor
    · rintro ⟨s', hs'⟩
      unfold checkTransactionStep at hs'
      simp only [hAct, hNe0, ↓reduceIte, Bool.true_eq_false] at hs'
      by_cases ht : s.transient safe (s.configs safe).pqEpoch (getTxHash (postIncrementNonce - 1)) = true
      · exact Or.inl ht
      · simp only [ht] at hs'
        by_cases hp : s.persistent safe (s.configs safe).pqEpoch (getTxHash (postIncrementNonce - 1)) = true
        · exact Or.inr hp
        · simp only [hp] at hs'
          cases hs'
    · intro hor
      unfold checkTransactionStep
      simp only [hAct, hNe0, ↓reduceIte, Bool.true_eq_false]
      by_cases ht : s.transient safe (s.configs safe).pqEpoch (getTxHash (postIncrementNonce - 1)) = true
      · simp only [ht, ↓reduceIte]
        exact ⟨_, rfl⟩
      · cases hor with
        | inl h => exact absurd h ht
        | inr hp =>
            simp only [ht, hp, ↓reduceIte]
            exact ⟨_, rfl⟩
  · intro s' hs'
    unfold checkTransactionStep at hs'
    simp only [hAct, hNe0, ↓reduceIte, Bool.true_eq_false] at hs'
    constructor
    · intro ht
      simp only [ht, ↓reduceIte, Option.some.injEq] at hs'
      rw [← hs']
      simp [GuardState.setTransient]
    · intro ht hp
      simp only [ht, hp, ↓reduceIte, Option.some.injEq, Bool.false_eq_true] at hs'
      rw [← hs']
      refine ⟨by simp [GuardState.setPersistent], ?_⟩
      unfold checkTransactionStep
      simp only [GuardState.setPersistent, hAct, hNe0, ht, ↓reduceIte, Bool.true_eq_false,
        Bool.false_eq_true, and_self]

/-- Theorem 2 (Zero Attach-Before-Configure Bricking):
    Whenever `(s.configs safe).active = false`, `checkTransactionStep` ALWAYS returns `some s`
    unchanged — attaching `ZkAceSafeGuard` via `Safe.setGuard` before calling `enable` (or after
    calling `disable`) can NEVER brick a Safe. -/
theorem guard_unconfigured_never_bricks
    (s : GuardState) (safe postIncrementNonce : Nat) (getTxHash : Nat → Nat)
    (hInact : (s.configs safe).active = false) :
    checkTransactionStep s safe postIncrementNonce getTxHash = some s := by
  unfold checkTransactionStep
  simp [hInact]

/-- Theorem 3 (Mandatory Proof-of-Possession & Self-Brick Elimination on `enable`):
    `enableStep` succeeds IF AND ONLY IF `validator` is non-zero, not `guardAddr`, not `safe`,
    has code, accepts `idCom`, `pqEpoch + 1 < 2^64`, AND live Proof-of-Possession verification
    over `popPreimage` returns `true`. -/
theorem guard_enable_requires_pop
    (s : GuardState) (guardAddr chainId safe validator idCom : Nat)
    (hasCode : Nat → Bool)
    (isValidCom : Nat → Nat → Bool)
    (verifyPop : Nat → Nat → PopPreimage → Nat → Nat → Bool) :
    let nextEpoch := (s.configs safe).pqEpoch + 1
    (∃ s', enableStep s guardAddr chainId safe validator idCom hasCode isValidCom verifyPop = some s') ↔
      (validator ≠ 0 ∧
       validator ≠ guardAddr ∧
       validator ≠ safe ∧
       hasCode validator = true ∧
       isValidCom validator idCom = true ∧
       nextEpoch < UINT64_LIMIT ∧
       verifyPop validator idCom (popPreimage chainId guardAddr safe nextEpoch validator idCom) nextEpoch chainId = true) := by
  dsimp only
  unfold enableStep
  constructor
  · rintro ⟨s', hs'⟩
    dsimp only at hs'
    by_cases h1 : validator = 0 ∨ validator = guardAddr ∨ validator = safe ∨ hasCode validator = false
    · simp only [h1, ↓reduceIte] at hs'; cases hs'
    · simp only [h1, ↓reduceIte] at hs'
      by_cases h2 : isValidCom validator idCom = false
      · simp only [h2, ↓reduceIte] at hs'; cases hs'
      · simp only [h2, ↓reduceIte, Bool.true_eq_false] at hs'
        by_cases h3 : (s.configs safe).pqEpoch + 1 ≥ UINT64_LIMIT
        · simp only [h3, ↓reduceIte] at hs'; cases hs'
        · simp only [h3, ↓reduceIte] at hs'
          by_cases h4 : verifyPop validator idCom (popPreimage chainId guardAddr safe ((s.configs safe).pqEpoch + 1) validator idCom) ((s.configs safe).pqEpoch + 1) chainId = false
          · simp only [h4, ↓reduceIte] at hs'; cases hs'
          · have hv0 : validator ≠ 0 := fun h => h1 (Or.inl h)
            have hvg : validator ≠ guardAddr := fun h => h1 (Or.inr (Or.inl h))
            have hvs : validator ≠ safe := fun h => h1 (Or.inr (Or.inr (Or.inl h)))
            have hCode : hasCode validator = true := by
              cases hc : hasCode validator
              · exact absurd (Or.inr (Or.inr (Or.inr hc))) h1
              · rfl
            have hCom : isValidCom validator idCom = true := by
              cases hcm : isValidCom validator idCom
              · exact absurd hcm h2
              · rfl
            have hPop : verifyPop validator idCom (popPreimage chainId guardAddr safe ((s.configs safe).pqEpoch + 1) validator idCom) ((s.configs safe).pqEpoch + 1) chainId = true := by
              cases hp : verifyPop validator idCom (popPreimage chainId guardAddr safe ((s.configs safe).pqEpoch + 1) validator idCom) ((s.configs safe).pqEpoch + 1) chainId
              · exact absurd hp h4
              · rfl
            exact ⟨hv0, hvg, hvs, hCode, hCom, Nat.lt_of_not_ge h3, hPop⟩
  · rintro ⟨hv0, hvg, hvs, hCode, hCom, hLt, hPop⟩
    have h1 : ¬ (validator = 0 ∨ validator = guardAddr ∨ validator = safe ∨ hasCode validator = false) := by
      intro hor
      rcases hor with rfl | rfl | rfl | hc
      · exact hv0 rfl
      · exact hvg rfl
      · exact hvs rfl
      · rw [hCode] at hc; cases hc
    have h2 : ¬ (isValidCom validator idCom = false) := by rw [hCom]; decide
    have h3 : ¬ ((s.configs safe).pqEpoch + 1 ≥ UINT64_LIMIT) := Nat.not_le.mpr hLt
    have h4 : ¬ (verifyPop validator idCom (popPreimage chainId guardAddr safe ((s.configs safe).pqEpoch + 1) validator idCom) ((s.configs safe).pqEpoch + 1) chainId = false) := by
      rw [hPop]; decide
    simp only [h1, h2, h3, h4, ↓reduceIte]
    exact ⟨_, rfl⟩

/-- Helper predicate asserting `safe2`'s entire slice of `GuardState` is untouched between `s` and `s'`. -/
def safeSliceEq (s s' : GuardState) (safe2 : Nat) : Prop :=
  s'.configs safe2 = s.configs safe2 ∧
  (∀ e h, s'.persistent safe2 e h = s.persistent safe2 e h) ∧
  (∀ e h, s'.transient safe2 e h = s.transient safe2 e h)

private theorem setConfig_preserves_other (s : GuardState) (safe1 safe2 : Nat) (cfg : SafeConfig)
    (hne : safe1 ≠ safe2) : safeSliceEq s (s.setConfig safe1 cfg) safe2 := by
  have hne' : safe2 ≠ safe1 := Ne.symm hne
  exact ⟨by simp [GuardState.setConfig, hne'], fun _ _ => rfl, fun _ _ => rfl⟩

private theorem setPersistent_preserves_other (s : GuardState) (safe1 safe2 e h : Nat) (v : Bool)
    (hne : safe1 ≠ safe2) : safeSliceEq s (s.setPersistent safe1 e h v) safe2 := by
  have hne' : safe2 ≠ safe1 := Ne.symm hne
  exact ⟨rfl, fun _ _ => by simp [GuardState.setPersistent, hne'], fun _ _ => rfl⟩

private theorem setTransient_preserves_other (s : GuardState) (safe1 safe2 e h : Nat) (v : Bool)
    (hne : safe1 ≠ safe2) : safeSliceEq s (s.setTransient safe1 e h v) safe2 := by
  have hne' : safe2 ≠ safe1 := Ne.symm hne
  exact ⟨rfl, fun _ _ => rfl, fun _ _ => by simp [GuardState.setTransient, hne']⟩

/-- Theorem 4 (Strict Cross-Safe Isolation):
    For any `safe1 ≠ safe2`, EVERY state transition of `safe1` (`enable`, `disable`, `revoke`,
    `approveTxHash`, transient approval, `checkTransaction`) leaves `safe2`'s config, persistent
    approvals, and transient approvals bit-for-bit identical. -/
theorem guard_cross_safe_isolation
    (s s' : GuardState) (safe1 safe2 : Nat) (hne : safe1 ≠ safe2)
    (guardAddr chainId validator idCom txHash postNonce : Nat)
    (hasCode : Nat → Bool)
    (isValidCom : Nat → Nat → Bool)
    (verifyPop : Nat → Nat → PopPreimage → Nat → Nat → Bool)
    (verifySig : Nat → Nat → ApprovalPreimage → Nat → Nat → Bool)
    (getTxHash : Nat → Nat) :
    (enableStep s guardAddr chainId safe1 validator idCom hasCode isValidCom verifyPop = some s' → safeSliceEq s s' safe2) ∧
    (disableStep s safe1 = some s' → safeSliceEq s s' safe2) ∧
    (revokeStep s safe1 = some s' → safeSliceEq s s' safe2) ∧
    (approvePersistentStep s guardAddr chainId safe1 txHash verifySig = some s' → safeSliceEq s s' safe2) ∧
    (approveTransientStep s guardAddr chainId safe1 txHash verifySig = some s' → safeSliceEq s s' safe2) ∧
    (checkTransactionStep s safe1 postNonce getTxHash = some s' → safeSliceEq s s' safe2) := by
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_⟩
  · intro h
    unfold enableStep at h
    dsimp only at h
    by_cases h1 : validator = 0 ∨ validator = guardAddr ∨ validator = safe1 ∨ hasCode validator = false
    · simp [h1] at h
    · by_cases h2 : isValidCom validator idCom = false
      · simp [h1, h2] at h
      · by_cases h3 : (s.configs safe1).pqEpoch + 1 ≥ UINT64_LIMIT
        · simp [h1, h2, h3] at h
        · by_cases h4 : verifyPop validator idCom (popPreimage chainId guardAddr safe1 ((s.configs safe1).pqEpoch + 1) validator idCom) ((s.configs safe1).pqEpoch + 1) chainId = false
          · simp [h1, h2, h3, h4] at h
          · simp [h1, h2, h3, h4] at h
            rw [← h]
            exact setConfig_preserves_other s safe1 safe2 _ hne
  · intro h
    unfold disableStep at h
    dsimp only at h
    by_cases h1 : (s.configs safe1).pqEpoch + 1 ≥ UINT64_LIMIT
    · simp [h1] at h
    · simp [h1] at h
      rw [← h]
      exact setConfig_preserves_other s safe1 safe2 _ hne
  · intro h
    unfold revokeStep at h
    dsimp only at h
    by_cases h1 : (s.configs safe1).pqEpoch + 1 ≥ UINT64_LIMIT
    · simp [h1] at h
    · simp [h1] at h
      rw [← h]
      exact setConfig_preserves_other s safe1 safe2 _ hne
  · intro h
    unfold approvePersistentStep at h
    dsimp only at h
    by_cases h1 : (s.configs safe1).active = false
    · simp [h1] at h
    · by_cases h2 : s.persistent safe1 (s.configs safe1).pqEpoch txHash = true
      · simp [h1, h2] at h
        rw [← h]
        exact ⟨rfl, fun _ _ => rfl, fun _ _ => rfl⟩
      · by_cases h3 : verifySig (s.configs safe1).validator (s.configs safe1).idCom (approvalPreimage chainId guardAddr safe1 (s.configs safe1).pqEpoch txHash) (s.configs safe1).pqEpoch chainId = false
        · simp [h1, h2, h3] at h
        · simp [h1, h2, h3] at h
          rw [← h]
          exact setPersistent_preserves_other s safe1 safe2 _ _ _ hne
  · intro h
    unfold approveTransientStep at h
    dsimp only at h
    by_cases h1 : (s.configs safe1).active = false
    · simp [h1] at h
    · by_cases h2 : s.persistent safe1 (s.configs safe1).pqEpoch txHash = true
      · simp [h1, h2] at h
        rw [← h]
        exact ⟨rfl, fun _ _ => rfl, fun _ _ => rfl⟩
      · by_cases h3 : verifySig (s.configs safe1).validator (s.configs safe1).idCom (approvalPreimage chainId guardAddr safe1 (s.configs safe1).pqEpoch txHash) (s.configs safe1).pqEpoch chainId = false
        · simp [h1, h2, h3] at h
        · simp [h1, h2, h3] at h
          rw [← h]
          exact setTransient_preserves_other s safe1 safe2 _ _ _ hne
  · intro h
    unfold checkTransactionStep at h
    dsimp only at h
    by_cases h1 : (s.configs safe1).active = false
    · simp [h1] at h
      rw [← h]
      exact ⟨rfl, fun _ _ => rfl, fun _ _ => rfl⟩
    · by_cases h2 : postNonce = 0
      · simp [h1, h2] at h
      · by_cases h3 : s.transient safe1 (s.configs safe1).pqEpoch (getTxHash (postNonce - 1)) = true
        · simp [h1, h2, h3] at h
          rw [← h]
          exact setTransient_preserves_other s safe1 safe2 _ _ _ hne
        · by_cases h4 : s.persistent safe1 (s.configs safe1).pqEpoch (getTxHash (postNonce - 1)) = true
          · simp [h1, h2, h3, h4] at h
            rw [← h]
            exact setPersistent_preserves_other s safe1 safe2 _ _ _ hne
          · simp [h1, h2, h3, h4] at h

/-- Theorem 5 (Strict Epoch Monotonicity & Stale Approval Invalidation):
    Every succeeding `enableStep`, `disableStep`, or `revokeStep` strictly increments `pqEpoch`
    by 1 (`oldEpoch < newEpoch < 2^64`, zero wrap-around), AND whenever no approval was pre-seeded
    at `oldEpoch + 1`, any active guard after `enable`/`revoke` rejects stale prior-epoch transactions! -/
theorem guard_epoch_monotonic_and_kills_stale
    (s s' : GuardState) (safe guardAddr chainId validator idCom postNonce : Nat)
    (hasCode : Nat → Bool)
    (isValidCom : Nat → Nat → Bool)
    (verifyPop : Nat → Nat → PopPreimage → Nat → Nat → Bool)
    (getTxHash : Nat → Nat) :
    let oldEp := (s.configs safe).pqEpoch
    (enableStep s guardAddr chainId safe validator idCom hasCode isValidCom verifyPop = some s' →
      (s'.configs safe).pqEpoch = oldEp + 1 ∧
      oldEp < (s'.configs safe).pqEpoch ∧
      (s'.configs safe).pqEpoch < UINT64_LIMIT ∧
      (postNonce > 0 →
        s.persistent safe (oldEp + 1) (getTxHash (postNonce - 1)) = false →
        s.transient safe (oldEp + 1) (getTxHash (postNonce - 1)) = false →
        checkTransactionStep s' safe postNonce getTxHash = none)) ∧
    (disableStep s safe = some s' →
      (s'.configs safe).pqEpoch = oldEp + 1 ∧
      oldEp < (s'.configs safe).pqEpoch ∧
      (s'.configs safe).pqEpoch < UINT64_LIMIT ∧
      (s'.configs safe).active = false) ∧
    (revokeStep s safe = some s' →
      (s'.configs safe).pqEpoch = oldEp + 1 ∧
      oldEp < (s'.configs safe).pqEpoch ∧
      (s'.configs safe).pqEpoch < UINT64_LIMIT ∧
      ((s.configs safe).active = true →
        postNonce > 0 →
        s.persistent safe (oldEp + 1) (getTxHash (postNonce - 1)) = false →
        s.transient safe (oldEp + 1) (getTxHash (postNonce - 1)) = false →
        checkTransactionStep s' safe postNonce getTxHash = none)) := by
  dsimp only
  refine ⟨?_, ?_, ?_⟩
  · intro h
    unfold enableStep at h
    dsimp only at h
    by_cases h1 : validator = 0 ∨ validator = guardAddr ∨ validator = safe ∨ hasCode validator = false
    · simp [h1] at h
    · by_cases h2 : isValidCom validator idCom = false
      · simp [h1, h2] at h
      · by_cases h3 : (s.configs safe).pqEpoch + 1 ≥ UINT64_LIMIT
        · simp [h1, h2, h3] at h
        · by_cases h4 : verifyPop validator idCom (popPreimage chainId guardAddr safe ((s.configs safe).pqEpoch + 1) validator idCom) ((s.configs safe).pqEpoch + 1) chainId = false
          · simp [h1, h2, h3, h4] at h
          · simp [h1, h2, h3, h4] at h
            rw [← h]
            have hLt : (s.configs safe).pqEpoch + 1 < UINT64_LIMIT := Nat.lt_of_not_ge h3
            refine ⟨by simp [GuardState.setConfig], by simp [GuardState.setConfig], by simpa [GuardState.setConfig] using hLt, ?_⟩
            intro hNz hp0 ht0
            have hNe0 : postNonce ≠ 0 := Nat.ne_of_gt hNz
            unfold checkTransactionStep
            simp [GuardState.setConfig, hNe0, hp0, ht0]
  · intro h
    unfold disableStep at h
    dsimp only at h
    by_cases h1 : (s.configs safe).pqEpoch + 1 ≥ UINT64_LIMIT
    · simp [h1] at h
    · simp [h1] at h
      rw [← h]
      have hLt : (s.configs safe).pqEpoch + 1 < UINT64_LIMIT := Nat.lt_of_not_ge h1
      exact ⟨by simp [GuardState.setConfig], by simp [GuardState.setConfig], by simpa [GuardState.setConfig] using hLt, by simp [GuardState.setConfig]⟩
  · intro h
    unfold revokeStep at h
    dsimp only at h
    by_cases h1 : (s.configs safe).pqEpoch + 1 ≥ UINT64_LIMIT
    · simp [h1] at h
    · simp [h1] at h
      rw [← h]
      have hLt : (s.configs safe).pqEpoch + 1 < UINT64_LIMIT := Nat.lt_of_not_ge h1
      refine ⟨by simp [GuardState.setConfig], by simp [GuardState.setConfig], by simpa [GuardState.setConfig] using hLt, ?_⟩
      intro hAct hNz hp0 ht0
      have hNe0 : postNonce ≠ 0 := Nat.ne_of_gt hNz
      unfold checkTransactionStep
      simp [GuardState.setConfig, hAct, hNe0, hp0, ht0]

-- ============================================================
-- 5. Exact Safe v1.3.0 / v1.4.1 / v1.5.0 Post-Increment Nonce Proof
-- ============================================================

/-- Models Safe's `execTransaction` nonce order:
    1. `signedHash := getTxHash preNonce`
    2. `postNonce := preNonce + 1`
    3. `guard.checkTransaction(...)` reads `postNonce` and computes `usedNonce = postNonce - 1`. -/
def safePostIncrementNonce (preNonce : Nat) : Nat :=
  preNonce + 1

/-- Theorem 6 (Exact Safe Nonce Recovery):
    Under Safe v1.3.0 / v1.4.1 / v1.5.0 `nonce++`-before-`checkTransaction` semantics, for EVERY
    `preNonce : Nat`:
      - `postNonce = preNonce + 1 > 0` (never reverts with `InvalidSafeNonce`),
      - `postNonce - 1 = preNonce` (exact signed nonce recovered, zero off-by-one!), AND
      - if `safe` has active guard and approved `getTxHash preNonce` (either via `approveTxHash`
        or transient `approveAndExec`), `checkTransactionStep` succeeds and consumes the approval! -/
theorem guard_nonce_offset_exact
    (s : GuardState) (safe preNonce : Nat) (getTxHash : Nat → Nat)
    (hAct : (s.configs safe).active = true) :
    let postNonce := safePostIncrementNonce preNonce
    postNonce > 0 ∧
    postNonce - 1 = preNonce ∧
    getTxHash (postNonce - 1) = getTxHash preNonce ∧
    (s.persistent safe (s.configs safe).pqEpoch (getTxHash preNonce) = true →
      ∃ s', checkTransactionStep s safe postNonce getTxHash = some s') ∧
    (s.transient safe (s.configs safe).pqEpoch (getTxHash preNonce) = true →
      ∃ s', checkTransactionStep s safe postNonce getTxHash = some s') := by
  dsimp only [safePostIncrementNonce]
  refine ⟨Nat.succ_pos preNonce, Nat.add_sub_cancel preNonce 1, by simp, ?_, ?_⟩
  · intro hp
    exact ((guard_requires_pq_when_active s safe (preNonce + 1) getTxHash hAct (Nat.succ_pos preNonce)).1).mpr
      (Or.inr (by simpa using hp))
  · intro ht
    exact ((guard_requires_pq_when_active s safe (preNonce + 1) getTxHash hAct (Nat.succ_pos preNonce)).1).mpr
      (Or.inl (by simpa using ht))

-- ============================================================
-- 6. Cross-Protocol, Cross-Chain & Cross-Safe Domain Separation
-- ============================================================

/-- Theorem 7 (Pairwise Disjoint Domain Separation & Full Preimage Injectivity):
    1. All three Safe Guard domain tags (`SAFE-GUARD`, `SAFE-POP`, `SAFE-TSTORE`) are pairwise
       distinct AND strictly disjoint from `PqMultisigValidator` and `ZkAceAccountV2` domain tags.
    2. `approvalPreimage` is strictly injective in `(chainId, guardAddr, safe, pqEpoch, safeTxHash)`.
    3. `popPreimage` is strictly injective in `(chainId, guardAddr, safe, nextEpoch, validator, idCom)`.
    4. ERC-165 interface IDs `0xe6d7a83a` (`ITransactionGuard`) and `0x01ffc9a7` (`IERC165`) are distinct. -/
theorem guard_domain_disjoint_from_account_and_multisig
    (c1 c2 g1 g2 s1 s2 e1 e2 h1 h2 v1 v2 k1 k2 : Nat) :
    DOMAIN_SAFE_GUARD ≠ DOMAIN_SAFE_POP ∧
    DOMAIN_SAFE_GUARD ≠ DOMAIN_SAFE_TSTORE ∧
    DOMAIN_SAFE_POP ≠ DOMAIN_SAFE_TSTORE ∧
    DOMAIN_SAFE_GUARD ≠ ZkAceFormal.PqMultisig.DOMAIN_COMMITMENT ∧
    DOMAIN_SAFE_GUARD ≠ ZkAceFormal.PqMultisig.DOMAIN_USEROP ∧
    DOMAIN_SAFE_GUARD ≠ ZkAceFormal.PqMultisig.DOMAIN_EIP1271 ∧
    DOMAIN_SAFE_GUARD ≠ DOMAIN_ACCOUNT_OP ∧
    DOMAIN_SAFE_GUARD ≠ DOMAIN_ACCOUNT_1271 ∧
    DOMAIN_SAFE_POP ≠ ZkAceFormal.PqMultisig.DOMAIN_USEROP ∧
    DOMAIN_SAFE_POP ≠ ZkAceFormal.PqMultisig.DOMAIN_EIP1271 ∧
    DOMAIN_SAFE_POP ≠ ZkAceFormal.PqMultisig.DOMAIN_COMMITMENT ∧
    DOMAIN_SAFE_POP ≠ DOMAIN_ACCOUNT_OP ∧
    DOMAIN_SAFE_POP ≠ DOMAIN_ACCOUNT_1271 ∧
    DOMAIN_SAFE_TSTORE ≠ ZkAceFormal.PqMultisig.DOMAIN_COMMITMENT ∧
    DOMAIN_SAFE_TSTORE ≠ ZkAceFormal.PqMultisig.DOMAIN_USEROP ∧
    DOMAIN_SAFE_TSTORE ≠ ZkAceFormal.PqMultisig.DOMAIN_EIP1271 ∧
    DOMAIN_SAFE_TSTORE ≠ DOMAIN_ACCOUNT_OP ∧
    DOMAIN_SAFE_TSTORE ≠ DOMAIN_ACCOUNT_1271 ∧
    SAFE_GUARD_INTERFACE_ID ≠ ERC165_INTERFACE_ID ∧
    (approvalPreimage c1 g1 s1 e1 h1 = approvalPreimage c2 g2 s2 e2 h2 →
      c1 = c2 ∧ g1 = g2 ∧ s1 = s2 ∧ e1 = e2 ∧ h1 = h2) ∧
    (popPreimage c1 g1 s1 e1 v1 k1 = popPreimage c2 g2 s2 e2 v2 k2 →
      c1 = c2 ∧ g1 = g2 ∧ s1 = s2 ∧ e1 = e2 ∧ v1 = v2 ∧ k1 = k2) := by
  refine ⟨by decide, by decide, by decide, by decide, by decide, by decide,
          by decide, by decide, by decide, by decide, by decide,
          by decide, by decide, by decide, by decide, by decide, by decide, by decide, by decide, ?_, ?_⟩
  · intro heq
    unfold approvalPreimage at heq
    cases heq
    exact ⟨rfl, rfl, rfl, rfl, rfl⟩
  · intro heq
    unfold popPreimage at heq
    cases heq
    exact ⟨rfl, rfl, rfl, rfl, rfl, rfl⟩

end ZkAceFormal.SafeGuard
