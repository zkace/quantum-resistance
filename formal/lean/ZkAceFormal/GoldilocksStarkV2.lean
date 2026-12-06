/-
  ZK-ACE v2 — Formal Verification of Goldilocks Field Arithmetic, Quadratic Extension
  `Fp[t] / (t^2 - t + 2)` (Matching `GoldilocksField.sol` Verbatim), and STARK v2 Anti-CRT Soundness
  Zero `sorry`, zero custom axioms (pure Lean 4 core).
-/

namespace ZkAceFormal.Goldilocks

/-- Goldilocks prime p = 2^64 - 2^32 + 1. -/
def P : Nat := 18446744069414584321

theorem P_eq_formula : P = 2 ^ 64 - 2 ^ 32 + 1 := by decide

theorem P_pos : 0 < P := by decide

theorem P_lt_u64 : P < 2 ^ 64 := by decide

/-- StarkVerifierV2 Anti-CRT Soundness Theorem:
    Enforcing strict canonicality `a < P` and `b < P` on packed 8-byte inputs
    makes 64-bit hashing equality, mod-P field equality, and integer equality strictly identical. -/
theorem v2_canonical_eliminates_crt (a b : Nat) (ha : a < P) (hb : b < P) :
    (a % (2 ^ 64) = b % (2 ^ 64) ↔ a = b) ∧ (a % P = b % P ↔ a = b) := by
  have ha64 : a < 2 ^ 64 := Nat.lt_trans ha P_lt_u64
  have hb64 : b < 2 ^ 64 := Nat.lt_trans hb P_lt_u64
  rw [Nat.mod_eq_of_lt ha64, Nat.mod_eq_of_lt hb64, Nat.mod_eq_of_lt ha, Nat.mod_eq_of_lt hb]
  exact ⟨Iff.rfl, Iff.rfl⟩

/-- Canonical Goldilocks field operations matching `GoldilocksField.sol`. -/
def gAdd (a b : Nat) : Nat := (a + b) % P
def gSub (a b : Nat) : Nat := if a >= b then a - b else P - (b - a)
def gMul (a b : Nat) : Nat := (a * b) % P

theorem gAdd_canonical (a b : Nat) : gAdd a b < P :=
  Nat.mod_lt _ P_pos

theorem gMul_canonical (a b : Nat) : gMul a b < P :=
  Nat.mod_lt _ P_pos

theorem gSub_canonical (a b : Nat) (ha : a < P) (_hb : b < P) : gSub a b < P := by
  unfold gSub
  split <;> omega

/-- Equivalence between `gSub` and `GoldilocksField.sol:24` (`addmod(a, P - (b % P), P)`). -/
theorem gSub_eq_addmod (a b : Nat) (ha : a < P) (hb : b < P) :
    gSub a b = (a + (P - b)) % P := by
  unfold gSub
  by_cases h : a >= b
  · simp only [h, ↓reduceIte]
    have h1 : a + (P - b) = (a - b) + P := by omega
    rw [h1, Nat.add_mod_right, Nat.mod_eq_of_lt (by omega)]
  · simp only [h, ↓reduceIte]
    have h1 : a + (P - b) = P - (b - a) := by omega
    rw [h1, Nat.mod_eq_of_lt (by omega)]

/-- No EVM uint256 overflow in `a + b` or `a * b` for canonical Goldilocks elements. -/
theorem gMul_no_uint256_overflow (a b : Nat) (ha : a < P) (hb : b < P) :
    a * b < 2 ^ 128 ∧ a * b < 2 ^ 256 := by
  have ha64 : a < 2 ^ 64 := Nat.lt_trans ha P_lt_u64
  have hb64 : b < 2 ^ 64 := Nat.lt_trans hb P_lt_u64
  have h128 : a * b < 2 ^ 128 := by
    calc
      a * b < 2 ^ 64 * 2 ^ 64 := Nat.mul_lt_mul_of_lt_of_lt ha64 hb64
      _ = 2 ^ 128 := by decide
  exact ⟨h128, Nat.lt_trans h128 (by decide)⟩

theorem gAdd_comm (a b : Nat) : gAdd a b = gAdd b a := by
  unfold gAdd; rw [Nat.add_comm]

theorem gMul_comm (a b : Nat) : gMul a b = gMul b a := by
  unfold gMul; rw [Nat.mul_comm]

theorem gSub_add_cancel (a b : Nat) (ha : a < P) (hb : b < P) :
    gAdd (gSub a b) b = a := by
  unfold gAdd gSub
  split
  · have : a - b + b = a := by omega
    rw [this, Nat.mod_eq_of_lt ha]
  · have : P - (b - a) + b = P + a := by omega
    rw [this, Nat.add_mod_left, Nat.mod_eq_of_lt ha]

theorem gAdd_sub_cancel (a b : Nat) (ha : a < P) (hb : b < P) :
    gSub (gAdd a b) b = a := by
  unfold gAdd gSub
  by_cases h : a + b < P
  · rw [Nat.mod_eq_of_lt h]
    have hge : a + b >= b := by omega
    simp only [hge, ↓reduceIte]
    omega
  · have hsub : (a + b) % P = a + b - P := by
      have h1 : a + b = (a + b - P) + P := by omega
      calc
        (a + b) % P = ((a + b - P) + P) % P := congrArg (· % P) h1
        _ = (a + b - P) % P := Nat.add_mod_right _ _
        _ = a + b - P := Nat.mod_eq_of_lt (by omega)
    rw [hsub]
    have hltb : ¬ (a + b - P >= b) := by omega
    simp only [hltb, ↓reduceIte]
    omega

-- ============================================================================
-- Quadratic Extension `Fp2 = Fp[t] / (t^2 - t + 2)` matching `GoldilocksField.sol`
-- ============================================================================
-- In Winterfell / `GoldilocksField.sol:64-135`, `t^2 = t - 2`, so:
--   (a0 + a1*t)(b0 + b1*t) = (a0*b0 - 2*a1*b1) + (a0*b1 + a1*b0 + a1*b1)*t.

structure Fp2 where
  c0 : Nat
  c1 : Nat
deriving DecidableEq, Repr

def fp2Add (x y : Fp2) : Fp2 :=
  ⟨gAdd x.c0 y.c0, gAdd x.c1 y.c1⟩

/-- Direct mathematical product in `Fp[t] / (t^2 - t + 2)`. -/
def fp2Mul (x y : Fp2) : Fp2 :=
  ⟨(gMul x.c0 y.c0 + (P - gMul 2 (gMul x.c1 y.c1))) % P,
   (x.c0 * y.c1 + x.c1 * y.c0 + x.c1 * y.c1) % P⟩

/-- Exact Karatsuba multiplication implemented in `GoldilocksField.sol:75-86` (`mulExt`). -/
def fp2MulSol (x y : Fp2) : Fp2 :=
  let a0b0 := (x.c0 * y.c0) % P
  let a1b1 := (x.c1 * y.c1) % P
  let r0   := (a0b0 + (P - (2 * a1b1) % P)) % P
  let sumA := (x.c0 + x.c1) % P
  let sumB := (y.c0 + y.c1) % P
  let r1   := (((sumA * sumB) % P) + (P - a0b0)) % P
  ⟨r0, r1⟩

/-- Frobenius conjugate `frob(a0 + a1*t) = (a0 + a1) - a1*t` matching `GoldilocksField.sol:121,133-134`. -/
def fp2Frob (a : Fp2) : Fp2 :=
  ⟨(a.c0 + a.c1) % P, (P - a.c1 % P) % P⟩

/-- Extension field norm `N(a) = a0^2 + a0*a1 + 2*a1^2 (mod P)` matching `GoldilocksField.sol:127-130`. -/
def fp2Norm (a : Fp2) : Nat :=
  ((((a.c0 * a.c0) % P + (a.c0 * a.c1) % P) % P) + (2 * ((a.c1 * a.c1) % P)) % P) % P

theorem fp2Mul_canonical (x y : Fp2) :
    (fp2Mul x y).c0 < P ∧ (fp2Mul x y).c1 < P :=
  ⟨Nat.mod_lt _ P_pos, Nat.mod_lt _ P_pos⟩

theorem fp2Mul_comm (x y : Fp2) : fp2Mul x y = fp2Mul y x := by
  unfold fp2Mul gMul
  congr 1
  · rw [Nat.mul_comm x.c0 y.c0, Nat.mul_comm x.c1 y.c1]
  · have h : x.c0 * y.c1 + x.c1 * y.c0 + x.c1 * y.c1 =
             y.c0 * x.c1 + y.c1 * x.c0 + y.c1 * x.c1 := by
      rw [Nat.mul_comm x.c0 y.c1, Nat.mul_comm x.c1 y.c0, Nat.mul_comm x.c1 y.c1]
      omega
    rw [h]

/-- Exact Karatsuba Equivalence (`GoldilocksField.sol:75-86`):
    For ALL inputs `x, y`, `Goldilocks.mulExt` computes the EXACT mathematical product
    in `Fp[t] / (t^2 - t + 2)`! -/
theorem fp2Mul_sol_karatsuba_exact (x y : Fp2) :
    fp2MulSol x y = fp2Mul x y := by
  unfold fp2MulSol fp2Mul gMul
  dsimp only
  congr 1
  -- Prove `(((x0+x1)%P * (y0+y1)%P)%P + (P - (x0*y0)%P)) % P = (x0*y1 + x1*y0 + x1*y1) % P`
  have hprod : ((x.c0 + x.c1) % P * ((y.c0 + y.c1) % P)) % P =
               ((x.c0 + x.c1) * (y.c0 + y.c1)) % P := by
    rw [← Nat.mul_mod]
  have hexpand : (x.c0 + x.c1) * (y.c0 + y.c1) =
                 x.c0 * y.c0 + (x.c0 * y.c1 + x.c1 * y.c0 + x.c1 * y.c1) := by
    rw [Nat.add_mul, Nat.mul_add, Nat.mul_add]
    omega
  rw [hprod, hexpand]
  let A := x.c0 * y.c0
  let B := x.c0 * y.c1 + x.c1 * y.c0 + x.c1 * y.c1
  have hmodA : A % P < P := Nat.mod_lt _ P_pos
  have hdm : A = P * (A / P) + A % P := (Nat.div_add_mod A P).symm
  calc
    ((A + B) % P + (P - A % P)) % P
        = ((A + B) + (P - A % P)) % P := by rw [Nat.add_mod, Nat.mod_mod, ← Nat.add_mod]
    _   = (P * (A / P) + (A % P + (P - A % P)) + B) % P := by
            congr 1; omega
    _   = (P * (A / P) + P + B) % P := by
            have hcancel : A % P + (P - A % P) = P := by omega
            rw [hcancel]
    _   = (B + P * (A / P + 1)) % P := by
            congr 1; rw [Nat.mul_add, Nat.mul_one]; omega
    _   = B % P := Nat.add_mul_mod_self_left B P (A / P + 1)

private theorem mod_norm_simpl (x y z : Nat) :
    (((x % P + y % P) % P) + (2 * (z % P)) % P) % P = (x + y + 2 * z) % P := by
  rw [Nat.add_mod ((x % P + y % P) % P), Nat.mod_mod, Nat.mod_mod,
      ← Nat.add_mod x y P, Nat.mul_mod 2 (z % P) P, Nat.mod_mod, ← Nat.mul_mod, ← Nat.add_mod]

/-- Exact Norm Identity (`GoldilocksField.sol:116-135`):
    For ALL `a : Fp2`, multiplying `a` by its Frobenius conjugate `fp2Frob a` cancels
    the extension coordinate identically to `0` and equals the base-field `fp2Norm a`! -/
theorem fp2Norm_exact (a : Fp2) :
    fp2Mul a (fp2Frob a) = ⟨fp2Norm a, 0⟩ := by
  unfold fp2Mul fp2Frob fp2Norm gMul
  dsimp only
  have h1 : a.c1 % P < P := Nat.mod_lt _ P_pos
  have ha1_dm : a.c1 = P * (a.c1 / P) + a.c1 % P := (Nat.div_add_mod a.c1 P).symm
  -- Helper: `(P - a1%P) % P` satisfies `(k * a1 + k * ((P - a1%P)%P)) % P = 0`
  have hneg_add : ∀ k : Nat, (k * a.c1 + k * ((P - a.c1 % P) % P)) % P = 0 := by
    intro k
    have hstep : (a.c1 + (P - a.c1 % P) % P) % P = 0 := by
      rw [Nat.add_mod, Nat.mod_mod, ← Nat.add_mod]
      by_cases hz : a.c1 % P = 0
      · rw [hz, Nat.sub_zero, Nat.add_mod_right, hz]
      · have hsum : a.c1 + (P - a.c1 % P) = P * (a.c1 / P + 1) := by
          rw [Nat.mul_add, Nat.mul_one]; omega
        rw [hsum, Nat.mul_mod_right]
    calc
      (k * a.c1 + k * ((P - a.c1 % P) % P)) % P
          = (k * (a.c1 + (P - a.c1 % P) % P)) % P := by rw [← Nat.mul_add]
      _   = ((k % P) * ((a.c1 + (P - a.c1 % P) % P) % P)) % P := Nat.mul_mod _ _ _
      _   = ((k % P) * 0) % P := by rw [hstep]
      _   = 0 := by simp
  congr 1
  · -- Real coordinate: `a0*(a0+a1) - 2*a1*(-a1) ≡ a0^2 + a0*a1 + 2*a1^2 (mod P)`
    let X := 2 * (a.c1 * a.c1)
    let Y := (2 * ((a.c1 * ((P - a.c1 % P) % P)) % P)) % P
    have hY_lt : Y < P := Nat.mod_lt _ P_pos
    have hX_lt : X % P < P := Nat.mod_lt _ P_pos
    have hXY : (X + Y) % P = 0 := by
      dsimp only [X, Y]
      have h2m : (2 * ((a.c1 * ((P - a.c1 % P) % P)) % P)) % P =
                 (2 * (a.c1 * ((P - a.c1 % P) % P))) % P := by
        rw [Nat.mul_mod, Nat.mod_mod, ← Nat.mul_mod]
      rw [Nat.add_mod, h2m, Nat.mod_mod, ← Nat.add_mod, ← Nat.mul_add, Nat.mul_mod, hneg_add a.c1]
      simp
    have hXYm : (X % P + Y) % P = 0 := by
      have h := hXY
      rw [Nat.add_mod, Nat.mod_eq_of_lt hY_lt] at h
      exact h
    have hsub_eq : (P - Y) % P = X % P := by
      by_cases hY0 : Y = 0
      · rw [hY0, Nat.sub_zero, Nat.mod_self]
        rw [hY0, Nat.add_zero, Nat.mod_eq_of_lt hX_lt] at hXYm
        exact hXYm.symm
      · have hdm := Nat.div_add_mod (X % P + Y) P
        rw [hXYm, Nat.add_zero] at hdm
        have hsumP : X % P + Y = P := by
          match hq : (X % P + Y) / P with
          | 0 => rw [hq, Nat.mul_zero] at hdm; omega
          | 1 => rw [hq, Nat.mul_one] at hdm; omega
          | k + 2 =>
            rw [hq] at hdm
            have hge : P * k.succ.succ ≥ P + P := by
              rw [Nat.mul_succ, Nat.mul_succ]; omega
            omega
        have hPX : P - Y = X % P := by omega
        rw [hPX, Nat.mod_eq_of_lt hX_lt]
    rw [mod_norm_simpl]
    have hprod0 : (a.c0 * ((a.c0 + a.c1) % P)) % P = (a.c0 * (a.c0 + a.c1)) % P := by
      rw [Nat.mul_mod, Nat.mod_mod, ← Nat.mul_mod]
    rw [hprod0]
    change ((a.c0 * (a.c0 + a.c1)) % P + (P - Y)) % P = (a.c0 * a.c0 + a.c0 * a.c1 + X) % P
    rw [Nat.add_mod, Nat.mod_mod, hsub_eq, ← Nat.add_mod, Nat.mul_add]
  · -- Extension coordinate: `a0*(-a1) + a1*(a0+a1) + a1*(-a1) ≡ 0 (mod P)`
    have hmid : (a.c1 * ((a.c0 + a.c1) % P)) % P = (a.c1 * a.c0 + a.c1 * a.c1) % P := by
      rw [Nat.mul_mod, Nat.mod_mod, ← Nat.mul_mod, Nat.mul_add]
    calc
      (a.c0 * ((P - a.c1 % P) % P) + a.c1 * ((a.c0 + a.c1) % P) + a.c1 * ((P - a.c1 % P) % P)) % P
          = ((a.c0 * ((P - a.c1 % P) % P) + (a.c1 * a.c0 + a.c1 * a.c1)) + a.c1 * ((P - a.c1 % P) % P)) % P := by
              rw [Nat.add_mod (a.c0 * _ + _), Nat.add_mod (a.c0 * _), hmid,
                  ← Nat.add_mod (a.c0 * _), ← Nat.add_mod]
      _   = ((a.c0 * a.c1 + a.c0 * ((P - a.c1 % P) % P)) + (a.c1 * a.c1 + a.c1 * ((P - a.c1 % P) % P))) % P := by
              congr 1
              rw [Nat.mul_comm a.c1 a.c0]
              omega
      _   = (((a.c0 * a.c1 + a.c0 * ((P - a.c1 % P) % P)) % P) +
             ((a.c1 * a.c1 + a.c1 * ((P - a.c1 % P) % P)) % P)) % P := Nat.add_mod _ _ _
      _   = (0 + 0) % P := by rw [hneg_add a.c0, hneg_add a.c1]
      _   = 0 := by simp

/-- Discriminant Identity for `t^2 - t + 2`:
    `4 * N(a0 + a1*t) ≡ (2*a0 + a1)^2 + 7 * a1^2 (mod P)`.
    Since `-7 = P - 7` is a quadratic non-residue mod `P` (`fp2_irreducible_euler`),
    `t^2 - t + 2` is irreducible over `F_P` and `N(a) ≠ 0` for every non-zero `a ∈ F_P^2`! -/
theorem fp2Norm_discriminant_identity (a : Fp2) :
    (4 * fp2Norm a) % P = ((2 * a.c0 + a.c1) * (2 * a.c0 + a.c1) + 7 * (a.c1 * a.c1)) % P := by
  unfold fp2Norm
  rw [mod_norm_simpl, Nat.mul_mod, Nat.mod_mod, ← Nat.mul_mod]
  congr 1
  have hlhs : 4 * (a.c0 * a.c0 + a.c0 * a.c1 + 2 * (a.c1 * a.c1)) =
              4 * (a.c0 * a.c0) + 4 * (a.c0 * a.c1) + 8 * (a.c1 * a.c1) := by
    rw [Nat.mul_add, Nat.mul_add, ← Nat.mul_assoc 4 2 (a.c1 * a.c1)]
  have hrhs : (2 * a.c0 + a.c1) * (2 * a.c0 + a.c1) + 7 * (a.c1 * a.c1) =
              4 * (a.c0 * a.c0) + 4 * (a.c0 * a.c1) + 8 * (a.c1 * a.c1) := by
    have h1 : (2 * a.c0 + a.c1) * (2 * a.c0 + a.c1) =
              2 * a.c0 * (2 * a.c0) + 2 * a.c0 * a.c1 + (a.c1 * (2 * a.c0) + a.c1 * a.c1) := by
      rw [Nat.add_mul, Nat.mul_add, Nat.mul_add]
    have hsq : 2 * a.c0 * (2 * a.c0) = 4 * (a.c0 * a.c0) := by
      calc
        2 * a.c0 * (2 * a.c0) = 2 * (a.c0 * (2 * a.c0)) := Nat.mul_assoc _ _ _
        _ = 2 * (2 * (a.c0 * a.c0)) := by rw [← Nat.mul_assoc a.c0 2 a.c0, Nat.mul_comm a.c0 2, Nat.mul_assoc]
        _ = 4 * (a.c0 * a.c0) := by rw [← Nat.mul_assoc]
    have hm1 : 2 * a.c0 * a.c1 = 2 * (a.c0 * a.c1) := Nat.mul_assoc 2 a.c0 a.c1
    have hm2 : a.c1 * (2 * a.c0) = 2 * (a.c0 * a.c1) := by
      rw [Nat.mul_comm a.c1 (2 * a.c0), Nat.mul_assoc]
    rw [h1, hsq, hm1, hm2]
    omega
  rw [hlhs, hrhs]

/-- Exact tail-recursive square-and-multiply loop matching `GoldilocksField.sol:34-44` (`exp`),
    stepping 4 bits per call so 64-bit exponents complete in 16 steps! -/
def powModStep (res base exp m : Nat) : Nat × Nat × Nat :=
  let res' := if exp % 2 == 1 then (res * base) % m else res
  (res', (base * base) % m, exp / 2)

def powMod4 (res base exp m : Nat) : Nat → Nat
  | 0 => res % m
  | n + 1 =>
    let (r1, b1, e1) := powModStep res base exp m
    let (r2, b2, e2) := powModStep r1 b1 e1 m
    let (r3, b3, e3) := powModStep r2 b2 e2 m
    let (r4, b4, e4) := powModStep r3 b3 e3 m
    powMod4 r4 b4 e4 m n

def powMod (base exp m : Nat) : Nat :=
  powMod4 1 (base % m) exp m 16

private theorem powModStep_inv (res base exp m : Nat) :
    let (r', b', e') := powModStep res base exp m
    (r' * b' ^ e') % m = (res * base ^ exp) % m := by
  unfold powModStep
  dsimp only
  have hsq : ∀ k, ((base * base) % m) ^ k % m = (base ^ (2 * k)) % m := by
    intro k
    induction k with
    | zero => simp
    | succ k ih =>
      rw [Nat.pow_succ, Nat.mul_mod, ih, Nat.mod_mod, ← Nat.mul_mod, Nat.mul_add, Nat.mul_one,
          Nat.pow_add, Nat.pow_succ, Nat.pow_one]
  by_cases hodd : exp % 2 = 1
  · have hb : (exp % 2 == 1) = true := by simp [hodd]
    simp only [hb, ↓reduceIte]
    have hexp : exp = 2 * (exp / 2) + 1 := by omega
    calc
      ((res * base) % m * ((base * base) % m) ^ (exp / 2)) % m
          = ((res * base) % m * (((base * base) % m) ^ (exp / 2) % m)) % m := by rw [Nat.mul_mod, Nat.mod_mod, ← Nat.mul_mod]
      _   = ((res * base) % m * (base ^ (2 * (exp / 2)) % m)) % m := by rw [hsq]
      _   = ((res * base) * base ^ (2 * (exp / 2))) % m := by rw [← Nat.mul_mod]
      _   = (res * (base ^ (2 * (exp / 2)) * base)) % m := by
              congr 1; rw [Nat.mul_assoc, Nat.mul_comm base (base ^ (2 * (exp / 2)))]
      _   = (res * base ^ (2 * (exp / 2) + 1)) % m := by rw [← Nat.pow_succ]
      _   = (res * base ^ exp) % m := by rw [← hexp]
  · have hb : (exp % 2 == 1) = false := by simp [hodd]
    simp only [hb, Bool.false_eq_true, ↓reduceIte]
    have hexp : exp = 2 * (exp / 2) := by omega
    calc
      (res * ((base * base) % m) ^ (exp / 2)) % m
          = ((res % m) * (((base * base) % m) ^ (exp / 2) % m)) % m := Nat.mul_mod _ _ _
      _   = ((res % m) * (base ^ (2 * (exp / 2)) % m)) % m := by rw [hsq]
      _   = (res * base ^ (2 * (exp / 2))) % m := by rw [← Nat.mul_mod]
      _   = (res * base ^ exp) % m := by rw [← hexp]

/-- Soundness of binary modular exponentiation (`GoldilocksField.sol:34-44`):
    For ANY `base, m` and ANY 64-bit exponent `exp < 2^64`, `powMod base exp m = (base ^ exp) % m`! -/
theorem powMod_eq_natPow (base exp m : Nat) (hexp : exp < 2 ^ 64) :
    powMod base exp m = (base ^ exp) % m := by
  have hloop : ∀ (n res b e : Nat), e < 2 ^ (4 * n) → powMod4 res b e m n = (res * b ^ e) % m := by
    intro n
    induction n with
    | zero =>
      intro res b e he
      have he0 : e = 0 := by simp at he; omega
      subst he0
      simp [powMod4]
    | succ n ih =>
      intro res b e he
      unfold powMod4
      have h1 := powModStep_inv res b e m
      have h2 := powModStep_inv (powModStep res b e m).1 (powModStep res b e m).2.1 (powModStep res b e m).2.2 m
      have h3 := powModStep_inv
        (powModStep (powModStep res b e m).1 (powModStep res b e m).2.1 (powModStep res b e m).2.2 m).1
        (powModStep (powModStep res b e m).1 (powModStep res b e m).2.1 (powModStep res b e m).2.2 m).2.1
        (powModStep (powModStep res b e m).1 (powModStep res b e m).2.1 (powModStep res b e m).2.2 m).2.2 m
      have h4 := powModStep_inv
        (powModStep (powModStep (powModStep res b e m).1 (powModStep res b e m).2.1 (powModStep res b e m).2.2 m).1
          (powModStep (powModStep res b e m).1 (powModStep res b e m).2.1 (powModStep res b e m).2.2 m).2.1
          (powModStep (powModStep res b e m).1 (powModStep res b e m).2.1 (powModStep res b e m).2.2 m).2.2 m).1
        (powModStep (powModStep (powModStep res b e m).1 (powModStep res b e m).2.1 (powModStep res b e m).2.2 m).1
          (powModStep (powModStep res b e m).1 (powModStep res b e m).2.1 (powModStep res b e m).2.2 m).2.1
          (powModStep (powModStep res b e m).1 (powModStep res b e m).2.1 (powModStep res b e m).2.2 m).2.2 m).2.1
        (powModStep (powModStep (powModStep res b e m).1 (powModStep res b e m).2.1 (powModStep res b e m).2.2 m).1
          (powModStep (powModStep res b e m).1 (powModStep res b e m).2.1 (powModStep res b e m).2.2 m).2.1
          (powModStep (powModStep res b e m).1 (powModStep res b e m).2.1 (powModStep res b e m).2.2 m).2.2 m).2.2 m
      dsimp only at h1 h2 h3 h4 ⊢
      have he4 : e / 2 / 2 / 2 / 2 < 2 ^ (4 * n) := by
        rw [Nat.div_div_eq_div_mul, Nat.div_div_eq_div_mul, Nat.div_div_eq_div_mul]
        apply Nat.div_lt_of_lt_mul
        have hpow : 2 ^ (4 * (n + 1)) = 2 ^ (4 * n) * (2 * 2 * 2 * 2) := by
          rw [Nat.mul_add, Nat.pow_add]
        rw [hpow] at he
        exact Nat.lt_of_lt_of_eq he (Nat.mul_comm _ _)
      have hdiv_e :
          (powModStep (powModStep (powModStep (powModStep res b e m).1 (powModStep res b e m).2.1 (powModStep res b e m).2.2 m).1
            (powModStep (powModStep res b e m).1 (powModStep res b e m).2.1 (powModStep res b e m).2.2 m).2.1
            (powModStep (powModStep res b e m).1 (powModStep res b e m).2.1 (powModStep res b e m).2.2 m).2.2 m).1
            (powModStep (powModStep (powModStep res b e m).1 (powModStep res b e m).2.1 (powModStep res b e m).2.2 m).1
              (powModStep (powModStep res b e m).1 (powModStep res b e m).2.1 (powModStep res b e m).2.2 m).2.1
              (powModStep (powModStep res b e m).1 (powModStep res b e m).2.1 (powModStep res b e m).2.2 m).2.2 m).2.1
            (powModStep (powModStep (powModStep res b e m).1 (powModStep res b e m).2.1 (powModStep res b e m).2.2 m).1
              (powModStep (powModStep res b e m).1 (powModStep res b e m).2.1 (powModStep res b e m).2.2 m).2.1
              (powModStep (powModStep res b e m).1 (powModStep res b e m).2.1 (powModStep res b e m).2.2 m).2.2 m).2.2 m).2.2
          = e / 2 / 2 / 2 / 2 := by
        simp [powModStep]
      rw [ih _ _ _ (hdiv_e ▸ he4), h4, h3, h2, h1]
  unfold powMod
  rw [hloop 16 1 (base % m) exp hexp, Nat.one_mul]
  have hmodpow : ∀ e : Nat, ((base % m) ^ e) % m = (base ^ e) % m := by
    intro e
    induction e with
    | zero => simp
    | succ e ih =>
      rw [Nat.pow_succ, Nat.pow_succ, Nat.mul_mod, ih, Nat.mod_mod, ← Nat.mul_mod]
  exact hmodpow exp

/-- Euler's Criterion Certificate for `Fp[t] / (t^2 - t + 2)` Irreducibility & Primitive Root:
    1. Discriminant `Δ = 1 - 8 = -7 = P - 7` satisfies `Δ^((P-1)/2) ≡ P - 1 ≡ -1 (mod P)`,
       certifying `-7` is a quadratic non-residue mod `P` so `t^2 - t + 2` is irreducible
       over `F_P` (making `Fp2` a genuine field where `invExt` never hits zero norm).
    2. `GENERATOR = 7` satisfies `7^((P-1)/2) ≡ P - 1 (mod P)` (non-square, required for order `P-1`).
    3. `7^(P-1) ≡ 1 (mod P)` (Fermat check on the Goldilocks prime). -/
theorem fp2_irreducible_euler :
    ((P - 7) ^ ((P - 1) / 2)) % P = P - 1 ∧
    (7 ^ ((P - 1) / 2)) % P = P - 1 ∧
    (7 ^ (P - 1)) % P = 1 := by
  rw [← powMod_eq_natPow (P - 7) ((P - 1) / 2) P (by decide),
      ← powMod_eq_natPow 7 ((P - 1) / 2) P (by decide),
      ← powMod_eq_natPow 7 (P - 1) P (by decide)]
  decide

/-- StarkVerifierV2 trace blinding & query-floor parameter check:
    - TRACE_LENGTH = 128 = 32 active Poseidon2 rows + 96 CSPRNG blinding rows
    - NUM_QUERIES = 36 < 96 blinding rows, leaving 91 degrees of freedom
    - MIN_UNIQUE_QUERIES = 28 enforced on-chain to prevent collision grinding. -/
def V2_TRACE_LEN : Nat := 128
def V2_ACTIVE_ROWS : Nat := 32
def V2_BLINDING_ROWS : Nat := 96
def V2_NUM_QUERIES : Nat := 36
def V2_MIN_UNIQUE_QUERIES : Nat := 28
def V2_MAX_PROOF_SIZE : Nat := 65536

theorem v2_zk_blinding_exceeds_queries :
    V2_ACTIVE_ROWS + V2_BLINDING_ROWS = V2_TRACE_LEN ∧
    V2_NUM_QUERIES < V2_BLINDING_ROWS ∧
    V2_MIN_UNIQUE_QUERIES < V2_NUM_QUERIES ∧
    V2_TRACE_LEN - 1 - V2_NUM_QUERIES = 91 := by decide

end ZkAceFormal.Goldilocks
