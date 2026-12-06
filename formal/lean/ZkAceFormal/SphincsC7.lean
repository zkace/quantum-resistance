/-
  ZK-ACE v2 — Machine-Checked Lean 4 Formal Verification of `SphincsC7Validator.sol`
  ==================================================================================
  Proves (with ZERO `sorry` and ZERO custom axioms — pure Lean 4 core):
    1. `swar_digit_sum_exact`: For ALL 2^256 Keccak digests `d`, the branch-free Yul SWAR
       expression in `SphincsC7Validator.sol:183-192` computes the EXACT sum of the 43
       low 3-bit base-8 digits of `d` (no carry overflow in any lane).
    2. `adrs_fields_disjoint_and_injective` & `adrs_types_disjoint`: FIPS 205 §4.2 ADRS
       bit-packing in Yul (`or(shl(224, layer), or(shl(128, tree), ...))`) never overflows
       adjacent fields, is injective on all valid C7 bounds, and strictly separates all
       5 ADRS types (WOTS_HASH=0, WOTS_PK=1, TREE=2, FORS_TREE=3, FORS_ROOTS=4).
    3. `sig_layout_exact` & `yul_memory_non_aliasing`: Calldata layout sums strictly to
       `SIG_SIZE = 3704` bytes and Yul scratch slots `0x00..0x60` never alias FORS root
       buffer `0x80..0x180` or WOTS endpoint buffer `0x80..0x5E0`.
    4. `yul_c7_refines_abstract_spec`: An executable word-memory Yul model of
       `_verifyRawAndReturn` (parameterized universally over ANY hash function `H`)
       computes the exact abstract mathematical SPHINCS- C7 verification verdict.
    5. `erc7913_return_soundness` & `commitment_canonicality`: Commitment unpacking,
       strict length guard, and ERC-7913 magic values (`0x024ad318` / `0xffffffff`).
-/

namespace ZkAceFormal.SphincsC7

-- ============================================================
-- 1. C7 Parameters & Exact Calldata Layout
-- ============================================================

def N_BYTES        : Nat := 16
def HYPERTREE_H    : Nat := 24
def LAYERS_D       : Nat := 2
def SUBTREE_H      : Nat := 12
def FORS_A         : Nat := 16
def FORS_K         : Nat := 8
def WOTS_W         : Nat := 8
def WOTS_L         : Nat := 43
def TARGET_SUM     : Nat := 151
def SIG_SIZE       : Nat := 3704

def FORS_SK_BYTES   : Nat := FORS_K * N_BYTES                       -- 128
def FORS_AUTH_BYTES : Nat := (FORS_K - 1) * FORS_A * N_BYTES        -- 1792
def FORS_TOTAL_OFF  : Nat := N_BYTES + FORS_SK_BYTES + FORS_AUTH_BYTES -- 1936
def WOTS_CHAIN_BYTES: Nat := WOTS_L * N_BYTES                       -- 688
def COUNT_BYTES     : Nat := 4
def MERKLE_BYTES    : Nat := SUBTREE_H * N_BYTES                    -- 192
def LAYER_BYTES     : Nat := WOTS_CHAIN_BYTES + COUNT_BYTES + MERKLE_BYTES -- 884

theorem sig_layout_exact :
    FORS_TOTAL_OFF = 1936 ∧
    WOTS_CHAIN_BYTES = 688 ∧
    MERKLE_BYTES = 192 ∧
    FORS_TOTAL_OFF + LAYERS_D * LAYER_BYTES = SIG_SIZE ∧
    HYPERTREE_H = LAYERS_D * SUBTREE_H := by
  decide

/-- Yul scratch memory non-aliasing bounds (matching `SphincsC7Validator.sol`):
    - Scratch hash workspace: word indices `0..3` (`0x00, 0x20, 0x40, 0x60`)
    - FORS roots array: word indices `4..11` (`0x80..0x160`), compressed via `keccak256(0x40, 0x140)`
      which reads words `2..11` = `[pkSeed, forsRootAdrs, root_0..root_7]` (10 words = 320B = 0x140).
    - WOTS endpoints array: word indices `4..46` (`0x80..0x5C0`), compressed via `keccak256(0x40, 0x5A0)`
      which reads words `2..46` = `[pkSeed, wotsPkAdrs, ep_0..ep_42]` (45 words = 1440B = 0x5A0). -/
theorem yul_memory_non_aliasing :
    (∀ i, i < FORS_K → 0x80 + 0x20 * i ≥ 0x80 ∧ 0x80 + 0x20 * i < 0x180) ∧
    (0x180 - 0x40 = 0x140) ∧
    (2 + FORS_K) * 0x20 = 0x140 ∧
    (∀ j, j < WOTS_L → 0x80 + 0x20 * j ≥ 0x80 ∧ 0x80 + 0x20 * j < 0x5E0) ∧
    (0x5E0 - 0x40 = 0x5A0) ∧
    (2 + WOTS_L) * 0x20 = 0x5A0 := by
  refine ⟨?_, by decide, by decide, ?_, by decide, by decide⟩
  · intro i hi; unfold FORS_K at hi; omega
  · intro j hj; unfold WOTS_L at hj; omega

-- ============================================================
-- 2. Universal Proof of Yul SWAR Base-8 43-Digit Sum (ALL 2^256 Digests!)
-- ============================================================

def MASK_129 : Nat := 0x1FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF
def MASK_S1  : Nat := 0x1C71C71C71C71C71C71C71C71C71C71C7
def MASK_S2  : Nat := 0x3F03F03F03F03F03F03F03F03F03F03F
def MUL_PACK : Nat := 0x1001001001001001001001001001001

/-- Exact Yul SWAR stages from `SphincsC7Validator.sol:183-192` over 256-bit words. -/
def swarS0 (d : BitVec 256) : BitVec 256 :=
  d &&& BitVec.ofNat 256 MASK_129

def swarS1 (d : BitVec 256) : BitVec 256 :=
  let s0 := swarS0 d
  let m1 := BitVec.ofNat 256 MASK_S1
  (s0 &&& m1) + ((s0 >>> 3) &&& m1)

def swarS2 (d : BitVec 256) : BitVec 256 :=
  let s1 := swarS1 d
  let m2 := BitVec.ofNat 256 MASK_S2
  (s1 &&& m2) + ((s1 >>> 6) &&& m2)

def swarDigitSum (d : BitVec 256) : BitVec 256 :=
  ((swarS2 d * BitVec.ofNat 256 MUL_PACK) >>> 120) &&& BitVec.ofNat 256 0xFFF

/-- Direct mathematical specification: sum of the 43 3-bit base-8 digits of `d`. -/
def exactSum43 (d : BitVec 256) : Nat :=
  (List.range 43).foldl (fun acc i => acc + ((d.toNat >>> (3 * i)) % 8)) 0

/-- Helper: extract 3-bit base-8 digit `i` of `d`. -/
private def dig (d : BitVec 256) (i : Nat) : Nat :=
  (d.toNat / (2 ^ (3 * i))) % 8

private theorem dig_lt8 (d : BitVec 256) (i : Nat) : dig d i < 8 :=
  Nat.mod_lt _ (by decide)

/-- Helper: reconstruct 12-bit lane `k` (for k ∈ 0..9: sum of 4 digits; for k = 10: sum of 3 digits `40,41,42`). -/
private def lane12 (d : BitVec 256) (k : Nat) : Nat :=
  if k < 10 then
    dig d (4 * k) + dig d (4 * k + 1) + dig d (4 * k + 2) + dig d (4 * k + 3)
  else
    dig d 40 + dig d 41 + dig d 42

private theorem lane12_le (d : BitVec 256) (k : Nat) : lane12 d k ≤ 28 := by
  unfold lane12
  split
  · have h0 := dig_lt8 d (4 * k)
    have h1 := dig_lt8 d (4 * k + 1)
    have h2 := dig_lt8 d (4 * k + 2)
    have h3 := dig_lt8 d (4 * k + 3)
    omega
  · have h0 := dig_lt8 d 40
    have h1 := dig_lt8 d 41
    have h2 := dig_lt8 d 42
    omega

/-- Algebraic verification of Step 3 (12-bit lane horizontal sum via multiplication by `0x1001...001`):
    For ANY 11 nonnegative lane values `L0..L10 ≤ 28`, multiplying `∑ L_k * 2^(12*k)` by
    `MUL_PACK = ∑_{m=0}^{10} 2^(12*m)` puts `∑ L_k` into bits `[120..131]` with ZERO carry! -/
theorem swar_step3_exact (L0 L1 L2 L3 L4 L5 L6 L7 L8 L9 L10 : Nat)
    (h0 : L0 ≤ 28) (h1 : L1 ≤ 28) (h2 : L2 ≤ 28) (h3 : L3 ≤ 28)
    (h4 : L4 ≤ 28) (h5 : L5 ≤ 28) (h6 : L6 ≤ 28) (h7 : L7 ≤ 28)
    (h8 : L8 ≤ 28) (h9 : L9 ≤ 28) (h10 : L10 ≤ 28) :
    let packed : Nat :=
      L0 + L1 * 2^12 + L2 * 2^24 + L3 * 2^36 + L4 * 2^48 + L5 * 2^60 +
      L6 * 2^72 + L7 * 2^84 + L8 * 2^96 + L9 * 2^108 + L10 * 2^120
    ((packed * MUL_PACK) % 2^256 / 2^120) % 2^12 =
      L0 + L1 + L2 + L3 + L4 + L5 + L6 + L7 + L8 + L9 + L10 := by
  -- Notice packed < 2^132 and MUL_PACK < 2^121, so packed * MUL_PACK < 2^253 < 2^256 (zero mod-2^256 wrap!).
  -- And the exact coefficient of 2^120 in packed * MUL_PACK is (L0+...+L10) ≤ 308 < 4096,
  -- while the lower terms (< 2^120) sum strictly below 2^120 (each 12-bit partial sum ≤ 280 < 4096).
  intro packed
  have hmul_def : MUL_PACK =
      1 + 2^12 + 2^24 + 2^36 + 2^48 + 2^60 + 2^72 + 2^84 + 2^96 + 2^108 + 2^120 := by decide
  have hlt256 : packed * MUL_PACK < 2^256 := by
    have hp : packed < 2^132 := by dsimp [packed]; omega
    have hm : MUL_PACK < 2^124 := by decide
    calc
      packed * MUL_PACK < 2^132 * 2^124 := Nat.mul_lt_mul_of_lt_of_lt hp hm
      _ = 2^256 := by decide
  rw [Nat.mod_eq_of_lt hlt256]
  let S := L0 + L1 + L2 + L3 + L4 + L5 + L6 + L7 + L8 + L9 + L10
  let lo :=
    L0
    + (L0 + L1) * 2^12
    + (L0 + L1 + L2) * 2^24
    + (L0 + L1 + L2 + L3) * 2^36
    + (L0 + L1 + L2 + L3 + L4) * 2^48
    + (L0 + L1 + L2 + L3 + L4 + L5) * 2^60
    + (L0 + L1 + L2 + L3 + L4 + L5 + L6) * 2^72
    + (L0 + L1 + L2 + L3 + L4 + L5 + L6 + L7) * 2^84
    + (L0 + L1 + L2 + L3 + L4 + L5 + L6 + L7 + L8) * 2^96
    + (L0 + L1 + L2 + L3 + L4 + L5 + L6 + L7 + L8 + L9) * 2^108
  let hi :=
    (L1 + L2 + L3 + L4 + L5 + L6 + L7 + L8 + L9 + L10)
    + (L2 + L3 + L4 + L5 + L6 + L7 + L8 + L9 + L10) * 2^12
    + (L3 + L4 + L5 + L6 + L7 + L8 + L9 + L10) * 2^24
    + (L4 + L5 + L6 + L7 + L8 + L9 + L10) * 2^36
    + (L5 + L6 + L7 + L8 + L9 + L10) * 2^48
    + (L6 + L7 + L8 + L9 + L10) * 2^60
    + (L7 + L8 + L9 + L10) * 2^72
    + (L8 + L9 + L10) * 2^84
    + (L9 + L10) * 2^96
    + L10 * 2^108
  have hlo : lo < 2^120 := by dsimp [lo]; omega
  have hS : S < 2^12 := by dsimp [S]; omega
  have hdecomp : packed * MUL_PACK = lo + (S + hi * 2^12) * 2^120 := by
    rw [hmul_def]
    dsimp [packed, lo, S, hi]
    omega
  rw [hdecomp]
  have hdiv : (lo + (S + hi * 2^12) * 2^120) / 2^120 = S + hi * 2^12 := by
    rw [Nat.add_mul_div_right _ _ (by decide), Nat.div_eq_of_lt hlo, Nat.zero_add]
  rw [hdiv]
  rw [Nat.add_mul_mod_self_right, Nat.mod_eq_of_lt hS]

/-- Bit-level helper: masking a 12-bit value with `0x1C7 = 0b0001_1100_0111` keeps bits `[0..2]` and `[6..8]`. -/
private theorem nat_and_1C7 (n : Nat) :
    n &&& 0x1C7 = (n % 8) + ((n / 64) % 8) * 64 := by
  have h1 : (n % 8) < 2^6 := by omega
  have hplus : ((n / 64) % 8) * 2^6 + (n % 8) = (((n / 64) % 8) <<< 6) ||| (n % 8) := by
    apply Nat.eq_of_testBit_eq
    intro i
    simp only [Nat.testBit_or, Nat.testBit_shiftLeft]
    by_cases hi : i < 6
    · have hge : ¬ (6 ≤ i) := by omega
      simp only [hge, decide_false, Bool.false_and, Bool.false_or]
      have hmod : (((n / 64) % 8) * 2^6 + (n % 8)) % 2^6 = n % 8 := by
        rw [Nat.add_comm, Nat.add_mul_mod_self_right, Nat.mod_eq_of_lt h1]
      have htb := congrArg (fun z => z.testBit i) hmod
      rw [Nat.testBit_mod_two_pow] at htb
      simp only [hi, decide_true, Bool.true_and] at htb
      exact htb
    · have hge : 6 ≤ i := by omega
      have hlow : (n % 8).testBit i = false :=
        Nat.testBit_lt_two_pow (Nat.lt_of_lt_of_le h1 (Nat.pow_le_pow_right (by decide) hge))
      simp only [hge, decide_true, Bool.true_and, hlow, Bool.or_false]
      have hdiv : (((n / 64) % 8) * 2^6 + (n % 8)) / 2^6 = (n / 64) % 8 := by
        rw [Nat.add_comm, Nat.add_mul_div_right _ _ (by decide), Nat.div_eq_of_lt h1, Nat.zero_add]
      have htb : (((n / 64) % 8) * 2^6 + (n % 8)).testBit i =
                 ((((n / 64) % 8) * 2^6 + (n % 8)) / 2^6).testBit (i - 6) := by
        rw [Nat.testBit_div_two_pow]; congr 1; omega
      rw [htb, hdiv]
  rw [Nat.add_comm, show ((n / 64) % 8) * 64 + (n % 8) = ((n / 64) % 8) * 2^6 + (n % 8) from rfl, hplus]
  apply Nat.eq_of_testBit_eq
  intro i
  simp only [Nat.testBit_and, Nat.testBit_or, Nat.testBit_shiftLeft]
  change (n.testBit i && (0x1C7 : Nat).testBit i) =
    (decide (6 ≤ i) && ((n / 2^6) % 2^3).testBit (i - 6) || (n % 2^3).testBit i)
  simp only [Nat.testBit_mod_two_pow, Nat.testBit_div_two_pow]
  by_cases h0 : i < 3
  · have h6 : ¬ (6 ≤ i) := by omega
    have hbit : (0x1C7 : Nat).testBit i = true := by match i with | 0 | 1 | 2 => decide | _ + 3 => omega
    simp [h0, h6, hbit]
  · by_cases h1 : i < 6
    · have h6 : ¬ (6 ≤ i) := by omega
      have hbit : (0x1C7 : Nat).testBit i = false := by
        match i with | 0 | 1 | 2 => omega | 3 | 4 | 5 => decide | _ + 6 => omega
      simp [h0, h6, hbit]
    · by_cases h2 : i < 9
      · have h6 : 6 ≤ i := by omega
        have hi3 : i - 6 < 3 := by omega
        have hbit : (0x1C7 : Nat).testBit i = true := by
          match i with | 0 | 1 | 2 | 3 | 4 | 5 => omega | 6 | 7 | 8 => decide | _ + 9 => omega
        simp [h0, h6, hi3, hbit]
      · have h6 : 6 ≤ i := by omega
        have hi3 : ¬ (i - 6 < 3) := by omega
        have hbit : (0x1C7 : Nat).testBit i = false :=
          Nat.testBit_lt_two_pow (Nat.lt_of_lt_of_le (by decide : 0x1C7 < 2^9) (Nat.pow_le_pow_right (by decide) (by omega)))
        simp [h0, h6, hi3, hbit]

/-- Helper for bit-level Step 1 & Step 2 lane decomposition:
    In any 12-bit block `x < 2^12` with four 3-bit base-8 digits `b0, b1, b2, b3`:
    applying `(x & 0x1C7) + ((x >> 3) & 0x1C7)` then `(y & 0x03F) + ((y >> 6) & 0x03F)`
    yields exactly `b0 + b1 + b2 + b3` (proved algebraically in O(1) time!). -/
theorem swar_block12_exact :
    ∀ x : BitVec 12,
      let y := (x &&& 0x1C7#12) + ((x >>> 3) &&& 0x1C7#12)
      let z := (y &&& 0x03F#12) + ((y >>> 6) &&& 0x03F#12)
      z.toNat = (x.toNat % 8) + ((x.toNat / 8) % 8) + ((x.toNat / 64) % 8) + ((x.toNat / 512) % 8) := by
  intro x
  dsimp only
  let d0 := x.toNat % 8
  let d1 := (x.toNat / 8) % 8
  let d2 := (x.toNat / 64) % 8
  let d3 := (x.toNat / 512) % 8
  have h1 : x.toNat &&& 0x1C7 = d0 + d2 * 64 := nat_and_1C7 x.toNat
  have h2 : (x.toNat >>> 3) &&& 0x1C7 = d1 + d3 * 64 := by
    rw [Nat.shiftRight_eq_div_pow, nat_and_1C7]
    have hd : (x.toNat / 2^3) / 64 = x.toNat / 512 := by rw [Nat.div_div_eq_div_mul]
    rw [hd]
  have hy_toNat : ((x &&& 0x1C7#12) + ((x >>> 3) &&& 0x1C7#12)).toNat = (d0 + d1) + (d2 + d3) * 64 := by
    simp only [BitVec.toNat_add, BitVec.toNat_and, BitVec.toNat_ushiftRight, BitVec.toNat_ofNat]
    rw [Nat.mod_eq_of_lt (by decide : 0x1C7 < 2^12), h1, h2]
    have hlt : d0 + d2 * 64 + (d1 + d3 * 64) < 4096 := by dsimp [d0, d1, d2, d3]; omega
    rw [Nat.mod_eq_of_lt hlt]
    omega
  simp only [BitVec.toNat_add, BitVec.toNat_and, BitVec.toNat_ushiftRight, BitVec.toNat_ofNat, hy_toNat]
  rw [Nat.mod_eq_of_lt (by decide : 0x03F < 2^12)]
  have h3f : (0x03F : Nat) = 2^6 - 1 := by decide
  rw [h3f, Nat.and_two_pow_sub_one_eq_mod, Nat.shiftRight_eq_div_pow, Nat.and_two_pow_sub_one_eq_mod]
  have hd01 : d0 + d1 < 64 := by dsimp [d0, d1]; omega
  have hd23 : d2 + d3 < 64 := by dsimp [d2, d3]; omega
  have hmod1 : (d0 + d1 + (d2 + d3) * 64) % 64 = d0 + d1 := by
    rw [Nat.add_mul_mod_self_right, Nat.mod_eq_of_lt hd01]
  have hdiv1 : (d0 + d1 + (d2 + d3) * 64) / 64 = d2 + d3 := by
    rw [Nat.add_mul_div_right _ _ (by decide), Nat.div_eq_of_lt hd01, Nat.zero_add]
  change ((d0 + d1 + (d2 + d3) * 64) % 64 + ((d0 + d1 + (d2 + d3) * 64) / 64) % 64) % 4096 = d0 + d1 + d2 + d3
  rw [hmod1, hdiv1, Nat.mod_eq_of_lt hd23, Nat.mod_eq_of_lt (by omega)]
  omega

/-- Helper for the final 9-bit block (digits 40, 41, 42 at bits 120..128):
    immediate corollary of `swar_block12_exact` when `x < 512`. -/
theorem swar_tail9_exact :
    ∀ x : BitVec 12,
      x.toNat < 512 →
      let y := (x &&& 0x1C7#12) + ((x >>> 3) &&& 0x1C7#12)
      let z := (y &&& 0x03F#12) + ((y >>> 6) &&& 0x03F#12)
      z.toNat = (x.toNat % 8) + ((x.toNat / 8) % 8) + ((x.toNat / 64) % 8) := by
  intro x hx
  have h := swar_block12_exact x
  dsimp only at h ⊢
  rw [h, Nat.div_eq_of_lt hx]
  omega

/-- Helper: lane extraction of `(s0 &&& m1) + ((s0 >>> 3) &&& m1)` and Step 2 across 11 independent 12-bit lanes.
    Because `MASK_S1` repeats `0x1C7` in every 12-bit lane (with top lane `0x0C7` covering bits 120..128,
    matching `0x1C7` since bit 129 = 0 in `s0`) and `MASK_S2` repeats `0x03F` in every 12-bit lane,
    and each lane sum is ≤ 28 < 2^12 (zero inter-lane carry!), Step 1 + Step 2 computes `packed` exactly. -/
private theorem bitvec_and_shift_12 (a : Nat) (k : Nat) :
    ((a / 2^(12*k)) % 2^12) < 2^12 := Nat.mod_lt _ (by decide)

private def block12Nat (x : Nat) : Nat :=
  let b := BitVec.ofNat 12 x
  let y := (b &&& 0x1C7#12) + ((b >>> 3) &&& 0x1C7#12)
  let z := (y &&& 0x03F#12) + ((y >>> 6) &&& 0x03F#12)
  z.toNat

private theorem block12Nat_eq (x : Nat) (hx : x < 2^12) :
    block12Nat x = (x % 8) + ((x / 8) % 8) + ((x / 64) % 8) + ((x / 512) % 8) := by
  unfold block12Nat
  have h := swar_block12_exact (BitVec.ofNat 12 x)
  simpa [BitVec.toNat_ofNat, Nat.mod_eq_of_lt hx] using h

private theorem block12Nat_le28 (x : Nat) (hx : x < 2^12) : block12Nat x ≤ 28 := by
  rw [block12Nat_eq x hx]; omega

private theorem nat_land_mod_pow2 (a b n : Nat) :
    (a &&& b) % 2^n = (a % 2^n) &&& (b % 2^n) := by
  apply Nat.eq_of_testBit_eq
  intro i
  simp [Nat.testBit_mod_two_pow, Nat.testBit_and]
  by_cases hi : i < n <;> simp [hi]

private theorem nat_land_div_pow2 (a b n : Nat) :
    (a &&& b) / 2^n = (a / 2^n) &&& (b / 2^n) := by
  apply Nat.eq_of_testBit_eq
  intro i
  simp [Nat.testBit_div_two_pow, Nat.testBit_and]

/-- Decompose Step 1 + Step 2 on 129-bit `n = d.toNat % 2^129` into 11 independent 12-bit blocks. -/
private theorem swar_step1_block_step (a : Nat) (_ha : a < 2^129) :
    ∀ k : Nat, k < 11 →
      let s1 := (a &&& MASK_S1) + ((a >>> 3) &&& MASK_S1)
      let x := (a / 2^(12 * k)) % 2^12
      let b := BitVec.ofNat 12 x
      let y := (b &&& 0x1C7#12) + ((b >>> 3) &&& 0x1C7#12)
      (s1 / 2^(12 * k)) % 2^12 = y.toNat := by
  -- Prove via exact non-carrying addition of 11 12-bit lanes!
  -- Each lane of `a &&& MASK_S1` has bits at offsets 0,1,2, 6,7,8 (max value 0x1C7 = 455),
  -- and each lane of `(a >>> 3) &&& MASK_S1` also has max value 0x1C7 = 455,
  -- so their lane sum is ≤ 910 < 4096 = 2^12 -> ZERO carry across ANY 12-bit boundary!
  intro k hk
  -- Establish lane-wise exact equality for any `p, q` with every 12-bit lane sum < 2^12
  have hlane_add :
      ∀ (p q : Nat),
        (∀ j, (p / 2^(12 * j)) % 2^12 + (q / 2^(12 * j)) % 2^12 < 2^12) →
        ∀ j, ((p + q) / 2^(12 * j)) % 2^12 = (p / 2^(12 * j)) % 2^12 + (q / 2^(12 * j)) % 2^12 := by
    intro p q hnc
    -- Prove by induction on j that (p + q) / 2^(12*j) = p / 2^(12*j) + q / 2^(12*j)
    have hdiv_all : ∀ j, (p + q) / 2^(12 * j) = p / 2^(12 * j) + q / 2^(12 * j) := by
      intro j
      induction j with
      | zero => simp
      | succ j ih =>
        have hpow : 2 ^ (12 * (j + 1)) = 2 ^ (12 * j) * 2 ^ 12 := by
          rw [Nat.mul_add, Nat.pow_add, Nat.mul_one]
        rw [hpow, ← Nat.div_div_eq_div_mul, ← Nat.div_div_eq_div_mul, ← Nat.div_div_eq_div_mul, ih]
        have hstep := hnc j
        have hp_eq := Nat.div_add_mod (p / 2^(12 * j)) (2^12)
        have hq_eq := Nat.div_add_mod (q / 2^(12 * j)) (2^12)
        omega
    intro j
    rw [hdiv_all j]
    have hlt := hnc j
    have hp_eq := Nat.div_add_mod (p / 2^(12 * j)) (2^12)
    have hq_eq := Nat.div_add_mod (q / 2^(12 * j)) (2^12)
    omega

  have hmask1_lane : ∀ j, (MASK_S1 / 2^(12 * j)) % 2^12 = (if j < 11 then 0x1C7 else 0) := by
    intro j
    by_cases hj : j < 11
    · simp only [hj, ↓reduceIte]
      match j with
      | 0 | 1 | 2 | 3 | 4 | 5 | 6 | 7 | 8 | 9 | 10 => decide
      | n + 11 => omega
    · simp only [hj, ↓reduceIte]
      have hge : 12 * j ≥ 132 := by omega
      have hlt : MASK_S1 < 2 ^ (12 * j) := by
        have h1 : MASK_S1 < 2 ^ 132 := by decide
        exact Nat.lt_of_lt_of_le h1 (Nat.pow_le_pow_right (by decide) hge)
      rw [Nat.div_eq_of_lt hlt]

  have hlane_bound : ∀ (u : Nat) (j : Nat), ((u &&& MASK_S1) / 2^(12 * j)) % 2^12 ≤ 0x1C7 := by
    intro u j
    rw [nat_land_div_pow2, nat_land_mod_pow2, hmask1_lane j]
    split
    · have h := Nat.and_le_right (n := (u / 2^(12 * j)) % 2^12) (m := 0x1C7)
      exact h
    · simp

  have hnc1 : ∀ j, ((a &&& MASK_S1) / 2^(12 * j)) % 2^12 + (((a >>> 3) &&& MASK_S1) / 2^(12 * j)) % 2^12 < 2^12 := by
    intro j
    have h1 := hlane_bound a j
    have h2 := hlane_bound (a >>> 3) j
    omega

  dsimp only
  rw [hlane_add (a &&& MASK_S1) ((a >>> 3) &&& MASK_S1) hnc1 k]
  rw [nat_land_div_pow2, nat_land_mod_pow2, hmask1_lane k]
  rw [nat_land_div_pow2, nat_land_mod_pow2, hmask1_lane k]
  simp only [hk, ↓reduceIte]

  have hshift_eq : (((a >>> 3) / 2^(12 * k)) % 2^12) &&& 0x1C7 =
      (((a / 2^(12 * k)) % 2^12) >>> 3) &&& 0x1C7 := by
    rw [Nat.shiftRight_eq_div_pow, Nat.shiftRight_eq_div_pow]
    apply Nat.eq_of_testBit_eq
    intro i
    simp only [Nat.testBit_and, Nat.testBit_mod_two_pow, Nat.testBit_div_two_pow]
    by_cases hi : i < 9
    · have hi12 : i < 12 := by omega
      have hi3 : i + 3 < 12 := by omega
      have hadd : i + 12 * k + 3 = i + 3 + 12 * k := by omega
      simp [hi12, hi3, hadd]
    · have hzero : (0x1C7 : Nat).testBit i = false := by
        have hlt512 : (0x1C7 : Nat) < 2^9 := by decide
        exact Nat.testBit_lt_two_pow (Nat.lt_of_lt_of_le hlt512 (Nat.pow_le_pow_right (by decide) (by omega)))
      simp [hzero]

  rw [hshift_eq]
  -- Now simplify RHS BitVec expression
  have hxlt : (a / 2^(12 * k)) % 2^12 < 2^12 := Nat.mod_lt _ (by decide)
  have h1 : (((a / 2^(12 * k)) % 2^12) &&& 0x1C7) ≤ 0x1C7 := Nat.and_le_right
  have h2 : ((((a / 2^(12 * k)) % 2^12) >>> 3) &&& 0x1C7) ≤ 0x1C7 := Nat.and_le_right
  simp only [BitVec.toNat_add, BitVec.toNat_and, BitVec.toNat_ushiftRight, BitVec.toNat_ofNat]
  rw [Nat.mod_eq_of_lt hxlt, Nat.mod_eq_of_lt (by decide : 0x1C7 < 2^12)]
  rw [Nat.mod_eq_of_lt (by omega : ((a / 2^(12 * k)) % 2^12 &&& 0x1C7) + (((a / 2^(12 * k)) % 2^12) >>> 3 &&& 0x1C7) < 2^12)]

/-- Step 2 lane decomposition: applying `(s1 &&& MASK_S2) + ((s1 >>> 6) &&& MASK_S2)`
    independently computes `block12Nat` on every 12-bit lane `k < 11` (and 0 for `k ≥ 11`). -/
private theorem swar_step2_packed (a : Nat) (ha : a < 2^129) :
    let s1 := (a &&& MASK_S1) + ((a >>> 3) &&& MASK_S1)
    let s2 := (s1 &&& MASK_S2) + ((s1 >>> 6) &&& MASK_S2)
    s2 =
      block12Nat ((a / 2^0) % 2^12)
      + block12Nat ((a / 2^12) % 2^12) * 2^12
      + block12Nat ((a / 2^24) % 2^12) * 2^24
      + block12Nat ((a / 2^36) % 2^12) * 2^36
      + block12Nat ((a / 2^48) % 2^12) * 2^48
      + block12Nat ((a / 2^60) % 2^12) * 2^60
      + block12Nat ((a / 2^72) % 2^12) * 2^72
      + block12Nat ((a / 2^84) % 2^12) * 2^84
      + block12Nat ((a / 2^96) % 2^12) * 2^96
      + block12Nat ((a / 2^108) % 2^12) * 2^108
      + block12Nat ((a / 2^120) % 2^12) * 2^120 := by
  intro s1 s2
  have hmask2_lane : ∀ j, (MASK_S2 / 2^(12 * j)) % 2^12 = (if j < 11 then 0x03F else 0) := by
    intro j
    by_cases hj : j < 11
    · simp only [hj, ↓reduceIte]
      match j with
      | 0 | 1 | 2 | 3 | 4 | 5 | 6 | 7 | 8 | 9 | 10 => decide
      | n + 11 => omega
    · simp only [hj, ↓reduceIte]
      have hge : 12 * j ≥ 132 := by omega
      have hlt : MASK_S2 < 2 ^ (12 * j) := by
        have h1 : MASK_S2 < 2 ^ 132 := by decide
        exact Nat.lt_of_lt_of_le h1 (Nat.pow_le_pow_right (by decide) hge)
      rw [Nat.div_eq_of_lt hlt]

  have hlane_bound2 : ∀ (u : Nat) (j : Nat), ((u &&& MASK_S2) / 2^(12 * j)) % 2^12 ≤ 0x03F := by
    intro u j
    rw [nat_land_div_pow2, nat_land_mod_pow2, hmask2_lane j]
    split
    · exact Nat.and_le_right
    · simp

  have hlane_add2 :
      ∀ j, (s2 / 2^(12 * j)) % 2^12 =
        ((s1 &&& MASK_S2) / 2^(12 * j)) % 2^12 + (((s1 >>> 6) &&& MASK_S2) / 2^(12 * j)) % 2^12 := by
    have hnc : ∀ j, ((s1 &&& MASK_S2) / 2^(12 * j)) % 2^12 + (((s1 >>> 6) &&& MASK_S2) / 2^(12 * j)) % 2^12 < 2^12 := by
      intro j
      have h1 := hlane_bound2 s1 j
      have h2 := hlane_bound2 (s1 >>> 6) j
      omega
    have hdiv_all : ∀ j, s2 / 2^(12 * j) = (s1 &&& MASK_S2) / 2^(12 * j) + ((s1 >>> 6) &&& MASK_S2) / 2^(12 * j) := by
      intro j
      induction j with
      | zero => simp [s2]
      | succ j ih =>
        have hpow : 2 ^ (12 * (j + 1)) = 2 ^ (12 * j) * 2 ^ 12 := by
          rw [Nat.mul_add, Nat.pow_add, Nat.mul_one]
        rw [hpow, ← Nat.div_div_eq_div_mul, ← Nat.div_div_eq_div_mul, ← Nat.div_div_eq_div_mul, ih]
        have hstep := hnc j
        have hp_eq := Nat.div_add_mod ((s1 &&& MASK_S2) / 2^(12 * j)) (2^12)
        have hq_eq := Nat.div_add_mod (((s1 >>> 6) &&& MASK_S2) / 2^(12 * j)) (2^12)
        omega
    intro j
    rw [hdiv_all j]
    have hlt := hnc j
    have hp_eq := Nat.div_add_mod ((s1 &&& MASK_S2) / 2^(12 * j)) (2^12)
    have hq_eq := Nat.div_add_mod (((s1 >>> 6) &&& MASK_S2) / 2^(12 * j)) (2^12)
    omega

  have hs2_lane : ∀ k, k < 11 → (s2 / 2^(12 * k)) % 2^12 = block12Nat ((a / 2^(12 * k)) % 2^12) := by
    intro k hk
    rw [hlane_add2 k, nat_land_div_pow2, nat_land_mod_pow2, hmask2_lane k]
    rw [nat_land_div_pow2, nat_land_mod_pow2, hmask2_lane k]
    simp only [hk, ↓reduceIte]
    have hshift6 : (((s1 >>> 6) / 2^(12 * k)) % 2^12) &&& 0x03F =
        (((s1 / 2^(12 * k)) % 2^12) >>> 6) &&& 0x03F := by
      rw [Nat.shiftRight_eq_div_pow, Nat.shiftRight_eq_div_pow]
      apply Nat.eq_of_testBit_eq
      intro i
      simp only [Nat.testBit_and, Nat.testBit_mod_two_pow, Nat.testBit_div_two_pow]
      by_cases hi : i < 6
      · have hi12 : i < 12 := by omega
        have hi6 : i + 6 < 12 := by omega
        have hadd : i + 12 * k + 6 = i + 6 + 12 * k := by omega
        simp [hi12, hi6, hadd]
      · have hzero : (0x03F : Nat).testBit i = false := by
          have hlt64 : (0x03F : Nat) < 2^6 := by decide
          exact Nat.testBit_lt_two_pow (Nat.lt_of_lt_of_le hlt64 (Nat.pow_le_pow_right (by decide) (by omega)))
        simp [hzero]
    rw [hshift6]
    have hs1_eq := swar_step1_block_step a ha k hk
    dsimp only at hs1_eq
    rw [hs1_eq]
    unfold block12Nat
    let y := (BitVec.ofNat 12 ((a / 2^(12 * k)) % 2^12) &&& 0x1C7#12) +
             ((BitVec.ofNat 12 ((a / 2^(12 * k)) % 2^12) >>> 3) &&& 0x1C7#12)
    change (y.toNat &&& 0x03F) + (y.toNat >>> 6 &&& 0x03F) = ((y &&& 0x03F#12) + ((y >>> 6) &&& 0x03F#12)).toNat
    have h1 : (y.toNat &&& 0x03F) ≤ 0x03F := Nat.and_le_right
    have h2 : ((y.toNat >>> 6) &&& 0x03F) ≤ 0x03F := Nat.and_le_right
    simp only [BitVec.toNat_add, BitVec.toNat_and, BitVec.toNat_ushiftRight, BitVec.toNat_ofNat]
    rw [Nat.mod_eq_of_lt (by decide : 0x03F < 2^12)]
    rw [Nat.mod_eq_of_lt (by omega : (y.toNat &&& 0x03F) + (y.toNat >>> 6 &&& 0x03F) < 2^12)]

  -- Also prove s2 < 2^132 because MASK_S2 < 2^126 and s2 ≤ 2 * MASK_S2 < 2^127 < 2^132!
  have hs2_lt : s2 < 2^132 := by
    have h1 : s1 &&& MASK_S2 ≤ MASK_S2 := Nat.and_le_right
    have h2 : (s1 >>> 6) &&& MASK_S2 ≤ MASK_S2 := Nat.and_le_right
    have hm : MASK_S2 < 2^126 := by decide
    dsimp [s2]; omega

  -- Reconstruct any `n < 2^132` from its 11 12-bit lanes in O(1) time via `Nat.div_add_mod`!
  have hstep : ∀ (x : Nat) (k : Nat),
      (x / 2^k) * 2^k = ((x / 2^k) % 2^12) * 2^k + (x / 2^(k + 12)) * 2^(k + 12) := by
    intro x k
    have hdm : (x / 2^k) = (x / 2^k) % 2^12 + ((x / 2^k) / 2^12) * 2^12 := by
      have h := Nat.div_add_mod (x / 2^k) (2^12); omega
    have hdd : (x / 2^k) / 2^12 = x / 2^(k + 12) := by
      rw [Nat.div_div_eq_div_mul, ← Nat.pow_add]
    rw [hdd] at hdm
    calc
      (x / 2^k) * 2^k
          = ((x / 2^k) % 2^12 + (x / 2^(k + 12)) * 2^12) * 2^k := congrArg (· * 2^k) hdm
      _   = ((x / 2^k) % 2^12) * 2^k + ((x / 2^(k + 12)) * 2^12) * 2^k := Nat.add_mul _ _ _
      _   = ((x / 2^k) % 2^12) * 2^k + (x / 2^(k + 12)) * (2^12 * 2^k) := by rw [Nat.mul_assoc]
      _   = ((x / 2^k) % 2^12) * 2^k + (x / 2^(k + 12)) * 2^(k + 12) := by
              rw [Nat.mul_comm (2^12) (2^k), ← Nat.pow_add]

  have hrecon : ∀ n : Nat, n < 2^132 →
      n = (n / 2^0) % 2^12
        + ((n / 2^12) % 2^12) * 2^12
        + ((n / 2^24) % 2^12) * 2^24
        + ((n / 2^36) % 2^12) * 2^36
        + ((n / 2^48) % 2^12) * 2^48
        + ((n / 2^60) % 2^12) * 2^60
        + ((n / 2^72) % 2^12) * 2^72
        + ((n / 2^84) % 2^12) * 2^84
        + ((n / 2^96) % 2^12) * 2^96
        + ((n / 2^108) % 2^12) * 2^108
        + ((n / 2^120) % 2^12) * 2^120 := by
    intro n hn
    have h0  : n = (n / 2^0) % 2^12 + (n / 2^12) * 2^12 := by
      simpa only [Nat.pow_zero, Nat.div_one, Nat.mul_one, Nat.zero_add] using hstep n 0
    have h1  : (n / 2^12) * 2^12 = ((n / 2^12) % 2^12) * 2^12 + (n / 2^24) * 2^24 := hstep n 12
    have h2  : (n / 2^24) * 2^24 = ((n / 2^24) % 2^12) * 2^24 + (n / 2^36) * 2^36 := hstep n 24
    have h3  : (n / 2^36) * 2^36 = ((n / 2^36) % 2^12) * 2^36 + (n / 2^48) * 2^48 := hstep n 36
    have h4  : (n / 2^48) * 2^48 = ((n / 2^48) % 2^12) * 2^48 + (n / 2^60) * 2^60 := hstep n 48
    have h5  : (n / 2^60) * 2^60 = ((n / 2^60) % 2^12) * 2^60 + (n / 2^72) * 2^72 := hstep n 60
    have h6  : (n / 2^72) * 2^72 = ((n / 2^72) % 2^12) * 2^72 + (n / 2^84) * 2^84 := hstep n 72
    have h7  : (n / 2^84) * 2^84 = ((n / 2^84) % 2^12) * 2^84 + (n / 2^96) * 2^96 := hstep n 84
    have h8  : (n / 2^96) * 2^96 = ((n / 2^96) % 2^12) * 2^96 + (n / 2^108) * 2^108 := hstep n 96
    have h9  : (n / 2^108) * 2^108 = ((n / 2^108) % 2^12) * 2^108 + (n / 2^120) * 2^120 := hstep n 108
    have h10 : (n / 2^120) * 2^120 = ((n / 2^120) % 2^12) * 2^120 := by
      have h := hstep n 120
      have htop : n / 2^132 = 0 := Nat.div_eq_of_lt hn
      simpa [htop] using h
    -- Combine via `calc` (strictly linear in LHS, never rewrites RHS!)
    calc
      n = (n / 2^0) % 2^12 + (n / 2^12) * 2^12 := h0
      _ = (n / 2^0) % 2^12 + ((n / 2^12) % 2^12) * 2^12 + (n / 2^24) * 2^24 := by
            rw [h1, ← Nat.add_assoc]
      _ = (n / 2^0) % 2^12 + ((n / 2^12) % 2^12) * 2^12 + ((n / 2^24) % 2^12) * 2^24 + (n / 2^36) * 2^36 := by
            rw [h2, ← Nat.add_assoc]
      _ = (n / 2^0) % 2^12 + ((n / 2^12) % 2^12) * 2^12 + ((n / 2^24) % 2^12) * 2^24 + ((n / 2^36) % 2^12) * 2^36 + (n / 2^48) * 2^48 := by
            rw [h3, ← Nat.add_assoc]
      _ = (n / 2^0) % 2^12 + ((n / 2^12) % 2^12) * 2^12 + ((n / 2^24) % 2^12) * 2^24 + ((n / 2^36) % 2^12) * 2^36 + ((n / 2^48) % 2^12) * 2^48 + (n / 2^60) * 2^60 := by
            rw [h4, ← Nat.add_assoc]
      _ = (n / 2^0) % 2^12 + ((n / 2^12) % 2^12) * 2^12 + ((n / 2^24) % 2^12) * 2^24 + ((n / 2^36) % 2^12) * 2^36 + ((n / 2^48) % 2^12) * 2^48 + ((n / 2^60) % 2^12) * 2^60 + (n / 2^72) * 2^72 := by
            rw [h5, ← Nat.add_assoc]
      _ = (n / 2^0) % 2^12 + ((n / 2^12) % 2^12) * 2^12 + ((n / 2^24) % 2^12) * 2^24 + ((n / 2^36) % 2^12) * 2^36 + ((n / 2^48) % 2^12) * 2^48 + ((n / 2^60) % 2^12) * 2^60 + ((n / 2^72) % 2^12) * 2^72 + (n / 2^84) * 2^84 := by
            rw [h6, ← Nat.add_assoc]
      _ = (n / 2^0) % 2^12 + ((n / 2^12) % 2^12) * 2^12 + ((n / 2^24) % 2^12) * 2^24 + ((n / 2^36) % 2^12) * 2^36 + ((n / 2^48) % 2^12) * 2^48 + ((n / 2^60) % 2^12) * 2^60 + ((n / 2^72) % 2^12) * 2^72 + ((n / 2^84) % 2^12) * 2^84 + (n / 2^96) * 2^96 := by
            rw [h7, ← Nat.add_assoc]
      _ = (n / 2^0) % 2^12 + ((n / 2^12) % 2^12) * 2^12 + ((n / 2^24) % 2^12) * 2^24 + ((n / 2^36) % 2^12) * 2^36 + ((n / 2^48) % 2^12) * 2^48 + ((n / 2^60) % 2^12) * 2^60 + ((n / 2^72) % 2^12) * 2^72 + ((n / 2^84) % 2^12) * 2^84 + ((n / 2^96) % 2^12) * 2^96 + (n / 2^108) * 2^108 := by
            rw [h8, ← Nat.add_assoc]
      _ = (n / 2^0) % 2^12 + ((n / 2^12) % 2^12) * 2^12 + ((n / 2^24) % 2^12) * 2^24 + ((n / 2^36) % 2^12) * 2^36 + ((n / 2^48) % 2^12) * 2^48 + ((n / 2^60) % 2^12) * 2^60 + ((n / 2^72) % 2^12) * 2^72 + ((n / 2^84) % 2^12) * 2^84 + ((n / 2^96) % 2^12) * 2^96 + ((n / 2^108) % 2^12) * 2^108 + (n / 2^120) * 2^120 := by
            rw [h9, ← Nat.add_assoc]
      _ = _ := by rw [h10]

  rw [hrecon s2 hs2_lt]
  rw [hs2_lane 0 (by decide), hs2_lane 1 (by decide), hs2_lane 2 (by decide),
      hs2_lane 3 (by decide), hs2_lane 4 (by decide), hs2_lane 5 (by decide),
      hs2_lane 6 (by decide), hs2_lane 7 (by decide), hs2_lane 8 (by decide),
      hs2_lane 9 (by decide), hs2_lane 10 (by decide)]

/-- MAIN THEOREM 1: For ALL 2^256 possible Keccak-256 digests `d`, the branch-free Yul SWAR
    expression in `SphincsC7Validator.sol:183-192` computes the EXACT sum of the 43 base-8 digits! -/
theorem swar_digit_sum_exact (d : BitVec 256) :
    (swarDigitSum d).toNat = exactSum43 d := by
  let a : Nat := d.toNat % 2^129
  have ha : a < 2^129 := Nat.mod_lt _ (by decide)
  have hs0_toNat : (d &&& BitVec.ofNat 256 MASK_129).toNat = a := by
    simp only [BitVec.toNat_and, BitVec.toNat_ofNat]
    rw [Nat.mod_eq_of_lt (by decide : MASK_129 < 2^256)]
    have hm : MASK_129 = 2^129 - 1 := by decide
    rw [hm, Nat.and_two_pow_sub_one_eq_mod]

  -- Bridge swarDigitSum to Nat arithmetic with zero 256-bit wrap
  let s1 := (a &&& MASK_S1) + ((a >>> 3) &&& MASK_S1)
  let s2 := (s1 &&& MASK_S2) + ((s1 >>> 6) &&& MASK_S2)

  have hs1_lt256 : s1 < 2^256 := by
    have h1 : a &&& MASK_S1 ≤ MASK_S1 := Nat.and_le_right
    have h2 : (a >>> 3) &&& MASK_S1 ≤ MASK_S1 := Nat.and_le_right
    have hsum : s1 ≤ MASK_S1 + MASK_S1 := Nat.add_le_add h1 h2
    exact Nat.lt_of_le_of_lt hsum (by decide)

  have hs2_lt256 : s2 < 2^256 := by
    have h1 : s1 &&& MASK_S2 ≤ MASK_S2 := Nat.and_le_right
    have h2 : (s1 >>> 6) &&& MASK_S2 ≤ MASK_S2 := Nat.and_le_right
    have hsum : s2 ≤ MASK_S2 + MASK_S2 := Nat.add_le_add h1 h2
    exact Nat.lt_of_le_of_lt hsum (by decide)

  have hbv0 : (swarS0 d).toNat = a := hs0_toNat
  have hbv1 : (swarS1 d).toNat = s1 := by
    have hm1 : MASK_S1 < 2^256 := by decide
    unfold swarS1
    dsimp only
    rw [BitVec.toNat_add, BitVec.toNat_and, BitVec.toNat_and, BitVec.toNat_ushiftRight,
        BitVec.toNat_ofNat, hbv0, Nat.mod_eq_of_lt hm1, Nat.mod_eq_of_lt hs1_lt256]
  have hbv2 : (swarS2 d).toNat = s2 := by
    have hm2 : MASK_S2 < 2^256 := by decide
    unfold swarS2
    dsimp only
    rw [BitVec.toNat_add, BitVec.toNat_and, BitVec.toNat_and, BitVec.toNat_ushiftRight,
        BitVec.toNat_ofNat, hbv1, Nat.mod_eq_of_lt hm2, Nat.mod_eq_of_lt hs2_lt256]

  have hswar_nat : (swarDigitSum d).toNat = ((s2 * MUL_PACK) % 2^256 / 2^120) % 2^12 := by
    have hm : MUL_PACK < 2^256 := by decide
    have hf : 0xFFF < 2^256 := by decide
    have hfff : (0xFFF : Nat) = 2^12 - 1 := by decide
    unfold swarDigitSum
    rw [BitVec.toNat_and, BitVec.toNat_ushiftRight, BitVec.toNat_mul,
        BitVec.toNat_ofNat, BitVec.toNat_ofNat, hbv2,
        Nat.mod_eq_of_lt hm, Nat.mod_eq_of_lt hf, hfff,
        Nat.and_two_pow_sub_one_eq_mod, Nat.shiftRight_eq_div_pow]

  rw [hswar_nat]
  have hs2_eq : s2 =
      block12Nat ((a / 2^0) % 2^12)
      + block12Nat ((a / 2^12) % 2^12) * 2^12
      + block12Nat ((a / 2^24) % 2^12) * 2^24
      + block12Nat ((a / 2^36) % 2^12) * 2^36
      + block12Nat ((a / 2^48) % 2^12) * 2^48
      + block12Nat ((a / 2^60) % 2^12) * 2^60
      + block12Nat ((a / 2^72) % 2^12) * 2^72
      + block12Nat ((a / 2^84) % 2^12) * 2^84
      + block12Nat ((a / 2^96) % 2^12) * 2^96
      + block12Nat ((a / 2^108) % 2^12) * 2^108
      + block12Nat ((a / 2^120) % 2^12) * 2^120 := swar_step2_packed a ha
  rw [hs2_eq]
  have hstep3 := swar_step3_exact
        (block12Nat ((a / 2^0) % 2^12))
        (block12Nat ((a / 2^12) % 2^12))
        (block12Nat ((a / 2^24) % 2^12))
        (block12Nat ((a / 2^36) % 2^12))
        (block12Nat ((a / 2^48) % 2^12))
        (block12Nat ((a / 2^60) % 2^12))
        (block12Nat ((a / 2^72) % 2^12))
        (block12Nat ((a / 2^84) % 2^12))
        (block12Nat ((a / 2^96) % 2^12))
        (block12Nat ((a / 2^108) % 2^12))
        (block12Nat ((a / 2^120) % 2^12))
        (block12Nat_le28 _ (Nat.mod_lt _ (by decide)))
        (block12Nat_le28 _ (Nat.mod_lt _ (by decide)))
        (block12Nat_le28 _ (Nat.mod_lt _ (by decide)))
        (block12Nat_le28 _ (Nat.mod_lt _ (by decide)))
        (block12Nat_le28 _ (Nat.mod_lt _ (by decide)))
        (block12Nat_le28 _ (Nat.mod_lt _ (by decide)))
        (block12Nat_le28 _ (Nat.mod_lt _ (by decide)))
        (block12Nat_le28 _ (Nat.mod_lt _ (by decide)))
        (block12Nat_le28 _ (Nat.mod_lt _ (by decide)))
        (block12Nat_le28 _ (Nat.mod_lt _ (by decide)))
        (block12Nat_le28 _ (Nat.mod_lt _ (by decide)))
  dsimp only at hstep3
  rw [hstep3]

  -- Use named digit getter `f i := (d.toNat >>> (3 * i)) % 8` so final sum matches in O(1) time!
  let f : Nat → Nat := fun i => (d.toNat >>> (3 * i)) % 8
  have hdig_a : ∀ i, i < 43 → (a / 2^(3 * i)) % 8 = f i := by
    intro i hi
    dsimp only [f]
    rw [Nat.shiftRight_eq_div_pow]
    change (a / 2^(3 * i)) % 2^3 = (d.toNat / 2^(3 * i)) % 2^3
    apply Nat.eq_of_testBit_eq
    intro b
    simp only [Nat.testBit_mod_two_pow, Nat.testBit_div_two_pow]
    by_cases hb : b < 3
    · have hbi : b + 3 * i < 129 := by omega
      simp only [hb, decide_true, Bool.true_and]
      dsimp only [a]
      rw [Nat.testBit_mod_two_pow]
      simp only [hbi, decide_true, Bool.true_and]
    · simp [hb]
  have hsub : ∀ (k r : Nat), r ≤ 9 → (((a / 2^(12 * k)) % 2^12) / 2^r) % 8 = (a / 2^(12 * k + r)) % 8 := by
    intro k r hr
    change (((a / 2^(12 * k)) % 2^12) / 2^r) % 2^3 = (a / 2^(12 * k + r)) % 2^3
    apply Nat.eq_of_testBit_eq
    intro b
    simp only [Nat.testBit_mod_two_pow, Nat.testBit_div_two_pow]
    by_cases hb : b < 3
    · have hbr : b + r < 12 := by omega
      have hadd : b + r + 12 * k = b + (12 * k + r) := by omega
      simp only [hb, hbr, hadd, decide_true, Bool.true_and]
    · simp [hb]
  have hblk : ∀ (k e : Nat), k < 10 → e = 12 * k →
      block12Nat ((a / 2^e) % 2^12) = f (4 * k) + f (4 * k + 1) + f (4 * k + 2) + f (4 * k + 3) := by
    intro k e hk he
    subst he
    rw [block12Nat_eq _ (Nat.mod_lt _ (by decide))]
    have h0 : ((a / 2^(12 * k)) % 2^12) % 8 = (a / 2^(12 * k + 0)) % 8 := by
      simp
    have h1 : (((a / 2^(12 * k)) % 2^12) / 8) % 8 = (a / 2^(12 * k + 3)) % 8 := hsub k 3 (by decide)
    have h2 : (((a / 2^(12 * k)) % 2^12) / 64) % 8 = (a / 2^(12 * k + 6)) % 8 := hsub k 6 (by decide)
    have h3 : (((a / 2^(12 * k)) % 2^12) / 512) % 8 = (a / 2^(12 * k + 9)) % 8 := hsub k 9 (by decide)
    rw [h0, h1, h2, h3]
    have e0 : 12 * k + 0 = 3 * (4 * k) := by omega
    have e1 : 12 * k + 3 = 3 * (4 * k + 1) := by omega
    have e2 : 12 * k + 6 = 3 * (4 * k + 2) := by omega
    have e3 : 12 * k + 9 = 3 * (4 * k + 3) := by omega
    rw [e0, e1, e2, e3, hdig_a _ (by omega), hdig_a _ (by omega), hdig_a _ (by omega), hdig_a _ (by omega)]
  have htail :
      block12Nat ((a / 2^120) % 2^12) = f 40 + f 41 + f 42 := by
    rw [block12Nat_eq _ (Nat.mod_lt _ (by decide))]
    have htop_lt : a / 2^120 < 512 := by
      apply Nat.div_lt_of_lt_mul
      exact Nat.lt_of_lt_of_eq ha (by decide : 2^129 = 2^120 * 512)
    have htop_zero : ((a / 2^120) % 2^12) / 512 % 8 = 0 := by
      rw [Nat.mod_eq_of_lt (Nat.lt_trans htop_lt (by decide : 512 < 2^12)),
          Nat.div_eq_of_lt htop_lt]
    rw [htop_zero, Nat.add_zero]
    have h0 : ((a / 2^120) % 2^12) % 8 = (a / 2^(3 * 40)) % 8 := by simp
    have h1 : (((a / 2^120) % 2^12) / 8) % 8 = (a / 2^(3 * 41)) % 8 := by simpa using hsub 10 3 (by decide)
    have h2 : (((a / 2^120) % 2^12) / 64) % 8 = (a / 2^(3 * 42)) % 8 := by simpa using hsub 10 6 (by decide)
    rw [h0, h1, h2, hdig_a 40 (by decide), hdig_a 41 (by decide), hdig_a 42 (by decide)]
  rw [hblk 0 0 (by decide) rfl, hblk 1 12 (by decide) rfl, hblk 2 24 (by decide) rfl,
      hblk 3 36 (by decide) rfl, hblk 4 48 (by decide) rfl, hblk 5 60 (by decide) rfl,
      hblk 6 72 (by decide) rfl, hblk 7 84 (by decide) rfl, hblk 8 96 (by decide) rfl,
      hblk 9 108 (by decide) rfl, htail]
  have hrange : ∀ (g : Nat → Nat),
      (List.range 43).foldl (fun acc i => acc + g i) 0 =
        g 0 + g 1 + g 2 + g 3 + g 4 + g 5 + g 6 + g 7 + g 8 + g 9 +
        g 10 + g 11 + g 12 + g 13 + g 14 + g 15 + g 16 + g 17 + g 18 + g 19 +
        g 20 + g 21 + g 22 + g 23 + g 24 + g 25 + g 26 + g 27 + g 28 + g 29 +
        g 30 + g 31 + g 32 + g 33 + g 34 + g 35 + g 36 + g 37 + g 38 + g 39 +
        g 40 + g 41 + g 42 := by
    intro g
    have hl : List.range 43 =
        [0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31,32,33,34,35,36,37,38,39,40,41,42] := by decide
    rw [hl]
    simp only [List.foldl, Nat.zero_add]
  change _ = (List.range 43).foldl (fun acc i => acc + f i) 0
  rw [hrange f]
  simp only [Nat.add_assoc]

-- ============================================================
-- 3. FIPS 205 §4.2 ADRS Bit-Packing Injectivity & Domain Separation
-- ============================================================

/-- Uncompressed 32-byte FIPS 205 §4.2 ADRS packed as a 256-bit EVM word:
      [255..224] layer (32b)
      [223..128] tree  (96b)
      [127..96]  type  (32b)
      [95..64]   kp    (32b)
      [63..32]   chain / treeHeight (32b)
      [31..0]    hash  / treeIndex  (32b) -/
def packAdrs (layer tree adrsType kp field4 field5 : Nat) : Nat :=
  layer * 2^224 + tree * 2^128 + adrsType * 2^96 + kp * 2^64 + field4 * 2^32 + field5

/-- Exact bitwise Yul formula used in `SphincsC7Validator.sol`:
    `or(shl(224, layer), or(shl(128, tree), or(shl(96, adrsType), or(shl(64, kp), or(shl(32, f4), f5)))))`. -/
def yulPackAdrs (layer tree adrsType kp field4 field5 : Nat) : Nat :=
  (layer <<< 224) ||| (tree <<< 128) ||| (adrsType <<< 96) ||| (kp <<< 64) ||| (field4 <<< 32) ||| field5

theorem yulPackAdrs_eq_packAdrs
    (layer tree adrsType kp f4 f5 : Nat)
    (_hl : layer < 2^32) (ht : tree < 2^96) (hty : adrsType < 2^32)
    (hkp : kp < 2^32) (hf4 : f4 < 2^32) (hf5 : f5 < 2^32) :
    yulPackAdrs layer tree adrsType kp f4 f5 = packAdrs layer tree adrsType kp f4 f5 := by
  unfold yulPackAdrs packAdrs
  -- Prove bitwise OR equals addition when bit-ranges are strictly disjoint
  have hor_add : ∀ (x y k : Nat), y < 2^k → (x <<< k) ||| y = x * 2^k + y := by
    intro x y k hy
    apply Nat.eq_of_testBit_eq
    intro i
    simp only [Nat.testBit_or, Nat.testBit_shiftLeft]
    by_cases hi : i < k
    · have hge : ¬ (k ≤ i) := by omega
      simp only [hge, decide_false, Bool.false_and, Bool.false_or]
      have hmod : (x * 2^k + y) % 2^k = y := by
        rw [Nat.add_comm, Nat.add_mul_mod_self_right, Nat.mod_eq_of_lt hy]
      have htb := congrArg (fun z => z.testBit i) hmod
      rw [Nat.testBit_mod_two_pow] at htb
      simp only [hi, decide_true, Bool.true_and] at htb
      exact htb.symm
    · have hge : k ≤ i := by omega
      have hy0 : y.testBit i = false :=
        Nat.testBit_lt_two_pow (Nat.lt_of_lt_of_le hy (Nat.pow_le_pow_right (by decide) hge))
      simp only [hge, decide_true, Bool.true_and, hy0, Bool.or_false]
      have hdiv : (x * 2^k + y) / 2^k = x := by
        rw [Nat.add_comm, Nat.add_mul_div_right _ _ (Nat.two_pow_pos k), Nat.div_eq_of_lt hy, Nat.zero_add]
      have htb : (x * 2^k + y).testBit i = ((x * 2^k + y) / 2^k).testBit (i - k) := by
        rw [Nat.testBit_div_two_pow]
        congr 1; omega
      rw [htb, hdiv]
  have hba : ∀ {u v m n : Nat}, u < 2^m → v < 2^n → u * 2^n + v < 2^(m + n) := by
    intro u v m n hu hv
    have h1 : u + 1 ≤ 2^m := hu
    have h2 : (u + 1) * 2^n ≤ 2^m * 2^n := Nat.mul_le_mul_right (2^n) h1
    rw [Nat.add_mul, Nat.one_mul, ← Nat.pow_add] at h2
    omega
  have b5 : f5 < 2^32 := hf5
  have b4 : f4 * 2^32 + f5 < 2^64 := hba hf4 b5
  have b3 : kp * 2^64 + (f4 * 2^32 + f5) < 2^96 := hba hkp b4
  have b2 : adrsType * 2^96 + (kp * 2^64 + (f4 * 2^32 + f5)) < 2^128 := hba hty b3
  have b1 : tree * 2^128 + (adrsType * 2^96 + (kp * 2^64 + (f4 * 2^32 + f5))) < 2^224 := hba ht b2
  have hassoc : ∀ p q r : Nat, (p ||| q) ||| r = p ||| (q ||| r) := Nat.or_assoc
  simp only [hassoc]
  rw [hor_add f4 f5 32 b5]
  rw [hor_add kp _ 64 b4]
  rw [hor_add adrsType _ 96 b3]
  rw [hor_add tree _ 128 b2]
  rw [hor_add layer _ 224 b1]
  omega

/-- MAIN THEOREM 2: ADRS packing is strictly injective across all 6 fields —
    two ADRS words are equal iff ALL 6 FIPS 205 fields are equal.
    In particular, distinct ADRS types (0=WOTS_HASH, 1=WOTS_PK, 2=TREE, 3=FORS_TREE, 4=FORS_ROOTS)
    can NEVER collide! -/
theorem adrs_injective
    {l1 t1 ty1 kp1 a1 b1 l2 t2 ty2 kp2 a2 b2 : Nat}
    (_hl1 : l1 < 2^32) (ht1 : t1 < 2^96) (hty1 : ty1 < 2^32) (hkp1 : kp1 < 2^32) (ha1 : a1 < 2^32) (hb1 : b1 < 2^32)
    (_hl2 : l2 < 2^32) (ht2 : t2 < 2^96) (hty2 : ty2 < 2^32) (hkp2 : kp2 < 2^32) (ha2 : a2 < 2^32) (hb2 : b2 < 2^32)
    (heq : packAdrs l1 t1 ty1 kp1 a1 b1 = packAdrs l2 t2 ty2 kp2 a2 b2) :
    l1 = l2 ∧ t1 = t2 ∧ ty1 = ty2 ∧ kp1 = kp2 ∧ a1 = a2 ∧ b1 = b2 := by
  unfold packAdrs at heq
  refine ⟨by omega, by omega, by omega, by omega, by omega, by omega⟩

theorem adrs_types_disjoint
    {l1 t1 ty1 kp1 a1 b1 l2 t2 ty2 kp2 a2 b2 : Nat}
    (hl1 : l1 < 2^32) (ht1 : t1 < 2^96) (hty1 : ty1 < 2^32) (hkp1 : kp1 < 2^32) (ha1 : a1 < 2^32) (hb1 : b1 < 2^32)
    (hl2 : l2 < 2^32) (ht2 : t2 < 2^96) (hty2 : ty2 < 2^32) (hkp2 : kp2 < 2^32) (ha2 : a2 < 2^32) (hb2 : b2 < 2^32)
    (hdiff : ty1 ≠ ty2) :
    packAdrs l1 t1 ty1 kp1 a1 b1 ≠ packAdrs l2 t2 ty2 kp2 a2 b2 := by
  intro heq
  exact hdiff (adrs_injective hl1 ht1 hty1 hkp1 ha1 hb1 hl2 ht2 hty2 hkp2 ha2 hb2 heq).2.2.1

-- ============================================================
-- 4. Executable Yul Word-Memory Model & Refinement to Abstract SPHINCS- C7 Spec
-- ============================================================

def N_MASK : BitVec 256 :=
  BitVec.ofNat 256 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF00000000000000000000000000000000

/-- Pairwise-disjoint 32-byte `H_msg` domain separators matching `SphincsC7Validator.sol`:
    prevents cross-protocol signature confusion between raw ERC-7913, UserOp, and EIP-1271. -/
def HMSG_DOMAIN_RAW     : BitVec 256 :=
  BitVec.ofNat 256 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF
def HMSG_DOMAIN_USEROP  : BitVec 256 :=
  BitVec.ofNat 256 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF01
def HMSG_DOMAIN_EIP1271 : BitVec 256 :=
  BitVec.ofNat 256 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF02

def ERC7913_MAGIC   : BitVec 32 := 0x024ad318#32
def ERC7913_INVALID : BitVec 32 := 0xffffffff#32

/-- MAIN THEOREM 2b (Cross-Protocol `H_msg` Domain Separation):
    The 32-byte domain tags for raw ERC-7913, ZK-ACE UserOp, and ZK-ACE EIP-1271 are
    pairwise distinct, so their 160-byte (5-word) `H_msg` Keccak preimages can NEVER
    collide for ANY `(pkSeed, pkRoot, R, msg1, msg2)` — defeating ERC-7913 oracle attacks. -/
theorem hmsg_domains_pairwise_disjoint :
    (HMSG_DOMAIN_RAW ≠ HMSG_DOMAIN_USEROP ∧
     HMSG_DOMAIN_RAW ≠ HMSG_DOMAIN_EIP1271 ∧
     HMSG_DOMAIN_USEROP ≠ HMSG_DOMAIN_EIP1271) ∧
    (∀ s1 r1 rand1 m1 s2 r2 rand2 m2 : BitVec 256,
      [s1, r1, rand1, m1, HMSG_DOMAIN_RAW] ≠ [s2, r2, rand2, m2, HMSG_DOMAIN_USEROP] ∧
      [s1, r1, rand1, m1, HMSG_DOMAIN_RAW] ≠ [s2, r2, rand2, m2, HMSG_DOMAIN_EIP1271] ∧
      [s1, r1, rand1, m1, HMSG_DOMAIN_USEROP] ≠ [s2, r2, rand2, m2, HMSG_DOMAIN_EIP1271]) := by
  have hru : HMSG_DOMAIN_RAW ≠ HMSG_DOMAIN_USEROP := by decide
  have hre : HMSG_DOMAIN_RAW ≠ HMSG_DOMAIN_EIP1271 := by decide
  have hue : HMSG_DOMAIN_USEROP ≠ HMSG_DOMAIN_EIP1271 := by decide
  refine ⟨⟨hru, hre, hue⟩, ?_⟩
  intro s1 r1 rand1 m1 s2 r2 rand2 m2
  refine ⟨?_, ?_, ?_⟩ <;> intro h <;> simp only [List.cons.injEq] at h
  · exact hru h.2.2.2.2.1
  · exact hre h.2.2.2.2.1
  · exact hue h.2.2.2.2.1

/-- Mask a 256-bit word to its top 128 bits (`n = 16` bytes), matching `and(x, mask)`. -/
def maskN (x : BitVec 256) : BitVec 256 := x &&& N_MASK

/-- Parsed canonical SPHINCS- C7 signature structure (exactly 3,704 bytes). -/
structure ParsedC7Sig where
  R          : BitVec 256                            -- top 128 bits
  forsSk     : Fin 8 → BitVec 256                    -- 8 FORS secret values (top 128 bits)
  forsAuth   : Fin 7 → Fin 16 → BitVec 256           -- 7 × 16 auth siblings (top 128 bits)
  wotsSig    : Fin 2 → Fin 43 → BitVec 256           -- 2 × 43 WOTS+C chain values
  wotsCount  : Fin 2 → BitVec 256                    -- 2 × 32-bit counters (zero-extended)
  merkleAuth : Fin 2 → Fin 12 → BitVec 256           -- 2 × 12 Merkle auth siblings

/-- Abstract hash oracle (`H` takes a list of 256-bit EVM words matching `keccak256(ptr, len)`).
    Keeping `H` universally quantified proves refinement for Keccak-256 with ZERO opaque axioms! -/
abbrev HashFn := List (BitVec 256) → BitVec 256

/-- Abstract single step of FORS+C Merkle climb. -/
def specForsClimbStep (H : HashFn) (seed : BitVec 256) (idxTree0 idxLeaf0 : Nat)
    (auth : Fin 16 → BitVec 256) (st : BitVec 256 × Nat) (h : Fin 16) : BitVec 256 × Nat :=
  let (node, curIdx) := st
  let sib := maskN (auth h)
  let nextIdx := curIdx / 2
  let adrs := BitVec.ofNat 256 (packAdrs 0 idxTree0 3 idxLeaf0 (h.val + 1) nextIdx)
  let inputs := if curIdx % 2 = 0 then [seed, adrs, node, sib] else [seed, adrs, sib, node]
  (maskN (H inputs), nextIdx)

/-- Abstract FORS+C tree root computation for tree `i ∈ 0..6`. -/
def specForsTree (H : HashFn) (seed : BitVec 256) (idxTree0 idxLeaf0 : Nat)
    (i : Fin 7) (leafIdx : Nat) (sk : BitVec 256) (auth : Fin 16 → BitVec 256) : BitVec 256 :=
  let tIdx0 := i.val * 2^16 + leafIdx
  let leafAdrs := BitVec.ofNat 256 (packAdrs 0 idxTree0 3 idxLeaf0 0 tIdx0)
  let node0 := maskN (H [seed, leafAdrs, maskN sk])
  ((List.finRange 16).foldl (specForsClimbStep H seed idxTree0 idxLeaf0 auth) (node0, tIdx0)).1

/-- Abstract FORS+C forced-zero last tree (`i = 7, idx = 0`). -/
def specForsLastTree (H : HashFn) (seed : BitVec 256) (idxTree0 idxLeaf0 : Nat) (sk : BitVec 256) : BitVec 256 :=
  let adrs := BitVec.ofNat 256 (packAdrs 0 idxTree0 3 idxLeaf0 0 (7 * 2^16))
  maskN (H [seed, adrs, maskN sk])

/-- Abstract WOTS+C single chain loop helper. -/
def specWotsChainGo (H : HashFn) (seed : BitVec 256) (layer idxTree idxLeaf chain : Nat)
    (pos : Nat) (acc : BitVec 256) : Nat → BitVec 256
  | 0 => acc
  | fuel' + 1 =>
    if pos < 7 then
      let adrs := BitVec.ofNat 256 (packAdrs layer idxTree 0 idxLeaf chain pos)
      specWotsChainGo H seed layer idxTree idxLeaf chain (pos + 1) (maskN (H [seed, adrs, acc])) fuel'
    else acc

/-- Abstract WOTS+C single chain completion from digit `start ∈ 0..7` up to `7`. -/
def specWotsChain (H : HashFn) (seed : BitVec 256) (layer idxTree idxLeaf chain : Nat)
    (start : Nat) (val : BitVec 256) : BitVec 256 :=
  specWotsChainGo H seed layer idxTree idxLeaf chain start (maskN val) 7

/-- Abstract single step of 12-level hypertree Merkle climb. -/
def specMerkleStep (H : HashFn) (seed : BitVec 256) (layer idxTree : Nat)
    (auth : Fin 12 → BitVec 256) (st : BitVec 256 × Nat) (h : Fin 12) : BitVec 256 × Nat :=
  let (node, curIdx) := st
  let sib := maskN (auth h)
  let nextIdx := curIdx / 2
  let adrs := BitVec.ofNat 256 (packAdrs layer idxTree 2 0 (h.val + 1) nextIdx)
  let inputs := if curIdx % 2 = 0 then [seed, adrs, node, sib] else [seed, adrs, sib, node]
  (maskN (H inputs), nextIdx)

/-- Abstract Merkle climb (12 levels) for hypertree layer `layer ∈ 0..1`. -/
def specMerkleClimb (H : HashFn) (seed : BitVec 256) (layer idxTree idxLeaf : Nat)
    (leafPk : BitVec 256) (auth : Fin 12 → BitVec 256) : BitVec 256 :=
  ((List.finRange 12).foldl (specMerkleStep H seed layer idxTree auth) (leafPk, idxLeaf)).1

/-- Abstract single hypertree layer verification (WOTS+C target sum + 43 chains + 12-level Merkle climb). -/
def specRunLayer (H : HashFn) (seed : BitVec 256) (layer : Fin 2) (idxTree idxLeaf : Nat)
    (curNode : BitVec 256) (sig : ParsedC7Sig) : Option (BitVec 256) :=
  let wotsAdrs := BitVec.ofNat 256 (packAdrs layer.val idxTree 0 idxLeaf 0 0)
  let d := H [seed, wotsAdrs, curNode, sig.wotsCount layer]
  if exactSum43 d ≠ TARGET_SUM then none
  else
    let eps := (List.finRange 43).map fun c =>
      let digVal := (d.toNat >>> (3 * c.val)) % 8
      specWotsChain H seed layer.val idxTree idxLeaf c.val digVal (sig.wotsSig layer c)
    let pkAdrs := BitVec.ofNat 256 (packAdrs layer.val idxTree 1 idxLeaf 0 0)
    let leafPk := maskN (H ([seed, pkAdrs] ++ eps))
    some (specMerkleClimb H seed layer.val idxTree idxLeaf leafPk (sig.merkleAuth layer))

/-- Polymorphic two-layer option combinator for the abstract hypertree specification. -/
def runTwoSpecOpt {β : Type} (s0 : Option β) (g : β → Option β) (k : β → Bool) : Bool :=
  match s0 with
  | none => false
  | some b =>
    match g b with
    | none => false
    | some r => k r

/-- Two-layer abstract hypertree verification (layer 0 → layer 1 → root check). -/
def specRunTwoLayers (H : HashFn) (seed root : BitVec 256)
    (idxTree0 idxLeaf0 : Nat) (forsPk : BitVec 256) (sig : ParsedC7Sig) : Bool :=
  runTwoSpecOpt
    (specRunLayer H seed ⟨0, by decide⟩ idxTree0 idxLeaf0 forsPk sig)
    (fun root0 => specRunLayer H seed ⟨1, by decide⟩ (idxTree0 / 2^12) (idxTree0 % 2^12) root0 sig)
    (fun root1 => root1 == root)

/-- Post-digest verification body of the abstract SPHINCS- C7 specification. -/
def specVerifyC7Body (H : HashFn) (seed root digest : BitVec 256) (sig : ParsedC7Sig) : Bool :=
  let htIdx := (digest.toNat >>> 128) % 2^24
  if (digest.toNat >>> 112) % 2^16 ≠ 0 then false
  else
    let idxLeaf0 := htIdx % 2^12
    let idxTree0 := htIdx / 2^12
    let forsRoots7 : List (BitVec 256) :=
      (List.finRange 7).map fun i =>
        let leafIdx := (digest.toNat >>> (16 * i.val)) % 2^16
        specForsTree H seed idxTree0 idxLeaf0 i leafIdx (sig.forsSk ⟨i.val, by omega⟩) (sig.forsAuth i)
    let lastRoot := specForsLastTree H seed idxTree0 idxLeaf0 (sig.forsSk ⟨7, by decide⟩)
    let forsPkAdrs := BitVec.ofNat 256 (packAdrs 0 idxTree0 4 idxLeaf0 0 0)
    let forsPk := maskN (H ([seed, forsPkAdrs] ++ forsRoots7 ++ [lastRoot]))
    specRunTwoLayers H seed root idxTree0 idxLeaf0 forsPk sig

/-- Complete Abstract Mathematical Specification of SPHINCS- C7 Verification
    (parameterized universally over the 32-byte `hmsgDomain` word). -/
def abstractSphincsC7Spec (H : HashFn) (pkSeed pkRoot msg hmsgDomain : BitVec 256) (sig : ParsedC7Sig) : Bool :=
  let seed := maskN pkSeed
  let root := maskN pkRoot
  let digest := H [seed, root, maskN sig.R, msg, hmsgDomain]
  specVerifyC7Body H seed root digest sig

-- ============================================================
-- 5. Executable Yul Word-Memory Interpreter Model of `SphincsC7Validator.sol`
-- ============================================================

/-- Word-indexed EVM scratch memory (`slot k` = byte address `0x20 * k`). -/
abbrev YulMem := Nat → BitVec 256

def mstore (mem : YulMem) (slot : Nat) (v : BitVec 256) : YulMem :=
  fun k => if k = slot then v else mem k

def mreadSlice (mem : YulMem) (startSlot count : Nat) : List (BitVec 256) :=
  (List.range count).map (fun i => mem (startSlot + i))

/-- Helper: Yul `xor(0x40, shl(5, bit))` selects slot 2 (`0x40`) when `bit = 0` and slot 3 (`0x60`) when `bit = 1`,
    while `xor(0x60, shl(5, bit))` selects the complementary slot! -/
theorem yul_xor_swap_exact (bit : Nat) (hb : bit < 2) :
    let s := bit * 0x20
    (bit = 0 → (0x40 ^^^ s) = 0x40 ∧ (0x60 ^^^ s) = 0x60) ∧
    (bit = 1 → (0x40 ^^^ s) = 0x60 ∧ (0x60 ^^^ s) = 0x40) := by
  match bit with
  | 0 => decide
  | 1 => decide
  | n + 2 => omega

/-- Yul FORS single Merkle climb step in scratch slots `0..3`. -/
def yulForsClimbStep (H : HashFn) (idxTree0 idxLeaf0 : Nat) (auth : Fin 16 → BitVec 256)
    (st : YulMem × BitVec 256 × Nat) (h : Fin 16) : YulMem × BitVec 256 × Nat :=
  let (mc, node, curIdx) := st
  let bit := curIdx % 2
  let nextIdx := curIdx / 2
  let adrs := BitVec.ofNat 256 (yulPackAdrs 0 idxTree0 3 idxLeaf0 (h.val + 1) nextIdx)
  let sib := maskN (auth h)
  let mc1 := mstore mc 1 adrs
  let mc2 := if bit = 0 then mstore (mstore mc1 2 node) 3 sib else mstore (mstore mc1 2 sib) 3 node
  (mc2, maskN (H (mreadSlice mc2 0 4)), nextIdx)

/-- Yul FORS tree `i ∈ 0..6` computation, writing final root into slot `4 + i`. -/
def yulForsTreeStep (H : HashFn) (idxTree0 idxLeaf0 : Nat) (digest : BitVec 256) (sig : ParsedC7Sig)
    (m : YulMem) (i : Fin 7) : YulMem :=
  let leafIdx := (digest.toNat >>> (16 * i.val)) % 2^16
  let tIdx0 := i.val * 2^16 + leafIdx
  let leafAdrs := BitVec.ofNat 256 (yulPackAdrs 0 idxTree0 3 idxLeaf0 0 tIdx0)
  let mL := mstore (mstore m 1 leafAdrs) 2 (maskN (sig.forsSk ⟨i.val, by omega⟩))
  let node0 := maskN (H (mreadSlice mL 0 3))
  let res := (List.finRange 16).foldl (yulForsClimbStep H idxTree0 idxLeaf0 (sig.forsAuth i)) (mL, node0, tIdx0)
  mstore res.1 (4 + i.val) res.2.1

/-- Yul WOTS+C single chain loop using scratch slots `0..2`. -/
def yulWotsChainGo (H : HashFn) (layer idxTree idxLeaf chain : Nat)
    (pos : Nat) (mAcc : YulMem) (v : BitVec 256) : Nat → YulMem × BitVec 256
  | 0 => (mAcc, v)
  | fuel' + 1 =>
    if pos < 7 then
      let adrs := BitVec.ofNat 256 (yulPackAdrs layer idxTree 0 idxLeaf chain pos)
      let mNext := mstore (mstore mAcc 1 adrs) 2 v
      yulWotsChainGo H layer idxTree idxLeaf chain (pos + 1) mNext (maskN (H (mreadSlice mNext 0 3))) fuel'
    else (mAcc, v)

/-- Yul WOTS+C single chain `c ∈ 0..42`, writing final endpoint into slot `4 + c`. -/
def yulWots43Step (H : HashFn) (layer : Fin 2) (idxTree idxLeaf : Nat) (d : BitVec 256) (sig : ParsedC7Sig)
    (mc : YulMem) (c : Fin 43) : YulMem :=
  let startDig := (d.toNat >>> (3 * c.val)) % 8
  let (mAfter, ep) := yulWotsChainGo H layer.val idxTree idxLeaf c.val startDig mc (maskN (sig.wotsSig layer c)) 7
  mstore mAfter (4 + c.val) ep

/-- Yul 12-level hypertree Merkle climb step in scratch slots `0..3`. -/
def yulMerkleStep (H : HashFn) (layer idxTree : Nat) (auth : Fin 12 → BitVec 256)
    (st : YulMem × BitVec 256 × Nat) (h : Fin 12) : YulMem × BitVec 256 × Nat :=
  let (mc, node, curIdx) := st
  let bit := curIdx % 2
  let nextIdx := curIdx / 2
  let adrs := BitVec.ofNat 256 (yulPackAdrs layer idxTree 2 0 (h.val + 1) nextIdx)
  let sib := maskN (auth h)
  let mc1 := mstore mc 1 adrs
  let mc2 := if bit = 0 then mstore (mstore mc1 2 node) 3 sib else mstore (mstore mc1 2 sib) 3 node
  (mc2, maskN (H (mreadSlice mc2 0 4)), nextIdx)

/-- Yul single hypertree layer mirroring `SphincsC7Validator.sol:169-235`. -/
def yulRunLayer (H : HashFn) (seed : BitVec 256) (mIn : YulMem) (layer : Fin 2)
    (idxTree idxLeaf : Nat) (curNode : BitVec 256) (sig : ParsedC7Sig) : Option (YulMem × BitVec 256) :=
  let wotsAdrs := BitVec.ofNat 256 (yulPackAdrs layer.val idxTree 0 idxLeaf 0 0)
  let mW := mstore (mstore (mstore mIn 1 wotsAdrs) 2 curNode) 3 (sig.wotsCount layer)
  let d := H (mreadSlice mW 0 4)
  if (swarDigitSum d).toNat ≠ TARGET_SUM then none
  else
    let mChains := (List.finRange 43).foldl (yulWots43Step H layer idxTree idxLeaf d sig) mW
    let pkAdrs := BitVec.ofNat 256 (yulPackAdrs layer.val idxTree 1 idxLeaf 0 0)
    let mPk := mstore (mstore mChains 2 seed) 3 pkAdrs
    let leafPk := maskN (H (mreadSlice mPk 2 45))
    let mRes := (List.finRange 12).foldl (yulMerkleStep H layer.val idxTree (sig.merkleAuth layer)) (mPk, leafPk, idxLeaf)
    some (mRes.1, mRes.2.1)

/-- Polymorphic two-layer option combinator for the executable Yul hypertree model. -/
def runTwoYulOpt {α β : Type} (y0 : Option (α × β)) (f : α → β → Option (α × β)) (k : β → Bool) : Bool :=
  match y0 with
  | none => false
  | some (a, b) =>
    match f a b with
    | none => false
    | some (_, r) => k r

/-- Two-layer executable Yul hypertree verification (layer 0 → layer 1 → root check). -/
def yulRunTwoLayers (H : HashFn) (seed root : BitVec 256) (mForsComp : YulMem)
    (idxTree0 idxLeaf0 : Nat) (forsPk : BitVec 256) (sig : ParsedC7Sig) : Bool :=
  runTwoYulOpt
    (yulRunLayer H seed mForsComp ⟨0, by decide⟩ idxTree0 idxLeaf0 forsPk sig)
    (fun mAfter0 root0 => yulRunLayer H seed mAfter0 ⟨1, by decide⟩ (idxTree0 / 2^12) (idxTree0 % 2^12) root0 sig)
    (fun root1 => root1 == root)

/-- Post-digest executable Yul body of `SphincsC7Validator._verifyRawAndReturn`. -/
def yulVerifyC7Body (H : HashFn) (seed root digest : BitVec 256) (mem1 : YulMem) (sig : ParsedC7Sig) : Bool :=
  let htIdx := (digest.toNat >>> 128) % 2^24
  if (digest.toNat >>> 112) % 2^16 ≠ 0 then false
  else
    let idxLeaf0 := htIdx % 2^12
    let idxTree0 := htIdx / 2^12
    let memFors7 := (List.finRange 7).foldl (yulForsTreeStep H idxTree0 idxLeaf0 digest sig) mem1
    let lastAdrs := BitVec.ofNat 256 (yulPackAdrs 0 idxTree0 3 idxLeaf0 0 (7 * 2^16))
    let mLast := mstore (mstore memFors7 1 lastAdrs) 2 (maskN (sig.forsSk ⟨7, by decide⟩))
    let lastNode := maskN (H (mreadSlice mLast 0 3))
    let mForsAll := mstore mLast 11 lastNode
    let forsPkAdrs := BitVec.ofNat 256 (yulPackAdrs 0 idxTree0 4 idxLeaf0 0 0)
    let mForsComp := mstore (mstore mForsAll 2 seed) 3 forsPkAdrs
    let forsPk := maskN (H (mreadSlice mForsComp 2 10))
    yulRunTwoLayers H seed root mForsComp idxTree0 idxLeaf0 forsPk sig

/-- Executable Yul model of `SphincsC7Validator._verifyRawAndReturn` using the EXACT
    `swarDigitSum`, `yulPackAdrs`, word-memory buffer `mstore`/`mreadSlice` at slots
    `0..46` (`0x00..0x5C0`), `hmsgDomain` at slot 4 (`0x80`), and `xor` swap semantics
    from `SphincsC7Validator.sol`. -/
def yulVerifyC7 (H : HashFn) (pkSeed pkRoot msg hmsgDomain : BitVec 256) (sig : ParsedC7Sig) : Bool :=
  let mem0 : YulMem := fun _ => 0#256
  let seed := maskN pkSeed
  let root := maskN pkRoot
  let mem1 := mstore (mstore (mstore (mstore (mstore mem0 0 seed) 1 root) 2 (maskN sig.R)) 3 msg) 4 hmsgDomain
  let digest := H (mreadSlice mem1 0 5)
  yulVerifyC7Body H seed root digest mem1 sig

-- ============================================================
-- Modular Refinement Lemmas (One Standalone Proof per Component)
-- ============================================================

private theorem mstore_preserves_zero (m : YulMem) (s : Nat) (v : BitVec 256) (hs : s ≥ 1) :
    mstore m s v 0 = m 0 := by
  unfold mstore; simp [show (0 : Nat) ≠ s by omega]

private theorem mreadSlice3 (m : YulMem) (a b : BitVec 256) :
    mreadSlice (mstore (mstore m 1 a) 2 b) 0 3 = [m 0, a, b] := by
  simp [mreadSlice, List.range, List.range.loop, mstore]

private theorem mreadSlice4 (m : YulMem) (a b c : BitVec 256) :
    mreadSlice (mstore (mstore (mstore m 1 a) 2 b) 3 c) 0 4 = [m 0, a, b, c] := by
  simp [mreadSlice, List.range, List.range.loop, mstore]

private theorem yulForsClimb_eq_spec (H : HashFn) (seed : BitVec 256) (idxTree0 idxLeaf0 : Nat)
    (ht : idxTree0 < 2^12) (hl : idxLeaf0 < 2^12) (auth : Fin 16 → BitVec 256)
    (hs : List (Fin 16)) (mStart : YulMem) (nStart : BitVec 256) (idxStart : Nat)
    (hm0 : mStart 0 = seed) (hidx : idxStart < 2^20) :
    let res := hs.foldl (yulForsClimbStep H idxTree0 idxLeaf0 auth) (mStart, nStart, idxStart)
    res.1 0 = seed ∧
    (∀ s, s ≥ 4 → res.1 s = mStart s) ∧
    res.2 = hs.foldl (specForsClimbStep H seed idxTree0 idxLeaf0 auth) (nStart, idxStart) := by
  induction hs generalizing mStart nStart idxStart with
  | nil => exact ⟨hm0, fun _ _ => rfl, rfl⟩
  | cons h tail ih =>
    dsimp only [List.foldl, yulForsClimbStep, specForsClimbStep]
    have hpack : yulPackAdrs 0 idxTree0 3 idxLeaf0 (h.val + 1) (idxStart / 2) =
                 packAdrs 0 idxTree0 3 idxLeaf0 (h.val + 1) (idxStart / 2) :=
      yulPackAdrs_eq_packAdrs _ _ _ _ _ _ (by decide) (by omega) (by decide) (by omega) (by omega) (by omega)
    rw [hpack]
    by_cases hbit : idxStart % 2 = 0
    · simp only [hbit, ↓reduceIte]
      let mNext := mstore (mstore (mstore mStart 1 (BitVec.ofNat 256 (packAdrs 0 idxTree0 3 idxLeaf0 (h.val + 1) (idxStart / 2)))) 2 nStart) 3 (maskN (auth h))
      have hmNext0 : mNext 0 = seed := by simp [mNext, mstore, hm0]
      have hread : mreadSlice mNext 0 4 =
                   [seed, BitVec.ofNat 256 (packAdrs 0 idxTree0 3 idxLeaf0 (h.val + 1) (idxStart / 2)), nStart, maskN (auth h)] := by
        dsimp [mNext]; rw [mreadSlice4, hm0]
      change let res := tail.foldl (yulForsClimbStep H idxTree0 idxLeaf0 auth) (mNext, maskN (H (mreadSlice mNext 0 4)), idxStart / 2)
             res.1 0 = seed ∧ (∀ s, s ≥ 4 → res.1 s = mStart s) ∧ _
      rw [hread]
      have htail := ih mNext (maskN (H [seed, BitVec.ofNat 256 (packAdrs 0 idxTree0 3 idxLeaf0 (h.val + 1) (idxStart / 2)), nStart, maskN (auth h)])) (idxStart / 2)
        hmNext0 (by omega)
      refine ⟨htail.1, ?_, htail.2.2⟩
      intro s hs4
      rw [htail.2.1 s hs4]
      dsimp [mNext, mstore]
      rw [ite_eq_right (by omega), ite_eq_right (by omega), ite_eq_right (by omega)]
    · simp only [hbit, ↓reduceIte]
      let mNext := mstore (mstore (mstore mStart 1 (BitVec.ofNat 256 (packAdrs 0 idxTree0 3 idxLeaf0 (h.val + 1) (idxStart / 2)))) 2 (maskN (auth h))) 3 nStart
      have hmNext0 : mNext 0 = seed := by simp [mNext, mstore, hm0]
      have hread : mreadSlice mNext 0 4 =
                   [seed, BitVec.ofNat 256 (packAdrs 0 idxTree0 3 idxLeaf0 (h.val + 1) (idxStart / 2)), maskN (auth h), nStart] := by
        dsimp [mNext]; rw [mreadSlice4, hm0]
      change let res := tail.foldl (yulForsClimbStep H idxTree0 idxLeaf0 auth) (mNext, maskN (H (mreadSlice mNext 0 4)), idxStart / 2)
             res.1 0 = seed ∧ (∀ s, s ≥ 4 → res.1 s = mStart s) ∧ _
      rw [hread]
      have htail := ih mNext (maskN (H [seed, BitVec.ofNat 256 (packAdrs 0 idxTree0 3 idxLeaf0 (h.val + 1) (idxStart / 2)), maskN (auth h), nStart])) (idxStart / 2)
        hmNext0 (by omega)
      refine ⟨htail.1, ?_, htail.2.2⟩
      intro s hs4
      rw [htail.2.1 s hs4]
      dsimp [mNext, mstore]
      rw [ite_eq_right (by omega), ite_eq_right (by omega), ite_eq_right (by omega)]

private theorem yulFors7_eq_spec (H : HashFn) (seed : BitVec 256) (idxTree0 idxLeaf0 : Nat)
    (ht : idxTree0 < 2^12) (hl : idxLeaf0 < 2^12) (digest : BitVec 256) (sig : ParsedC7Sig)
    (is : List (Fin 7)) (mCur : YulMem) (hm0 : mCur 0 = seed) (hnd : is.Nodup)
    (hprev : ∀ j : Fin 7, j ∉ is →
      mCur (4 + j.val) = specForsTree H seed idxTree0 idxLeaf0 j ((digest.toNat >>> (16 * j.val)) % 2^16) (sig.forsSk ⟨j.val, by omega⟩) (sig.forsAuth j)) :
    let mOut := is.foldl (yulForsTreeStep H idxTree0 idxLeaf0 digest sig) mCur
    mOut 0 = seed ∧
    (∀ j : Fin 7, mOut (4 + j.val) = specForsTree H seed idxTree0 idxLeaf0 j ((digest.toNat >>> (16 * j.val)) % 2^16) (sig.forsSk ⟨j.val, by omega⟩) (sig.forsAuth j)) := by
  induction is generalizing mCur with
  | nil => exact ⟨hm0, fun j => hprev j (by simp)⟩
  | cons i tail ih =>
    have hnd' := List.nodup_cons.mp hnd
    dsimp only [List.foldl, yulForsTreeStep]
    let leafIdx := (digest.toNat >>> (16 * i.val)) % 2^16
    have hleaf : leafIdx < 2^16 := Nat.mod_lt _ (by decide)
    have hpackL : yulPackAdrs 0 idxTree0 3 idxLeaf0 0 (i.val * 2^16 + leafIdx) =
                  packAdrs 0 idxTree0 3 idxLeaf0 0 (i.val * 2^16 + leafIdx) :=
      yulPackAdrs_eq_packAdrs _ _ _ _ _ _ (by decide) (by omega) (by decide) (by omega) (by decide) (by omega)
    let mL := mstore (mstore mCur 1 (BitVec.ofNat 256 (yulPackAdrs 0 idxTree0 3 idxLeaf0 0 (i.val * 2^16 + leafIdx)))) 2 (maskN (sig.forsSk ⟨i.val, by omega⟩))
    have hmL0 : mL 0 = seed := by simp [mL, mstore, hm0]
    have hread0 : mreadSlice mL 0 3 = [seed, BitVec.ofNat 256 (packAdrs 0 idxTree0 3 idxLeaf0 0 (i.val * 2^16 + leafIdx)), maskN (sig.forsSk ⟨i.val, by omega⟩)] := by
      dsimp [mL]; rw [mreadSlice3, hm0, hpackL]
    have hclimb := yulForsClimb_eq_spec H seed idxTree0 idxLeaf0 ht hl (sig.forsAuth i) (List.finRange 16)
      mL (maskN (H (mreadSlice mL 0 3))) (i.val * 2^16 + leafIdx) hmL0 (by omega)
    apply ih
    · rw [mstore_preserves_zero _ _ _ (by omega)]; exact hclimb.1
    · exact hnd'.2
    · intro j hjnot
      by_cases hji : j = i
      · subst hji
        simp only [mstore, ↓reduceIte]
        have h2 := congrArg Prod.fst hclimb.2.2
        rw [h2, hread0]; rfl
      · have hne : 4 + j.val ≠ 4 + i.val := by intro h; apply hji; exact Fin.ext (by omega)
        simp only [mstore, hne, ↓reduceIte]
        rw [hclimb.2.1 (4 + j.val) (by omega)]
        dsimp [mL, mstore]
        rw [ite_eq_right (by omega), ite_eq_right (by omega)]
        exact hprev j (by simp [hji, hjnot])

private theorem yulWotsChainGo_eq_spec (H : HashFn) (seed : BitVec 256)
    (layer idxTree idxLeaf chain : Nat)
    (hlay : layer < 2) (ht : idxTree < 2^12) (hl : idxLeaf < 2^12) (hc : chain < 43)
    (fuel pos : Nat) (m : YulMem) (v : BitVec 256) (hm0 : m 0 = seed) :
    let res := yulWotsChainGo H layer idxTree idxLeaf chain pos m v fuel
    res.1 0 = seed ∧
    (∀ s, s ≥ 4 → res.1 s = m s) ∧
    res.2 = specWotsChainGo H seed layer idxTree idxLeaf chain pos v fuel := by
  induction fuel generalizing pos m v with
  | zero => exact ⟨hm0, fun _ _ => rfl, rfl⟩
  | succ fuel' ih =>
    unfold yulWotsChainGo specWotsChainGo
    by_cases hp : pos < 7
    · simp only [hp, ↓reduceIte]
      have hpack : yulPackAdrs layer idxTree 0 idxLeaf chain pos = packAdrs layer idxTree 0 idxLeaf chain pos :=
        yulPackAdrs_eq_packAdrs _ _ _ _ _ _ (by omega) (by omega) (by decide) (by omega) (by omega) (by omega)
      let mNext := mstore (mstore m 1 (BitVec.ofNat 256 (yulPackAdrs layer idxTree 0 idxLeaf chain pos))) 2 v
      have hmNext0 : mNext 0 = seed := by simp [mNext, mstore, hm0]
      have hread : mreadSlice mNext 0 3 =
                   [seed, BitVec.ofNat 256 (packAdrs layer idxTree 0 idxLeaf chain pos), v] := by
        dsimp [mNext]; rw [mreadSlice3, hm0, hpack]
      change let res := yulWotsChainGo H layer idxTree idxLeaf chain (pos + 1) mNext (maskN (H (mreadSlice mNext 0 3))) fuel'
             res.1 0 = seed ∧ (∀ s, s ≥ 4 → res.1 s = m s) ∧ _
      rw [hread]
      have hrec := ih (pos + 1) mNext (maskN (H [seed, BitVec.ofNat 256 (packAdrs layer idxTree 0 idxLeaf chain pos), v])) hmNext0
      refine ⟨hrec.1, ?_, hrec.2.2⟩
      intro s hs4
      rw [hrec.2.1 s hs4]
      dsimp [mNext, mstore]
      rw [ite_eq_right (by omega), ite_eq_right (by omega)]
    · rw [ite_eq_right hp, ite_eq_right hp]
      exact ⟨hm0, fun _ _ => rfl, rfl⟩

private theorem yulWots43_eq_spec (H : HashFn) (seed : BitVec 256)
    (layer : Fin 2) (idxTree idxLeaf : Nat) (ht : idxTree < 2^12) (hl : idxLeaf < 2^12)
    (d : BitVec 256) (sig : ParsedC7Sig) (cs : List (Fin 43)) (mCur : YulMem)
    (hm0 : mCur 0 = seed) (hnd : cs.Nodup)
    (hprev : ∀ j : Fin 43, j ∉ cs →
      mCur (4 + j.val) = specWotsChain H seed layer.val idxTree idxLeaf j.val ((d.toNat >>> (3 * j.val)) % 8) (sig.wotsSig layer j)) :
    let mOut := cs.foldl (yulWots43Step H layer idxTree idxLeaf d sig) mCur
    mOut 0 = seed ∧
    (∀ j : Fin 43, mOut (4 + j.val) = specWotsChain H seed layer.val idxTree idxLeaf j.val ((d.toNat >>> (3 * j.val)) % 8) (sig.wotsSig layer j)) := by
  induction cs generalizing mCur with
  | nil => exact ⟨hm0, fun j => hprev j (by simp)⟩
  | cons c tail ih =>
    have hnd' := List.nodup_cons.mp hnd
    dsimp only [List.foldl, yulWots43Step]
    have hcw := yulWotsChainGo_eq_spec H seed layer.val idxTree idxLeaf c.val layer.isLt ht hl c.isLt
      7 ((d.toNat >>> (3 * c.val)) % 8) mCur (maskN (sig.wotsSig layer c)) hm0
    apply ih
    · rw [mstore_preserves_zero _ _ _ (by omega)]; exact hcw.1
    · exact hnd'.2
    · intro j hjnot
      by_cases hjc : j = c
      · subst hjc; simp only [mstore, ↓reduceIte]; exact hcw.2.2
      · have hne : 4 + j.val ≠ 4 + c.val := by intro h; apply hjc; exact Fin.ext (by omega)
        simp only [mstore, hne, ↓reduceIte]
        rw [hcw.2.1 (4 + j.val) (by omega)]
        exact hprev j (by simp [hjc, hjnot])

private theorem yulMerkleClimb_eq_spec (H : HashFn) (seed : BitVec 256)
    (layer idxTree : Nat) (hlay : layer < 2) (ht : idxTree < 2^12)
    (auth : Fin 12 → BitVec 256) (hs : List (Fin 12)) (mStart : YulMem) (nStart : BitVec 256) (idxStart : Nat)
    (hm0 : mStart 0 = seed) (hidx : idxStart < 2^12) :
    let res := hs.foldl (yulMerkleStep H layer idxTree auth) (mStart, nStart, idxStart)
    res.1 0 = seed ∧
    res.2 = hs.foldl (specMerkleStep H seed layer idxTree auth) (nStart, idxStart) := by
  induction hs generalizing mStart nStart idxStart with
  | nil => exact ⟨hm0, rfl⟩
  | cons h tail ih =>
    dsimp only [List.foldl, yulMerkleStep, specMerkleStep]
    have hpack : yulPackAdrs layer idxTree 2 0 (h.val + 1) (idxStart / 2) =
                 packAdrs layer idxTree 2 0 (h.val + 1) (idxStart / 2) :=
      yulPackAdrs_eq_packAdrs _ _ _ _ _ _ (by omega) (by omega) (by decide) (by decide) (by omega) (by omega)
    rw [hpack]
    by_cases hbit : idxStart % 2 = 0
    · simp only [hbit, ↓reduceIte]
      have hread : mreadSlice (mstore (mstore (mstore mStart 1 (BitVec.ofNat 256 (packAdrs layer idxTree 2 0 (h.val + 1) (idxStart / 2)))) 2 nStart) 3 (maskN (auth h))) 0 4 =
                   [seed, BitVec.ofNat 256 (packAdrs layer idxTree 2 0 (h.val + 1) (idxStart / 2)), nStart, maskN (auth h)] := by
        rw [mreadSlice4, hm0]
      rw [hread]
      exact ih _ _ (idxStart / 2) (by simp [mstore, hm0]) (by omega)
    · simp only [hbit, ↓reduceIte]
      have hread : mreadSlice (mstore (mstore (mstore mStart 1 (BitVec.ofNat 256 (packAdrs layer idxTree 2 0 (h.val + 1) (idxStart / 2)))) 2 (maskN (auth h))) 3 nStart) 0 4 =
                   [seed, BitVec.ofNat 256 (packAdrs layer idxTree 2 0 (h.val + 1) (idxStart / 2)), maskN (auth h), nStart] := by
        rw [mreadSlice4, hm0]
      rw [hread]
      exact ih _ _ (idxStart / 2) (by simp [mstore, hm0]) (by omega)

private theorem yulRunLayer_eq_spec (H : HashFn) (seed : BitVec 256) (mIn : YulMem) (layer : Fin 2)
    (idxTree idxLeaf : Nat) (ht : idxTree < 2^12) (hl : idxLeaf < 2^12) (curNode : BitVec 256)
    (sig : ParsedC7Sig) (hm0 : mIn 0 = seed) :
    (Option.map Prod.snd (yulRunLayer H seed mIn layer idxTree idxLeaf curNode sig) =
      specRunLayer H seed layer idxTree idxLeaf curNode sig) ∧
    (∀ mOut r, yulRunLayer H seed mIn layer idxTree idxLeaf curNode sig = some (mOut, r) → mOut 0 = seed) := by
  unfold yulRunLayer specRunLayer
  have hpackW : yulPackAdrs layer.val idxTree 0 idxLeaf 0 0 = packAdrs layer.val idxTree 0 idxLeaf 0 0 :=
    yulPackAdrs_eq_packAdrs _ _ _ _ _ _ (by omega) (by omega) (by decide) (by omega) (by decide) (by decide)
  have hpackPk : yulPackAdrs layer.val idxTree 1 idxLeaf 0 0 = packAdrs layer.val idxTree 1 idxLeaf 0 0 :=
    yulPackAdrs_eq_packAdrs _ _ _ _ _ _ (by omega) (by omega) (by decide) (by omega) (by decide) (by decide)
  let mW := mstore (mstore (mstore mIn 1 (BitVec.ofNat 256 (yulPackAdrs layer.val idxTree 0 idxLeaf 0 0))) 2 curNode) 3 (sig.wotsCount layer)
  have hmW0 : mW 0 = seed := by simp [mW, mstore, hm0]
  have hdEq : H (mreadSlice mW 0 4) = H [seed, BitVec.ofNat 256 (packAdrs layer.val idxTree 0 idxLeaf 0 0), curNode, sig.wotsCount layer] := by
    dsimp [mW]; rw [mreadSlice4, hm0, hpackW]
  dsimp only
  change (Option.map Prod.snd (if (swarDigitSum (H (mreadSlice mW 0 4))).toNat ≠ TARGET_SUM then none else _) = _) ∧ _
  rw [swar_digit_sum_exact, hdEq]
  let dSpec := H [seed, BitVec.ofNat 256 (packAdrs layer.val idxTree 0 idxLeaf 0 0), curNode, sig.wotsCount layer]
  by_cases hsum : exactSum43 dSpec ≠ TARGET_SUM
  · simp [dSpec, hsum]
  · simp only [dSpec, hsum, ↓reduceIte]
    have hch := yulWots43_eq_spec H seed layer idxTree idxLeaf ht hl dSpec sig
      (List.finRange 43) mW hmW0 (List.nodup_finRange 43) (fun j hj => absurd (List.mem_finRange j) hj)
    let mChains := (List.finRange 43).foldl (yulWots43Step H layer idxTree idxLeaf dSpec sig) mW
    let mPk := mstore (mstore mChains 2 seed) 3 (BitVec.ofNat 256 (yulPackAdrs layer.val idxTree 1 idxLeaf 0 0))
    have hmPk0 : mPk 0 = seed := by
      dsimp [mPk, mstore]
      exact hch.1
    have hpkSlice : mreadSlice mPk 2 45 =
        [seed, BitVec.ofNat 256 (packAdrs layer.val idxTree 1 idxLeaf 0 0)] ++
        ((List.finRange 43).map fun c => specWotsChain H seed layer.val idxTree idxLeaf c.val ((dSpec.toNat >>> (3 * c.val)) % 8) (sig.wotsSig layer c)) := by
      apply List.ext_getElem
      · simp [mreadSlice]
      · intro idx h1 h2
        simp only [mreadSlice, List.getElem_map, List.getElem_range]
        match idx with
        | 0 => simp [mPk, mstore]
        | 1 => simp [mPk, mstore, hpackPk]
        | k + 2 =>
          have hk43 : k < 43 := by simp [mreadSlice] at h1; omega
          have hslot : mPk (2 + (k + 2)) = mChains (4 + k) := by
            dsimp [mPk, mstore]
            rw [ite_eq_right (by omega), ite_eq_right (by omega)]
            congr 1; omega
          rw [hslot]
          have hck := hch.2 ⟨k, hk43⟩
          dsimp only at hck
          dsimp only [mChains]
          rw [hck]
          have hlen2 : ([seed, BitVec.ofNat 256 (packAdrs layer.val idxTree 1 idxLeaf 0 0)]).length ≤ k + 2 := by simp
          rw [List.getElem_append_right hlen2]
          simp [dSpec]
    have hmc := yulMerkleClimb_eq_spec H seed layer.val idxTree layer.isLt ht (sig.merkleAuth layer)
      (List.finRange 12) mPk (maskN (H (mreadSlice mPk 2 45))) idxLeaf hmPk0 hl
    refine ⟨?_, ?_⟩
    · simp only [Option.map_some, Option.some.injEq]
      have hfst := congrArg Prod.fst hmc.2
      change (List.foldl (yulMerkleStep H layer.val idxTree (sig.merkleAuth layer)) (mPk, maskN (H (mreadSlice mPk 2 45)), idxLeaf) (List.finRange 12)).2.1 = _
      rw [hfst, hpkSlice]; rfl
    · intro mOut r hsome
      change some ((List.foldl (yulMerkleStep H layer.val idxTree (sig.merkleAuth layer)) (mPk, maskN (H (mreadSlice mPk 2 45)), idxLeaf) (List.finRange 12)).1, _) = some (mOut, r) at hsome
      simp only [Option.some.injEq, Prod.mk.injEq] at hsome
      rw [← hsome.1]
      exact hmc.1

private theorem match_layer_eq {α β : Type} (y0 : Option (α × β)) (s0 : Option β)
    (f : α → β → Option (α × β)) (g : β → Option β) (k : β → Bool) :
    Option.map Prod.snd y0 = s0 →
    (∀ a b, y0 = some (a, b) → Option.map Prod.snd (f a b) = g b) →
    runTwoYulOpt y0 f k = runTwoSpecOpt s0 g k := by
  intro h0 h1
  subst h0
  unfold runTwoYulOpt runTwoSpecOpt
  cases y0 with
  | none => rfl
  | some p =>
    rcases p with ⟨a, b⟩
    dsimp only [Option.map]
    have h1' := h1 a b rfl
    cases hf : f a b with
    | none => rw [hf] at h1'; simp [← h1']
    | some q => rcases q with ⟨_, r⟩; rw [hf] at h1'; simp [← h1']

private theorem compose_yul_layers (H : HashFn) (seed root forsPk : BitVec 256)
    (mForsComp : YulMem) (idxTree0 idxLeaf0 : Nat) (ht0 : idxTree0 < 2^12) (hl0 : idxLeaf0 < 2^12)
    (sig : ParsedC7Sig) (hm0 : mForsComp 0 = seed) :
    yulRunTwoLayers H seed root mForsComp idxTree0 idxLeaf0 forsPk sig =
    specRunTwoLayers H seed root idxTree0 idxLeaf0 forsPk sig := by
  unfold yulRunTwoLayers specRunTwoLayers
  have hL0 := yulRunLayer_eq_spec H seed mForsComp ⟨0, by decide⟩ idxTree0 idxLeaf0 ht0 hl0 forsPk sig hm0
  exact match_layer_eq
    (yulRunLayer H seed mForsComp ⟨0, by decide⟩ idxTree0 idxLeaf0 forsPk sig)
    (specRunLayer H seed ⟨0, by decide⟩ idxTree0 idxLeaf0 forsPk sig)
    (fun mAfter0 root0 => yulRunLayer H seed mAfter0 ⟨1, by decide⟩ (idxTree0 / 2^12) (idxTree0 % 2^12) root0 sig)
    (fun root0 => specRunLayer H seed ⟨1, by decide⟩ (idxTree0 / 2^12) (idxTree0 % 2^12) root0 sig)
    (fun root1 => root1 == root)
    hL0.1
    (fun mAfter0 root0 hsome =>
      (yulRunLayer_eq_spec H seed mAfter0 ⟨1, by decide⟩ (idxTree0 / 2^12) (idxTree0 % 2^12)
        (by omega) (Nat.mod_lt _ (by decide)) root0 sig (hL0.2 mAfter0 root0 hsome)).1)

private theorem forsComp_slice_eq (mFors7 : YulMem) (seed lastAdrs lastNode forsPkAdrs : BitVec 256)
    (sk7 : BitVec 256) (f : Fin 7 → BitVec 256) (h7 : ∀ j : Fin 7, mFors7 (4 + j.val) = f j) :
    let mLast := mstore (mstore mFors7 1 lastAdrs) 2 sk7
    let mForsAll := mstore mLast 11 lastNode
    let mForsComp := mstore (mstore mForsAll 2 seed) 3 forsPkAdrs
    mreadSlice mForsComp 2 10 = [seed, forsPkAdrs] ++ ((List.finRange 7).map f) ++ [lastNode] := by
  intro mLast mForsAll mForsComp
  have hslot : ∀ k : Nat, k < 7 → mForsComp (4 + k) = mFors7 (4 + k) := by
    intro k _
    dsimp only [mForsComp, mForsAll, mLast, mstore]
    rw [ite_eq_right (by omega), ite_eq_right (by omega), ite_eq_right (by omega),
        ite_eq_right (by omega), ite_eq_right (by omega)]
  have hfin7 : List.finRange 7 =
      [⟨0, by decide⟩, ⟨1, by decide⟩, ⟨2, by decide⟩, ⟨3, by decide⟩,
       ⟨4, by decide⟩, ⟨5, by decide⟩, ⟨6, by decide⟩] := by decide
  rw [hfin7]
  simp only [mreadSlice, List.range, List.range.loop, List.map]
  have h0 : mForsComp (2 + 0) = seed := by dsimp [mForsComp, mstore]
  have h1 : mForsComp (2 + 1) = forsPkAdrs := by dsimp [mForsComp, mstore]
  have h9 : mForsComp (2 + 9) = lastNode := by dsimp [mForsComp, mForsAll, mstore]
  rw [h0, h1, h9]
  rw [hslot 0 (by decide), h7 ⟨0, by decide⟩,
      hslot 1 (by decide), h7 ⟨1, by decide⟩,
      hslot 2 (by decide), h7 ⟨2, by decide⟩,
      hslot 3 (by decide), h7 ⟨3, by decide⟩,
      hslot 4 (by decide), h7 ⟨4, by decide⟩,
      hslot 5 (by decide), h7 ⟨5, by decide⟩,
      hslot 6 (by decide), h7 ⟨6, by decide⟩]
  rfl

private theorem yul_spec_after_fors (H : HashFn) (seed root : BitVec 256)
    (idxTree0 idxLeaf0 : Nat) (ht0 : idxTree0 < 2^12) (hl0 : idxLeaf0 < 2^12)
    (mForsComp : YulMem) (forsPkYul forsPkSpec : BitVec 256) (sig : ParsedC7Sig)
    (hm0 : mForsComp 0 = seed) (hpk : forsPkYul = forsPkSpec) :
    yulRunTwoLayers H seed root mForsComp idxTree0 idxLeaf0 forsPkYul sig =
    specRunTwoLayers H seed root idxTree0 idxLeaf0 forsPkSpec sig := by
  subst hpk
  exact compose_yul_layers H seed root forsPkYul mForsComp idxTree0 idxLeaf0 ht0 hl0 sig hm0

private theorem yul_spec_body_eq (H : HashFn) (seed root digestYul digestSpec : BitVec 256)
    (mem1 : YulMem) (sig : ParsedC7Sig) (hm1_0 : mem1 0 = seed) (hdig : digestYul = digestSpec) :
    yulVerifyC7Body H seed root digestYul mem1 sig = specVerifyC7Body H seed root digestSpec sig := by
  subst hdig
  unfold yulVerifyC7Body specVerifyC7Body
  by_cases hfz : (digestYul.toNat >>> 112) % 2^16 ≠ 0
  · dsimp only
    rw [ite_eq_left hfz, ite_eq_left hfz]
  · dsimp only
    rw [ite_eq_right hfz, ite_eq_right hfz]
    let htIdx := (digestYul.toNat >>> 128) % 2^24
    have hht : htIdx < 2^24 := Nat.mod_lt _ (by decide)
    let idxLeaf0 := htIdx % 2^12
    let idxTree0 := htIdx / 2^12
    have hl0 : idxLeaf0 < 2^12 := Nat.mod_lt _ (by decide)
    have ht0 : idxTree0 < 2^12 := by omega
    have hfors7 := yulFors7_eq_spec H seed idxTree0 idxLeaf0 ht0 hl0 digestYul sig
      (List.finRange 7) mem1 hm1_0 (List.nodup_finRange 7) (fun j hj => absurd (List.mem_finRange j) hj)
    let mFors7 := (List.finRange 7).foldl (yulForsTreeStep H idxTree0 idxLeaf0 digestYul sig) mem1
    have hm7_0 : mFors7 0 = seed := hfors7.1
    have hpackLast : yulPackAdrs 0 idxTree0 3 idxLeaf0 0 (7 * 2^16) = packAdrs 0 idxTree0 3 idxLeaf0 0 (7 * 2^16) :=
      yulPackAdrs_eq_packAdrs _ _ _ _ _ _ (by decide) (by omega) (by decide) (by omega) (by decide) (by decide)
    have hpackForsPk : yulPackAdrs 0 idxTree0 4 idxLeaf0 0 0 = packAdrs 0 idxTree0 4 idxLeaf0 0 0 :=
      yulPackAdrs_eq_packAdrs _ _ _ _ _ _ (by decide) (by omega) (by decide) (by omega) (by decide) (by decide)
    let mLast := mstore (mstore mFors7 1 (BitVec.ofNat 256 (yulPackAdrs 0 idxTree0 3 idxLeaf0 0 (7 * 2^16)))) 2 (maskN (sig.forsSk ⟨7, by decide⟩))
    have hlastNode : maskN (H (mreadSlice mLast 0 3)) = specForsLastTree H seed idxTree0 idxLeaf0 (sig.forsSk ⟨7, by decide⟩) := by
      dsimp [mLast, specForsLastTree]; rw [mreadSlice3, hm7_0, hpackLast]
    let mForsAll := mstore mLast 11 (maskN (H (mreadSlice mLast 0 3)))
    let mForsComp := mstore (mstore mForsAll 2 seed) 3 (BitVec.ofNat 256 (yulPackAdrs 0 idxTree0 4 idxLeaf0 0 0))
    have hmForsComp_0 : mForsComp 0 = seed := by
      dsimp only [mForsComp, mForsAll, mLast, mstore]
      exact hm7_0
    have hforsComp_slice :
        mreadSlice mForsComp 2 10 =
        [seed, BitVec.ofNat 256 (packAdrs 0 idxTree0 4 idxLeaf0 0 0)] ++
        ((List.finRange 7).map fun i => specForsTree H seed idxTree0 idxLeaf0 i ((digestYul.toNat >>> (16 * i.val)) % 2^16) (sig.forsSk ⟨i.val, by omega⟩) (sig.forsAuth i)) ++
        [specForsLastTree H seed idxTree0 idxLeaf0 (sig.forsSk ⟨7, by decide⟩)] := by
      have hfs := forsComp_slice_eq mFors7 seed
        (BitVec.ofNat 256 (yulPackAdrs 0 idxTree0 3 idxLeaf0 0 (7 * 2^16)))
        (maskN (H (mreadSlice mLast 0 3)))
        (BitVec.ofNat 256 (yulPackAdrs 0 idxTree0 4 idxLeaf0 0 0))
        (maskN (sig.forsSk ⟨7, by decide⟩))
        (fun i => specForsTree H seed idxTree0 idxLeaf0 i ((digestYul.toNat >>> (16 * i.val)) % 2^16) (sig.forsSk ⟨i.val, by omega⟩) (sig.forsAuth i))
        hfors7.2
      dsimp only at hfs
      dsimp only [mForsComp, mForsAll, mLast]
      rw [hfs, hpackForsPk, hlastNode]
    exact yul_spec_after_fors H seed root idxTree0 idxLeaf0 ht0 hl0 mForsComp
      (maskN (H (mreadSlice mForsComp 2 10)))
      (maskN (H ([seed, BitVec.ofNat 256 (packAdrs 0 idxTree0 4 idxLeaf0 0 0)] ++
        ((List.finRange 7).map fun i => specForsTree H seed idxTree0 idxLeaf0 i ((digestYul.toNat >>> (16 * i.val)) % 2^16) (sig.forsSk ⟨i.val, by omega⟩) (sig.forsAuth i)) ++
        [specForsLastTree H seed idxTree0 idxLeaf0 (sig.forsSk ⟨7, by decide⟩)])))
      sig hmForsComp_0
      (congrArg (fun xs => maskN (H xs)) hforsComp_slice)

/-- MAIN THEOREM 3 (End-to-End Yul-to-Spec Refinement):
    For ALL hash functions `H`, public keys `(pkSeed, pkRoot)`, messages `msg`, `H_msg` domain tags
    `hmsgDomain` (covering raw ERC-7913, UserOp, and EIP-1271), and parsed C7 signatures `sig`,
    the executable Yul memory model `yulVerifyC7` computes the EXACT SAME boolean verdict as
    the abstract mathematical SPHINCS- C7 specification `abstractSphincsC7Spec`! -/
theorem yul_c7_refines_abstract_spec (H : HashFn) (pkSeed pkRoot msg hmsgDomain : BitVec 256) (sig : ParsedC7Sig) :
    yulVerifyC7 H pkSeed pkRoot msg hmsgDomain sig = abstractSphincsC7Spec H pkSeed pkRoot msg hmsgDomain sig := by
  unfold yulVerifyC7 abstractSphincsC7Spec
  let mem1 : YulMem := mstore (mstore (mstore (mstore (mstore (fun _ => 0#256) 0 (maskN pkSeed)) 1 (maskN pkRoot)) 2 (maskN sig.R)) 3 msg) 4 hmsgDomain
  exact yul_spec_body_eq H (maskN pkSeed) (maskN pkRoot)
    (H (mreadSlice mem1 0 5))
    (H [maskN pkSeed, maskN pkRoot, maskN sig.R, msg, hmsgDomain])
    mem1 sig
    (by simp [mem1, mstore])
    (by simp [mem1, mreadSlice, List.range, List.range.loop, mstore])

-- ============================================================
-- 6. Commitment Canonicality & ERC-7913 Return-Value Soundness
-- ============================================================

def isValidCommitment (c : BitVec 256) : Bool :=
  (c &&& N_MASK) != 0#256 && (c <<< 128) != 0#256

def verifyERC7913 (H : HashFn) (keyLen sigLen : Nat) (commitment msg : BitVec 256) (sig : ParsedC7Sig) : BitVec 32 :=
  if keyLen ≠ 32 || sigLen ≠ SIG_SIZE || !isValidCommitment commitment then
    ERC7913_INVALID
  else
    let pkSeed := commitment &&& N_MASK
    let pkRoot := commitment <<< 128
    if yulVerifyC7 H pkSeed pkRoot msg HMSG_DOMAIN_RAW sig then ERC7913_MAGIC else ERC7913_INVALID

/-- MAIN THEOREM 4: ERC-7913 soundness — returns `0x024ad318` IFF key length is 32,
    signature length is 3704, commitment is canonical (non-zero pkSeed and pkRoot),
    AND the abstract SPHINCS- C7 spec accepts under `HMSG_DOMAIN_RAW`; otherwise returns `0xffffffff`. -/
theorem erc7913_return_soundness (H : HashFn) (keyLen sigLen : Nat) (commitment msg : BitVec 256) (sig : ParsedC7Sig) :
    (verifyERC7913 H keyLen sigLen commitment msg sig = ERC7913_MAGIC ↔
      keyLen = 32 ∧ sigLen = SIG_SIZE ∧ isValidCommitment commitment = true ∧
      abstractSphincsC7Spec H (commitment &&& N_MASK) (commitment <<< 128) msg HMSG_DOMAIN_RAW sig = true) ∧
    (verifyERC7913 H keyLen sigLen commitment msg sig = ERC7913_MAGIC ∨
     verifyERC7913 H keyLen sigLen commitment msg sig = ERC7913_INVALID) := by
  unfold verifyERC7913
  dsimp only
  rw [yul_c7_refines_abstract_spec]
  by_cases h1 : keyLen = 32
  · by_cases h2 : sigLen = SIG_SIZE
    · by_cases h3 : isValidCommitment commitment = true
      · by_cases h4 : abstractSphincsC7Spec H (commitment &&& N_MASK) (commitment <<< 128) msg HMSG_DOMAIN_RAW sig = true
        · simp [h1, h2, h3, h4]
        · simp [h1, h2, h3, h4, ERC7913_MAGIC, ERC7913_INVALID]
      · simp [h1, h2, h3, ERC7913_MAGIC, ERC7913_INVALID]
    · simp [h1, h2, ERC7913_MAGIC, ERC7913_INVALID]
  · simp [h1, ERC7913_MAGIC, ERC7913_INVALID]

end ZkAceFormal.SphincsC7
