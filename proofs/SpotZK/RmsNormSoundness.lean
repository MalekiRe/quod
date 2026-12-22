-- ============================================================================
-- Quod (QOD) Exact-Integer Block-Split RMSNorm No-Wraparound Soundness — Part 5:
--   Direct 1-to-1 Alignment with `src/layer_link_zk.glorious` (`RmsNormQuantZkProof`)
--   and `src/qwen_zk_links.glorious` (`MaskedRmsNormQuantV6Proof`):
--     - Theorem 16a: Single-Limb Block-Split RMSNorm No-Wraparound & Multi-Block
--                    Carry/Borrow `[s_lo, s_hi]` Exact-Integer Soundness (Attack 6)
--     - Theorem 16b: 2-Limb 32-Block Qwen2.5-7B RMSNorm No-Wraparound, Exact
--                    Algebraic Reconstruction Identity, & Byte-Column Carry Soundness
--     - Theorem 16c: Upgraded 128-Block x 32 (`B_H = 4096`, `bias49 = 2^49`, 8-byte
--                    `s_plus`) Qwen2.5-7B RMSNorm No-Wraparound, Carry `< 65535`,
--                    Exact `[s_lo, s_hi]` Range, & `h_hi_bound` Implication
--   BabyBear Prime: `p = 2013265921 = 15 * 2^27 + 1`.
--   ZERO `sorry`, ZERO custom axioms, ZERO warnings!
-- ============================================================================

namespace SpotZK.RmsNormSoundness

/-- BabyBear field prime `p = 2013265921 = 15 * 2^27 + 1` (`BB_P` in `src/bb31.glorious`). -/
def BABYBEAR_P : Nat := 2013265921

theorem babybear_p_eq : BABYBEAR_P = 15 * 2 ^ 27 + 1 := by decide

-- ============================================================================
-- 1. Core Modular No-Wraparound Soundness Lemmas
-- ============================================================================

/-- If two natural numbers both lie strictly below `p` and are congruent modulo `p`,
    they are EQUAL over the exact integers `ℕ`. -/
theorem mod_eq_implies_eq_of_lt {p a b : Nat}
    (ha : a < p) (hb : b < p) (hmod : a % p = b % p) :
    a = b := by
  rw [Nat.mod_eq_of_lt ha, Nat.mod_eq_of_lt hb] at hmod
  exact hmod

/-- No `s_sq + k * p` forgery lemma: if `a < p` and `b < p`, then for EVERY `k ≥ 1`,
    neither `a + k * p = b` nor `b + k * p = a` can hold. -/
theorem no_kp_forgery_of_lt {p a b : Nat}
    (ha : a < p) (hb : b < p) :
    (∀ k, 1 ≤ k → a + k * p ≠ b) ∧
    (∀ k, 1 ≤ k → b + k * p ≠ a) := by
  constructor
  · intro k hk heq
    have hkp : p ≤ k * p := by
      calc p = 1 * p := (Nat.one_mul p).symm
        _ ≤ k * p := Nat.mul_le_mul_right p hk
    omega
  · intro k hk heq
    have hkp : p ≤ k * p := by
      calc p = 1 * p := (Nat.one_mul p).symm
        _ ≤ k * p := Nat.mul_le_mul_right p hk
    omega

/-- Exact integer 4-byte little-endian value `b0 + 256*b1 + 65536*b2 + 16777216*b3`. -/
def bytes4Val (b0 b1 b2 b3 : Nat) : Nat :=
  b0 + 256 * b1 + 65536 * b2 + 16777216 * b3

/-- Exact integer 2-byte little-endian value `b0 + 256*b1`. -/
def bytes2Val (b0 b1 : Nat) : Nat :=
  b0 + 256 * b1

/-- Exact integer 3-byte little-endian value `b0 + 256*b1 + 65536*b2`. -/
def bytes3Val (b0 b1 b2 : Nat) : Nat :=
  b0 + 256 * b1 + 65536 * b2

/-- Exact integer sum of squares of a list of signed integers `h`. -/
def listSumSq : List Int → Nat
  | [] => 0
  | x :: rest => x.natAbs * x.natAbs + listSumSq rest

private theorem listSumSq_le_bound (M : Nat) :
    ∀ (xs : List Int), (∀ x ∈ xs, x.natAbs ≤ M) → listSumSq xs ≤ xs.length * (M * M)
  | [], _ => by simp [listSumSq]
  | x :: rest, hall => by
      have hx : x.natAbs ≤ M := hall x List.mem_cons_self
      have hx2 : x.natAbs * x.natAbs ≤ M * M := Nat.mul_le_mul hx hx
      have ih := listSumSq_le_bound M rest (fun y hy => hall y (List.mem_cons_of_mem x hy))
      simp only [listSumSq, List.length_cons]
      have hr : (rest.length + 1) * (M * M) = M * M + rest.length * (M * M) := by
        rw [Nat.add_mul, Nat.one_mul, Nat.add_comm]
      omega

private theorem natAbs_le_1024_of_range (x : Int) (hlo : -1024 ≤ x) (hhi : x ≤ 1023) :
    x.natAbs ≤ 1024 := by
  omega

-- ============================================================================
-- 2. Theorem 16a: Single-Limb Block-Split RMSNorm Soundness (`layer_link_zk.glorious`)
-- ============================================================================

/-- Committed 4-byte decomposition of one RMSNorm block sum `s_blk[b]` with top-byte slack `b3_cap`. -/
structure SingleLimbBlockBytes where
  b0 : Nat
  b1 : Nat
  b2 : Nat
  b3 : Nat
  b3Cap : Nat

/-- Low 16-bit limb of a committed block: `b0 + 256 * b1`. -/
def SingleLimbBlockBytes.lo16 (blk : SingleLimbBlockBytes) : Nat :=
  bytes2Val blk.b0 blk.b1

/-- High 16-bit limb of a committed block: `b2 + 256 * b3`. -/
def SingleLimbBlockBytes.hi16 (blk : SingleLimbBlockBytes) : Nat :=
  bytes2Val blk.b2 blk.b3

/-- Full 32-bit integer value of a committed block. -/
def SingleLimbBlockBytes.val (blk : SingleLimbBlockBytes) : Nat :=
  bytes4Val blk.b0 blk.b1 blk.b2 blk.b3

private theorem blockBytes_val_decomp (blk : SingleLimbBlockBytes) :
    blk.val = blk.lo16 + 65536 * blk.hi16 := by
  unfold SingleLimbBlockBytes.val SingleLimbBlockBytes.lo16 SingleLimbBlockBytes.hi16 bytes4Val bytes2Val
  omega

/-- Sum of low 16-bit limbs across all blocks. -/
def sumBlocksLo16 : List SingleLimbBlockBytes → Nat
  | [] => 0
  | b :: rest => b.lo16 + sumBlocksLo16 rest

/-- Sum of high 16-bit limbs across all blocks. -/
def sumBlocksHi16 : List SingleLimbBlockBytes → Nat
  | [] => 0
  | b :: rest => b.hi16 + sumBlocksHi16 rest

/-- Exact integer sum of all committed block values. -/
def sumBlocksTotal : List SingleLimbBlockBytes → Nat
  | [] => 0
  | b :: rest => b.val + sumBlocksTotal rest

private theorem sumBlocksTotal_decomp :
    ∀ (blks : List SingleLimbBlockBytes),
      sumBlocksTotal blks = sumBlocksLo16 blks + 65536 * sumBlocksHi16 blks
  | [] => rfl
  | b :: rest => by
      have ih := sumBlocksTotal_decomp rest
      have hb := blockBytes_val_decomp b
      unfold sumBlocksTotal sumBlocksLo16 sumBlocksHi16
      omega

private theorem sumBlocksLo16_le :
    ∀ (blks : List SingleLimbBlockBytes),
      (∀ b ∈ blks, b.b0 ≤ 255 ∧ b.b1 ≤ 255) →
      sumBlocksLo16 blks ≤ blks.length * 65535
  | [], _ => Nat.le_refl 0
  | b :: rest, hall => by
      have ⟨h0, h1⟩ := hall b List.mem_cons_self
      have ih := sumBlocksLo16_le rest (fun x hx => hall x (List.mem_cons_of_mem b hx))
      simp only [sumBlocksLo16, SingleLimbBlockBytes.lo16, bytes2Val, List.length_cons]
      have hr : (rest.length + 1) * 65535 = 65535 + rest.length * 65535 := by
        rw [Nat.add_mul, Nat.one_mul, Nat.add_comm]
      omega

private theorem sumBlocksHi16_le :
    ∀ (blks : List SingleLimbBlockBytes),
      (∀ b ∈ blks, b.b2 ≤ 255 ∧ b.b3 ≤ 64) →
      sumBlocksHi16 blks ≤ blks.length * 16639
  | [], _ => Nat.le_refl 0
  | b :: rest, hall => by
      have ⟨h2, h3⟩ := hall b List.mem_cons_self
      have ih := sumBlocksHi16_le rest (fun x hx => hall x (List.mem_cons_of_mem b hx))
      simp only [sumBlocksHi16, SingleLimbBlockBytes.hi16, bytes2Val, List.length_cons]
      have hr : (rest.length + 1) * 16639 = 16639 + rest.length * 16639 := by
        rw [Nat.add_mul, Nat.one_mul, Nat.add_comm]
      omega

/-- Theorem 16a (Single-Limb Block-Split RMSNorm No-Wraparound & Multi-Block `[s_lo, s_hi]`
    Soundness — 1-to-1 with `src/layer_link_zk.glorious` `RmsNormQuantZkProof`, Attack 6):
    Part I (Single-Block Exactness):
      For ANY block `h : List Int` of length `≤ 1024` with every entry range-checked to
      `[-1024, +1023]`, and ANY 4-byte committed witness `blk` with bytes `≤ 255` satisfying
      the modular top-byte cap `(blk.b3 + blk.b3Cap) % BABYBEAR_P = 64 % BABYBEAR_P`:
        (1) `listSumSq h ≤ 1073741824 < BABYBEAR_P`;
        (2) `blk.b3 ≤ 64` and `blk.val ≤ 1090519039 < BABYBEAR_P`;
        (3) Modular sumcheck congruence `listSumSq h % BABYBEAR_P = blk.val % BABYBEAR_P`
            forces EXACT integer equality `listSumSq h = blk.val` AND rules out every
            `s_sq + k * BABYBEAR_P` forgery (`∀ k ≥ 1, listSumSq h + k * BABYBEAR_P ≠ blk.val`).
    Part II (Multi-Block Carry/Borrow `[s_lo, s_hi]` Exact-Integer Range Soundness):
      For ANY `blks : List SingleLimbBlockBytes` with `blks.length ≤ 64` (covering up to
      `d = 65536`), where all committed bytes lie in `[0..255]` and satisfy the exact modular
      constraints from `build_rmsnorm_lin_coeffs` mod `BABYBEAR_P`, the total exact integer
      sum `sumBlocksTotal blks` strictly satisfies:
        `s_lo_lo + 65536 * s_lo_hi ≤ sumBlocksTotal blks ≤ s_hi_lo + 65536 * s_hi_hi`
      over the EXACT INTEGERS `ℕ` with ZERO wraparound modulo `BABYBEAR_P`! -/
theorem rmsnorm_single_limb_block_split_soundness
    (h : List Int) (blk : SingleLimbBlockBytes)
    (hlen : h.length ≤ 1024)
    (hrange : ∀ x ∈ h, -1024 ≤ x ∧ x ≤ 1023)
    (hb0 : blk.b0 ≤ 255) (hb1 : blk.b1 ≤ 255) (hb2 : blk.b2 ≤ 255)
    (hb3 : blk.b3 ≤ 255) (hb3c : blk.b3Cap ≤ 255)
    (hcapMod : (blk.b3 + blk.b3Cap) % BABYBEAR_P = 64 % BABYBEAR_P)
    (hsumMod : listSumSq h % BABYBEAR_P = blk.val % BABYBEAR_P) :
    listSumSq h ≤ 1073741824 ∧
    listSumSq h < BABYBEAR_P ∧
    blk.b3 ≤ 64 ∧
    blk.val ≤ 1090519039 ∧
    blk.val < BABYBEAR_P ∧
    listSumSq h = blk.val ∧
    (∀ k, 1 ≤ k → listSumSq h + k * BABYBEAR_P ≠ blk.val ∧ blk.val + k * BABYBEAR_P ≠ listSumSq h) := by
  have habs : ∀ x ∈ h, x.natAbs ≤ 1024 := fun x hx =>
    natAbs_le_1024_of_range x (hrange x hx).1 (hrange x hx).2
  have hsq_le : listSumSq h ≤ 1073741824 := by
    have h1 := listSumSq_le_bound 1024 h habs
    have h2 : h.length * (1024 * 1024) ≤ 1024 * (1024 * 1024) :=
      Nat.mul_le_mul_right (1024 * 1024) hlen
    exact Nat.le_trans h1 h2
  have hsq_lt : listSumSq h < BABYBEAR_P := by
    unfold BABYBEAR_P; omega
  have hb3_exact : blk.b3 + blk.b3Cap = 64 :=
    mod_eq_implies_eq_of_lt (by unfold BABYBEAR_P; omega) (by unfold BABYBEAR_P; omega) hcapMod
  have hb3_le64 : blk.b3 ≤ 64 := by omega
  have hval_le : blk.val ≤ 1090519039 := by
    unfold SingleLimbBlockBytes.val bytes4Val
    omega
  have hval_lt : blk.val < BABYBEAR_P := by
    unfold BABYBEAR_P; omega
  have heq : listSumSq h = blk.val := mod_eq_implies_eq_of_lt hsq_lt hval_lt hsumMod
  have hnoforge := no_kp_forgery_of_lt hsq_lt hval_lt
  exact ⟨hsq_le, hsq_lt, hb3_le64, hval_le, hval_lt, heq, fun k hk => ⟨hnoforge.1 k hk, hnoforge.2 k hk⟩⟩

/-- Multi-block carry & borrow `[s_lo, s_hi]` exact-integer range theorem
    (matching equations 1..8 of `build_rmsnorm_lin_coeffs` in `src/layer_link_zk.glorious`). -/
theorem rmsnorm_multiblock_range_soundness
    (blks : List SingleLimbBlockBytes)
    (carry carryCap brLo brLoCap brHi brHiCap : Nat)
    (rLo0 rLo1 dll0 dll1 dlh0 dlh1 dlh2 dhl0 dhl1 dhh0 dhh1 dhh2 : Nat)
    (sLoLo sLoHi sHiLo sHiHi : Nat)
    (hn : blks.length ≤ 64)
    (hblks : ∀ b ∈ blks,
      b.b0 ≤ 255 ∧ b.b1 ≤ 255 ∧ b.b2 ≤ 255 ∧ b.b3 ≤ 255 ∧ b.b3Cap ≤ 255 ∧
      (b.b3 + b.b3Cap) % BABYBEAR_P = 64 % BABYBEAR_P)
    -- All auxiliary witness entries proven in `[0..255]` by `b_range` LogUp:
    (hcarry : carry ≤ 255) (hcarryCap : carryCap ≤ 255)
    (hbrLo : brLo ≤ 255) (hbrLoCap : brLoCap ≤ 255)
    (hbrHi : brHi ≤ 255) (hbrHiCap : brHiCap ≤ 255)
    (hrLo0 : rLo0 ≤ 255) (hrLo1 : rLo1 ≤ 255)
    (hdll0 : dll0 ≤ 255) (hdll1 : dll1 ≤ 255)
    (hdlh0 : dlh0 ≤ 255) (hdlh1 : dlh1 ≤ 255) (hdlh2 : dlh2 ≤ 255)
    (hdhl0 : dhl0 ≤ 255) (hdhl1 : dhl1 ≤ 255)
    (hdhh0 : dhh0 ≤ 255) (hdhh1 : dhh1 ≤ 255) (hdhh2 : dhh2 ≤ 255)
    -- Public bound limbs (`s_lo_lo, s_hi_lo < 2^16`, `s_lo_hi, s_hi_hi < 2^24`):
    (hsLoLo : sLoLo < 65536) (hsLoHi : sLoHi < 16777216)
    (hsHiLo : sHiLo < 65536) (hsHiHi : sHiHi < 16777216)
    -- Equations 2..8 verified modulo BabyBear `p = 2013265921`:
    (heqCarryCap : (carry + carryCap) % BABYBEAR_P = blks.length % BABYBEAR_P)
    (heqBrLoCap : (brLo + brLoCap) % BABYBEAR_P = 1 % BABYBEAR_P)
    (heqBrHiCap : (brHi + brHiCap) % BABYBEAR_P = 1 % BABYBEAR_P)
    (heqLo16 : sumBlocksLo16 blks % BABYBEAR_P = (65536 * carry + bytes2Val rLo0 rLo1) % BABYBEAR_P)
    (heqLoBoundLo : (bytes2Val rLo0 rLo1 + 65536 * brLo) % BABYBEAR_P = (sLoLo + bytes2Val dll0 dll1) % BABYBEAR_P)
    (heqLoBoundHi : (sumBlocksHi16 blks + carry) % BABYBEAR_P = (sLoHi + bytes3Val dlh0 dlh1 dlh2 + brLo) % BABYBEAR_P)
    (heqHiBoundLo : (sHiLo + 65536 * brHi) % BABYBEAR_P = (bytes2Val rLo0 rLo1 + bytes2Val dhl0 dhl1) % BABYBEAR_P)
    (heqHiBoundHi : sHiHi % BABYBEAR_P = (sumBlocksHi16 blks + carry + brHi + bytes3Val dhh0 dhh1 dhh2) % BABYBEAR_P) :
    carry ≤ blks.length ∧
    brLo ≤ 1 ∧
    brHi ≤ 1 ∧
    sLoLo + 65536 * sLoHi ≤ sumBlocksTotal blks ∧
    sumBlocksTotal blks ≤ sHiLo + 65536 * sHiHi := by
  have hcarry_exact : carry + carryCap = blks.length :=
    mod_eq_implies_eq_of_lt (by unfold BABYBEAR_P; omega) (by unfold BABYBEAR_P; omega) heqCarryCap
  have hcarry_le : carry ≤ blks.length := by omega
  have hbrLo_exact : brLo + brLoCap = 1 :=
    mod_eq_implies_eq_of_lt (by unfold BABYBEAR_P; omega) (by unfold BABYBEAR_P; omega) heqBrLoCap
  have hbrLo_le : brLo ≤ 1 := by omega
  have hbrHi_exact : brHi + brHiCap = 1 :=
    mod_eq_implies_eq_of_lt (by unfold BABYBEAR_P; omega) (by unfold BABYBEAR_P; omega) heqBrHiCap
  have hbrHi_le : brHi ≤ 1 := by omega
  have hblks_lo : ∀ b ∈ blks, b.b0 ≤ 255 ∧ b.b1 ≤ 255 := fun b hb =>
    ⟨(hblks b hb).1, (hblks b hb).2.1⟩
  have hblks_hi : ∀ b ∈ blks, b.b2 ≤ 255 ∧ b.b3 ≤ 64 := by
    intro b hb
    have hbb := hblks b hb
    have hb3_eq : b.b3 + b.b3Cap = 64 :=
      mod_eq_implies_eq_of_lt (by unfold BABYBEAR_P; omega) (by unfold BABYBEAR_P; omega) hbb.2.2.2.2.2
    exact ⟨hbb.2.2.1, by omega⟩
  have hsumLo_le : sumBlocksLo16 blks ≤ 64 * 65535 :=
    Nat.le_trans (sumBlocksLo16_le blks hblks_lo) (Nat.mul_le_mul_right 65535 hn)
  have hsumHi_le : sumBlocksHi16 blks ≤ 64 * 16639 :=
    Nat.le_trans (sumBlocksHi16_le blks hblks_hi) (Nat.mul_le_mul_right 16639 hn)
  -- Exact integer equality for equation 4 (low 16-bit carry split)
  have hlo16_exact : sumBlocksLo16 blks = 65536 * carry + bytes2Val rLo0 rLo1 := by
    apply mod_eq_implies_eq_of_lt _ _ heqLo16
    · unfold BABYBEAR_P; omega
    · unfold BABYBEAR_P bytes2Val; omega
  -- Exact integer equality for equations 5 & 6 (lower bound)
  have hloB_lo_exact : bytes2Val rLo0 rLo1 + 65536 * brLo = sLoLo + bytes2Val dll0 dll1 := by
    apply mod_eq_implies_eq_of_lt _ _ heqLoBoundLo
    · unfold BABYBEAR_P bytes2Val; omega
    · unfold BABYBEAR_P bytes2Val; omega
  have hloB_hi_exact : sumBlocksHi16 blks + carry = sLoHi + bytes3Val dlh0 dlh1 dlh2 + brLo := by
    apply mod_eq_implies_eq_of_lt _ _ heqLoBoundHi
    · unfold BABYBEAR_P; omega
    · unfold BABYBEAR_P bytes3Val; omega
  -- Exact integer equality for equations 7 & 8 (upper bound)
  have hhiB_lo_exact : sHiLo + 65536 * brHi = bytes2Val rLo0 rLo1 + bytes2Val dhl0 dhl1 := by
    apply mod_eq_implies_eq_of_lt _ _ heqHiBoundLo
    · unfold BABYBEAR_P; omega
    · unfold BABYBEAR_P bytes2Val; omega
  have hhiB_hi_exact : sHiHi = sumBlocksHi16 blks + carry + brHi + bytes3Val dhh0 dhh1 dhh2 := by
    apply mod_eq_implies_eq_of_lt _ _ heqHiBoundHi
    · unfold BABYBEAR_P; omega
    · unfold BABYBEAR_P bytes3Val; omega
  -- Reconstruct exact `sumBlocksTotal blks = rLo + 65536 * (sumBlocksHi16 blks + carry)`
  have htot : sumBlocksTotal blks = bytes2Val rLo0 rLo1 + 65536 * (sumBlocksHi16 blks + carry) := by
    rw [sumBlocksTotal_decomp, hlo16_exact]
    omega
  refine ⟨hcarry_le, hbrLo_le, hbrHi_le, ?_, ?_⟩
  · -- Lower bound: `sLoLo + 65536 * sLoHi ≤ sumBlocksTotal blks`
    rw [htot, hloB_hi_exact]
    omega
  · -- Upper bound: `sumBlocksTotal blks ≤ sHiLo + 65536 * sHiHi`
    rw [htot, hhiB_hi_exact]
    omega

-- ============================================================================
-- 3. Theorem 16b: 2-Limb 32-Block Qwen2.5-7B RMSNorm Soundness (`qwen_zk_links.glorious`)
-- ============================================================================

/-- 2-limb decomposition of one hidden-state entry: `h = 1024 * hHi + hLo`
    with `hLo ∈ [0, 1023]` and `hHi ∈ [-2048, +2047]`. -/
structure TwoLimbEntry where
  hHi : Int
  hLo : Nat

/-- Reconstructed signed integer value `1024 * hHi + hLo`. -/
def TwoLimbEntry.val (e : TwoLimbEntry) : Int :=
  1024 * e.hHi + (e.hLo : Int)

/-- Block sum `S_lo = ∑ hLo^2` over a block of 2-limb entries. -/
def blockSlo : List TwoLimbEntry → Nat
  | [] => 0
  | e :: rest => e.hLo * e.hLo + blockSlo rest

/-- Block signed cross-term `S_mid = ∑ hHi * hLo` over a block of 2-limb entries. -/
def blockSmidInt : List TwoLimbEntry → Int
  | [] => 0
  | e :: rest => e.hHi * (e.hLo : Int) + blockSmidInt rest

/-- Block sum `S_hi = ∑ hHi^2` over a block of 2-limb entries. -/
def blockShi : List TwoLimbEntry → Nat
  | [] => 0
  | e :: rest => e.hHi.natAbs * e.hHi.natAbs + blockShi rest

/-- Exact integer sum of squares `∑ (1024 * hHi + hLo)^2` over a block of 2-limb entries. -/
def blockExactSqInt : List TwoLimbEntry → Int
  | [] => 0
  | e :: rest => e.val * e.val + blockExactSqInt rest

/-- Biased non-negative cross-term `S_mid_u = S_mid + 2^28` (`2^28 = 268435456`). -/
def MID_BIAS_28 : Nat := 268435456

private theorem blockSlo_le :
    ∀ (xs : List TwoLimbEntry), (∀ e ∈ xs, e.hLo ≤ 1023) → blockSlo xs ≤ xs.length * (1023 * 1023)
  | [], _ => Nat.le_refl 0
  | e :: rest, hall => by
      have he : e.hLo ≤ 1023 := hall e List.mem_cons_self
      have he2 : e.hLo * e.hLo ≤ 1023 * 1023 := Nat.mul_le_mul he he
      have ih := blockSlo_le rest (fun x hx => hall x (List.mem_cons_of_mem e hx))
      simp only [blockSlo, List.length_cons]
      have hr : (rest.length + 1) * (1023 * 1023) = 1023 * 1023 + rest.length * (1023 * 1023) := by
        rw [Nat.add_mul, Nat.one_mul, Nat.add_comm]
      omega

private theorem blockShi_le :
    ∀ (xs : List TwoLimbEntry),
      (∀ e ∈ xs, -2048 ≤ e.hHi ∧ e.hHi ≤ 2047) →
      blockShi xs ≤ xs.length * (2048 * 2048)
  | [], _ => Nat.le_refl 0
  | e :: rest, hall => by
      have ⟨hlo, hhi⟩ := hall e List.mem_cons_self
      have habs : e.hHi.natAbs ≤ 2048 := by omega
      have he2 : e.hHi.natAbs * e.hHi.natAbs ≤ 2048 * 2048 := Nat.mul_le_mul habs habs
      have ih := blockShi_le rest (fun x hx => hall x (List.mem_cons_of_mem e hx))
      simp only [blockShi, List.length_cons]
      have hr : (rest.length + 1) * (2048 * 2048) = 2048 * 2048 + rest.length * (2048 * 2048) := by
        rw [Nat.add_mul, Nat.one_mul, Nat.add_comm]
      omega

private theorem blockSmidInt_bounds :
    ∀ (xs : List TwoLimbEntry),
      (∀ e ∈ xs, e.hLo ≤ 1023 ∧ -2048 ≤ e.hHi ∧ e.hHi ≤ 2047) →
      -(((xs.length : Int) * (2048 * 1023))) ≤ blockSmidInt xs ∧
      blockSmidInt xs ≤ (xs.length : Int) * (2047 * 1023)
  | [], _ => by simp [blockSmidInt]
  | e :: rest, hall => by
      have ⟨hlo, hhiLo, hhiHi⟩ := hall e List.mem_cons_self
      have ⟨ihLo, ihHi⟩ := blockSmidInt_bounds rest (fun x hx => hall x (List.mem_cons_of_mem e hx))
      have htermLo : -(2048 * 1023 : Int) ≤ e.hHi * (e.hLo : Int) := by
        have h1 : (-2048 : Int) * (e.hLo : Int) ≤ e.hHi * (e.hLo : Int) :=
          Int.mul_le_mul_of_nonneg_right hhiLo (Int.natCast_nonneg e.hLo)
        have h2 : -(2048 * 1023 : Int) ≤ (-2048 : Int) * (e.hLo : Int) := by omega
        omega
      have htermHi : e.hHi * (e.hLo : Int) ≤ (2047 * 1023 : Int) := by
        have h1 : e.hHi * (e.hLo : Int) ≤ (2047 : Int) * (e.hLo : Int) :=
          Int.mul_le_mul_of_nonneg_right hhiHi (Int.natCast_nonneg e.hLo)
        have h2 : (2047 : Int) * (e.hLo : Int) ≤ (2047 * 1023 : Int) := by omega
        omega
      simp only [blockSmidInt, List.length_cons, Int.natCast_add, Int.natCast_one]
      omega

private theorem int_sq_eq_natAbs_sq (z : Int) :
    z * z = ((z.natAbs * z.natAbs : Nat) : Int) := by
  cases z with
  | ofNat n => simp
  | negSucc n =>
    change Int.negSucc n * Int.negSucc n = (((n + 1) * (n + 1) : Nat) : Int)
    rw [Int.negSucc_eq, Int.neg_mul_neg]
    simp [Int.natCast_mul]

private theorem blockExactSqInt_identity :
    ∀ (xs : List TwoLimbEntry),
      blockExactSqInt xs =
        (blockSlo xs : Int) + 2048 * blockSmidInt xs + 1048576 * (blockShi xs : Int)
  | [] => rfl
  | e :: rest => by
      have ih := blockExactSqInt_identity rest
      have hsq : e.hHi * e.hHi = ((e.hHi.natAbs * e.hHi.natAbs : Nat) : Int) :=
        int_sq_eq_natAbs_sq e.hHi
      have hexp : e.val * e.val =
          ((e.hLo * e.hLo : Nat) : Int) + 2048 * (e.hHi * (e.hLo : Int)) +
          1048576 * ((e.hHi.natAbs * e.hHi.natAbs : Nat) : Int) := by
        unfold TwoLimbEntry.val
        rw [← hsq]
        have h1 : (1024 * e.hHi + (e.hLo : Int)) * (1024 * e.hHi + (e.hLo : Int)) =
            1024 * 1024 * (e.hHi * e.hHi) + 2 * 1024 * (e.hHi * (e.hLo : Int)) +
            (e.hLo : Int) * (e.hLo : Int) := by
          rw [Int.add_mul, Int.mul_add, Int.mul_add]
          have ha : (1024 * e.hHi) * (1024 * e.hHi) = 1024 * 1024 * (e.hHi * e.hHi) := by ac_rfl
          have hb : (1024 * e.hHi) * (e.hLo : Int) + (e.hLo : Int) * (1024 * e.hHi) =
              2 * 1024 * (e.hHi * (e.hLo : Int)) := by
            have hc : (e.hLo : Int) * (1024 * e.hHi) = (1024 * e.hHi) * (e.hLo : Int) :=
              Int.mul_comm _ _
            rw [hc, Int.mul_assoc 1024 e.hHi (e.hLo : Int)]
            omega
          omega
        simp only [Int.natCast_mul]
        omega
      simp only [blockExactSqInt, blockSlo, blockSmidInt, blockShi, Int.natCast_add]
      omega

/-- Theorem 16b (Part I — Per-Block 2-Limb Qwen2.5-7B RMSNorm No-Wraparound & Exact Algebraic
    Identity — 1-to-1 with `src/qwen_zk_links.glorious` `MaskedRmsNormQuantV6Proof`):
    For ANY block `xs` of length `≤ 128` where every 2-limb entry satisfies
    `hLo ∈ [0, 1023]` and `hHi ∈ [-2048, +2047]`, and ANY committed 4-byte block witnesses
    `(cLo, cMid, cHi)` with slack caps `(lo3 + sl_lo ≡ 8, md3 + sl_md ≡ 32, hi3 + sl_hi ≡ 32 mod p)`:
      (1) Exact per-block non-wraparound bounds strictly below BabyBear `p = 2013265921`:
            - `S_lo ≤ 133,955,712 < 150,994,944 < BABYBEAR_P`
            - `S_mid_u = S_mid + 2^28 ∈ [262,144, 536,477,824] ⊂ [0, 553,648,128) ⊂ [0, BABYBEAR_P)`
            - `S_hi ≤ 536,870,912 < 553,648,128 < BABYBEAR_P`
      (2) Modular sumcheck congruence mod `BABYBEAR_P` forces EXACT integer equality for all
          three partial sums (`S_lo = C_lo`, `S_mid_u = C_mid`, `S_hi = C_hi`), ruling out
          every `k * BABYBEAR_P` wraparound forgery (`k ≥ 1`);
      (3) Exact algebraic reconstruction identity over `ℤ`:
            `blockExactSqInt xs + 2^11 * 2^28 = S_lo + 2^11 * S_mid_u + 2^20 * S_hi`
          (so summing over 32 blocks yields `s_exact + 2^44 = ∑ S_lo + 2^11 ∑ S_mid_u + 2^20 ∑ S_hi`,
          with exact bias `32 * 2^11 * 2^28 = 2^44 = 17,592,186,044,416`). -/
theorem rmsnorm_two_limb_qwen_block_split_soundness
    (xs : List TwoLimbEntry)
    (lo0 lo1 lo2 lo3 slLo md0 md1 md2 md3 slMd hi0 hi1 hi2 hi3 slHi : Nat)
    (sMidU : Nat)
    (hlen : xs.length ≤ 128)
    (hrange : ∀ e ∈ xs, e.hLo ≤ 1023 ∧ -2048 ≤ e.hHi ∧ e.hHi ≤ 2047)
    (hsMidU : (sMidU : Int) = blockSmidInt xs + (MID_BIAS_28 : Int))
    -- Byte bounds proven by `lu_bytes`:
    (hloB : lo0 ≤ 255 ∧ lo1 ≤ 255 ∧ lo2 ≤ 255 ∧ lo3 ≤ 255 ∧ slLo ≤ 255)
    (hmdB : md0 ≤ 255 ∧ md1 ≤ 255 ∧ md2 ≤ 255 ∧ md3 ≤ 255 ∧ slMd ≤ 255)
    (hhiB : hi0 ≤ 255 ∧ hi1 ≤ 255 ∧ hi2 ≤ 255 ∧ hi3 ≤ 255 ∧ slHi ≤ 255)
    -- Upper-byte slack checks modulo BabyBear `p`:
    (hcapLo : (lo3 + slLo) % BABYBEAR_P = 8 % BABYBEAR_P)
    (hcapMd : (md3 + slMd) % BABYBEAR_P = 32 % BABYBEAR_P)
    (hcapHi : (hi3 + slHi) % BABYBEAR_P = 32 % BABYBEAR_P)
    -- Modular sumcheck congruences modulo BabyBear `p`:
    (hmodLo : blockSlo xs % BABYBEAR_P = bytes4Val lo0 lo1 lo2 lo3 % BABYBEAR_P)
    (hmodMd : sMidU % BABYBEAR_P = bytes4Val md0 md1 md2 md3 % BABYBEAR_P)
    (hmodHi : blockShi xs % BABYBEAR_P = bytes4Val hi0 hi1 hi2 hi3 % BABYBEAR_P) :
    (blockSlo xs ≤ 133955712 ∧ blockSlo xs < BABYBEAR_P ∧
     262144 ≤ sMidU ∧ sMidU ≤ 536477824 ∧ sMidU < BABYBEAR_P ∧
     blockShi xs ≤ 536870912 ∧ blockShi xs < BABYBEAR_P) ∧
    (lo3 ≤ 8 ∧ md3 ≤ 32 ∧ hi3 ≤ 32) ∧
    (blockSlo xs = bytes4Val lo0 lo1 lo2 lo3 ∧
     sMidU = bytes4Val md0 md1 md2 md3 ∧
     blockShi xs = bytes4Val hi0 hi1 hi2 hi3) ∧
    (∀ k, 1 ≤ k →
      blockSlo xs + k * BABYBEAR_P ≠ bytes4Val lo0 lo1 lo2 lo3 ∧
      sMidU + k * BABYBEAR_P ≠ bytes4Val md0 md1 md2 md3 ∧
      blockShi xs + k * BABYBEAR_P ≠ bytes4Val hi0 hi1 hi2 hi3) ∧
    (blockExactSqInt xs + (2048 * MID_BIAS_28 : Int) =
      (blockSlo xs : Int) + 2048 * (sMidU : Int) + 1048576 * (blockShi xs : Int) ∧
     32 * 2048 * MID_BIAS_28 = 2 ^ 44) := by
  have hSlo_le : blockSlo xs ≤ 133955712 := by
    have h1 := blockSlo_le xs (fun e he => (hrange e he).1)
    have h2 : xs.length * (1023 * 1023) ≤ 128 * (1023 * 1023) := Nat.mul_le_mul_right _ hlen
    exact Nat.le_trans h1 h2
  have hShi_le : blockShi xs ≤ 536870912 := by
    have h1 := blockShi_le xs (fun e he => (hrange e he).2)
    have h2 : xs.length * (2048 * 2048) ≤ 128 * (2048 * 2048) := Nat.mul_le_mul_right _ hlen
    exact Nat.le_trans h1 h2
  have ⟨hmidLo, hmidHi⟩ := blockSmidInt_bounds xs hrange
  have hlenI : (xs.length : Int) ≤ 128 := by omega
  have hsMid_ge : 262144 ≤ sMidU := by
    unfold MID_BIAS_28 at hsMidU
    omega
  have hsMid_le : sMidU ≤ 536477824 := by
    unfold MID_BIAS_28 at hsMidU
    omega
  have hSlo_lt : blockSlo xs < BABYBEAR_P := by unfold BABYBEAR_P; omega
  have hSmid_lt : sMidU < BABYBEAR_P := by unfold BABYBEAR_P; omega
  have hShi_lt : blockShi xs < BABYBEAR_P := by unfold BABYBEAR_P; omega
  have hlo3_eq : lo3 + slLo = 8 :=
    mod_eq_implies_eq_of_lt (by unfold BABYBEAR_P; omega) (by unfold BABYBEAR_P; omega) hcapLo
  have hmd3_eq : md3 + slMd = 32 :=
    mod_eq_implies_eq_of_lt (by unfold BABYBEAR_P; omega) (by unfold BABYBEAR_P; omega) hcapMd
  have hhi3_eq : hi3 + slHi = 32 :=
    mod_eq_implies_eq_of_lt (by unfold BABYBEAR_P; omega) (by unfold BABYBEAR_P; omega) hcapHi
  have hcLo_lt : bytes4Val lo0 lo1 lo2 lo3 < BABYBEAR_P := by
    unfold bytes4Val BABYBEAR_P; omega
  have hcMd_lt : bytes4Val md0 md1 md2 md3 < BABYBEAR_P := by
    unfold bytes4Val BABYBEAR_P; omega
  have hcHi_lt : bytes4Val hi0 hi1 hi2 hi3 < BABYBEAR_P := by
    unfold bytes4Val BABYBEAR_P; omega
  have heqLo : blockSlo xs = bytes4Val lo0 lo1 lo2 lo3 :=
    mod_eq_implies_eq_of_lt hSlo_lt hcLo_lt hmodLo
  have heqMd : sMidU = bytes4Val md0 md1 md2 md3 :=
    mod_eq_implies_eq_of_lt hSmid_lt hcMd_lt hmodMd
  have heqHi : blockShi xs = bytes4Val hi0 hi1 hi2 hi3 :=
    mod_eq_implies_eq_of_lt hShi_lt hcHi_lt hmodHi
  have hnfLo := (no_kp_forgery_of_lt hSlo_lt hcLo_lt).1
  have hnfMd := (no_kp_forgery_of_lt hSmid_lt hcMd_lt).1
  have hnfHi := (no_kp_forgery_of_lt hShi_lt hcHi_lt).1
  have halg : blockExactSqInt xs + (2048 * MID_BIAS_28 : Int) =
      (blockSlo xs : Int) + 2048 * (sMidU : Int) + 1048576 * (blockShi xs : Int) := by
    rw [blockExactSqInt_identity xs, hsMidU]
    omega
  have hbias44 : 32 * 2048 * MID_BIAS_28 = 2 ^ 44 := by decide
  exact ⟨⟨hSlo_le, hSlo_lt, hsMid_ge, hsMid_le, hSmid_lt, hShi_le, hShi_lt⟩,
    ⟨by omega, by omega, by omega⟩,
    ⟨heqLo, heqMd, heqHi⟩,
    fun k hk => ⟨hnfLo k hk, hnfMd k hk, hnfHi k hk⟩,
    ⟨halg, hbias44⟩⟩

-- ============================================================================
-- 4. Theorem 16b (Part II): Full 32-Block Byte-Column Carry & 7-Byte `[s_lo, s_hi]`
--    Range Soundness (`build_rmsnorm_bvec_rlc`, `src/qwen_zk_links.glorious:2150-2258`)
-- ============================================================================

/-- Complete witness for one of the 32 blocks in `MaskedRmsNormQuantV6Proof`:
    its 2-limb entries (length `≤ 128`), biased cross-sum `sMidU`, and 15 committed bytes
    (`lo0..lo3`, `md0..md3`, `hi0..hi3`, plus the 3 upper-byte slack bytes `slLo, slMd, slHi`). -/
structure TwoLimbBlockWitness where
  entries : List TwoLimbEntry
  sMidU : Nat
  lo0 : Nat
  lo1 : Nat
  lo2 : Nat
  lo3 : Nat
  slLo : Nat
  md0 : Nat
  md1 : Nat
  md2 : Nat
  md3 : Nat
  slMd : Nat
  hi0 : Nat
  hi1 : Nat
  hi2 : Nat
  hi3 : Nat
  slHi : Nat

/-- Committed 4-byte `S_lo` value for block `b`. -/
def TwoLimbBlockWitness.cLo (b : TwoLimbBlockWitness) : Nat :=
  bytes4Val b.lo0 b.lo1 b.lo2 b.lo3

/-- Committed 4-byte `S_mid_u` value for block `b`. -/
def TwoLimbBlockWitness.cMid (b : TwoLimbBlockWitness) : Nat :=
  bytes4Val b.md0 b.md1 b.md2 b.md3

/-- Committed 4-byte `S_hi` value for block `b`. -/
def TwoLimbBlockWitness.cHi (b : TwoLimbBlockWitness) : Nat :=
  bytes4Val b.hi0 b.hi1 b.hi2 b.hi3

/-- Validity predicate for a single 2-limb block matching all `MaskedRmsNormQuantV6Proof` checks:
    entry range checks, `lu_bytes` `[0..255]` checks, modular upper-byte slack checks (`8, 32, 32`),
    and modular sumcheck congruences mod `BABYBEAR_P`. -/
def validTwoLimbBlock (b : TwoLimbBlockWitness) : Prop :=
  b.entries.length ≤ 128 ∧
  (∀ e ∈ b.entries, e.hLo ≤ 1023 ∧ -2048 ≤ e.hHi ∧ e.hHi ≤ 2047) ∧
  (b.sMidU : Int) = blockSmidInt b.entries + (MID_BIAS_28 : Int) ∧
  (b.lo0 ≤ 255 ∧ b.lo1 ≤ 255 ∧ b.lo2 ≤ 255 ∧ b.lo3 ≤ 255 ∧ b.slLo ≤ 255) ∧
  (b.md0 ≤ 255 ∧ b.md1 ≤ 255 ∧ b.md2 ≤ 255 ∧ b.md3 ≤ 255 ∧ b.slMd ≤ 255) ∧
  (b.hi0 ≤ 255 ∧ b.hi1 ≤ 255 ∧ b.hi2 ≤ 255 ∧ b.hi3 ≤ 255 ∧ b.slHi ≤ 255) ∧
  (b.lo3 + b.slLo) % BABYBEAR_P = 8 % BABYBEAR_P ∧
  (b.md3 + b.slMd) % BABYBEAR_P = 32 % BABYBEAR_P ∧
  (b.hi3 + b.slHi) % BABYBEAR_P = 32 % BABYBEAR_P ∧
  blockSlo b.entries % BABYBEAR_P = b.cLo % BABYBEAR_P ∧
  b.sMidU % BABYBEAR_P = b.cMid % BABYBEAR_P ∧
  blockShi b.entries % BABYBEAR_P = b.cHi % BABYBEAR_P

/-- Exact integer 7-byte little-endian value `∑_{c=0}^{6} 256^c * b c`. -/
def bytes7Val (b : Fin 7 → Nat) : Nat :=
  b 0 + 256 * b 1 + 65536 * b 2 + 16777216 * b 3 +
  4294967296 * b 4 + 1099511627776 * b 5 + 281474976710656 * b 6

/-- Exact byte-column sums `col[0..5]` from `build_rmsnorm_bvec_rlc` (`src/qwen_zk_links.glorious:2174-2204`). -/
def qwenCol0 : List TwoLimbBlockWitness → Nat
  | [] => 0
  | b :: rest => b.lo0 + qwenCol0 rest

def qwenCol1 : List TwoLimbBlockWitness → Nat
  | [] => 0
  | b :: rest => (b.lo1 + 8 * b.md0) + qwenCol1 rest

def qwenCol2 : List TwoLimbBlockWitness → Nat
  | [] => 0
  | b :: rest => (b.lo2 + 8 * b.md1 + 16 * b.hi0) + qwenCol2 rest

def qwenCol3 : List TwoLimbBlockWitness → Nat
  | [] => 0
  | b :: rest => (b.lo3 + 8 * b.md2 + 16 * b.hi1) + qwenCol3 rest

def qwenCol4 : List TwoLimbBlockWitness → Nat
  | [] => 0
  | b :: rest => (8 * b.md3 + 16 * b.hi2) + qwenCol4 rest

def qwenCol5 : List TwoLimbBlockWitness → Nat
  | [] => 0
  | b :: rest => (16 * b.hi3) + qwenCol5 rest

/-- Sum of committed block polynomials `∑_k (S_lo[k] + 2^11 * S_mid_u[k] + 2^20 * S_hi[k])`. -/
def totalTwoLimbCombined : List TwoLimbBlockWitness → Nat
  | [] => 0
  | b :: rest => (b.cLo + 2048 * b.cMid + 1048576 * b.cHi) + totalTwoLimbCombined rest

/-- Exact integer sum of squares `∑_k ∑_j h[k, j]^2` across all blocks. -/
def totalTwoLimbExactSqInt : List TwoLimbBlockWitness → Int
  | [] => 0
  | b :: rest => blockExactSqInt b.entries + totalTwoLimbExactSqInt rest

private theorem block_combined_eq_byte_columns (b : TwoLimbBlockWitness) :
    b.cLo + 2048 * b.cMid + 1048576 * b.cHi =
      b.lo0 +
      256 * (b.lo1 + 8 * b.md0) +
      65536 * (b.lo2 + 8 * b.md1 + 16 * b.hi0) +
      16777216 * (b.lo3 + 8 * b.md2 + 16 * b.hi1) +
      4294967296 * (8 * b.md3 + 16 * b.hi2) +
      1099511627776 * (16 * b.hi3) := by
  unfold TwoLimbBlockWitness.cLo TwoLimbBlockWitness.cMid TwoLimbBlockWitness.cHi bytes4Val
  omega

private theorem totalTwoLimbCombined_eq_columns :
    ∀ (blks : List TwoLimbBlockWitness),
      totalTwoLimbCombined blks =
        qwenCol0 blks +
        256 * qwenCol1 blks +
        65536 * qwenCol2 blks +
        16777216 * qwenCol3 blks +
        4294967296 * qwenCol4 blks +
        1099511627776 * qwenCol5 blks
  | [] => rfl
  | b :: rest => by
      have ih := totalTwoLimbCombined_eq_columns rest
      have hb := block_combined_eq_byte_columns b
      unfold totalTwoLimbCombined qwenCol0 qwenCol1 qwenCol2 qwenCol3 qwenCol4 qwenCol5
      omega

private theorem qwenCols_bounds :
    ∀ (blks : List TwoLimbBlockWitness),
      (∀ b ∈ blks, validTwoLimbBlock b) →
      qwenCol0 blks ≤ blks.length * 255 ∧
      qwenCol1 blks ≤ blks.length * 2295 ∧
      qwenCol2 blks ≤ blks.length * 6375 ∧
      qwenCol3 blks ≤ blks.length * 6128 ∧
      qwenCol4 blks ≤ blks.length * 4336 ∧
      qwenCol5 blks ≤ blks.length * 512
  | [], _ => by simp [qwenCol0, qwenCol1, qwenCol2, qwenCol3, qwenCol4, qwenCol5]
  | b :: rest, hall => by
      have hb := hall b List.mem_cons_self
      have ⟨hih0, hih1, hih2, hih3, hih4, hih5⟩ :=
        qwenCols_bounds rest (fun x hx => hall x (List.mem_cons_of_mem b hx))
      rcases hb with ⟨hlen, hrange, hsMidU, hloB, hmdB, hhiB, hcapLo, hcapMd, hcapHi, hmodLo, hmodMd, hmodHi⟩
      have hblk := rmsnorm_two_limb_qwen_block_split_soundness
        b.entries b.lo0 b.lo1 b.lo2 b.lo3 b.slLo b.md0 b.md1 b.md2 b.md3 b.slMd
        b.hi0 b.hi1 b.hi2 b.hi3 b.slHi b.sMidU
        hlen hrange hsMidU hloB hmdB hhiB hcapLo hcapMd hcapHi hmodLo hmodMd hmodHi
      have ⟨hlo3_le, hmd3_le, hhi3_le⟩ := hblk.2.1
      simp only [qwenCol0, qwenCol1, qwenCol2, qwenCol3, qwenCol4, qwenCol5, List.length_cons]
      have hmul : ∀ c : Nat, (rest.length + 1) * c = c + rest.length * c := fun c => by
        rw [Nat.add_mul, Nat.one_mul, Nat.add_comm]
      rw [hmul 255, hmul 2295, hmul 6375, hmul 6128, hmul 4336, hmul 512]
      omega

private theorem totalTwoLimbExactSqInt_add_bias :
    ∀ (blks : List TwoLimbBlockWitness),
      (∀ b ∈ blks, validTwoLimbBlock b) →
      totalTwoLimbExactSqInt blks + ((blks.length * (2048 * MID_BIAS_28) : Nat) : Int) =
        (totalTwoLimbCombined blks : Int)
  | [], _ => by simp [totalTwoLimbExactSqInt, totalTwoLimbCombined]
  | b :: rest, hall => by
      have hb := hall b List.mem_cons_self
      have ih := totalTwoLimbExactSqInt_add_bias rest (fun x hx => hall x (List.mem_cons_of_mem b hx))
      rcases hb with ⟨hlen, hrange, hsMidU, hloB, hmdB, hhiB, hcapLo, hcapMd, hcapHi, hmodLo, hmodMd, hmodHi⟩
      have hblk := rmsnorm_two_limb_qwen_block_split_soundness
        b.entries b.lo0 b.lo1 b.lo2 b.lo3 b.slLo b.md0 b.md1 b.md2 b.md3 b.slMd
        b.hi0 b.hi1 b.hi2 b.hi3 b.slHi b.sMidU
        hlen hrange hsMidU hloB hmdB hhiB hcapLo hcapMd hcapHi hmodLo hmodMd hmodHi
      have ⟨heqLo, heqMd, heqHi⟩ := hblk.2.2.1
      have halg := hblk.2.2.2.2.1
      have hcomb_b : (b.cLo + 2048 * b.cMid + 1048576 * b.cHi : Int) =
          (blockSlo b.entries : Int) + 2048 * (b.sMidU : Int) + 1048576 * (blockShi b.entries : Int) := by
        unfold TwoLimbBlockWitness.cLo TwoLimbBlockWitness.cMid TwoLimbBlockWitness.cHi
        rw [← heqLo, ← heqMd, ← heqHi]
      simp only [totalTwoLimbExactSqInt, totalTwoLimbCombined, List.length_cons]
      rw [Nat.add_mul, Nat.one_mul]
      simp only [Int.natCast_add, Int.natCast_mul] at ih ⊢
      omega

/-- Theorem 16b (Part II — Full 32-Block Qwen2.5-7B Byte-Column Carry & 7-Byte `[s_lo, s_hi]`
    Exact-Integer Range Soundness — 1-to-1 with `build_rmsnorm_bvec_rlc` in
    `src/qwen_zk_links.glorious:2150-2258`):
    For ANY 32 valid 2-limb blocks `blks` (`blks.length = 32`, each satisfying `validTwoLimbBlock`),
    committed 7-byte `sp` (`s_plus`), 6 two-byte carries `car[c] = carLo[c] + 256 * carHi[c]`,
    7-byte difference witnesses `dLo, dHi`, 6 lower/upper borrow-bit pairs `(borLo, borLoInv)` /
    `(borHi, borHiInv)` all proven in `[0..255]` by `lu_bytes`, and public 7-byte targets `lb, hb`
    encoding `sLoBound + 2^44` and `sHiBound + 2^44`, satisfying the exact 7 modular byte-column
    carry equations, 12 borrow-bit cap equations, and 14 byte-subtraction equations mod `BABYBEAR_P`:
      (1) Every 2-byte carry witness satisfies `car[c] < 1000`, every column sum + incoming carry
          satisfies `< 250,000 < BABYBEAR_P`, and all 7 byte-column carry equations lift to exact
          integer equalities over `ℕ` with ZERO mod-`p` wraparound;
      (2) Exact 32-block integer reconstruction:
            `bytes7Val sp = totalTwoLimbCombined blks` AND
            `(bytes7Val sp : Int) = totalTwoLimbExactSqInt blks + (2 ^ 44 : Int)`;
      (3) Exact integer range soundness over `ℤ`:
            `(sLoBound : Int) ≤ totalTwoLimbExactSqInt blks ∧ totalTwoLimbExactSqInt blks ≤ (sHiBound : Int)`. -/
theorem rmsnorm_two_limb_qwen_32block_range_soundness
    (blks : List TwoLimbBlockWitness)
    (sp lb hb dLo dHi : Fin 7 → Nat)
    (carLo carHi borLo borLoInv borHi borHiInv : Fin 6 → Nat)
    (sLoBound sHiBound : Nat)
    (h32 : blks.length = 32)
    (hvalid : ∀ b ∈ blks, validTwoLimbBlock b)
    -- Byte range bounds proven by `lu_bytes` (`[0..255]`):
    (hspB : ∀ c : Fin 7, sp c ≤ 255)
    (hlbB : ∀ c : Fin 7, lb c ≤ 255)
    (hhbB : ∀ c : Fin 7, hb c ≤ 255)
    (hdLoB : ∀ c : Fin 7, dLo c ≤ 255)
    (hdHiB : ∀ c : Fin 7, dHi c ≤ 255)
    (hcarLoB : ∀ c : Fin 6, carLo c ≤ 255)
    (hcarHiB : ∀ c : Fin 6, carHi c ≤ 255)
    (hborLoB : ∀ c : Fin 6, borLo c ≤ 255 ∧ borLoInv c ≤ 255)
    (hborHiB : ∀ c : Fin 6, borHi c ≤ 255 ∧ borHiInv c ≤ 255)
    -- Public bound byte encodings (`s_lo + 2^44` and `s_hi + 2^44`):
    (hlbDef : bytes7Val lb = sLoBound + 2 ^ 44)
    (hhbDef : bytes7Val hb = sHiBound + 2 ^ 44)
    -- 7 modular byte-column carry equations (`build_rmsnorm_bvec_rlc` section 2):
    (hcar0 : qwenCol0 blks % BABYBEAR_P = (sp 0 + 256 * bytes2Val (carLo 0) (carHi 0)) % BABYBEAR_P)
    (hcar1 : (qwenCol1 blks + bytes2Val (carLo 0) (carHi 0)) % BABYBEAR_P =
               (sp 1 + 256 * bytes2Val (carLo 1) (carHi 1)) % BABYBEAR_P)
    (hcar2 : (qwenCol2 blks + bytes2Val (carLo 1) (carHi 1)) % BABYBEAR_P =
               (sp 2 + 256 * bytes2Val (carLo 2) (carHi 2)) % BABYBEAR_P)
    (hcar3 : (qwenCol3 blks + bytes2Val (carLo 2) (carHi 2)) % BABYBEAR_P =
               (sp 3 + 256 * bytes2Val (carLo 3) (carHi 3)) % BABYBEAR_P)
    (hcar4 : (qwenCol4 blks + bytes2Val (carLo 3) (carHi 3)) % BABYBEAR_P =
               (sp 4 + 256 * bytes2Val (carLo 4) (carHi 4)) % BABYBEAR_P)
    (hcar5 : (qwenCol5 blks + bytes2Val (carLo 4) (carHi 4)) % BABYBEAR_P =
               (sp 5 + 256 * bytes2Val (carLo 5) (carHi 5)) % BABYBEAR_P)
    (hcar6 : bytes2Val (carLo 5) (carHi 5) % BABYBEAR_P = sp 6 % BABYBEAR_P)
    -- 12 modular borrow-bit cap equations (`bor + inv ≡ 1 mod p`, section 3):
    (hborLoCap : ∀ c : Fin 6, (borLo c + borLoInv c) % BABYBEAR_P = 1 % BABYBEAR_P)
    (hborHiCap : ∀ c : Fin 6, (borHi c + borHiInv c) % BABYBEAR_P = 1 % BABYBEAR_P)
    -- 7 modular lower-bound byte-subtraction equations (`sp[c] + 256*bor_out ≡ lb[c] + bor_in + dLo[c] mod p`):
    (hsubLo0 : (sp 0 + 256 * borLo 0) % BABYBEAR_P = (lb 0 + dLo 0) % BABYBEAR_P)
    (hsubLo1 : (sp 1 + 256 * borLo 1) % BABYBEAR_P = (lb 1 + borLo 0 + dLo 1) % BABYBEAR_P)
    (hsubLo2 : (sp 2 + 256 * borLo 2) % BABYBEAR_P = (lb 2 + borLo 1 + dLo 2) % BABYBEAR_P)
    (hsubLo3 : (sp 3 + 256 * borLo 3) % BABYBEAR_P = (lb 3 + borLo 2 + dLo 3) % BABYBEAR_P)
    (hsubLo4 : (sp 4 + 256 * borLo 4) % BABYBEAR_P = (lb 4 + borLo 3 + dLo 4) % BABYBEAR_P)
    (hsubLo5 : (sp 5 + 256 * borLo 5) % BABYBEAR_P = (lb 5 + borLo 4 + dLo 5) % BABYBEAR_P)
    (hsubLo6 : sp 6 % BABYBEAR_P = (lb 6 + borLo 5 + dLo 6) % BABYBEAR_P)
    -- 7 modular upper-bound byte-subtraction equations (`dHi[c] + sp[c] + bor2_in ≡ hb[c] + 256*bor2_out mod p`):
    (hsubHi0 : (dHi 0 + sp 0) % BABYBEAR_P = (hb 0 + 256 * borHi 0) % BABYBEAR_P)
    (hsubHi1 : (dHi 1 + sp 1 + borHi 0) % BABYBEAR_P = (hb 1 + 256 * borHi 1) % BABYBEAR_P)
    (hsubHi2 : (dHi 2 + sp 2 + borHi 1) % BABYBEAR_P = (hb 2 + 256 * borHi 2) % BABYBEAR_P)
    (hsubHi3 : (dHi 3 + sp 3 + borHi 2) % BABYBEAR_P = (hb 3 + 256 * borHi 3) % BABYBEAR_P)
    (hsubHi4 : (dHi 4 + sp 4 + borHi 3) % BABYBEAR_P = (hb 4 + 256 * borHi 4) % BABYBEAR_P)
    (hsubHi5 : (dHi 5 + sp 5 + borHi 4) % BABYBEAR_P = (hb 5 + 256 * borHi 5) % BABYBEAR_P)
    (hsubHi6 : (dHi 6 + sp 6 + borHi 5) % BABYBEAR_P = hb 6 % BABYBEAR_P) :
    -- (1) Inductively bounded carries `< 1000` and column totals `< 250,000 < BABYBEAR_P`
    ((∀ c : Fin 6, bytes2Val (carLo c) (carHi c) < 1000) ∧
     qwenCol0 blks < 250000 ∧
     qwenCol1 blks + bytes2Val (carLo 0) (carHi 0) < 250000 ∧
     qwenCol2 blks + bytes2Val (carLo 1) (carHi 1) < 250000 ∧
     qwenCol3 blks + bytes2Val (carLo 2) (carHi 2) < 250000 ∧
     qwenCol4 blks + bytes2Val (carLo 3) (carHi 3) < 250000 ∧
     qwenCol5 blks + bytes2Val (carLo 4) (carHi 4) < 250000 ∧
     250000 < BABYBEAR_P) ∧
    -- (2) Exact 32-block reconstruction `s_plus = ∑ (S_lo + 2^11 S_mid_u + 2^20 S_hi) = s_exact + 2^44`
    (bytes7Val sp = totalTwoLimbCombined blks ∧
     (bytes7Val sp : Int) = totalTwoLimbExactSqInt blks + ((2 ^ 44 : Nat) : Int)) ∧
    -- (3) Exact integer range soundness `sLoBound ≤ ∑ blockExactSqInt ≤ sHiBound`
    ((sLoBound : Int) ≤ totalTwoLimbExactSqInt blks ∧
     totalTwoLimbExactSqInt blks ≤ (sHiBound : Int)) := by
  have ⟨hc0B, hc1B, hc2B, hc3B, hc4B, hc5B⟩ := qwenCols_bounds blks hvalid
  rw [h32] at hc0B hc1B hc2B hc3B hc4B hc5B
  have hcarLe65535 : ∀ c : Fin 6, bytes2Val (carLo c) (carHi c) ≤ 65535 := fun c => by
    have h1 := hcarLoB c; have h2 := hcarHiB c
    unfold bytes2Val; omega
  -- Lift all 7 byte-column carry equations inductively from mod `BABYBEAR_P` to exact `ℕ`:
  have hcar0_ex : qwenCol0 blks = sp 0 + 256 * bytes2Val (carLo 0) (carHi 0) := by
    have hs := hspB 0; have hc := hcarLe65535 0
    exact mod_eq_implies_eq_of_lt (by unfold BABYBEAR_P; omega) (by unfold BABYBEAR_P; omega) hcar0
  have hc0_lt : bytes2Val (carLo 0) (carHi 0) < 1000 := by omega
  have hcar1_ex : qwenCol1 blks + bytes2Val (carLo 0) (carHi 0) = sp 1 + 256 * bytes2Val (carLo 1) (carHi 1) := by
    have hs := hspB 1; have hc := hcarLe65535 1
    exact mod_eq_implies_eq_of_lt (by unfold BABYBEAR_P; omega) (by unfold BABYBEAR_P; omega) hcar1
  have hc1_lt : bytes2Val (carLo 1) (carHi 1) < 1000 := by omega
  have hcar2_ex : qwenCol2 blks + bytes2Val (carLo 1) (carHi 1) = sp 2 + 256 * bytes2Val (carLo 2) (carHi 2) := by
    have hs := hspB 2; have hc := hcarLe65535 2
    exact mod_eq_implies_eq_of_lt (by unfold BABYBEAR_P; omega) (by unfold BABYBEAR_P; omega) hcar2
  have hc2_lt : bytes2Val (carLo 2) (carHi 2) < 1000 := by omega
  have hcar3_ex : qwenCol3 blks + bytes2Val (carLo 2) (carHi 2) = sp 3 + 256 * bytes2Val (carLo 3) (carHi 3) := by
    have hs := hspB 3; have hc := hcarLe65535 3
    exact mod_eq_implies_eq_of_lt (by unfold BABYBEAR_P; omega) (by unfold BABYBEAR_P; omega) hcar3
  have hc3_lt : bytes2Val (carLo 3) (carHi 3) < 1000 := by omega
  have hcar4_ex : qwenCol4 blks + bytes2Val (carLo 3) (carHi 3) = sp 4 + 256 * bytes2Val (carLo 4) (carHi 4) := by
    have hs := hspB 4; have hc := hcarLe65535 4
    exact mod_eq_implies_eq_of_lt (by unfold BABYBEAR_P; omega) (by unfold BABYBEAR_P; omega) hcar4
  have hc4_lt : bytes2Val (carLo 4) (carHi 4) < 1000 := by omega
  have hcar5_ex : qwenCol5 blks + bytes2Val (carLo 4) (carHi 4) = sp 5 + 256 * bytes2Val (carLo 5) (carHi 5) := by
    have hs := hspB 5; have hc := hcarLe65535 5
    exact mod_eq_implies_eq_of_lt (by unfold BABYBEAR_P; omega) (by unfold BABYBEAR_P; omega) hcar5
  have hc5_lt : bytes2Val (carLo 5) (carHi 5) < 1000 := by omega
  have hcar6_ex : bytes2Val (carLo 5) (carHi 5) = sp 6 := by
    have hs := hspB 6
    exact mod_eq_implies_eq_of_lt (by unfold BABYBEAR_P; omega) (by unfold BABYBEAR_P; omega) hcar6
  have hcarAll : ∀ c : Fin 6, bytes2Val (carLo c) (carHi c) < 1000 := by
    intro ⟨i, hi⟩
    match i with
    | 0 => exact hc0_lt
    | 1 => exact hc1_lt
    | 2 => exact hc2_lt
    | 3 => exact hc3_lt
    | 4 => exact hc4_lt
    | 5 => exact hc5_lt
  -- Exact telescoping reconstruction of `bytes7Val sp = totalTwoLimbCombined blks`:
  have hsp_eq_comb : bytes7Val sp = totalTwoLimbCombined blks := by
    rw [totalTwoLimbCombined_eq_columns]
    unfold bytes7Val
    omega
  -- Exact 32-block algebraic identity `(bytes7Val sp : Int) = totalTwoLimbExactSqInt blks + 2^44`:
  have hsp_eq_exact : (bytes7Val sp : Int) = totalTwoLimbExactSqInt blks + ((2 ^ 44 : Nat) : Int) := by
    have hsum := totalTwoLimbExactSqInt_add_bias blks hvalid
    rw [h32] at hsum
    have hbias : 32 * (2048 * MID_BIAS_28) = 2 ^ 44 := by decide
    rw [hbias] at hsum
    rw [hsp_eq_comb]
    exact hsum.symm
  -- Lift all 12 borrow-bit caps (`bor ≤ 1`):
  have hborLo1 : ∀ c : Fin 6, borLo c ≤ 1 := fun c => by
    have ⟨h1, h2⟩ := hborLoB c
    have hex : borLo c + borLoInv c = 1 :=
      mod_eq_implies_eq_of_lt (by unfold BABYBEAR_P; omega) (by unfold BABYBEAR_P; omega) (hborLoCap c)
    omega
  have hborHi1 : ∀ c : Fin 6, borHi c ≤ 1 := fun c => by
    have ⟨h1, h2⟩ := hborHiB c
    have hex : borHi c + borHiInv c = 1 :=
      mod_eq_implies_eq_of_lt (by unfold BABYBEAR_P; omega) (by unfold BABYBEAR_P; omega) (hborHiCap c)
    omega
  -- Lift all 7 lower-bound subtraction equations over `ℕ`:
  have hlo0_ex : sp 0 + 256 * borLo 0 = lb 0 + dLo 0 := by
    have := hspB 0; have := hlbB 0; have := hdLoB 0; have := hborLo1 0
    exact mod_eq_implies_eq_of_lt (by unfold BABYBEAR_P; omega) (by unfold BABYBEAR_P; omega) hsubLo0
  have hlo1_ex : sp 1 + 256 * borLo 1 = lb 1 + borLo 0 + dLo 1 := by
    have := hspB 1; have := hlbB 1; have := hdLoB 1; have := hborLo1 0; have := hborLo1 1
    exact mod_eq_implies_eq_of_lt (by unfold BABYBEAR_P; omega) (by unfold BABYBEAR_P; omega) hsubLo1
  have hlo2_ex : sp 2 + 256 * borLo 2 = lb 2 + borLo 1 + dLo 2 := by
    have := hspB 2; have := hlbB 2; have := hdLoB 2; have := hborLo1 1; have := hborLo1 2
    exact mod_eq_implies_eq_of_lt (by unfold BABYBEAR_P; omega) (by unfold BABYBEAR_P; omega) hsubLo2
  have hlo3_ex : sp 3 + 256 * borLo 3 = lb 3 + borLo 2 + dLo 3 := by
    have := hspB 3; have := hlbB 3; have := hdLoB 3; have := hborLo1 2; have := hborLo1 3
    exact mod_eq_implies_eq_of_lt (by unfold BABYBEAR_P; omega) (by unfold BABYBEAR_P; omega) hsubLo3
  have hlo4_ex : sp 4 + 256 * borLo 4 = lb 4 + borLo 3 + dLo 4 := by
    have := hspB 4; have := hlbB 4; have := hdLoB 4; have := hborLo1 3; have := hborLo1 4
    exact mod_eq_implies_eq_of_lt (by unfold BABYBEAR_P; omega) (by unfold BABYBEAR_P; omega) hsubLo4
  have hlo5_ex : sp 5 + 256 * borLo 5 = lb 5 + borLo 4 + dLo 5 := by
    have := hspB 5; have := hlbB 5; have := hdLoB 5; have := hborLo1 4; have := hborLo1 5
    exact mod_eq_implies_eq_of_lt (by unfold BABYBEAR_P; omega) (by unfold BABYBEAR_P; omega) hsubLo5
  have hlo6_ex : sp 6 = lb 6 + borLo 5 + dLo 6 := by
    have := hspB 6; have := hlbB 6; have := hdLoB 6; have := hborLo1 5
    exact mod_eq_implies_eq_of_lt (by unfold BABYBEAR_P; omega) (by unfold BABYBEAR_P; omega) hsubLo6
  -- Lift all 7 upper-bound subtraction equations over `ℕ`:
  have hhi0_ex : dHi 0 + sp 0 = hb 0 + 256 * borHi 0 := by
    have := hspB 0; have := hhbB 0; have := hdHiB 0; have := hborHi1 0
    exact mod_eq_implies_eq_of_lt (by unfold BABYBEAR_P; omega) (by unfold BABYBEAR_P; omega) hsubHi0
  have hhi1_ex : dHi 1 + sp 1 + borHi 0 = hb 1 + 256 * borHi 1 := by
    have := hspB 1; have := hhbB 1; have := hdHiB 1; have := hborHi1 0; have := hborHi1 1
    exact mod_eq_implies_eq_of_lt (by unfold BABYBEAR_P; omega) (by unfold BABYBEAR_P; omega) hsubHi1
  have hhi2_ex : dHi 2 + sp 2 + borHi 1 = hb 2 + 256 * borHi 2 := by
    have := hspB 2; have := hhbB 2; have := hdHiB 2; have := hborHi1 1; have := hborHi1 2
    exact mod_eq_implies_eq_of_lt (by unfold BABYBEAR_P; omega) (by unfold BABYBEAR_P; omega) hsubHi2
  have hhi3_ex : dHi 3 + sp 3 + borHi 2 = hb 3 + 256 * borHi 3 := by
    have := hspB 3; have := hhbB 3; have := hdHiB 3; have := hborHi1 2; have := hborHi1 3
    exact mod_eq_implies_eq_of_lt (by unfold BABYBEAR_P; omega) (by unfold BABYBEAR_P; omega) hsubHi3
  have hhi4_ex : dHi 4 + sp 4 + borHi 3 = hb 4 + 256 * borHi 4 := by
    have := hspB 4; have := hhbB 4; have := hdHiB 4; have := hborHi1 3; have := hborHi1 4
    exact mod_eq_implies_eq_of_lt (by unfold BABYBEAR_P; omega) (by unfold BABYBEAR_P; omega) hsubHi4
  have hhi5_ex : dHi 5 + sp 5 + borHi 4 = hb 5 + 256 * borHi 5 := by
    have := hspB 5; have := hhbB 5; have := hdHiB 5; have := hborHi1 4; have := hborHi1 5
    exact mod_eq_implies_eq_of_lt (by unfold BABYBEAR_P; omega) (by unfold BABYBEAR_P; omega) hsubHi5
  have hhi6_ex : dHi 6 + sp 6 + borHi 5 = hb 6 := by
    have := hspB 6; have := hhbB 6; have := hdHiB 6; have := hborHi1 5
    exact mod_eq_implies_eq_of_lt (by unfold BABYBEAR_P; omega) (by unfold BABYBEAR_P; omega) hsubHi6
  -- Telescope 7-byte lower and upper subtraction bounds:
  have hsp_ge_lb : bytes7Val lb ≤ bytes7Val sp := by
    unfold bytes7Val
    omega
  have hsp_le_hb : bytes7Val sp ≤ bytes7Val hb := by
    unfold bytes7Val
    omega
  rw [hlbDef] at hsp_ge_lb
  rw [hhbDef] at hsp_le_hb
  have hrange_lo : (sLoBound : Int) ≤ totalTwoLimbExactSqInt blks := by omega
  have hrange_hi : totalTwoLimbExactSqInt blks ≤ (sHiBound : Int) := by omega
  refine ⟨⟨hcarAll, ?_, ?_, ?_, ?_, ?_, ?_, by unfold BABYBEAR_P; omega⟩,
    ⟨hsp_eq_comb, hsp_eq_exact⟩, ⟨hrange_lo, hrange_hi⟩⟩ <;> omega

-- ============================================================================
-- 5. Theorem 16c: Upgraded 128-Block × 32 (`B_H = 4096`, `bias49 = 2^49`,
--    8-Byte `s_plus`) Qwen2.5-7B RMSNorm Soundness & `h_hi_bound` Implication
--    (1-to-1 with live `src/qwen_zk_links.glorious:1912-2258`)
-- ============================================================================

/-- Upgraded 2-limb decomposition of one hidden-state entry (`B_H = 4096`):
    `h = 4096 * hHi + hLo` with `hLo ∈ [0, 4095]` and `hHi ∈ [-4096, +4095]`. -/
structure TwoLimb4096Entry where
  hHi : Int
  hLo : Nat

/-- Reconstructed signed integer value `4096 * hHi + hLo`. -/
def TwoLimb4096Entry.val (e : TwoLimb4096Entry) : Int :=
  4096 * e.hHi + (e.hLo : Int)

/-- Block sum `S_lo = ∑ hLo^2` over a 32-element block (`B_H = 4096`). -/
def blockSlo4096 : List TwoLimb4096Entry → Nat
  | [] => 0
  | e :: rest => e.hLo * e.hLo + blockSlo4096 rest

/-- Block signed cross-term `S_mid = ∑ hHi * hLo` over a 32-element block (`B_H = 4096`). -/
def blockSmidInt4096 : List TwoLimb4096Entry → Int
  | [] => 0
  | e :: rest => e.hHi * (e.hLo : Int) + blockSmidInt4096 rest

/-- Block sum `S_hi = ∑ hHi^2` over a 32-element block (`B_H = 4096`). -/
def blockShi4096 : List TwoLimb4096Entry → Nat
  | [] => 0
  | e :: rest => e.hHi.natAbs * e.hHi.natAbs + blockShi4096 rest

/-- Exact integer sum of squares `∑ (4096 * hHi + hLo)^2` over a block. -/
def blockExactSqInt4096 : List TwoLimb4096Entry → Int
  | [] => 0
  | e :: rest => e.val * e.val + blockExactSqInt4096 rest

/-- Biased non-negative cross-term offset `2^29 = 536870912` (`128 * 2^13 * 2^29 = 2^49 = bias49`). -/
def MID_BIAS_29 : Nat := 536870912

/-- Total 128-block bias `bias49 = 2^49 = 562949953421312` (`src/qwen_zk_links.glorious:2090`). -/
def BIAS_49 : Nat := 562949953421312

theorem bias49_eq : BIAS_49 = 2 ^ 49 ∧ 128 * 8192 * MID_BIAS_29 = BIAS_49 := by decide

/-- Exact integer 8-byte little-endian value `∑_{c=0}^{7} 256^c * b c`. -/
def bytes8Val (b : Fin 8 → Nat) : Nat :=
  b 0 + 256 * b 1 + 65536 * b 2 + 16777216 * b 3 +
  4294967296 * b 4 + 1099511627776 * b 5 + 281474976710656 * b 6 +
  72057594037927936 * b 7

/-- Exact `clamp(x, lo, hi)` matching `qzk_clamp_i64` for non-negative integers. -/
def clampNat (x lo hi : Nat) : Nat :=
  Nat.max lo (Nat.min x hi)

/-- Exact `h_hi_bound = clamp((isqrt(s_hi_b) + 4095) / 4096, 1, 4096)`
    (`src/qwen_zk_links.glorious:1942`). -/
def hHiBoundFromIsqrt (qMax : Nat) : Nat :=
  clampNat ((qMax + 4095) / 4096) 1 4096

/-- Complete witness for one of the 128 blocks (`32` elements/block) in `build_rmsnorm_bvec_2048`. -/
structure TwoLimb4096BlockWitness where
  entries : List TwoLimb4096Entry
  sMidU : Nat
  lo0 : Nat
  lo1 : Nat
  lo2 : Nat
  lo3 : Nat
  slLo : Nat
  md0 : Nat
  md1 : Nat
  md2 : Nat
  md3 : Nat
  slMd : Nat
  hi0 : Nat
  hi1 : Nat
  hi2 : Nat
  hi3 : Nat
  slHi : Nat

def TwoLimb4096BlockWitness.cLo (b : TwoLimb4096BlockWitness) : Nat :=
  bytes4Val b.lo0 b.lo1 b.lo2 b.lo3

def TwoLimb4096BlockWitness.cMid (b : TwoLimb4096BlockWitness) : Nat :=
  bytes4Val b.md0 b.md1 b.md2 b.md3

def TwoLimb4096BlockWitness.cHi (b : TwoLimb4096BlockWitness) : Nat :=
  bytes4Val b.hi0 b.hi1 b.hi2 b.hi3

/-- Validity predicate for one of the 128 blocks (`≤ 32` elements) matching `build_rmsnorm_bvec_rlc_2048`:
    `hLo ∈ [0..4095]`, `hHi ∈ [-4096..+4095]`, `lu_bytes` `[0..255]`, upper-byte slacks `(31, 63, 32)`,
    and modular sumcheck congruences mod `BABYBEAR_P`. -/
def validTwoLimb4096Block (b : TwoLimb4096BlockWitness) : Prop :=
  b.entries.length ≤ 32 ∧
  (∀ e ∈ b.entries, e.hLo ≤ 4095 ∧ -4096 ≤ e.hHi ∧ e.hHi ≤ 4095) ∧
  (b.sMidU : Int) = blockSmidInt4096 b.entries + (MID_BIAS_29 : Int) ∧
  (b.lo0 ≤ 255 ∧ b.lo1 ≤ 255 ∧ b.lo2 ≤ 255 ∧ b.lo3 ≤ 255 ∧ b.slLo ≤ 255) ∧
  (b.md0 ≤ 255 ∧ b.md1 ≤ 255 ∧ b.md2 ≤ 255 ∧ b.md3 ≤ 255 ∧ b.slMd ≤ 255) ∧
  (b.hi0 ≤ 255 ∧ b.hi1 ≤ 255 ∧ b.hi2 ≤ 255 ∧ b.hi3 ≤ 255 ∧ b.slHi ≤ 255) ∧
  (b.lo3 + b.slLo) % BABYBEAR_P = 31 % BABYBEAR_P ∧
  (b.md3 + b.slMd) % BABYBEAR_P = 63 % BABYBEAR_P ∧
  (b.hi3 + b.slHi) % BABYBEAR_P = 32 % BABYBEAR_P ∧
  blockSlo4096 b.entries % BABYBEAR_P = b.cLo % BABYBEAR_P ∧
  b.sMidU % BABYBEAR_P = b.cMid % BABYBEAR_P ∧
  blockShi4096 b.entries % BABYBEAR_P = b.cHi % BABYBEAR_P

/-- Exact byte-column sums `col[0..6]` from `build_rmsnorm_bvec_2048` / `build_rmsnorm_bvec_rlc_2048`
    (`src/qwen_zk_links.glorious:2069-2076, 2171-2196`, where `2^13 = 32 * 256` and `2^24 = 256^3`). -/
def qwen4096Col0 : List TwoLimb4096BlockWitness → Nat
  | [] => 0
  | b :: rest => b.lo0 + qwen4096Col0 rest

def qwen4096Col1 : List TwoLimb4096BlockWitness → Nat
  | [] => 0
  | b :: rest => (b.lo1 + 32 * b.md0) + qwen4096Col1 rest

def qwen4096Col2 : List TwoLimb4096BlockWitness → Nat
  | [] => 0
  | b :: rest => (b.lo2 + 32 * b.md1) + qwen4096Col2 rest

def qwen4096Col3 : List TwoLimb4096BlockWitness → Nat
  | [] => 0
  | b :: rest => (b.lo3 + 32 * b.md2 + b.hi0) + qwen4096Col3 rest

def qwen4096Col4 : List TwoLimb4096BlockWitness → Nat
  | [] => 0
  | b :: rest => (32 * b.md3 + b.hi1) + qwen4096Col4 rest

def qwen4096Col5 : List TwoLimb4096BlockWitness → Nat
  | [] => 0
  | b :: rest => b.hi2 + qwen4096Col5 rest

def qwen4096Col6 : List TwoLimb4096BlockWitness → Nat
  | [] => 0
  | b :: rest => b.hi3 + qwen4096Col6 rest

/-- Combined committed block sum `∑_k (S_lo[k] + 2^13 * S_mid_u[k] + 2^24 * S_hi[k])`. -/
def totalTwoLimb4096Combined : List TwoLimb4096BlockWitness → Nat
  | [] => 0
  | b :: rest => (b.cLo + 8192 * b.cMid + 16777216 * b.cHi) + totalTwoLimb4096Combined rest

/-- Exact integer sum of squares `∑_k ∑_j (4096 * hHi[k,j] + hLo[k,j])^2` across all blocks. -/
def totalTwoLimb4096ExactSqInt : List TwoLimb4096BlockWitness → Int
  | [] => 0
  | b :: rest => blockExactSqInt4096 b.entries + totalTwoLimb4096ExactSqInt rest

private theorem blockSlo4096_le :
    ∀ (xs : List TwoLimb4096Entry),
      (∀ e ∈ xs, e.hLo ≤ 4095) →
      blockSlo4096 xs ≤ xs.length * (4095 * 4095)
  | [], _ => Nat.le_refl 0
  | e :: rest, hall => by
      have he : e.hLo ≤ 4095 := hall e List.mem_cons_self
      have he2 : e.hLo * e.hLo ≤ 4095 * 4095 := Nat.mul_le_mul he he
      have ih := blockSlo4096_le rest (fun x hx => hall x (List.mem_cons_of_mem e hx))
      simp only [blockSlo4096, List.length_cons]
      have hr : (rest.length + 1) * (4095 * 4095) = 4095 * 4095 + rest.length * (4095 * 4095) := by
        rw [Nat.add_mul, Nat.one_mul, Nat.add_comm]
      omega

private theorem blockShi4096_le :
    ∀ (xs : List TwoLimb4096Entry),
      (∀ e ∈ xs, -4096 ≤ e.hHi ∧ e.hHi ≤ 4095) →
      blockShi4096 xs ≤ xs.length * (4096 * 4096)
  | [], _ => Nat.le_refl 0
  | e :: rest, hall => by
      have ⟨hlo, hhi⟩ := hall e List.mem_cons_self
      have habs : e.hHi.natAbs ≤ 4096 := by omega
      have he2 : e.hHi.natAbs * e.hHi.natAbs ≤ 4096 * 4096 := Nat.mul_le_mul habs habs
      have ih := blockShi4096_le rest (fun x hx => hall x (List.mem_cons_of_mem e hx))
      simp only [blockShi4096, List.length_cons]
      have hr : (rest.length + 1) * (4096 * 4096) = 4096 * 4096 + rest.length * (4096 * 4096) := by
        rw [Nat.add_mul, Nat.one_mul, Nat.add_comm]
      omega

private theorem blockSmidInt4096_bounds :
    ∀ (xs : List TwoLimb4096Entry),
      (∀ e ∈ xs, e.hLo ≤ 4095 ∧ -4096 ≤ e.hHi ∧ e.hHi ≤ 4095) →
      -(((xs.length : Int) * (4096 * 4095))) ≤ blockSmidInt4096 xs ∧
      blockSmidInt4096 xs ≤ (xs.length : Int) * (4095 * 4095)
  | [], _ => by simp [blockSmidInt4096]
  | e :: rest, hall => by
      have ⟨hlo, hhiLo, hhiHi⟩ := hall e List.mem_cons_self
      have ⟨ihLo, ihHi⟩ := blockSmidInt4096_bounds rest (fun x hx => hall x (List.mem_cons_of_mem e hx))
      have htermLo : -(4096 * 4095 : Int) ≤ e.hHi * (e.hLo : Int) := by
        have h1 : (-4096 : Int) * (e.hLo : Int) ≤ e.hHi * (e.hLo : Int) :=
          Int.mul_le_mul_of_nonneg_right hhiLo (Int.natCast_nonneg e.hLo)
        have h2 : -(4096 * 4095 : Int) ≤ (-4096 : Int) * (e.hLo : Int) := by omega
        omega
      have htermHi : e.hHi * (e.hLo : Int) ≤ (4095 * 4095 : Int) := by
        have h1 : e.hHi * (e.hLo : Int) ≤ (4095 : Int) * (e.hLo : Int) :=
          Int.mul_le_mul_of_nonneg_right hhiHi (Int.natCast_nonneg e.hLo)
        have h2 : (4095 : Int) * (e.hLo : Int) ≤ (4095 * 4095 : Int) := by omega
        omega
      simp only [blockSmidInt4096, List.length_cons, Int.natCast_add, Int.natCast_one]
      omega

private theorem blockExactSqInt4096_identity :
    ∀ (xs : List TwoLimb4096Entry),
      blockExactSqInt4096 xs =
        (blockSlo4096 xs : Int) + 8192 * blockSmidInt4096 xs + 16777216 * (blockShi4096 xs : Int)
  | [] => rfl
  | e :: rest => by
      have ih := blockExactSqInt4096_identity rest
      have hsq : e.hHi * e.hHi = ((e.hHi.natAbs * e.hHi.natAbs : Nat) : Int) :=
        int_sq_eq_natAbs_sq e.hHi
      have hexp : e.val * e.val =
          ((e.hLo * e.hLo : Nat) : Int) + 8192 * (e.hHi * (e.hLo : Int)) +
          16777216 * ((e.hHi.natAbs * e.hHi.natAbs : Nat) : Int) := by
        unfold TwoLimb4096Entry.val
        rw [← hsq]
        have h1 : (4096 * e.hHi + (e.hLo : Int)) * (4096 * e.hHi + (e.hLo : Int)) =
            4096 * 4096 * (e.hHi * e.hHi) + 2 * 4096 * (e.hHi * (e.hLo : Int)) +
            (e.hLo : Int) * (e.hLo : Int) := by
          rw [Int.add_mul, Int.mul_add, Int.mul_add]
          have ha : (4096 * e.hHi) * (4096 * e.hHi) = 4096 * 4096 * (e.hHi * e.hHi) := by ac_rfl
          have hb : (4096 * e.hHi) * (e.hLo : Int) + (e.hLo : Int) * (4096 * e.hHi) =
              2 * 4096 * (e.hHi * (e.hLo : Int)) := by
            have hc : (e.hLo : Int) * (4096 * e.hHi) = (4096 * e.hHi) * (e.hLo : Int) :=
              Int.mul_comm _ _
            rw [hc, Int.mul_assoc 4096 e.hHi (e.hLo : Int)]
            omega
          omega
        simp only [Int.natCast_mul]
        omega
      simp only [blockExactSqInt4096, blockSlo4096, blockSmidInt4096, blockShi4096, Int.natCast_add]
      omega

private theorem blockExactSqInt4096_nonneg :
    ∀ (xs : List TwoLimb4096Entry), 0 ≤ blockExactSqInt4096 xs
  | [] => Int.le_refl 0
  | e :: rest => by
      have ih := blockExactSqInt4096_nonneg rest
      have hsq : 0 ≤ e.val * e.val := by
        rw [int_sq_eq_natAbs_sq]
        exact Int.natCast_nonneg _
      simp only [blockExactSqInt4096]
      omega

private theorem entry_sq_le_blockExactSqInt4096 :
    ∀ (xs : List TwoLimb4096Entry) (e : TwoLimb4096Entry),
      e ∈ xs → e.val * e.val ≤ blockExactSqInt4096 xs
  | [], _, h => absurd h (List.not_mem_nil)
  | x :: rest, e, h => by
      simp only [blockExactSqInt4096]
      rcases List.mem_cons.mp h with rfl | hmem
      · have hrest := blockExactSqInt4096_nonneg rest
        omega
      · have hx : 0 ≤ x.val * x.val := by
          rw [int_sq_eq_natAbs_sq]
          exact Int.natCast_nonneg _
        have ih := entry_sq_le_blockExactSqInt4096 rest e hmem
        omega

private theorem totalTwoLimb4096ExactSqInt_nonneg :
    ∀ (blks : List TwoLimb4096BlockWitness), 0 ≤ totalTwoLimb4096ExactSqInt blks
  | [] => Int.le_refl 0
  | b :: rest => by
      have hb := blockExactSqInt4096_nonneg b.entries
      have ih := totalTwoLimb4096ExactSqInt_nonneg rest
      simp only [totalTwoLimb4096ExactSqInt]
      omega

private theorem block_sq_le_totalTwoLimb4096ExactSqInt :
    ∀ (blks : List TwoLimb4096BlockWitness) (b : TwoLimb4096BlockWitness),
      b ∈ blks → blockExactSqInt4096 b.entries ≤ totalTwoLimb4096ExactSqInt blks
  | [], _, h => absurd h (List.not_mem_nil)
  | x :: rest, b, h => by
      simp only [totalTwoLimb4096ExactSqInt]
      rcases List.mem_cons.mp h with rfl | hmem
      · have hrest := totalTwoLimb4096ExactSqInt_nonneg rest
        omega
      · have hx := blockExactSqInt4096_nonneg x.entries
        have ih := block_sq_le_totalTwoLimb4096ExactSqInt rest b hmem
        omega

private theorem validTwoLimb4096Block_exact (b : TwoLimb4096BlockWitness)
    (hv : validTwoLimb4096Block b) :
    (blockSlo4096 b.entries ≤ 536608800 ∧ blockSlo4096 b.entries < BABYBEAR_P ∧
     131072 ≤ b.sMidU ∧ b.sMidU ≤ 1073479712 ∧ b.sMidU < BABYBEAR_P ∧
     blockShi4096 b.entries ≤ 536870912 ∧ blockShi4096 b.entries < BABYBEAR_P) ∧
    (b.lo3 ≤ 31 ∧ b.md3 ≤ 63 ∧ b.hi3 ≤ 32) ∧
    (blockSlo4096 b.entries = b.cLo ∧ b.sMidU = b.cMid ∧ blockShi4096 b.entries = b.cHi) ∧
    (blockExactSqInt4096 b.entries + (8192 * MID_BIAS_29 : Int) =
      (b.cLo : Int) + 8192 * (b.cMid : Int) + 16777216 * (b.cHi : Int)) := by
  rcases hv with ⟨hlen, hrange, hsMidU, hloB, hmdB, hhiB, hcapLo, hcapMd, hcapHi, hmodLo, hmodMd, hmodHi⟩
  have hSlo_le : blockSlo4096 b.entries ≤ 536608800 := by
    have h1 := blockSlo4096_le b.entries (fun e he => (hrange e he).1)
    have h2 : b.entries.length * (4095 * 4095) ≤ 32 * (4095 * 4095) := Nat.mul_le_mul_right _ hlen
    exact Nat.le_trans h1 h2
  have hShi_le : blockShi4096 b.entries ≤ 536870912 := by
    have h1 := blockShi4096_le b.entries (fun e he => (hrange e he).2)
    have h2 : b.entries.length * (4096 * 4096) ≤ 32 * (4096 * 4096) := Nat.mul_le_mul_right _ hlen
    exact Nat.le_trans h1 h2
  have ⟨hmidLo, hmidHi⟩ := blockSmidInt4096_bounds b.entries hrange
  have hlenI : (b.entries.length : Int) ≤ 32 := by omega
  have hsMid_ge : 131072 ≤ b.sMidU := by
    unfold MID_BIAS_29 at hsMidU; omega
  have hsMid_le : b.sMidU ≤ 1073479712 := by
    unfold MID_BIAS_29 at hsMidU; omega
  have hSlo_lt : blockSlo4096 b.entries < BABYBEAR_P := by unfold BABYBEAR_P; omega
  have hSmid_lt : b.sMidU < BABYBEAR_P := by unfold BABYBEAR_P; omega
  have hShi_lt : blockShi4096 b.entries < BABYBEAR_P := by unfold BABYBEAR_P; omega
  have hlo3_eq : b.lo3 + b.slLo = 31 :=
    mod_eq_implies_eq_of_lt (by unfold BABYBEAR_P; omega) (by unfold BABYBEAR_P; omega) hcapLo
  have hmd3_eq : b.md3 + b.slMd = 63 :=
    mod_eq_implies_eq_of_lt (by unfold BABYBEAR_P; omega) (by unfold BABYBEAR_P; omega) hcapMd
  have hhi3_eq : b.hi3 + b.slHi = 32 :=
    mod_eq_implies_eq_of_lt (by unfold BABYBEAR_P; omega) (by unfold BABYBEAR_P; omega) hcapHi
  have hcLo_lt : b.cLo < BABYBEAR_P := by
    unfold TwoLimb4096BlockWitness.cLo bytes4Val BABYBEAR_P; omega
  have hcMd_lt : b.cMid < BABYBEAR_P := by
    unfold TwoLimb4096BlockWitness.cMid bytes4Val BABYBEAR_P; omega
  have hcHi_lt : b.cHi < BABYBEAR_P := by
    unfold TwoLimb4096BlockWitness.cHi bytes4Val BABYBEAR_P; omega
  have heqLo : blockSlo4096 b.entries = b.cLo := mod_eq_implies_eq_of_lt hSlo_lt hcLo_lt hmodLo
  have heqMd : b.sMidU = b.cMid := mod_eq_implies_eq_of_lt hSmid_lt hcMd_lt hmodMd
  have heqHi : blockShi4096 b.entries = b.cHi := mod_eq_implies_eq_of_lt hShi_lt hcHi_lt hmodHi
  have halg : blockExactSqInt4096 b.entries + (8192 * MID_BIAS_29 : Int) =
      (b.cLo : Int) + 8192 * (b.cMid : Int) + 16777216 * (b.cHi : Int) := by
    rw [blockExactSqInt4096_identity b.entries, ← heqLo, ← heqMd, ← heqHi, hsMidU]
    omega
  exact ⟨⟨hSlo_le, hSlo_lt, hsMid_ge, hsMid_le, hSmid_lt, hShi_le, hShi_lt⟩,
    ⟨by omega, by omega, by omega⟩, ⟨heqLo, heqMd, heqHi⟩, halg⟩

private theorem block4096_combined_eq_byte_columns (b : TwoLimb4096BlockWitness) :
    b.cLo + 8192 * b.cMid + 16777216 * b.cHi =
      b.lo0 +
      256 * (b.lo1 + 32 * b.md0) +
      65536 * (b.lo2 + 32 * b.md1) +
      16777216 * (b.lo3 + 32 * b.md2 + b.hi0) +
      4294967296 * (32 * b.md3 + b.hi1) +
      1099511627776 * b.hi2 +
      281474976710656 * b.hi3 := by
  unfold TwoLimb4096BlockWitness.cLo TwoLimb4096BlockWitness.cMid TwoLimb4096BlockWitness.cHi bytes4Val
  omega

private theorem totalTwoLimb4096Combined_eq_columns :
    ∀ (blks : List TwoLimb4096BlockWitness),
      totalTwoLimb4096Combined blks =
        qwen4096Col0 blks +
        256 * qwen4096Col1 blks +
        65536 * qwen4096Col2 blks +
        16777216 * qwen4096Col3 blks +
        4294967296 * qwen4096Col4 blks +
        1099511627776 * qwen4096Col5 blks +
        281474976710656 * qwen4096Col6 blks
  | [] => rfl
  | b :: rest => by
      have ih := totalTwoLimb4096Combined_eq_columns rest
      have hb := block4096_combined_eq_byte_columns b
      unfold totalTwoLimb4096Combined qwen4096Col0 qwen4096Col1 qwen4096Col2
             qwen4096Col3 qwen4096Col4 qwen4096Col5 qwen4096Col6
      omega

private theorem qwen4096Cols_bounds :
    ∀ (blks : List TwoLimb4096BlockWitness),
      (∀ b ∈ blks, validTwoLimb4096Block b) →
      qwen4096Col0 blks ≤ blks.length * 255 ∧
      qwen4096Col1 blks ≤ blks.length * 8415 ∧
      qwen4096Col2 blks ≤ blks.length * 8415 ∧
      qwen4096Col3 blks ≤ blks.length * 8446 ∧
      qwen4096Col4 blks ≤ blks.length * 2271 ∧
      qwen4096Col5 blks ≤ blks.length * 255 ∧
      qwen4096Col6 blks ≤ blks.length * 32
  | [], _ => by
      simp [qwen4096Col0, qwen4096Col1, qwen4096Col2, qwen4096Col3,
            qwen4096Col4, qwen4096Col5, qwen4096Col6]
  | b :: rest, hall => by
      have hb := hall b List.mem_cons_self
      have ⟨hih0, hih1, hih2, hih3, hih4, hih5, hih6⟩ :=
        qwen4096Cols_bounds rest (fun x hx => hall x (List.mem_cons_of_mem b hx))
      have hblk := validTwoLimb4096Block_exact b hb
      have ⟨hlo3_le, hmd3_le, hhi3_le⟩ := hblk.2.1
      rcases hb with ⟨_, _, _, hloB, hmdB, hhiB, _, _, _, _, _, _⟩
      simp only [qwen4096Col0, qwen4096Col1, qwen4096Col2, qwen4096Col3,
                 qwen4096Col4, qwen4096Col5, qwen4096Col6, List.length_cons]
      have hmul : ∀ c : Nat, (rest.length + 1) * c = c + rest.length * c := fun c => by
        rw [Nat.add_mul, Nat.one_mul, Nat.add_comm]
      rw [hmul 255, hmul 8415, hmul 8446, hmul 2271, hmul 32]
      omega

private theorem totalTwoLimb4096ExactSqInt_add_bias :
    ∀ (blks : List TwoLimb4096BlockWitness),
      (∀ b ∈ blks, validTwoLimb4096Block b) →
      totalTwoLimb4096ExactSqInt blks + ((blks.length * (8192 * MID_BIAS_29) : Nat) : Int) =
        (totalTwoLimb4096Combined blks : Int)
  | [], _ => by simp [totalTwoLimb4096ExactSqInt, totalTwoLimb4096Combined]
  | b :: rest, hall => by
      have hb := hall b List.mem_cons_self
      have ih := totalTwoLimb4096ExactSqInt_add_bias rest (fun x hx => hall x (List.mem_cons_of_mem b hx))
      have halg := (validTwoLimb4096Block_exact b hb).2.2.2
      simp only [totalTwoLimb4096ExactSqInt, totalTwoLimb4096Combined, List.length_cons]
      rw [Nat.add_mul, Nat.one_mul]
      simp only [Int.natCast_add, Int.natCast_mul] at ih ⊢
      omega

/-- Exact `h_hi_bound` implication for `h = 4096 * h_hi + h_lo` (`h_lo ∈ [0..4095]`, `h_hi ∈ [-4096..+4095]`):
    if `h^2 ≤ sHiBound` and `qMax = isqrt(sHiBound)` (`sHiBound < (qMax + 1)^2`), then
    `|h| ≤ qMax` AND `|h_hi| ≤ clamp((qMax + 4095) / 4096, 1, 4096)`. -/
theorem h_hi_bound_of_sq_le
    (e : TwoLimb4096Entry) (sHiBound qMax : Nat)
    (hlo : e.hLo ≤ 4095)
    (hhiLo : -4096 ≤ e.hHi) (hhiHi : e.hHi ≤ 4095)
    (hsq : e.val * e.val ≤ (sHiBound : Int))
    (hisqrt_hi : sHiBound < (qMax + 1) * (qMax + 1)) :
    e.val.natAbs ≤ qMax ∧
    e.hHi.natAbs ≤ hHiBoundFromIsqrt qMax := by
  have hsqNat : e.val.natAbs * e.val.natAbs ≤ sHiBound := by
    rw [int_sq_eq_natAbs_sq] at hsq
    omega
  have hval_le : e.val.natAbs ≤ qMax := by
    by_cases hle : e.val.natAbs ≤ qMax
    · exact hle
    · exfalso
      have hge : qMax + 1 ≤ e.val.natAbs := by omega
      have hmul : (qMax + 1) * (qMax + 1) ≤ e.val.natAbs * e.val.natAbs :=
        Nat.mul_le_mul hge hge
      omega
  have h4096_mul : 4096 * e.hHi.natAbs ≤ qMax + 4095 := by
    unfold TwoLimb4096Entry.val at hval_le
    omega
  have hdiv : e.hHi.natAbs ≤ (qMax + 4095) / 4096 := by
    exact (Nat.le_div_iff_mul_le (by decide : 0 < 4096)).mpr (by rw [Nat.mul_comm]; exact h4096_mul)
  have h4096 : e.hHi.natAbs ≤ 4096 := by omega
  have hmin : e.hHi.natAbs ≤ Nat.min ((qMax + 4095) / 4096) 4096 :=
    Nat.le_min.mpr ⟨hdiv, h4096⟩
  have hclamp : e.hHi.natAbs ≤ hHiBoundFromIsqrt qMax := by
    unfold hHiBoundFromIsqrt clampNat
    exact Nat.le_trans hmin (Nat.le_max_right 1 _)
  exact ⟨hval_le, hclamp⟩

/-- Theorem 16c (Upgraded 128-Block × 32 `B_H = 4096` Qwen2.5-7B RMSNorm No-Wraparound,
    8-Byte `s_plus` Carry Soundness, Exact `[s_lo, s_hi]` Range, & `h_hi_bound` Implication —
    1-to-1 with live `src/qwen_zk_links.glorious:1912-2258`):
    For ANY 128 valid 32-element blocks (`h = 4096 * h_hi + h_lo`, `h_lo ∈ [0..4095]`,
    `h_hi ∈ [-4096..+4095]`), committed 8-byte `sp` (`s_plus = s_sq + 2^49`), 7 two-byte carries
    `car[c] = carLo[c] + 256 * carHi[c]`, 8-byte difference witnesses `dLo, dHi`, 7 lower/upper
    borrow-bit pairs all proven in `[0..255]`, public 8-byte bounds `lb, hb` encoding
    `sLoBound + bias49` and `sHiBound + bias49` (`bias49 = 2^49`), and `qMax = isqrt(sHiBound)`
    (`qMax^2 ≤ sHiBound < (qMax + 1)^2`), satisfying all 8 modular byte-column carry equations,
    14 modular borrow-bit cap equations, and 16 modular 8-byte subtraction equations mod `BABYBEAR_P`:
      (1) Every 2-byte carry strictly satisfies `car[c] < 5000 < 65535`, every byte-column sum +
          incoming carry strictly satisfies `< 1,100,000 < BABYBEAR_P`, and ZERO BabyBear mod-`p`
          wraparound occurs across all 128 blocks, carries, and subtractions;
      (2) Exact 128-block reconstruction:
            `bytes8Val sp = totalTwoLimb4096Combined blks` AND
            `(bytes8Val sp : Int) = totalTwoLimb4096ExactSqInt blks + (BIAS_49 : Int)`;
      (3) Exact integer range soundness over `ℤ`:
            `(sLoBound : Int) ≤ totalTwoLimb4096ExactSqInt blks ≤ (sHiBound : Int)`;
      (4) Exact `h_hi_bound` implication for EVERY element `e` of EVERY block `b ∈ blks`:
            `e.val.natAbs ≤ qMax` AND `e.hHi.natAbs ≤ hHiBoundFromIsqrt qMax`
            (`clamp((isqrt(s_hi_b) + 4095) / 4096, 1, 4096)`);
      (5) Downstream norm-check no-wraparound corollary: for ANY integer coefficients `(cHi, cLo)`
          capped as in `src/qwen_zk_links.glorious:1943-1945`
          (`|cHi| ≤ min(100000000, 536870912 / hHiBound)`, `|cLo| ≤ (cHiMax / 4096) + 1`),
          `(cHi * e.hHi + cLo * e.hLo).natAbs ≤ 636875007 < BABYBEAR_P / 2` (ZERO wraparound!). -/
theorem rmsnorm_128block_4096_qwen_soundness
    (blks : List TwoLimb4096BlockWitness)
    (sp lb hb dLo dHi : Fin 8 → Nat)
    (carLo carHi borLo borLoInv borHi borHiInv : Fin 7 → Nat)
    (sLoBound sHiBound qMax : Nat)
    (h128 : blks.length = 128)
    (hvalid : ∀ b ∈ blks, validTwoLimb4096Block b)
    -- `isqrt` specification (`qzk_isqrt_u128(s_hi_b)`):
    (hisqrt_hi : sHiBound < (qMax + 1) * (qMax + 1))
    -- Byte bounds proven by `lu_bytes` (`[0..255]`):
    (hspB : ∀ c : Fin 8, sp c ≤ 255)
    (hlbB : ∀ c : Fin 8, lb c ≤ 255)
    (hhbB : ∀ c : Fin 8, hb c ≤ 255)
    (hdLoB : ∀ c : Fin 8, dLo c ≤ 255)
    (hdHiB : ∀ c : Fin 8, dHi c ≤ 255)
    (hcarLoB : ∀ c : Fin 7, carLo c ≤ 255)
    (hcarHiB : ∀ c : Fin 7, carHi c ≤ 255)
    (hborLoB : ∀ c : Fin 7, borLo c ≤ 255 ∧ borLoInv c ≤ 255)
    (hborHiB : ∀ c : Fin 7, borHi c ≤ 255 ∧ borHiInv c ≤ 255)
    -- Public 8-byte bound encodings (`s_lo + 2^49` and `s_hi + 2^49`):
    (hlbDef : bytes8Val lb = sLoBound + BIAS_49)
    (hhbDef : bytes8Val hb = sHiBound + BIAS_49)
    -- 8 modular byte-column carry equations (`build_rmsnorm_bvec_rlc_2048` section 2):
    (hcar0 : qwen4096Col0 blks % BABYBEAR_P = (sp 0 + 256 * bytes2Val (carLo 0) (carHi 0)) % BABYBEAR_P)
    (hcar1 : (qwen4096Col1 blks + bytes2Val (carLo 0) (carHi 0)) % BABYBEAR_P =
               (sp 1 + 256 * bytes2Val (carLo 1) (carHi 1)) % BABYBEAR_P)
    (hcar2 : (qwen4096Col2 blks + bytes2Val (carLo 1) (carHi 1)) % BABYBEAR_P =
               (sp 2 + 256 * bytes2Val (carLo 2) (carHi 2)) % BABYBEAR_P)
    (hcar3 : (qwen4096Col3 blks + bytes2Val (carLo 2) (carHi 2)) % BABYBEAR_P =
               (sp 3 + 256 * bytes2Val (carLo 3) (carHi 3)) % BABYBEAR_P)
    (hcar4 : (qwen4096Col4 blks + bytes2Val (carLo 3) (carHi 3)) % BABYBEAR_P =
               (sp 4 + 256 * bytes2Val (carLo 4) (carHi 4)) % BABYBEAR_P)
    (hcar5 : (qwen4096Col5 blks + bytes2Val (carLo 4) (carHi 4)) % BABYBEAR_P =
               (sp 5 + 256 * bytes2Val (carLo 5) (carHi 5)) % BABYBEAR_P)
    (hcar6 : (qwen4096Col6 blks + bytes2Val (carLo 5) (carHi 5)) % BABYBEAR_P =
               (sp 6 + 256 * bytes2Val (carLo 6) (carHi 6)) % BABYBEAR_P)
    (hcar7 : bytes2Val (carLo 6) (carHi 6) % BABYBEAR_P = sp 7 % BABYBEAR_P)
    -- 14 modular borrow-bit cap equations (`bor + inv ≡ 1 mod p`, section 3):
    (hborLoCap : ∀ c : Fin 7, (borLo c + borLoInv c) % BABYBEAR_P = 1 % BABYBEAR_P)
    (hborHiCap : ∀ c : Fin 7, (borHi c + borHiInv c) % BABYBEAR_P = 1 % BABYBEAR_P)
    -- 8 modular lower-bound subtraction equations (`sp[c] + 256*bor_out ≡ lb[c] + bor_in + dLo[c] mod p`):
    (hsubLo0 : (sp 0 + 256 * borLo 0) % BABYBEAR_P = (lb 0 + dLo 0) % BABYBEAR_P)
    (hsubLo1 : (sp 1 + 256 * borLo 1) % BABYBEAR_P = (lb 1 + borLo 0 + dLo 1) % BABYBEAR_P)
    (hsubLo2 : (sp 2 + 256 * borLo 2) % BABYBEAR_P = (lb 2 + borLo 1 + dLo 2) % BABYBEAR_P)
    (hsubLo3 : (sp 3 + 256 * borLo 3) % BABYBEAR_P = (lb 3 + borLo 2 + dLo 3) % BABYBEAR_P)
    (hsubLo4 : (sp 4 + 256 * borLo 4) % BABYBEAR_P = (lb 4 + borLo 3 + dLo 4) % BABYBEAR_P)
    (hsubLo5 : (sp 5 + 256 * borLo 5) % BABYBEAR_P = (lb 5 + borLo 4 + dLo 5) % BABYBEAR_P)
    (hsubLo6 : (sp 6 + 256 * borLo 6) % BABYBEAR_P = (lb 6 + borLo 5 + dLo 6) % BABYBEAR_P)
    (hsubLo7 : sp 7 % BABYBEAR_P = (lb 7 + borLo 6 + dLo 7) % BABYBEAR_P)
    -- 8 modular upper-bound subtraction equations (`dHi[c] + sp[c] + bor2_in ≡ hb[c] + 256*bor2_out mod p`):
    (hsubHi0 : (dHi 0 + sp 0) % BABYBEAR_P = (hb 0 + 256 * borHi 0) % BABYBEAR_P)
    (hsubHi1 : (dHi 1 + sp 1 + borHi 0) % BABYBEAR_P = (hb 1 + 256 * borHi 1) % BABYBEAR_P)
    (hsubHi2 : (dHi 2 + sp 2 + borHi 1) % BABYBEAR_P = (hb 2 + 256 * borHi 2) % BABYBEAR_P)
    (hsubHi3 : (dHi 3 + sp 3 + borHi 2) % BABYBEAR_P = (hb 3 + 256 * borHi 3) % BABYBEAR_P)
    (hsubHi4 : (dHi 4 + sp 4 + borHi 3) % BABYBEAR_P = (hb 4 + 256 * borHi 4) % BABYBEAR_P)
    (hsubHi5 : (dHi 5 + sp 5 + borHi 4) % BABYBEAR_P = (hb 5 + 256 * borHi 5) % BABYBEAR_P)
    (hsubHi6 : (dHi 6 + sp 6 + borHi 5) % BABYBEAR_P = (hb 6 + 256 * borHi 6) % BABYBEAR_P)
    (hsubHi7 : (dHi 7 + sp 7 + borHi 6) % BABYBEAR_P = hb 7 % BABYBEAR_P) :
    -- (1) All carries strictly `< 5000 < 65535` and all column sums + incoming carry `< 1,100,000 < BABYBEAR_P`
    ((∀ c : Fin 7, bytes2Val (carLo c) (carHi c) < 5000 ∧ bytes2Val (carLo c) (carHi c) < 65535) ∧
     qwen4096Col0 blks < 1100000 ∧
     qwen4096Col1 blks + bytes2Val (carLo 0) (carHi 0) < 1100000 ∧
     qwen4096Col2 blks + bytes2Val (carLo 1) (carHi 1) < 1100000 ∧
     qwen4096Col3 blks + bytes2Val (carLo 2) (carHi 2) < 1100000 ∧
     qwen4096Col4 blks + bytes2Val (carLo 3) (carHi 3) < 1100000 ∧
     qwen4096Col5 blks + bytes2Val (carLo 4) (carHi 4) < 1100000 ∧
     qwen4096Col6 blks + bytes2Val (carLo 5) (carHi 5) < 1100000 ∧
     1100000 < BABYBEAR_P) ∧
    -- (2) Exact 128-block reconstruction `s_plus = ∑ (S_lo + 2^13 S_mid_u + 2^24 S_hi) = s_exact + 2^49`
    (bytes8Val sp = totalTwoLimb4096Combined blks ∧
     (bytes8Val sp : Int) = totalTwoLimb4096ExactSqInt blks + (BIAS_49 : Int)) ∧
    -- (3) Exact integer range soundness `sLoBound ≤ ∑ blockExactSqInt4096 ≤ sHiBound`
    ((sLoBound : Int) ≤ totalTwoLimb4096ExactSqInt blks ∧
     totalTwoLimb4096ExactSqInt blks ≤ (sHiBound : Int)) ∧
    -- (4) Exact per-element `h_hi_bound` implication `∀ b ∈ blks, ∀ e ∈ b.entries, |h_hi| ≤ h_hi_bound`
    (∀ b ∈ blks, ∀ e ∈ b.entries,
      e.val.natAbs ≤ qMax ∧ e.hHi.natAbs ≤ hHiBoundFromIsqrt qMax) ∧
    -- (5) Downstream norm-check no-wraparound (`|c_hi * h_hi + c_lo * h_lo| ≤ 636,875,007 < BABYBEAR_P / 2`)
    (∀ b ∈ blks, ∀ e ∈ b.entries, ∀ cHi cLo : Int,
      let hb := hHiBoundFromIsqrt qMax
      let cHiMax := Nat.min 100000000 (536870912 / hb)
      let cLoMax := cHiMax / 4096 + 1
      cHi.natAbs ≤ cHiMax → cLo.natAbs ≤ cLoMax →
      (cHi * e.hHi + cLo * (e.hLo : Int)).natAbs ≤ 636875007 ∧ 636875007 < BABYBEAR_P / 2) := by
  have ⟨hc0B, hc1B, hc2B, hc3B, hc4B, hc5B, hc6B⟩ := qwen4096Cols_bounds blks hvalid
  rw [h128] at hc0B hc1B hc2B hc3B hc4B hc5B hc6B
  have hcarLe65535 : ∀ c : Fin 7, bytes2Val (carLo c) (carHi c) ≤ 65535 := fun c => by
    have h1 := hcarLoB c; have h2 := hcarHiB c
    unfold bytes2Val; omega
  -- Lift all 8 byte-column carry equations inductively from mod `BABYBEAR_P` to exact `ℕ`:
  have hcar0_ex : qwen4096Col0 blks = sp 0 + 256 * bytes2Val (carLo 0) (carHi 0) := by
    have hs := hspB 0; have hc := hcarLe65535 0
    exact mod_eq_implies_eq_of_lt (by unfold BABYBEAR_P; omega) (by unfold BABYBEAR_P; omega) hcar0
  have hc0_lt : bytes2Val (carLo 0) (carHi 0) < 5000 := by omega
  have hcar1_ex : qwen4096Col1 blks + bytes2Val (carLo 0) (carHi 0) = sp 1 + 256 * bytes2Val (carLo 1) (carHi 1) := by
    have hs := hspB 1; have hc := hcarLe65535 1
    exact mod_eq_implies_eq_of_lt (by unfold BABYBEAR_P; omega) (by unfold BABYBEAR_P; omega) hcar1
  have hc1_lt : bytes2Val (carLo 1) (carHi 1) < 5000 := by omega
  have hcar2_ex : qwen4096Col2 blks + bytes2Val (carLo 1) (carHi 1) = sp 2 + 256 * bytes2Val (carLo 2) (carHi 2) := by
    have hs := hspB 2; have hc := hcarLe65535 2
    exact mod_eq_implies_eq_of_lt (by unfold BABYBEAR_P; omega) (by unfold BABYBEAR_P; omega) hcar2
  have hc2_lt : bytes2Val (carLo 2) (carHi 2) < 5000 := by omega
  have hcar3_ex : qwen4096Col3 blks + bytes2Val (carLo 2) (carHi 2) = sp 3 + 256 * bytes2Val (carLo 3) (carHi 3) := by
    have hs := hspB 3; have hc := hcarLe65535 3
    exact mod_eq_implies_eq_of_lt (by unfold BABYBEAR_P; omega) (by unfold BABYBEAR_P; omega) hcar3
  have hc3_lt : bytes2Val (carLo 3) (carHi 3) < 5000 := by omega
  have hcar4_ex : qwen4096Col4 blks + bytes2Val (carLo 3) (carHi 3) = sp 4 + 256 * bytes2Val (carLo 4) (carHi 4) := by
    have hs := hspB 4; have hc := hcarLe65535 4
    exact mod_eq_implies_eq_of_lt (by unfold BABYBEAR_P; omega) (by unfold BABYBEAR_P; omega) hcar4
  have hc4_lt : bytes2Val (carLo 4) (carHi 4) < 5000 := by omega
  have hcar5_ex : qwen4096Col5 blks + bytes2Val (carLo 4) (carHi 4) = sp 5 + 256 * bytes2Val (carLo 5) (carHi 5) := by
    have hs := hspB 5; have hc := hcarLe65535 5
    exact mod_eq_implies_eq_of_lt (by unfold BABYBEAR_P; omega) (by unfold BABYBEAR_P; omega) hcar5
  have hc5_lt : bytes2Val (carLo 5) (carHi 5) < 5000 := by omega
  have hcar6_ex : qwen4096Col6 blks + bytes2Val (carLo 5) (carHi 5) = sp 6 + 256 * bytes2Val (carLo 6) (carHi 6) := by
    have hs := hspB 6; have hc := hcarLe65535 6
    exact mod_eq_implies_eq_of_lt (by unfold BABYBEAR_P; omega) (by unfold BABYBEAR_P; omega) hcar6
  have hc6_lt : bytes2Val (carLo 6) (carHi 6) < 5000 := by omega
  have hcar7_ex : bytes2Val (carLo 6) (carHi 6) = sp 7 := by
    have hs := hspB 7
    exact mod_eq_implies_eq_of_lt (by unfold BABYBEAR_P; omega) (by unfold BABYBEAR_P; omega) hcar7
  have hcarAll : ∀ c : Fin 7, bytes2Val (carLo c) (carHi c) < 5000 ∧ bytes2Val (carLo c) (carHi c) < 65535 := by
    intro ⟨i, hi⟩
    match i with
    | 0 => exact ⟨hc0_lt, Nat.lt_trans hc0_lt (by decide)⟩
    | 1 => exact ⟨hc1_lt, Nat.lt_trans hc1_lt (by decide)⟩
    | 2 => exact ⟨hc2_lt, Nat.lt_trans hc2_lt (by decide)⟩
    | 3 => exact ⟨hc3_lt, Nat.lt_trans hc3_lt (by decide)⟩
    | 4 => exact ⟨hc4_lt, Nat.lt_trans hc4_lt (by decide)⟩
    | 5 => exact ⟨hc5_lt, Nat.lt_trans hc5_lt (by decide)⟩
    | 6 => exact ⟨hc6_lt, Nat.lt_trans hc6_lt (by decide)⟩
  -- Exact telescoping 8-byte reconstruction:
  have hsp_eq_comb : bytes8Val sp = totalTwoLimb4096Combined blks := by
    rw [totalTwoLimb4096Combined_eq_columns]
    unfold bytes8Val
    omega
  have hsp_eq_exact : (bytes8Val sp : Int) = totalTwoLimb4096ExactSqInt blks + (BIAS_49 : Int) := by
    have hsum := totalTwoLimb4096ExactSqInt_add_bias blks hvalid
    rw [h128] at hsum
    have hbias : 128 * (8192 * MID_BIAS_29) = BIAS_49 := by decide
    rw [hbias] at hsum
    rw [hsp_eq_comb]
    exact hsum.symm
  -- Lift all 14 borrow-bit caps (`bor ≤ 1`):
  have hborLo1 : ∀ c : Fin 7, borLo c ≤ 1 := fun c => by
    have ⟨h1, h2⟩ := hborLoB c
    have hex : borLo c + borLoInv c = 1 :=
      mod_eq_implies_eq_of_lt (by unfold BABYBEAR_P; omega) (by unfold BABYBEAR_P; omega) (hborLoCap c)
    omega
  have hborHi1 : ∀ c : Fin 7, borHi c ≤ 1 := fun c => by
    have ⟨h1, h2⟩ := hborHiB c
    have hex : borHi c + borHiInv c = 1 :=
      mod_eq_implies_eq_of_lt (by unfold BABYBEAR_P; omega) (by unfold BABYBEAR_P; omega) (hborHiCap c)
    omega
  -- Lift all 8 lower-bound subtraction equations over `ℕ`:
  have hlo0_ex : sp 0 + 256 * borLo 0 = lb 0 + dLo 0 := by
    have := hspB 0; have := hlbB 0; have := hdLoB 0; have := hborLo1 0
    exact mod_eq_implies_eq_of_lt (by unfold BABYBEAR_P; omega) (by unfold BABYBEAR_P; omega) hsubLo0
  have hlo1_ex : sp 1 + 256 * borLo 1 = lb 1 + borLo 0 + dLo 1 := by
    have := hspB 1; have := hlbB 1; have := hdLoB 1; have := hborLo1 0; have := hborLo1 1
    exact mod_eq_implies_eq_of_lt (by unfold BABYBEAR_P; omega) (by unfold BABYBEAR_P; omega) hsubLo1
  have hlo2_ex : sp 2 + 256 * borLo 2 = lb 2 + borLo 1 + dLo 2 := by
    have := hspB 2; have := hlbB 2; have := hdLoB 2; have := hborLo1 1; have := hborLo1 2
    exact mod_eq_implies_eq_of_lt (by unfold BABYBEAR_P; omega) (by unfold BABYBEAR_P; omega) hsubLo2
  have hlo3_ex : sp 3 + 256 * borLo 3 = lb 3 + borLo 2 + dLo 3 := by
    have := hspB 3; have := hlbB 3; have := hdLoB 3; have := hborLo1 2; have := hborLo1 3
    exact mod_eq_implies_eq_of_lt (by unfold BABYBEAR_P; omega) (by unfold BABYBEAR_P; omega) hsubLo3
  have hlo4_ex : sp 4 + 256 * borLo 4 = lb 4 + borLo 3 + dLo 4 := by
    have := hspB 4; have := hlbB 4; have := hdLoB 4; have := hborLo1 3; have := hborLo1 4
    exact mod_eq_implies_eq_of_lt (by unfold BABYBEAR_P; omega) (by unfold BABYBEAR_P; omega) hsubLo4
  have hlo5_ex : sp 5 + 256 * borLo 5 = lb 5 + borLo 4 + dLo 5 := by
    have := hspB 5; have := hlbB 5; have := hdLoB 5; have := hborLo1 4; have := hborLo1 5
    exact mod_eq_implies_eq_of_lt (by unfold BABYBEAR_P; omega) (by unfold BABYBEAR_P; omega) hsubLo5
  have hlo6_ex : sp 6 + 256 * borLo 6 = lb 6 + borLo 5 + dLo 6 := by
    have := hspB 6; have := hlbB 6; have := hdLoB 6; have := hborLo1 5; have := hborLo1 6
    exact mod_eq_implies_eq_of_lt (by unfold BABYBEAR_P; omega) (by unfold BABYBEAR_P; omega) hsubLo6
  have hlo7_ex : sp 7 = lb 7 + borLo 6 + dLo 7 := by
    have := hspB 7; have := hlbB 7; have := hdLoB 7; have := hborLo1 6
    exact mod_eq_implies_eq_of_lt (by unfold BABYBEAR_P; omega) (by unfold BABYBEAR_P; omega) hsubLo7
  -- Lift all 8 upper-bound subtraction equations over `ℕ`:
  have hhi0_ex : dHi 0 + sp 0 = hb 0 + 256 * borHi 0 := by
    have := hspB 0; have := hhbB 0; have := hdHiB 0; have := hborHi1 0
    exact mod_eq_implies_eq_of_lt (by unfold BABYBEAR_P; omega) (by unfold BABYBEAR_P; omega) hsubHi0
  have hhi1_ex : dHi 1 + sp 1 + borHi 0 = hb 1 + 256 * borHi 1 := by
    have := hspB 1; have := hhbB 1; have := hdHiB 1; have := hborHi1 0; have := hborHi1 1
    exact mod_eq_implies_eq_of_lt (by unfold BABYBEAR_P; omega) (by unfold BABYBEAR_P; omega) hsubHi1
  have hhi2_ex : dHi 2 + sp 2 + borHi 1 = hb 2 + 256 * borHi 2 := by
    have := hspB 2; have := hhbB 2; have := hdHiB 2; have := hborHi1 1; have := hborHi1 2
    exact mod_eq_implies_eq_of_lt (by unfold BABYBEAR_P; omega) (by unfold BABYBEAR_P; omega) hsubHi2
  have hhi3_ex : dHi 3 + sp 3 + borHi 2 = hb 3 + 256 * borHi 3 := by
    have := hspB 3; have := hhbB 3; have := hdHiB 3; have := hborHi1 2; have := hborHi1 3
    exact mod_eq_implies_eq_of_lt (by unfold BABYBEAR_P; omega) (by unfold BABYBEAR_P; omega) hsubHi3
  have hhi4_ex : dHi 4 + sp 4 + borHi 3 = hb 4 + 256 * borHi 4 := by
    have := hspB 4; have := hhbB 4; have := hdHiB 4; have := hborHi1 3; have := hborHi1 4
    exact mod_eq_implies_eq_of_lt (by unfold BABYBEAR_P; omega) (by unfold BABYBEAR_P; omega) hsubHi4
  have hhi5_ex : dHi 5 + sp 5 + borHi 4 = hb 5 + 256 * borHi 5 := by
    have := hspB 5; have := hhbB 5; have := hdHiB 5; have := hborHi1 4; have := hborHi1 5
    exact mod_eq_implies_eq_of_lt (by unfold BABYBEAR_P; omega) (by unfold BABYBEAR_P; omega) hsubHi5
  have hhi6_ex : dHi 6 + sp 6 + borHi 5 = hb 6 + 256 * borHi 6 := by
    have := hspB 6; have := hhbB 6; have := hdHiB 6; have := hborHi1 5; have := hborHi1 6
    exact mod_eq_implies_eq_of_lt (by unfold BABYBEAR_P; omega) (by unfold BABYBEAR_P; omega) hsubHi6
  have hhi7_ex : dHi 7 + sp 7 + borHi 6 = hb 7 := by
    have := hspB 7; have := hhbB 7; have := hdHiB 7; have := hborHi1 6
    exact mod_eq_implies_eq_of_lt (by unfold BABYBEAR_P; omega) (by unfold BABYBEAR_P; omega) hsubHi7
  -- Telescope 8-byte lower and upper subtraction bounds:
  have hsp_ge_lb : bytes8Val lb ≤ bytes8Val sp := by
    unfold bytes8Val; omega
  have hsp_le_hb : bytes8Val sp ≤ bytes8Val hb := by
    unfold bytes8Val; omega
  rw [hlbDef] at hsp_ge_lb
  rw [hhbDef] at hsp_le_hb
  have hrange_lo : (sLoBound : Int) ≤ totalTwoLimb4096ExactSqInt blks := by omega
  have hrange_hi : totalTwoLimb4096ExactSqInt blks ≤ (sHiBound : Int) := by omega
  -- Per-element `h_hi_bound` implication:
  have hhhi_bound : ∀ b ∈ blks, ∀ e ∈ b.entries,
      e.val.natAbs ≤ qMax ∧ e.hHi.natAbs ≤ hHiBoundFromIsqrt qMax := by
    intro b hb_mem e he_mem
    have hv := hvalid b hb_mem
    have ⟨hlo, hhiLo, hhiHi⟩ := hv.2.1 e he_mem
    have hsq_e : e.val * e.val ≤ (sHiBound : Int) :=
      Int.le_trans (entry_sq_le_blockExactSqInt4096 b.entries e he_mem)
        (Int.le_trans (block_sq_le_totalTwoLimb4096ExactSqInt blks b hb_mem) hrange_hi)
    exact h_hi_bound_of_sq_le e sHiBound qMax hlo hhiLo hhiHi hsq_e hisqrt_hi
  -- Downstream norm-check no-wraparound corollary:
  have hnorm_nowrap : ∀ b ∈ blks, ∀ e ∈ b.entries, ∀ cHi cLo : Int,
      let hb := hHiBoundFromIsqrt qMax
      let cHiMax := Nat.min 100000000 (536870912 / hb)
      let cLoMax := cHiMax / 4096 + 1
      cHi.natAbs ≤ cHiMax → cLo.natAbs ≤ cLoMax →
      (cHi * e.hHi + cLo * (e.hLo : Int)).natAbs ≤ 636875007 ∧ 636875007 < BABYBEAR_P / 2 := by
    intro b hb_mem e he_mem cHi cLo hb_val cHiMax cLoMax hcHi hcLo
    have he_lo : e.hLo ≤ 4095 := ((hvalid b hb_mem).2.1 e he_mem).1
    have he_hi : e.hHi.natAbs ≤ hb_val := (hhhi_bound b hb_mem e he_mem).2
    have hprod1 : (cHi * e.hHi).natAbs ≤ 536870912 := by
      rw [Int.natAbs_mul]
      have h1 : cHi.natAbs ≤ 536870912 / hb_val := Nat.le_trans hcHi (Nat.min_le_right _ _)
      calc cHi.natAbs * e.hHi.natAbs
          ≤ (536870912 / hb_val) * hb_val := Nat.mul_le_mul h1 he_hi
        _ ≤ 536870912 := Nat.div_mul_le_self 536870912 hb_val
    have hprod2 : (cLo * (e.hLo : Int)).natAbs ≤ 100004095 := by
      rw [Int.natAbs_mul, Int.natAbs_natCast]
      have h1 : cHiMax ≤ 100000000 := Nat.min_le_left _ _
      have h2 : cLoMax ≤ 24415 := by omega
      have h3 : cLo.natAbs * e.hLo ≤ 24415 * 4095 := Nat.mul_le_mul (Nat.le_trans hcLo h2) he_lo
      omega
    have htri : (cHi * e.hHi + cLo * (e.hLo : Int)).natAbs ≤
        (cHi * e.hHi).natAbs + (cLo * (e.hLo : Int)).natAbs := Int.natAbs_add_le _ _
    exact ⟨by omega, by unfold BABYBEAR_P; omega⟩
  refine ⟨⟨hcarAll, ?_, ?_, ?_, ?_, ?_, ?_, ?_, by unfold BABYBEAR_P; omega⟩,
    ⟨hsp_eq_comb, hsp_eq_exact⟩, ⟨hrange_lo, hrange_hi⟩, hhhi_bound, hnorm_nowrap⟩ <;> omega

end SpotZK.RmsNormSoundness
