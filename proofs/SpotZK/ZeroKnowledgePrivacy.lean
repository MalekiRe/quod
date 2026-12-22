-- ============================================================================
-- Quod (QOD) Formal Zero-Knowledge Privacy Proofs — Part 6 (Item 7):
--   Machine-checked information-theoretic & random-oracle privacy proofs over
--   the exact BabyBear prime field `BB = Fin 2013265921` and 124-bit quartic
--   extension field `BB4 = F_p[w] / (w^4 - 11)` (`src/bb31.glorious`):
--     - Full self-contained primality & field-inversion proof for `BB` & `BB4`
--       (Pratt/Lucas certificate for `p = 15 * 2^27 + 1` with `g = 31`,
--        non-squareness of `11` & `-11`, exact quadratic-tower `bb4Inv`)
--     - Theorem 17a: One-Time-Pad Masking Bijection (`lam ≠ 0`) over `BB` & `BB4`
--                    for single and vector masked PCS openings (`QFP8V6`,
--                    `RMSNorm`, `SwiGLU`, `GQA`, `Affine`, `LM-Head`) +
--                    proof that `lam = 0` leaks `v` completely
--     - Theorem 17b: Folded RMSNorm `t1 = cross - M` Zero-Leakage (Attack 7) —
--                    exact algebraic cancellation, joint `(M, cross) ↦ (v_slo, t1)`
--                    bijection, cross-term `rho_h` blinding bijection, and proof
--                    that leaking `M` separately recovers `S_lo`
--     - Theorem 17c: Salted `embed_tree_root` Preimage Hiding & Session
--                    Unlinkability in the Random-Oracle Model (`|Salt| = 2^256`)
--                    + formal counterexample showing why deterministic salt
--                    fails (Attack 13)
--   ZERO `sorry`, ZERO custom axioms, ZERO warnings!
-- ============================================================================

import SpotZK.RmsNormSoundness

/-- Standard bijection predicate (`Function.Injective f ∧ Function.Surjective f`). -/
def Function.Bijective {α : Sort _} {β : Sort _} (f : α → β) : Prop :=
  Function.Injective f ∧ Function.Surjective f

namespace SpotZK.ZeroKnowledgePrivacy

open SpotZK.RmsNormSoundness (BABYBEAR_P)

-- ============================================================================
-- 1. Binary Modular Exponentiation & Pratt/Lucas Primality of BabyBear `p`
-- ============================================================================

/-- Structurally recursive binary modular exponentiation `a^e mod p` (kernel-reducible!). -/
def powModFuel : Nat → Nat → Nat → Nat → Nat
  | 0, _, _, p => 1 % p
  | fuel + 1, a, e, p =>
      if e = 0 then
        1 % p
      else
        let half := powModFuel fuel a (e / 2) p
        let sq := (half * half) % p
        if e % 2 = 0 then sq else (sq * (a % p)) % p

private theorem powModFuel_eq :
    ∀ (fuel a e p : Nat), e < 2 ^ fuel → powModFuel fuel a e p = a ^ e % p
  | 0, a, e, p, hlt => by
      have h0 : e = 0 := by
        have : 2 ^ 0 = 1 := rfl
        omega
      subst h0
      simp [powModFuel]
  | fuel + 1, a, e, p, hlt => by
      unfold powModFuel
      by_cases h0 : e = 0
      · subst h0; simp
      · simp only [h0, ↓reduceIte]
        have hlt2 : e / 2 < 2 ^ fuel := by
          have hp2 : 2 ^ (fuel + 1) = 2 ^ fuel * 2 := Nat.pow_succ 2 fuel
          omega
        have ih := powModFuel_eq fuel a (e / 2) p hlt2
        rw [ih]
        have hsq : (a ^ (e / 2) % p * (a ^ (e / 2) % p)) % p = a ^ (2 * (e / 2)) % p := by
          rw [← Nat.mul_mod, ← Nat.pow_add, Nat.two_mul]
        rw [hsq]
        by_cases heven : e % 2 = 0
        · simp only [heven, ↓reduceIte]
          have h2 : 2 * (e / 2) = e := by omega
          rw [h2]
        · simp only [heven, ↓reduceIte]
          rw [← Nat.mul_mod, ← Nat.pow_succ]
          have h2 : (2 * (e / 2)).succ = e := by omega
          rw [h2]

private theorem pow_mod_mul_eq (a d e p : Nat) :
    (a ^ d % p * (a ^ e % p)) % p = a ^ (d + e) % p := by
  rw [← Nat.mul_mod, ← Nat.pow_add]

private theorem pow_mod_pow_eq (a d k p : Nat) (hd : a ^ d % p = 1) (hp : 1 < p) :
    a ^ (d * k) % p = 1 := by
  induction k with
  | zero =>
    simp [Nat.mod_eq_of_lt hp]
  | succ k ih =>
    rw [Nat.mul_succ, Nat.pow_add, Nat.mul_mod, ih, hd]
    simp [Nat.mod_eq_of_lt hp]

private theorem pow_mod_rem_one (a d e p : Nat)
    (hd : a ^ d % p = 1) (he : a ^ e % p = 1) (hp : 1 < p) :
    a ^ (e % d) % p = 1 := by
  have hdiv : e = d * (e / d) + e % d := (Nat.div_add_mod e d).symm
  have h1 : a ^ (d * (e / d)) % p = 1 := pow_mod_pow_eq a d (e / d) p hd hp
  have h2 : a ^ e % p = (a ^ (d * (e / d)) % p * (a ^ (e % d) % p)) % p := by
    have hpow : a ^ e = a ^ (d * (e / d) + e % d) := congrArg (fun x => a ^ x) hdiv
    rw [hpow, Nat.pow_add, Nat.mul_mod]
  rw [he, h1, Nat.one_mul, Nat.mod_mod] at h2
  exact h2.symm

private theorem pow_mod_gcd_one (a p : Nat) (hp : 1 < p) :
    ∀ d e, a ^ d % p = 1 → a ^ e % p = 1 → a ^ Nat.gcd d e % p = 1 := by
  intro d
  refine Nat.strongRecOn (motive := fun d => ∀ e, a ^ d % p = 1 → a ^ e % p = 1 → a ^ Nat.gcd d e % p = 1) d ?_
  intro d ih e hd he
  by_cases h0 : d = 0
  · subst h0
    simp [he]
  · have hlt : e % d < d := Nat.mod_lt e (Nat.pos_of_ne_zero h0)
    have hrem : a ^ (e % d) % p = 1 := pow_mod_rem_one a d e p hd he hp
    rw [Nat.gcd_rec]
    exact ih (e % d) hlt d hrem hd

-- Pratt / Lucas primality certificate for BabyBear `p = 2013265921` with generator `g = 31`:
private theorem bb_p_gt_one : 1 < BABYBEAR_P := by decide
private theorem bb_p_lt_2p32 : BABYBEAR_P < 2 ^ 32 := by decide
private theorem bb_gen_order_full : powModFuel 32 31 (BABYBEAR_P - 1) BABYBEAR_P = 1 := by decide
private theorem bb_gen_not_div2 : powModFuel 32 31 ((BABYBEAR_P - 1) / 2) BABYBEAR_P ≠ 1 := by decide
private theorem bb_gen_not_div3 : powModFuel 32 31 ((BABYBEAR_P - 1) / 3) BABYBEAR_P ≠ 1 := by decide
private theorem bb_gen_not_div5 : powModFuel 32 31 ((BABYBEAR_P - 1) / 5) BABYBEAR_P ≠ 1 := by decide
private theorem bb_11_euler : powModFuel 32 11 ((BABYBEAR_P - 1) / 2) BABYBEAR_P = BABYBEAR_P - 1 := by decide
private theorem bb_neg11_euler :
    powModFuel 32 (BABYBEAR_P - 11) ((BABYBEAR_P - 1) / 2) BABYBEAR_P = BABYBEAR_P - 1 := by decide

private theorem pow31_full : 31 ^ (BABYBEAR_P - 1) % BABYBEAR_P = 1 := by
  rw [← powModFuel_eq 32 31 (BABYBEAR_P - 1) BABYBEAR_P (by decide)]
  exact bb_gen_order_full

private theorem pow31_not_div2 : 31 ^ ((BABYBEAR_P - 1) / 2) % BABYBEAR_P ≠ 1 := by
  rw [← powModFuel_eq 32 31 ((BABYBEAR_P - 1) / 2) BABYBEAR_P (by decide)]
  exact bb_gen_not_div2

private theorem pow31_not_div3 : 31 ^ ((BABYBEAR_P - 1) / 3) % BABYBEAR_P ≠ 1 := by
  rw [← powModFuel_eq 32 31 ((BABYBEAR_P - 1) / 3) BABYBEAR_P (by decide)]
  exact bb_gen_not_div3

private theorem pow31_not_div5 : 31 ^ ((BABYBEAR_P - 1) / 5) % BABYBEAR_P ≠ 1 := by
  rw [← powModFuel_eq 32 31 ((BABYBEAR_P - 1) / 5) BABYBEAR_P (by decide)]
  exact bb_gen_not_div5

private theorem coprime_of_not_dvd_2 (m : Nat) (h : ¬ (2 ∣ m)) : Nat.Coprime m 2 := by
  unfold Nat.Coprime
  have hmod : m % 2 = 1 := by omega
  rw [Nat.gcd_comm, Nat.gcd_rec, hmod]
  decide

private theorem coprime_of_not_dvd_3 (m : Nat) (h : ¬ (3 ∣ m)) : Nat.Coprime m 3 := by
  unfold Nat.Coprime
  have hmod : m % 3 = 1 ∨ m % 3 = 2 := by omega
  rw [Nat.gcd_comm, Nat.gcd_rec]
  rcases hmod with h1 | h2
  · rw [h1]; decide
  · rw [h2]; decide

private theorem coprime_of_not_dvd_5 (m : Nat) (h : ¬ (5 ∣ m)) : Nat.Coprime m 5 := by
  unfold Nat.Coprime
  have hmod : m % 5 = 1 ∨ m % 5 = 2 ∨ m % 5 = 3 ∨ m % 5 = 4 := by omega
  rw [Nat.gcd_comm, Nat.gcd_rec]
  rcases hmod with h1 | h2 | h3 | h4
  · rw [h1]; decide
  · rw [h2]; decide
  · rw [h3]; decide
  · rw [h4]; decide

private theorem babybear_pm1_factor_235 (m : Nat) (hm : 2 ≤ m) (hdvd : m ∣ BABYBEAR_P - 1) :
    2 ∣ m ∨ 3 ∣ m ∨ 5 ∣ m := by
  by_cases h2 : 2 ∣ m
  · exact Or.inl h2
  · by_cases h3 : 3 ∣ m
    · exact Or.inr (Or.inl h3)
    · by_cases h5 : 5 ∣ m
      · exact Or.inr (Or.inr h5)
      · exfalso
        have hc2 : Nat.Coprime m 2 := coprime_of_not_dvd_2 m h2
        have hc3 : Nat.Coprime m 3 := coprime_of_not_dvd_3 m h3
        have hc5 : Nat.Coprime m 5 := coprime_of_not_dvd_5 m h5
        have hc2p : Nat.Coprime m (2 ^ 27) := hc2.pow_right 27
        have hc235 : Nat.Coprime m (2 ^ 27 * 3 * 5) :=
          (hc2p.mul_right hc3).mul_right hc5
        have hfac : BABYBEAR_P - 1 = 2 ^ 27 * 3 * 5 := by decide
        rw [← hfac] at hc235
        have hgcd : Nat.gcd m (BABYBEAR_P - 1) = m := Nat.gcd_eq_left hdvd
        have h1 : m = 1 := hgcd.symm.trans hc235
        omega

private theorem mul_factor_ge_two {g m n : Nat} (hgm : n = g * m) (hglt : g < n) : 2 ≤ m := by
  match m with
  | 0 => simp at hgm; omega
  | 1 => simp at hgm; omega
  | k + 2 => omega

private theorem div_eq_mul_of_factor {n g q r : Nat} (hq : 0 < q) (h : n = g * (q * r)) :
    n / q = g * r := by
  have h1 : n = q * (g * r) := by
    calc n = g * (q * r) := h
      _ = (g * q) * r := (Nat.mul_assoc g q r).symm
      _ = (q * g) * r := by rw [Nat.mul_comm g q]
      _ = q * (g * r) := Nat.mul_assoc q g r
  rw [h1, Nat.mul_div_cancel_left (g * r) hq]

/-- Exact multiplicative order of `31` modulo `BABYBEAR_P` is `BABYBEAR_P - 1`. -/
private theorem pow31_exact_order_aux (e : Nat) (he : e = BABYBEAR_P - 1)
    (hfull : 31 ^ e % BABYBEAR_P = 1) (d : Nat) (hd0 : 0 < d) (hdlt : d < e) :
    31 ^ d % BABYBEAR_P ≠ 1 := by
  intro h1
  let g := Nat.gcd d e
  have hg1 : 31 ^ g % BABYBEAR_P = 1 :=
    pow_mod_gcd_one 31 BABYBEAR_P bb_p_gt_one d e h1 hfull
  have hgdvd : g ∣ e := Nat.gcd_dvd_right d e
  have hgle : g ≤ d := Nat.gcd_le_left e hd0
  have hglt : g < e := Nat.lt_of_le_of_lt hgle hdlt
  rcases hgdvd with ⟨m, hm⟩
  have hmge2 : 2 ≤ m := mul_factor_ge_two hm hglt
  have hmdvd : m ∣ BABYBEAR_P - 1 := ⟨g, by rw [← he, Nat.mul_comm]; exact hm⟩
  rcases babybear_pm1_factor_235 m hmge2 hmdvd with ⟨r, hr⟩ | ⟨r, hr⟩ | ⟨r, hr⟩
  · have hdiv2 : (BABYBEAR_P - 1) / 2 = g * r := div_eq_mul_of_factor (by decide) (by rw [← he, hm, hr])
    have hcontra : 31 ^ ((BABYBEAR_P - 1) / 2) % BABYBEAR_P = 1 := by
      rw [hdiv2]; exact pow_mod_pow_eq 31 g r BABYBEAR_P hg1 bb_p_gt_one
    exact pow31_not_div2 hcontra
  · have hdiv3 : (BABYBEAR_P - 1) / 3 = g * r := div_eq_mul_of_factor (by decide) (by rw [← he, hm, hr])
    have hcontra : 31 ^ ((BABYBEAR_P - 1) / 3) % BABYBEAR_P = 1 := by
      rw [hdiv3]; exact pow_mod_pow_eq 31 g r BABYBEAR_P hg1 bb_p_gt_one
    exact pow31_not_div3 hcontra
  · have hdiv5 : (BABYBEAR_P - 1) / 5 = g * r := div_eq_mul_of_factor (by decide) (by rw [← he, hm, hr])
    have hcontra : 31 ^ ((BABYBEAR_P - 1) / 5) % BABYBEAR_P = 1 := by
      rw [hdiv5]; exact pow_mod_pow_eq 31 g r BABYBEAR_P hg1 bb_p_gt_one
    exact pow31_not_div5 hcontra

private theorem pow31_exact_order (d : Nat) (hd0 : 0 < d) (hdlt : d < BABYBEAR_P - 1) :
    31 ^ d % BABYBEAR_P ≠ 1 :=
  pow31_exact_order_aux (BABYBEAR_P - 1) rfl pow31_full d hd0 hdlt

-- Finite pigeonhole on `Fin n`: every injective map `Fin n → Fin n` is surjective.
private def swapFin {n : Nat} (a b x : Fin n) : Fin n :=
  if x = a then b else if x = b then a else x

private theorem swapFin_involutive {n : Nat} (a b x : Fin n) :
    swapFin a b (swapFin a b x) = x := by
  unfold swapFin
  by_cases hxa : x = a
  · subst hxa
    by_cases hab : x = b
    · subst hab; simp
    · have hba : b ≠ x := Ne.symm hab
      simp [hba]
  · by_cases hxb : x = b
    · subst hxb; simp [hxa]
    · simp [hxa, hxb]

private theorem swapFin_inj {n : Nat} (a b : Fin n) : Function.Injective (swapFin a b) := by
  intro x y h
  have := congrArg (swapFin a b) h
  rwa [swapFin_involutive, swapFin_involutive] at this

private theorem fin_surjective_of_injective :
    ∀ {n : Nat} (f : Fin n → Fin n), Function.Injective f → Function.Surjective f
  | 0, _, _ => fun y => y.elim0
  | n + 1, f, hfinj => by
      let last : Fin (n + 1) := ⟨n, Nat.lt_succ_self n⟩
      let f' : Fin (n + 1) → Fin (n + 1) := fun x => swapFin (f last) last (f x)
      have hf'inj : Function.Injective f' := fun x y h => hfinj (swapFin_inj (f last) last h)
      have hf'last : f' last = last := by
        simp [f', swapFin]
      have hlt : ∀ i : Fin n, (f' ⟨i.val, Nat.lt_succ_of_lt i.isLt⟩).val < n := by
        intro i
        have hne : f' ⟨i.val, Nat.lt_succ_of_lt i.isLt⟩ ≠ last := by
          intro heq
          have hinj := hf'inj (heq.trans hf'last.symm)
          have hval := congrArg Fin.val hinj
          dsimp [last] at hval
          omega
        have hle := (f' ⟨i.val, Nat.lt_succ_of_lt i.isLt⟩).isLt
        have hne_val : (f' ⟨i.val, Nat.lt_succ_of_lt i.isLt⟩).val ≠ n := by
          intro hv
          apply hne
          exact Fin.ext hv
        omega
      let g : Fin n → Fin n := fun i => ⟨(f' ⟨i.val, Nat.lt_succ_of_lt i.isLt⟩).val, hlt i⟩
      have hginj : Function.Injective g := by
        intro i j hij
        have hv := Fin.val_eq_of_eq hij
        dsimp [g] at hv
        have heq := hf'inj (Fin.ext hv)
        have hv2 := Fin.val_eq_of_eq heq
        exact Fin.ext hv2
      have hgsurj : Function.Surjective g := fin_surjective_of_injective g hginj
      intro y
      let y' := swapFin (f last) last y
      by_cases hyl : y' = last
      · refine ⟨last, ?_⟩
        have h1 : swapFin (f last) last (f last) = swapFin (f last) last y := by
          simpa [f', y'] using hf'last.trans hyl.symm
        exact swapFin_inj (f last) last h1
      · have hylt : y'.val < n := by
          have hle := y'.isLt
          have hne_val : y'.val ≠ n := fun hv => hyl (Fin.ext hv)
          omega
        rcases hgsurj ⟨y'.val, hylt⟩ with ⟨i, hi⟩
        refine ⟨⟨i.val, Nat.lt_succ_of_lt i.isLt⟩, ?_⟩
        have hfv := Fin.val_eq_of_eq hi
        dsimp [g] at hfv
        have hfeq : f' ⟨i.val, Nat.lt_succ_of_lt i.isLt⟩ = y' := Fin.ext hfv
        exact swapFin_inj (f last) last hfeq

private theorem pow31_mod_pos (k : Nat) (hk : k < BABYBEAR_P - 1) :
    0 < 31 ^ k % BABYBEAR_P := by
  by_cases h0 : 31 ^ k % BABYBEAR_P = 0
  · exfalso
    have hsum : k + (BABYBEAR_P - 1 - k) = BABYBEAR_P - 1 := by omega
    have h1 := pow_mod_mul_eq 31 k (BABYBEAR_P - 1 - k) BABYBEAR_P
    rw [hsum, pow31_full, h0, Nat.zero_mul, Nat.zero_mod] at h1
    exact Nat.zero_ne_one h1
  · exact Nat.pos_of_ne_zero h0

/-- Every nonzero residue `a ∈ {1, ..., BABYBEAR_P - 1}` is a power of the primitive root `31`. -/
private theorem exists_log31 (a : Nat) (ha0 : 0 < a) (halt : a < BABYBEAR_P) :
    ∃ k < BABYBEAR_P - 1, 31 ^ k % BABYBEAR_P = a := by
  let f : Fin (BABYBEAR_P - 1) → Fin (BABYBEAR_P - 1) := fun k =>
    ⟨31 ^ k.val % BABYBEAR_P - 1, by
      have hpos := pow31_mod_pos k.val k.isLt
      have hlt := Nat.mod_lt (31 ^ k.val) (Nat.lt_trans Nat.zero_lt_one bb_p_gt_one)
      exact Nat.sub_lt_left_of_lt_add hpos (by
        have hadd : 1 + (BABYBEAR_P - 1) = BABYBEAR_P := by
          rw [Nat.add_comm]; exact Nat.sub_add_cancel (Nat.le_of_lt bb_p_gt_one)
        rw [hadd]; exact hlt)⟩
  have hfinj : Function.Injective f := by
    intro i j hij
    have hv : 31 ^ i.val % BABYBEAR_P - 1 = 31 ^ j.val % BABYBEAR_P - 1 := congrArg Fin.val hij
    have hi_pos := pow31_mod_pos i.val i.isLt
    have hj_pos := pow31_mod_pos j.val j.isLt
    have heq : 31 ^ i.val % BABYBEAR_P = 31 ^ j.val % BABYBEAR_P := by
      have h1 := congrArg (· + 1) hv
      rw [Nat.sub_add_cancel hi_pos, Nat.sub_add_cancel hj_pos] at h1
      exact h1
    by_cases hlt : i.val < j.val
    · exfalso
      have hstep : 31 ^ (j.val - i.val) % BABYBEAR_P = 1 := by
        have h1 : (31 ^ (BABYBEAR_P - 1 - i.val) % BABYBEAR_P * (31 ^ i.val % BABYBEAR_P)) % BABYBEAR_P = 1 := by
          rw [pow_mod_mul_eq]
          have hs : BABYBEAR_P - 1 - i.val + i.val = BABYBEAR_P - 1 := Nat.sub_add_cancel (Nat.le_of_lt i.isLt)
          rw [hs, pow31_full]
        have h2 : (31 ^ (BABYBEAR_P - 1 - i.val) % BABYBEAR_P * (31 ^ j.val % BABYBEAR_P)) % BABYBEAR_P =
            31 ^ (j.val - i.val) % BABYBEAR_P := by
          rw [pow_mod_mul_eq]
          have hs : BABYBEAR_P - 1 - i.val + j.val = (BABYBEAR_P - 1) + (j.val - i.val) := by
            have := i.isLt; omega
          rw [hs, Nat.pow_add, Nat.mul_mod, pow31_full, Nat.one_mul, Nat.mod_mod]
        rw [heq] at h1
        exact h2.symm.trans h1
      have hpos_diff : 0 < j.val - i.val := Nat.sub_pos_of_lt hlt
      have hlt_diff : j.val - i.val < BABYBEAR_P - 1 := Nat.lt_of_le_of_lt (Nat.sub_le _ _) j.isLt
      exact pow31_exact_order (j.val - i.val) hpos_diff hlt_diff hstep
    · by_cases hgt : j.val < i.val
      · exfalso
        have hstep : 31 ^ (i.val - j.val) % BABYBEAR_P = 1 := by
          have h1 : (31 ^ (BABYBEAR_P - 1 - j.val) % BABYBEAR_P * (31 ^ j.val % BABYBEAR_P)) % BABYBEAR_P = 1 := by
            rw [pow_mod_mul_eq]
            have hs : BABYBEAR_P - 1 - j.val + j.val = BABYBEAR_P - 1 := Nat.sub_add_cancel (Nat.le_of_lt j.isLt)
            rw [hs, pow31_full]
          have h2 : (31 ^ (BABYBEAR_P - 1 - j.val) % BABYBEAR_P * (31 ^ i.val % BABYBEAR_P)) % BABYBEAR_P =
              31 ^ (i.val - j.val) % BABYBEAR_P := by
            rw [pow_mod_mul_eq]
            have hs : BABYBEAR_P - 1 - j.val + i.val = (BABYBEAR_P - 1) + (i.val - j.val) := by
              have := j.isLt; omega
            rw [hs, Nat.pow_add, Nat.mul_mod, pow31_full, Nat.one_mul, Nat.mod_mod]
          rw [← heq] at h1
          exact h2.symm.trans h1
        have hpos_diff : 0 < i.val - j.val := Nat.sub_pos_of_lt hgt
        have hlt_diff : i.val - j.val < BABYBEAR_P - 1 := Nat.lt_of_le_of_lt (Nat.sub_le _ _) i.isLt
        exact pow31_exact_order (i.val - j.val) hpos_diff hlt_diff hstep
      · exact Fin.ext (Nat.le_antisymm (Nat.not_lt.mp hgt) (Nat.not_lt.mp hlt))
  rcases fin_surjective_of_injective f hfinj ⟨a - 1, by omega⟩ with ⟨k, hk⟩
  have hval := congrArg Fin.val hk
  dsimp [f] at hval
  have hkpos := pow31_mod_pos k.val k.isLt
  have hadd := congrArg (· + 1) hval
  rw [Nat.sub_add_cancel hkpos, Nat.sub_add_cancel ha0] at hadd
  exact ⟨k.val, k.isLt, hadd⟩

/-- Primality of BabyBear `p = 2013265921` (zero external dependencies, zero custom axioms). -/
theorem babybear_p_prime : ∀ d, d ∣ BABYBEAR_P → d = 1 ∨ d = BABYBEAR_P := by
  intro d ⟨q, hq⟩
  by_cases hd0 : d = 0
  · subst hd0; simp [BABYBEAR_P] at hq
  · by_cases hd1 : d = 1
    · exact Or.inl hd1
    · by_cases hdp : d = BABYBEAR_P
      · exact Or.inr hdp
      · exfalso
        have hdlt : d < BABYBEAR_P := by
          have hq0 : q ≠ 0 := by intro h; subst h; simp [BABYBEAR_P] at hq
          have : d * 1 ≤ d * q := Nat.mul_le_mul_left d (Nat.pos_of_ne_zero hq0)
          omega
        rcases exists_log31 d (Nat.pos_of_ne_zero hd0) hdlt with ⟨k, hk, hdk⟩
        have hmul1 : (d * (31 ^ (BABYBEAR_P - 1 - k) % BABYBEAR_P)) % BABYBEAR_P = 1 := by
          rw [← hdk, pow_mod_mul_eq]
          have hs : k + (BABYBEAR_P - 1 - k) = BABYBEAR_P - 1 := Nat.add_sub_of_le (Nat.le_of_lt hk)
          rw [hs, pow31_full]
        have hdvd1 : d ∣ 1 := by
          let inv := 31 ^ (BABYBEAR_P - 1 - k) % BABYBEAR_P
          let quo := d * inv / BABYBEAR_P
          have hdiv : d * inv = d * q * quo + 1 := by
            have h0 : d * inv = BABYBEAR_P * quo + (d * inv) % BABYBEAR_P :=
              (Nat.div_add_mod (d * inv) BABYBEAR_P).symm
            rw [hmul1, hq] at h0
            exact h0
          have hdvd_lhs : d ∣ d * inv := ⟨inv, rfl⟩
          have hdvd_term : d ∣ d * q * quo := ⟨q * quo, by rw [Nat.mul_assoc]⟩
          have hsub : d * inv - d * q * quo = 1 := by
            rw [hdiv, Nat.add_sub_cancel_left]
          rw [← hsub]
          exact Nat.dvd_sub hdvd_lhs hdvd_term
        have hle1 : d ≤ 1 := Nat.le_of_dvd Nat.zero_lt_one hdvd1
        omega

-- ============================================================================
-- 2. BabyBear Prime Field `BB = Fin BABYBEAR_P` (Exact Field Arithmetic)
-- ============================================================================

/-- BabyBear base field `F_p = Fin 2013265921`. -/
abbrev BB := Fin BABYBEAR_P

def bbZero : BB := ⟨0, by decide⟩
def bbOne : BB := ⟨1, by decide⟩
def bbTwo : BB := ⟨2, by decide⟩
def bbEleven : BB := ⟨11, by decide⟩

def bbAdd (a b : BB) : BB := ⟨(a.val + b.val) % BABYBEAR_P, Nat.mod_lt _ (by decide)⟩
def bbNeg (a : BB) : BB := ⟨(BABYBEAR_P - a.val) % BABYBEAR_P, Nat.mod_lt _ (by decide)⟩
def bbSub (a b : BB) : BB := bbAdd a (bbNeg b)
def bbMul (a b : BB) : BB := ⟨(a.val * b.val) % BABYBEAR_P, Nat.mod_lt _ (by decide)⟩

def bbPow (a : BB) (e : Nat) : BB := ⟨a.val ^ e % BABYBEAR_P, Nat.mod_lt _ (by decide)⟩

/-- Exact Fermat multiplicative inverse `a^(p - 2)` in `BB`. -/
def bbInv (a : BB) : BB := bbPow a (BABYBEAR_P - 2)

theorem bbAdd_comm (a b : BB) : bbAdd a b = bbAdd b a := by
  apply Fin.ext; simp [bbAdd, Nat.add_comm]

theorem bbAdd_assoc (a b c : BB) : bbAdd (bbAdd a b) c = bbAdd a (bbAdd b c) := by
  apply Fin.ext
  simp only [bbAdd, Nat.mod_add_mod, Nat.add_mod_mod, Nat.add_assoc]

theorem bbAdd_zero (a : BB) : bbAdd a bbZero = a := by
  apply Fin.ext
  simp [bbAdd, bbZero, Nat.mod_eq_of_lt a.isLt]

theorem bbZero_add (a : BB) : bbAdd bbZero a = a := by
  rw [bbAdd_comm, bbAdd_zero]

theorem bbAdd_neg (a : BB) : bbAdd a (bbNeg a) = bbZero := by
  apply Fin.ext
  simp only [bbAdd, bbNeg, bbZero, Nat.add_mod_mod]
  have h : a.val + (BABYBEAR_P - a.val) = BABYBEAR_P := Nat.add_sub_of_le (Nat.le_of_lt a.isLt)
  rw [h, Nat.mod_self]

theorem bbNeg_add (a : BB) : bbAdd (bbNeg a) a = bbZero := by
  rw [bbAdd_comm, bbAdd_neg]

theorem bbSub_eq_add_neg (a b : BB) : bbSub a b = bbAdd a (bbNeg b) := rfl

theorem bbSub_self (a : BB) : bbSub a a = bbZero := bbAdd_neg a

theorem bbNeg_neg (a : BB) : bbNeg (bbNeg a) = a := by
  have h1 := bbAdd_neg (bbNeg a)
  have h3 : bbAdd a (bbAdd (bbNeg a) (bbNeg (bbNeg a))) = bbAdd a bbZero := congrArg (bbAdd a) h1
  rw [← bbAdd_assoc, bbAdd_neg, bbZero_add, bbAdd_zero] at h3
  exact h3

theorem bbMul_comm (a b : BB) : bbMul a b = bbMul b a := by
  apply Fin.ext; simp [bbMul, Nat.mul_comm]

theorem bbMul_assoc (a b c : BB) : bbMul (bbMul a b) c = bbMul a (bbMul b c) := by
  apply Fin.ext
  simp only [bbMul, Nat.mod_mul_mod, Nat.mul_mod_mod, Nat.mul_assoc]

theorem bbMul_one (a : BB) : bbMul a bbOne = a := by
  apply Fin.ext
  simp [bbMul, bbOne, Nat.mod_eq_of_lt a.isLt]

theorem bbOne_mul (a : BB) : bbMul bbOne a = a := by
  rw [bbMul_comm, bbMul_one]

theorem bbMul_zero (a : BB) : bbMul a bbZero = bbZero := by
  apply Fin.ext; simp [bbMul, bbZero]

theorem bbZero_mul (a : BB) : bbMul bbZero a = bbZero := by
  rw [bbMul_comm, bbMul_zero]

theorem bbMul_add (a b c : BB) : bbMul a (bbAdd b c) = bbAdd (bbMul a b) (bbMul a c) := by
  apply Fin.ext
  simp only [bbMul, bbAdd]
  rw [Nat.mul_mod_mod, Nat.mul_add, Nat.add_mod]

theorem bbAdd_mul (a b c : BB) : bbMul (bbAdd a b) c = bbAdd (bbMul a c) (bbMul b c) := by
  rw [bbMul_comm, bbMul_add, bbMul_comm c a, bbMul_comm c b]

theorem bbMul_neg (a b : BB) : bbMul a (bbNeg b) = bbNeg (bbMul a b) := by
  have h1 : bbAdd (bbMul a b) (bbMul a (bbNeg b)) = bbZero := by
    rw [← bbMul_add, bbAdd_neg, bbMul_zero]
  have h2 := congrArg (bbAdd (bbNeg (bbMul a b))) h1
  rw [← bbAdd_assoc, bbNeg_add, bbZero_add, bbAdd_zero] at h2
  exact h2

theorem bbNeg_mul (a b : BB) : bbMul (bbNeg a) b = bbNeg (bbMul a b) := by
  rw [bbMul_comm, bbMul_neg, bbMul_comm]

theorem bbMul_sub (a b c : BB) : bbMul a (bbSub b c) = bbSub (bbMul a b) (bbMul a c) := by
  rw [bbSub_eq_add_neg, bbMul_add, bbMul_neg, ← bbSub_eq_add_neg]

theorem bbSub_mul (a b c : BB) : bbMul (bbSub a b) c = bbSub (bbMul a c) (bbMul b c) := by
  rw [bbMul_comm, bbMul_sub, bbMul_comm c a, bbMul_comm c b]

theorem bbNeg_add_dist (a b : BB) : bbNeg (bbAdd a b) = bbAdd (bbNeg a) (bbNeg b) := by
  have h : bbAdd (bbAdd a b) (bbAdd (bbNeg a) (bbNeg b)) = bbZero := by
    calc bbAdd (bbAdd a b) (bbAdd (bbNeg a) (bbNeg b))
        = bbAdd (bbAdd a (bbNeg a)) (bbAdd b (bbNeg b)) := by
            rw [bbAdd_assoc, ← bbAdd_assoc b (bbNeg a), bbAdd_comm b (bbNeg a),
                bbAdd_assoc (bbNeg a), ← bbAdd_assoc]
      _ = bbAdd bbZero bbZero := by rw [bbAdd_neg, bbAdd_neg]
      _ = bbZero := bbAdd_zero bbZero
  have h2 := congrArg (bbAdd (bbNeg (bbAdd a b))) h
  rw [← bbAdd_assoc, bbNeg_add, bbZero_add, bbAdd_zero] at h2
  exact h2.symm

theorem bbAdd_eq_zero_iff (a b : BB) : bbAdd a b = bbZero ↔ a = bbNeg b := by
  constructor
  · intro h
    have h2 := congrArg (fun x => bbAdd x (bbNeg b)) h
    rw [bbAdd_assoc, bbAdd_neg, bbAdd_zero, bbZero_add] at h2
    exact h2
  · intro h; subst h; exact bbNeg_add b

theorem bbSub_eq_zero_iff (a b : BB) : bbSub a b = bbZero ↔ a = b := by
  rw [bbSub_eq_add_neg, bbAdd_eq_zero_iff, bbNeg_neg]

/-- Fermat's Little Theorem over BabyBear `BB`: `a^(p - 1) = 1` for every `a ≠ 0`. -/
theorem bb_fermat (a : BB) (ha : a ≠ bbZero) : bbPow a (BABYBEAR_P - 1) = bbOne := by
  have ha0 : 0 < a.val := by
    by_cases hz : a.val = 0
    · exact absurd (Fin.ext hz) ha
    · exact Nat.pos_of_ne_zero hz
  rcases exists_log31 a.val ha0 a.isLt with ⟨k, _, hka⟩
  apply Fin.ext
  simp only [bbPow, bbOne]
  rw [← hka, ← Nat.pow_mod, ← Nat.pow_mul, Nat.mul_comm]
  exact pow_mod_pow_eq 31 (BABYBEAR_P - 1) k BABYBEAR_P pow31_full bb_p_gt_one

/-- Exact multiplicative inverse over BabyBear `BB`: `a * a^{-1} = 1` for every `a ≠ 0`. -/
theorem bbMul_inv (a : BB) (ha : a ≠ bbZero) : bbMul a (bbInv a) = bbOne := by
  have hf := bb_fermat a ha
  apply Fin.ext
  have hfv : a.val ^ (BABYBEAR_P - 1) % BABYBEAR_P = 1 := by
    have := congrArg Fin.val hf
    simpa [bbPow, bbOne] using this
  simp only [bbMul, bbInv, bbPow, bbOne]
  rw [Nat.mul_mod_mod]
  have hp : a.val * a.val ^ (BABYBEAR_P - 2) = a.val ^ (BABYBEAR_P - 1) := by
    have h1 : BABYBEAR_P - 1 = (BABYBEAR_P - 2) + 1 := by decide
    rw [h1, Nat.pow_succ, Nat.mul_comm]
  rw [hp, hfv]

theorem bbInv_mul (a : BB) (ha : a ≠ bbZero) : bbMul (bbInv a) a = bbOne := by
  rw [bbMul_comm]; exact bbMul_inv a ha

theorem bbMul_eq_zero_iff (a b : BB) : bbMul a b = bbZero ↔ a = bbZero ∨ b = bbZero := by
  constructor
  · intro h
    by_cases ha : a = bbZero
    · exact Or.inl ha
    · right
      have h1 := congrArg (bbMul (bbInv a)) h
      rw [← bbMul_assoc, bbInv_mul a ha, bbOne_mul, bbMul_zero] at h1
      exact h1
  · rintro (rfl | rfl)
    · exact bbZero_mul b
    · exact bbMul_zero a

/-- `11` is a quadratic non-residue modulo `BABYBEAR_P` (makes `v^2 - 11` irreducible over `F_p`). -/
theorem bb_eleven_not_square (x : BB) : bbMul x x ≠ bbEleven := by
  intro h
  have hx0 : x ≠ bbZero := by
    intro hz; subst hz
    rw [bbMul_zero] at h
    exact absurd (congrArg Fin.val h) (by decide)
  have hf : x.val ^ (BABYBEAR_P - 1) % BABYBEAR_P = 1 := by
    have := congrArg Fin.val (bb_fermat x hx0)
    simpa [bbPow, bbOne] using this
  have h11 : 11 ^ ((BABYBEAR_P - 1) / 2) % BABYBEAR_P = BABYBEAR_P - 1 := by
    rw [← powModFuel_eq 32 11 ((BABYBEAR_P - 1) / 2) BABYBEAR_P (by decide)]
    exact bb_11_euler
  have hsq : x.val * x.val % BABYBEAR_P = 11 := congrArg Fin.val h
  have hev : 2 * ((BABYBEAR_P - 1) / 2) = BABYBEAR_P - 1 := by decide
  have hpow : 11 ^ ((BABYBEAR_P - 1) / 2) % BABYBEAR_P = 1 := by
    rw [← hsq, ← Nat.pow_mod, ← Nat.pow_two, ← Nat.pow_mul, hev, hf]
  rw [h11] at hpow
  exact absurd hpow (by decide)

/-- `-11` is ALSO a quadratic non-residue modulo `BABYBEAR_P` (makes `w^4 - 11` irreducible over `F_p`). -/
theorem bb_neg_eleven_not_square (x : BB) : bbMul x x ≠ bbNeg bbEleven := by
  intro h
  have hx0 : x ≠ bbZero := by
    intro hz; subst hz
    rw [bbMul_zero] at h
    exact absurd (congrArg Fin.val h) (by decide)
  have hf : x.val ^ (BABYBEAR_P - 1) % BABYBEAR_P = 1 := by
    have := congrArg Fin.val (bb_fermat x hx0)
    simpa [bbPow, bbOne] using this
  have hn11 : (BABYBEAR_P - 11) ^ ((BABYBEAR_P - 1) / 2) % BABYBEAR_P = BABYBEAR_P - 1 := by
    rw [← powModFuel_eq 32 (BABYBEAR_P - 11) ((BABYBEAR_P - 1) / 2) BABYBEAR_P (by decide)]
    exact bb_neg11_euler
  have hsq : x.val * x.val % BABYBEAR_P = BABYBEAR_P - 11 := by
    have hv := congrArg Fin.val h
    have hnval : (bbNeg bbEleven).val = BABYBEAR_P - 11 := by decide
    simpa [bbMul, hnval] using hv
  have hev : 2 * ((BABYBEAR_P - 1) / 2) = BABYBEAR_P - 1 := by decide
  have hpow : (BABYBEAR_P - 11) ^ ((BABYBEAR_P - 1) / 2) % BABYBEAR_P = 1 := by
    rw [← hsq, ← Nat.pow_mod, ← Nat.pow_two, ← Nat.pow_mul, hev, hf]
  rw [hn11] at hpow
  exact absurd hpow (by decide)

-- ============================================================================
-- 3. Quadratic Tower `BB2 = F_p[v]/(v^2 - 11)` & Quartic Field `BB4 = F_p[w]/(w^4 - 11)`
--    (1-to-1 with `src/bb31.glorious` `BB4`, `bb4_mul`, `bb4_inv`)
-- ============================================================================

private structure BB2 where
  x0 : BB
  x1 : BB
  deriving DecidableEq

private def bb2Zero : BB2 := ⟨bbZero, bbZero⟩
private def bb2One : BB2 := ⟨bbOne, bbZero⟩
private def bb2V : BB2 := ⟨bbZero, bbOne⟩

private def bb2Add (a b : BB2) : BB2 := ⟨bbAdd a.x0 b.x0, bbAdd a.x1 b.x1⟩
private def bb2Neg (a : BB2) : BB2 := ⟨bbNeg a.x0, bbNeg a.x1⟩
private def bb2Sub (a b : BB2) : BB2 := bb2Add a (bb2Neg b)

private def bb2Mul (a b : BB2) : BB2 :=
  ⟨bbAdd (bbMul a.x0 b.x0) (bbMul bbEleven (bbMul a.x1 b.x1)),
   bbAdd (bbMul a.x0 b.x1) (bbMul a.x1 b.x0)⟩

private def bb2Norm (a : BB2) : BB :=
  bbSub (bbMul a.x0 a.x0) (bbMul bbEleven (bbMul a.x1 a.x1))

private def bb2Inv (a : BB2) : BB2 :=
  let invD := bbInv (bb2Norm a)
  ⟨bbMul a.x0 invD, bbMul (bbNeg a.x1) invD⟩

private theorem bb2Add_comm (a b : BB2) : bb2Add a b = bb2Add b a := by
  cases a; cases b; simp [bb2Add, bbAdd_comm]

private theorem bb2Add_assoc (a b c : BB2) : bb2Add (bb2Add a b) c = bb2Add a (bb2Add b c) := by
  cases a; cases b; cases c; simp [bb2Add, bbAdd_assoc]

private theorem bb2Add_zero (a : BB2) : bb2Add a bb2Zero = a := by
  cases a; simp [bb2Add, bb2Zero, bbAdd_zero]

private theorem bb2Add_neg (a : BB2) : bb2Add a (bb2Neg a) = bb2Zero := by
  cases a; simp [bb2Add, bb2Neg, bb2Zero, bbAdd_neg]

private theorem bb2Mul_comm (a b : BB2) : bb2Mul a b = bb2Mul b a := by
  cases a with | mk a0 a1 =>
  cases b with | mk b0 b1 =>
  simp only [bb2Mul]
  congr 1
  · rw [bbMul_comm a0 b0, bbMul_comm a1 b1]
  · rw [bbAdd_comm, bbMul_comm a0 b1, bbMul_comm a1 b0]

private theorem bb2Mul_one (a : BB2) : bb2Mul a bb2One = a := by
  cases a with | mk a0 a1 =>
  simp [bb2Mul, bb2One, bbMul_one, bbMul_zero, bbAdd_zero, bbZero_add]

private theorem bb2Mul_zero (a : BB2) : bb2Mul a bb2Zero = bb2Zero := by
  cases a; simp [bb2Mul, bb2Zero, bbMul_zero, bbAdd_zero]

private theorem bb2Mul_add (a b c : BB2) : bb2Mul a (bb2Add b c) = bb2Add (bb2Mul a b) (bb2Mul a c) := by
  cases a with | mk a0 a1 =>
  cases b with | mk b0 b1 =>
  cases c with | mk c0 c1 =>
  simp only [bb2Mul, bb2Add, bbMul_add]
  congr 1
  · rw [bbAdd_assoc, ← bbAdd_assoc (bbMul a0 c0), bbAdd_comm (bbMul a0 c0),
        bbAdd_assoc (bbMul bbEleven (bbMul a1 b1)), ← bbAdd_assoc]
  · rw [bbAdd_assoc, ← bbAdd_assoc (bbMul a0 c1), bbAdd_comm (bbMul a0 c1),
        bbAdd_assoc (bbMul a1 b0), ← bbAdd_assoc]

private theorem bb2Add_mul (a b c : BB2) : bb2Mul (bb2Add a b) c = bb2Add (bb2Mul a c) (bb2Mul b c) := by
  rw [bb2Mul_comm, bb2Mul_add, bb2Mul_comm c a, bb2Mul_comm c b]

private theorem bb2Mul_neg (a b : BB2) : bb2Mul a (bb2Neg b) = bb2Neg (bb2Mul a b) := by
  cases a with | mk a0 a1 =>
  cases b with | mk b0 b1 =>
  simp [bb2Mul, bb2Neg, bbMul_neg, bbNeg_add_dist]

private theorem bb2Neg_mul (a b : BB2) : bb2Mul (bb2Neg a) b = bb2Neg (bb2Mul a b) := by
  rw [bb2Mul_comm, bb2Mul_neg, bb2Mul_comm]

private theorem bb2Mul_assoc (a b c : BB2) : bb2Mul (bb2Mul a b) c = bb2Mul a (bb2Mul b c) := by
  cases a with | mk a0 a1 =>
  cases b with | mk b0 b1 =>
  cases c with | mk c0 c1 =>
  simp only [bb2Mul, bbAdd_mul, bbMul_add, bbMul_assoc]
  have h11_c : ∀ x y : BB, bbMul x (bbMul bbEleven y) = bbMul bbEleven (bbMul x y) := fun x y => by
    rw [← bbMul_assoc, bbMul_comm x bbEleven, bbMul_assoc]
  congr 1
  · rw [h11_c a0 (bbMul b1 c1), bbAdd_assoc, bbAdd_assoc]
    congr 1
    rw [← bbAdd_assoc, bbAdd_comm (bbMul bbEleven (bbMul a1 (bbMul b1 c0))), bbAdd_assoc]
    congr 1
    rw [bbAdd_comm]
  · rw [h11_c a1 (bbMul b1 c1), bbAdd_assoc, bbAdd_assoc]
    congr 1
    rw [← bbAdd_assoc, bbAdd_comm (bbMul bbEleven (bbMul a1 (bbMul b1 c1))), bbAdd_assoc]
    congr 1
    rw [bbAdd_comm]

private theorem bb2Norm_ne_zero (a : BB2) (ha : a ≠ bb2Zero) : bb2Norm a ≠ bbZero := by
  intro h
  have heq : bbMul a.x0 a.x0 = bbMul bbEleven (bbMul a.x1 a.x1) :=
    (bbSub_eq_zero_iff _ _).mp h
  by_cases h1 : a.x1 = bbZero
  · rw [h1, bbMul_zero, bbMul_zero] at heq
    have h0 : a.x0 = bbZero := by
      rcases (bbMul_eq_zero_iff a.x0 a.x0).mp heq with h0 | h0 <;> exact h0
    apply ha
    cases a; simp [bb2Zero] at h0 h1 ⊢; exact ⟨h0, h1⟩
  · let q := bbMul a.x0 (bbInv a.x1)
    have hq : bbMul q q = bbEleven := by
      calc bbMul q q
          = bbMul (bbMul a.x0 a.x0) (bbMul (bbInv a.x1) (bbInv a.x1)) := by
              simp only [q]; rw [bbMul_assoc, ← bbMul_assoc (bbInv a.x1) a.x0,
                bbMul_comm (bbInv a.x1) a.x0, bbMul_assoc a.x0, ← bbMul_assoc]
        _ = bbMul (bbMul bbEleven (bbMul a.x1 a.x1)) (bbMul (bbInv a.x1) (bbInv a.x1)) := by rw [heq]
        _ = bbMul bbEleven (bbMul (bbMul a.x1 (bbInv a.x1)) (bbMul a.x1 (bbInv a.x1))) := by
              rw [bbMul_assoc, bbMul_assoc a.x1, ← bbMul_assoc a.x1 (bbInv a.x1),
                  bbMul_comm a.x1 (bbInv a.x1), bbMul_assoc (bbInv a.x1), ← bbMul_assoc a.x1 (bbInv a.x1),
                  bbMul_comm (bbInv a.x1) a.x1]
        _ = bbMul bbEleven (bbMul bbOne bbOne) := by rw [bbMul_inv a.x1 h1]
        _ = bbEleven := by rw [bbMul_one, bbMul_one]
    exact bb_eleven_not_square q hq

private theorem bb2Mul_inv (a : BB2) (ha : a ≠ bb2Zero) : bb2Mul a (bb2Inv a) = bb2One := by
  have hd : bb2Norm a ≠ bbZero := bb2Norm_ne_zero a ha
  cases a with | mk a0 a1 =>
  simp only [bb2Mul, bb2Inv, bb2One]
  congr 1
  · calc bbAdd (bbMul a0 (bbMul a0 (bbInv (bb2Norm ⟨a0, a1⟩))))
               (bbMul bbEleven (bbMul a1 (bbMul (bbNeg a1) (bbInv (bb2Norm ⟨a0, a1⟩)))))
        = bbAdd (bbMul (bbMul a0 a0) (bbInv (bb2Norm ⟨a0, a1⟩)))
                (bbMul (bbNeg (bbMul bbEleven (bbMul a1 a1))) (bbInv (bb2Norm ⟨a0, a1⟩))) := by
            rw [← bbMul_assoc a0 a0, ← bbMul_assoc a1 (bbNeg a1), bbMul_neg,
                ← bbMul_assoc bbEleven, bbMul_neg]
      _ = bbMul (bb2Norm ⟨a0, a1⟩) (bbInv (bb2Norm ⟨a0, a1⟩)) := by
            rw [← bbAdd_mul]; rfl
      _ = bbOne := bbMul_inv _ hd
  · calc bbAdd (bbMul a0 (bbMul (bbNeg a1) (bbInv (bb2Norm ⟨a0, a1⟩))))
               (bbMul a1 (bbMul a0 (bbInv (bb2Norm ⟨a0, a1⟩))))
        = bbAdd (bbNeg (bbMul (bbMul a0 a1) (bbInv (bb2Norm ⟨a0, a1⟩))))
                (bbMul (bbMul a0 a1) (bbInv (bb2Norm ⟨a0, a1⟩))) := by
            rw [← bbMul_assoc a0 (bbNeg a1), bbMul_neg, bbNeg_mul,
                ← bbMul_assoc a1 a0, bbMul_comm a1 a0]
      _ = bbZero := bbNeg_add _

private theorem bb2Inv_mul (a : BB2) (ha : a ≠ bb2Zero) : bb2Mul (bb2Inv a) a = bb2One := by
  rw [bb2Mul_comm]; exact bb2Mul_inv a ha

private theorem bb2V_not_square (z : BB2) : bb2Mul z z ≠ bb2V := by
  intro h
  have h0 : bbAdd (bbMul z.x0 z.x0) (bbMul bbEleven (bbMul z.x1 z.x1)) = bbZero :=
    congrArg BB2.x0 h
  have h1 : bbAdd (bbMul z.x0 z.x1) (bbMul z.x1 z.x0) = bbOne :=
    congrArg BB2.x1 h
  have hx1_ne : z.x1 ≠ bbZero := by
    intro hz
    rw [hz, bbMul_zero, bbZero_mul, bbAdd_zero] at h1
    exact absurd (congrArg Fin.val h1) (by decide)
  have heq : bbMul z.x0 z.x0 = bbNeg (bbMul bbEleven (bbMul z.x1 z.x1)) :=
    (bbAdd_eq_zero_iff _ _).mp h0
  let q := bbMul z.x0 (bbInv z.x1)
  have hq : bbMul q q = bbNeg bbEleven := by
    calc bbMul q q
        = bbMul (bbMul z.x0 z.x0) (bbMul (bbInv z.x1) (bbInv z.x1)) := by
            simp only [q]; rw [bbMul_assoc, ← bbMul_assoc (bbInv z.x1) z.x0,
              bbMul_comm (bbInv z.x1) z.x0, bbMul_assoc z.x0, ← bbMul_assoc]
      _ = bbMul (bbNeg (bbMul bbEleven (bbMul z.x1 z.x1))) (bbMul (bbInv z.x1) (bbInv z.x1)) := by rw [heq]
      _ = bbNeg (bbMul bbEleven (bbMul (bbMul z.x1 (bbInv z.x1)) (bbMul z.x1 (bbInv z.x1)))) := by
            rw [bbNeg_mul, bbMul_assoc, bbMul_assoc z.x1, ← bbMul_assoc z.x1 (bbInv z.x1),
                bbMul_comm z.x1 (bbInv z.x1), bbMul_assoc (bbInv z.x1), ← bbMul_assoc z.x1 (bbInv z.x1),
                bbMul_comm (bbInv z.x1) z.x1]
      _ = bbNeg (bbMul bbEleven (bbMul bbOne bbOne)) := by rw [bbMul_inv z.x1 hx1_ne]
      _ = bbNeg bbEleven := by rw [bbMul_one, bbMul_one]
  exact bb_neg_eleven_not_square q hq

/-- 124-bit BabyBear quartic extension field `BB4 = F_p[w] / (w^4 - 11)`
    (1-to-1 with `struct BB4` in `src/bb31.glorious`). -/
structure BB4 where
  c0 : BB
  c1 : BB
  c2 : BB
  c3 : BB
  deriving DecidableEq

private def BB4.evenPart (a : BB4) : BB2 := ⟨a.c0, a.c2⟩
private def BB4.oddPart (a : BB4) : BB2 := ⟨a.c1, a.c3⟩
private def BB4.ofTower (e o : BB2) : BB4 := ⟨e.x0, o.x0, e.x1, o.x1⟩

private theorem BB4.ofTower_eta (a : BB4) : BB4.ofTower a.evenPart a.oddPart = a := by
  cases a; rfl

private theorem BB4.evenPart_ofTower (e o : BB2) : (BB4.ofTower e o).evenPart = e := by
  cases e; rfl

private theorem BB4.oddPart_ofTower (e o : BB2) : (BB4.ofTower e o).oddPart = o := by
  cases o; rfl

def bb4Zero : BB4 := ⟨bbZero, bbZero, bbZero, bbZero⟩
def bb4One : BB4 := ⟨bbOne, bbZero, bbZero, bbZero⟩
def bb4FromBB (x : BB) : BB4 := ⟨x, bbZero, bbZero, bbZero⟩

def bb4Add (a b : BB4) : BB4 :=
  ⟨bbAdd a.c0 b.c0, bbAdd a.c1 b.c1, bbAdd a.c2 b.c2, bbAdd a.c3 b.c3⟩

def bb4Neg (a : BB4) : BB4 :=
  ⟨bbNeg a.c0, bbNeg a.c1, bbNeg a.c2, bbNeg a.c3⟩

def bb4Sub (a b : BB4) : BB4 := bb4Add a (bb4Neg b)

/-- Exact quartic multiplication in `F_p[w]/(w^4 - 11)` matching `bb4_mul` in `src/bb31.glorious`. -/
def bb4Mul (a b : BB4) : BB4 :=
  BB4.ofTower
    (bb2Add (bb2Mul a.evenPart b.evenPart) (bb2Mul bb2V (bb2Mul a.oddPart b.oddPart)))
    (bb2Add (bb2Mul a.evenPart b.oddPart) (bb2Mul a.oddPart b.evenPart))

/-- Exact quadratic-tower quartic inversion matching `bb4_inv` in `src/bb31.glorious`. -/
def bb4Inv (a : BB4) : BB4 :=
  let e := a.evenPart
  let o := a.oddPart
  let norm := bb2Sub (bb2Mul e e) (bb2Mul bb2V (bb2Mul o o))
  let invN := bb2Inv norm
  BB4.ofTower (bb2Mul e invN) (bb2Neg (bb2Mul o invN))

theorem bb4Add_comm (a b : BB4) : bb4Add a b = bb4Add b a := by
  cases a; cases b; simp [bb4Add, bbAdd_comm]

theorem bb4Add_assoc (a b c : BB4) : bb4Add (bb4Add a b) c = bb4Add a (bb4Add b c) := by
  cases a; cases b; cases c; simp [bb4Add, bbAdd_assoc]

theorem bb4Add_zero (a : BB4) : bb4Add a bb4Zero = a := by
  cases a; simp [bb4Add, bb4Zero, bbAdd_zero]

theorem bb4Zero_add (a : BB4) : bb4Add bb4Zero a = a := by
  rw [bb4Add_comm, bb4Add_zero]

theorem bb4Add_neg (a : BB4) : bb4Add a (bb4Neg a) = bb4Zero := by
  cases a; simp [bb4Add, bb4Neg, bb4Zero, bbAdd_neg]

theorem bb4Neg_add (a : BB4) : bb4Add (bb4Neg a) a = bb4Zero := by
  rw [bb4Add_comm, bb4Add_neg]

theorem bb4Sub_eq_add_neg (a b : BB4) : bb4Sub a b = bb4Add a (bb4Neg b) := rfl

theorem bb4Sub_self (a : BB4) : bb4Sub a a = bb4Zero := bb4Add_neg a

theorem bb4Neg_neg (a : BB4) : bb4Neg (bb4Neg a) = a := by
  cases a; simp [bb4Neg, bbNeg_neg]

theorem bb4Neg_add_dist (a b : BB4) : bb4Neg (bb4Add a b) = bb4Add (bb4Neg a) (bb4Neg b) := by
  cases a; cases b; simp [bb4Neg, bb4Add, bbNeg_add_dist]

private theorem bb4Add_tower (a b : BB4) :
    bb4Add a b = BB4.ofTower (bb2Add a.evenPart b.evenPart) (bb2Add a.oddPart b.oddPart) := by
  cases a; cases b; rfl

theorem bb4Mul_comm (a b : BB4) : bb4Mul a b = bb4Mul b a := by
  unfold bb4Mul
  congr 1
  · rw [bb2Mul_comm a.evenPart b.evenPart, bb2Mul_comm a.oddPart b.oddPart]
  · rw [bb2Add_comm, bb2Mul_comm a.evenPart b.oddPart, bb2Mul_comm a.oddPart b.evenPart]

theorem bb4Mul_one (a : BB4) : bb4Mul a bb4One = a := by
  have he : bb4One.evenPart = bb2One := rfl
  have ho : bb4One.oddPart = bb2Zero := rfl
  rw [bb4Mul, he, ho, bb2Mul_one, bb2Mul_zero, bb2Mul_zero, bb2Add_zero,
      bb2Mul_zero, bb2Mul_one, bb2Add_comm bb2Zero, bb2Add_zero, BB4.ofTower_eta]

theorem bb4One_mul (a : BB4) : bb4Mul bb4One a = a := by
  rw [bb4Mul_comm, bb4Mul_one]

theorem bb4Mul_zero (a : BB4) : bb4Mul a bb4Zero = bb4Zero := by
  have he : bb4Zero.evenPart = bb2Zero := rfl
  have ho : bb4Zero.oddPart = bb2Zero := rfl
  rw [bb4Mul, he, ho, bb2Mul_zero, bb2Mul_zero, bb2Mul_zero, bb2Add_zero]
  rfl

theorem bb4Zero_mul (a : BB4) : bb4Mul bb4Zero a = bb4Zero := by
  rw [bb4Mul_comm, bb4Mul_zero]

theorem bb4Mul_add (a b c : BB4) : bb4Mul a (bb4Add b c) = bb4Add (bb4Mul a b) (bb4Mul a c) := by
  have hEven :
      bb2Add (bb2Mul a.evenPart (bb2Add b.evenPart c.evenPart))
             (bb2Mul bb2V (bb2Mul a.oddPart (bb2Add b.oddPart c.oddPart))) =
      bb2Add (bb2Add (bb2Mul a.evenPart b.evenPart) (bb2Mul bb2V (bb2Mul a.oddPart b.oddPart)))
             (bb2Add (bb2Mul a.evenPart c.evenPart) (bb2Mul bb2V (bb2Mul a.oddPart c.oddPart))) := by
    rw [bb2Mul_add, bb2Mul_add, bb2Mul_add, bb2Add_assoc,
        ← bb2Add_assoc (bb2Mul a.evenPart c.evenPart),
        bb2Add_comm (bb2Mul a.evenPart c.evenPart),
        bb2Add_assoc (bb2Mul bb2V (bb2Mul a.oddPart b.oddPart)), ← bb2Add_assoc]
  have hOdd :
      bb2Add (bb2Mul a.evenPart (bb2Add b.oddPart c.oddPart))
             (bb2Mul a.oddPart (bb2Add b.evenPart c.evenPart)) =
      bb2Add (bb2Add (bb2Mul a.evenPart b.oddPart) (bb2Mul a.oddPart b.evenPart))
             (bb2Add (bb2Mul a.evenPart c.oddPart) (bb2Mul a.oddPart c.evenPart)) := by
    rw [bb2Mul_add, bb2Mul_add, bb2Add_assoc,
        ← bb2Add_assoc (bb2Mul a.evenPart c.oddPart),
        bb2Add_comm (bb2Mul a.evenPart c.oddPart),
        bb2Add_assoc (bb2Mul a.oddPart b.evenPart), ← bb2Add_assoc]
  rw [bb4Add_tower (bb4Mul a b) (bb4Mul a c)]
  unfold bb4Mul
  simp only [BB4.evenPart, BB4.oddPart, BB4.ofTower, bb4Add, bb2Add]
  have heq : BB4.ofTower
      (bb2Add (bb2Mul a.evenPart (bb2Add b.evenPart c.evenPart))
              (bb2Mul bb2V (bb2Mul a.oddPart (bb2Add b.oddPart c.oddPart))))
      (bb2Add (bb2Mul a.evenPart (bb2Add b.oddPart c.oddPart))
              (bb2Mul a.oddPart (bb2Add b.evenPart c.evenPart))) =
    BB4.ofTower
      (bb2Add (bb2Add (bb2Mul a.evenPart b.evenPart) (bb2Mul bb2V (bb2Mul a.oddPart b.oddPart)))
              (bb2Add (bb2Mul a.evenPart c.evenPart) (bb2Mul bb2V (bb2Mul a.oddPart c.oddPart))))
      (bb2Add (bb2Add (bb2Mul a.evenPart b.oddPart) (bb2Mul a.oddPart b.evenPart))
              (bb2Add (bb2Mul a.evenPart c.oddPart) (bb2Mul a.oddPart c.evenPart))) := by
    rw [hEven, hOdd]
  simpa [BB4.ofTower, BB4.evenPart, BB4.oddPart, bb2Add] using heq

theorem bb4Add_mul (a b c : BB4) : bb4Mul (bb4Add a b) c = bb4Add (bb4Mul a c) (bb4Mul b c) := by
  rw [bb4Mul_comm, bb4Mul_add, bb4Mul_comm c a, bb4Mul_comm c b]

theorem bb4Mul_neg (a b : BB4) : bb4Mul a (bb4Neg b) = bb4Neg (bb4Mul a b) := by
  have h1 : bb4Add (bb4Mul a b) (bb4Mul a (bb4Neg b)) = bb4Zero := by
    rw [← bb4Mul_add, bb4Add_neg, bb4Mul_zero]
  have h2 := congrArg (bb4Add (bb4Neg (bb4Mul a b))) h1
  rw [← bb4Add_assoc, bb4Neg_add, bb4Zero_add, bb4Add_zero] at h2
  exact h2

theorem bb4Neg_mul (a b : BB4) : bb4Mul (bb4Neg a) b = bb4Neg (bb4Mul a b) := by
  rw [bb4Mul_comm, bb4Mul_neg, bb4Mul_comm]

theorem bb4Mul_sub (a b c : BB4) : bb4Mul a (bb4Sub b c) = bb4Sub (bb4Mul a b) (bb4Mul a c) := by
  rw [bb4Sub_eq_add_neg, bb4Mul_add, bb4Mul_neg, ← bb4Sub_eq_add_neg]

theorem bb4Sub_mul (a b c : BB4) : bb4Mul (bb4Sub a b) c = bb4Sub (bb4Mul a c) (bb4Mul b c) := by
  rw [bb4Mul_comm, bb4Mul_sub, bb4Mul_comm c a, bb4Mul_comm c b]

theorem bb4Mul_assoc (a b c : BB4) : bb4Mul (bb4Mul a b) c = bb4Mul a (bb4Mul b c) := by
  have hvc : ∀ x y : BB2, bb2Mul x (bb2Mul bb2V y) = bb2Mul bb2V (bb2Mul x y) := fun x y => by
    rw [← bb2Mul_assoc, bb2Mul_comm x bb2V, bb2Mul_assoc]
  have hEven :
      bb2Add (bb2Mul (bb2Add (bb2Mul a.evenPart b.evenPart) (bb2Mul bb2V (bb2Mul a.oddPart b.oddPart))) c.evenPart)
             (bb2Mul bb2V (bb2Mul (bb2Add (bb2Mul a.evenPart b.oddPart) (bb2Mul a.oddPart b.evenPart)) c.oddPart)) =
      bb2Add (bb2Mul a.evenPart (bb2Add (bb2Mul b.evenPart c.evenPart) (bb2Mul bb2V (bb2Mul b.oddPart c.oddPart))))
             (bb2Mul bb2V (bb2Mul a.oddPart (bb2Add (bb2Mul b.evenPart c.oddPart) (bb2Mul b.oddPart c.evenPart)))) := by
    simp only [bb2Add_mul, bb2Mul_add, bb2Mul_assoc]
    rw [hvc a.evenPart (bb2Mul b.oddPart c.oddPart), bb2Add_assoc, bb2Add_assoc]
    congr 1
    rw [← bb2Add_assoc, bb2Add_comm (bb2Mul bb2V (bb2Mul a.oddPart (bb2Mul b.oddPart c.evenPart))),
        bb2Add_assoc]
    congr 1
    rw [bb2Add_comm]
  have hOdd :
      bb2Add (bb2Mul (bb2Add (bb2Mul a.evenPart b.evenPart) (bb2Mul bb2V (bb2Mul a.oddPart b.oddPart))) c.oddPart)
             (bb2Mul (bb2Add (bb2Mul a.evenPart b.oddPart) (bb2Mul a.oddPart b.evenPart)) c.evenPart) =
      bb2Add (bb2Mul a.evenPart (bb2Add (bb2Mul b.evenPart c.oddPart) (bb2Mul b.oddPart c.evenPart)))
             (bb2Mul a.oddPart (bb2Add (bb2Mul b.evenPart c.evenPart) (bb2Mul bb2V (bb2Mul b.oddPart c.oddPart)))) := by
    simp only [bb2Add_mul, bb2Mul_add, bb2Mul_assoc]
    rw [hvc a.oddPart (bb2Mul b.oddPart c.oddPart), bb2Add_assoc, bb2Add_assoc]
    congr 1
    rw [← bb2Add_assoc, bb2Add_comm (bb2Mul bb2V (bb2Mul a.oddPart (bb2Mul b.oddPart c.oddPart))),
        bb2Add_assoc]
    congr 1
    rw [bb2Add_comm]
  have heq : BB4.ofTower
      (bb2Add (bb2Mul (bb2Add (bb2Mul a.evenPart b.evenPart) (bb2Mul bb2V (bb2Mul a.oddPart b.oddPart))) c.evenPart)
              (bb2Mul bb2V (bb2Mul (bb2Add (bb2Mul a.evenPart b.oddPart) (bb2Mul a.oddPart b.evenPart)) c.oddPart)))
      (bb2Add (bb2Mul (bb2Add (bb2Mul a.evenPart b.evenPart) (bb2Mul bb2V (bb2Mul a.oddPart b.oddPart))) c.oddPart)
              (bb2Mul (bb2Add (bb2Mul a.evenPart b.oddPart) (bb2Mul a.oddPart b.evenPart)) c.evenPart)) =
    BB4.ofTower
      (bb2Add (bb2Mul a.evenPart (bb2Add (bb2Mul b.evenPart c.evenPart) (bb2Mul bb2V (bb2Mul b.oddPart c.oddPart))))
              (bb2Mul bb2V (bb2Mul a.oddPart (bb2Add (bb2Mul b.evenPart c.oddPart) (bb2Mul b.oddPart c.evenPart)))))
      (bb2Add (bb2Mul a.evenPart (bb2Add (bb2Mul b.evenPart c.oddPart) (bb2Mul b.oddPart c.evenPart)))
              (bb2Mul a.oddPart (bb2Add (bb2Mul b.evenPart c.evenPart) (bb2Mul bb2V (bb2Mul b.oddPart c.oddPart))))) := by
    rw [hEven, hOdd]
  simpa [bb4Mul, BB4.ofTower, BB4.evenPart, BB4.oddPart] using heq

private theorem bb4TowerNorm_ne_zero (a : BB4) (ha : a ≠ bb4Zero) :
    bb2Sub (bb2Mul a.evenPart a.evenPart) (bb2Mul bb2V (bb2Mul a.oddPart a.oddPart)) ≠ bb2Zero := by
  intro h
  have hadd : bb2Add (bb2Mul a.evenPart a.evenPart) (bb2Neg (bb2Mul bb2V (bb2Mul a.oddPart a.oddPart))) = bb2Zero := h
  have heq : bb2Mul a.evenPart a.evenPart = bb2Mul bb2V (bb2Mul a.oddPart a.oddPart) := by
    have h1 := congrArg (fun x => bb2Add x (bb2Mul bb2V (bb2Mul a.oddPart a.oddPart))) hadd
    rw [bb2Add_assoc, bb2Add_comm (bb2Neg _), bb2Add_neg, bb2Add_zero,
        bb2Add_comm bb2Zero, bb2Add_zero] at h1
    exact h1
  by_cases ho : a.oddPart = bb2Zero
  · rw [ho, bb2Mul_zero, bb2Mul_zero] at heq
    have he0 : a.evenPart = bb2Zero := by
      by_cases he : a.evenPart = bb2Zero
      · exact he
      · exfalso
        have h1 := congrArg (bb2Mul (bb2Inv a.evenPart)) heq
        rw [← bb2Mul_assoc, bb2Inv_mul a.evenPart he, bb2Mul_comm bb2One, bb2Mul_one,
            bb2Mul_zero] at h1
        exact he h1
    apply ha
    rw [← BB4.ofTower_eta a, he0, ho]
    rfl
  · let z := bb2Mul a.evenPart (bb2Inv a.oddPart)
    have hz : bb2Mul z z = bb2V := by
      calc bb2Mul z z
          = bb2Mul (bb2Mul a.evenPart a.evenPart) (bb2Mul (bb2Inv a.oddPart) (bb2Inv a.oddPart)) := by
              simp only [z]; rw [bb2Mul_assoc, ← bb2Mul_assoc (bb2Inv a.oddPart) a.evenPart,
                bb2Mul_comm (bb2Inv a.oddPart) a.evenPart, bb2Mul_assoc a.evenPart, ← bb2Mul_assoc]
        _ = bb2Mul (bb2Mul bb2V (bb2Mul a.oddPart a.oddPart)) (bb2Mul (bb2Inv a.oddPart) (bb2Inv a.oddPart)) := by
              rw [heq]
        _ = bb2Mul bb2V (bb2Mul (bb2Mul a.oddPart (bb2Inv a.oddPart)) (bb2Mul a.oddPart (bb2Inv a.oddPart))) := by
              rw [bb2Mul_assoc, bb2Mul_assoc a.oddPart, ← bb2Mul_assoc a.oddPart (bb2Inv a.oddPart),
                  bb2Mul_comm a.oddPart (bb2Inv a.oddPart), bb2Mul_assoc (bb2Inv a.oddPart),
                  ← bb2Mul_assoc a.oddPart (bb2Inv a.oddPart), bb2Mul_comm (bb2Inv a.oddPart) a.oddPart]
        _ = bb2Mul bb2V (bb2Mul bb2One bb2One) := by rw [bb2Mul_inv a.oddPart ho]
        _ = bb2V := by rw [bb2Mul_one, bb2Mul_one]
    exact bb2V_not_square z hz

/-- Exact multiplicative inverse in `BB4 = F_p[w]/(w^4 - 11)`: `a * bb4Inv a = 1` for EVERY `a ≠ 0`! -/
theorem bb4Mul_inv (a : BB4) (ha : a ≠ bb4Zero) : bb4Mul a (bb4Inv a) = bb4One := by
  let e := a.evenPart
  let o := a.oddPart
  let norm := bb2Sub (bb2Mul e e) (bb2Mul bb2V (bb2Mul o o))
  have hnorm : norm ≠ bb2Zero := bb4TowerNorm_ne_zero a ha
  let invN := bb2Inv norm
  have hEven :
      bb2Add (bb2Mul e (bb2Mul e invN)) (bb2Mul bb2V (bb2Mul o (bb2Neg (bb2Mul o invN)))) = bb2One := by
    calc bb2Add (bb2Mul e (bb2Mul e invN)) (bb2Mul bb2V (bb2Mul o (bb2Neg (bb2Mul o invN))))
        = bb2Add (bb2Mul (bb2Mul e e) invN) (bb2Mul (bb2Neg (bb2Mul bb2V (bb2Mul o o))) invN) := by
            rw [← bb2Mul_assoc e e, bb2Mul_neg, ← bb2Mul_assoc o o, bb2Mul_neg,
                ← bb2Mul_assoc bb2V, bb2Neg_mul]
      _ = bb2Mul norm invN := by rw [← bb2Add_mul]; rfl
      _ = bb2One := bb2Mul_inv norm hnorm
  have hOdd :
      bb2Add (bb2Mul e (bb2Neg (bb2Mul o invN))) (bb2Mul o (bb2Mul e invN)) = bb2Zero := by
    calc bb2Add (bb2Mul e (bb2Neg (bb2Mul o invN))) (bb2Mul o (bb2Mul e invN))
        = bb2Add (bb2Neg (bb2Mul (bb2Mul e o) invN)) (bb2Mul (bb2Mul e o) invN) := by
            rw [bb2Mul_neg, ← bb2Mul_assoc e o, ← bb2Mul_assoc o e, bb2Mul_comm o e]
      _ = bb2Zero := by rw [bb2Add_comm]; exact bb2Add_neg _
  unfold bb4Mul bb4Inv
  dsimp only
  rw [BB4.evenPart_ofTower, BB4.oddPart_ofTower]
  change BB4.ofTower
      (bb2Add (bb2Mul e (bb2Mul e invN)) (bb2Mul bb2V (bb2Mul o (bb2Neg (bb2Mul o invN)))))
      (bb2Add (bb2Mul e (bb2Neg (bb2Mul o invN))) (bb2Mul o (bb2Mul e invN))) = bb4One
  rw [hEven, hOdd]
  rfl

theorem bb4Inv_mul (a : BB4) (ha : a ≠ bb4Zero) : bb4Mul (bb4Inv a) a = bb4One := by
  rw [bb4Mul_comm]; exact bb4Mul_inv a ha

theorem bb4Sub_add_cancel (a b : BB4) : bb4Add (bb4Sub a b) b = a := by
  rw [bb4Sub_eq_add_neg, bb4Add_assoc, bb4Neg_add, bb4Add_zero]

theorem bb4Add_sub_cancel (a b : BB4) : bb4Sub (bb4Add a b) b = a := by
  rw [bb4Sub_eq_add_neg, bb4Add_assoc, bb4Add_neg, bb4Add_zero]

theorem bb4_two_ne_zero : bb4FromBB bbTwo ≠ bb4Zero := by
  intro h
  have := congrArg (fun x => x.c0.val) h
  exact absurd this (by decide)

-- ============================================================================
-- 4. Theorem 17a: One-Time-Pad Masking Bijection (`lam ≠ 0`) over `BB` & `BB4`
--    (Covers `QFP8V6`, `RMSNorm`, `SwiGLU`, `GQA`, `Affine`, `LM-Head` PCS openings)
-- ============================================================================

/-- Masked PCS opening over `BB4`: `y = (1 - lam) * v + lam * rho`. -/
def otpMask (lam v rho : BB4) : BB4 :=
  bb4Add (bb4Mul (bb4Sub bb4One lam) v) (bb4Mul lam rho)

/-- Exact algebraic inverse of `otpMask` when `lam ≠ 0`:
    `rho = lam^{-1} * (y - (1 - lam) * v)`. -/
def otpUnmask (lam v y : BB4) : BB4 :=
  bb4Mul (bb4Inv lam) (bb4Sub y (bb4Mul (bb4Sub bb4One lam) v))

/-- Base-field (`Fin BABYBEAR_P`) masked evaluation `y = (1 - lam) * v + lam * rho`. -/
def otpMaskBB (lam v rho : BB) : BB :=
  bbAdd (bbMul (bbSub bbOne lam) v) (bbMul lam rho)

/-- Exact inverse of `otpMaskBB` when `lam ≠ 0`. -/
def otpUnmaskBB (lam v y : BB) : BB :=
  bbMul (bbInv lam) (bbSub y (bbMul (bbSub bbOne lam) v))

/-- Vectorized multi-opening masking map across `m` independent masked PCS openings
    (e.g., all masked polynomials opened in `QFP8V6`, `RMSNorm`, `SwiGLU`, `GQA`, `Affine`, `LM-Head`). -/
def otpMaskVec {m : Nat} (lam : BB4) (v rho : Fin m → BB4) : Fin m → BB4 :=
  fun i => otpMask lam (v i) (rho i)

/-- Simulator re-blinding bijection mapping secret witness `v1` identically to `v2`:
    `τ(rho) = rho + lam^{-1} * (1 - lam) * (v1 - v2)`. -/
def otpReblind (lam v1 v2 rho : BB4) : BB4 :=
  bb4Add rho (bb4Mul (bb4Inv lam) (bb4Mul (bb4Sub bb4One lam) (bb4Sub v1 v2)))

theorem otpMask_left_inv (lam v rho : BB4) (hlam : lam ≠ bb4Zero) :
    otpUnmask lam v (otpMask lam v rho) = rho := by
  unfold otpUnmask otpMask
  rw [bb4Add_comm (bb4Mul (bb4Sub bb4One lam) v), bb4Add_sub_cancel,
      ← bb4Mul_assoc, bb4Inv_mul lam hlam, bb4One_mul]

theorem otpMask_right_inv (lam v y : BB4) (hlam : lam ≠ bb4Zero) :
    otpMask lam v (otpUnmask lam v y) = y := by
  unfold otpMask otpUnmask
  rw [← bb4Mul_assoc, bb4Mul_inv lam hlam, bb4One_mul,
      bb4Add_comm, bb4Sub_add_cancel]

theorem otpMask_reblind (lam v1 v2 rho : BB4) (hlam : lam ≠ bb4Zero) :
    otpMask lam v2 (otpReblind lam v1 v2 rho) = otpMask lam v1 rho := by
  unfold otpMask otpReblind
  rw [bb4Mul_add, ← bb4Mul_assoc lam (bb4Inv lam), bb4Mul_inv lam hlam, bb4One_mul,
      bb4Add_comm (bb4Mul lam rho), ← bb4Add_assoc,
      ← bb4Mul_add (bb4Sub bb4One lam) v2 (bb4Sub v1 v2),
      bb4Add_comm v2 (bb4Sub v1 v2), bb4Sub_add_cancel]

theorem otpMask_bijective (lam v : BB4) (hlam : lam ≠ bb4Zero) :
    Function.Bijective (otpMask lam v) := by
  refine ⟨fun r1 r2 h => ?_, fun y => ⟨otpUnmask lam v y, otpMask_right_inv lam v y hlam⟩⟩
  have := congrArg (otpUnmask lam v) h
  rwa [otpMask_left_inv lam v r1 hlam, otpMask_left_inv lam v r2 hlam] at this

theorem otpMaskBB_left_inv (lam v rho : BB) (hlam : lam ≠ bbZero) :
    otpUnmaskBB lam v (otpMaskBB lam v rho) = rho := by
  unfold otpUnmaskBB otpMaskBB
  rw [bbAdd_comm (bbMul (bbSub bbOne lam) v), bbSub_eq_add_neg, bbAdd_assoc,
      bbAdd_neg, bbAdd_zero, ← bbMul_assoc, bbInv_mul lam hlam, bbOne_mul]

theorem otpMaskBB_right_inv (lam v y : BB) (hlam : lam ≠ bbZero) :
    otpMaskBB lam v (otpUnmaskBB lam v y) = y := by
  unfold otpMaskBB otpUnmaskBB
  rw [← bbMul_assoc, bbMul_inv lam hlam, bbOne_mul, bbAdd_comm,
      bbSub_eq_add_neg, bbAdd_assoc, bbNeg_add, bbAdd_zero]

/-- Theorem 17a (One-Time-Pad Masking Bijection & Perfect Information-Theoretic ZK for `lam ≠ 0`):
    For ANY fixed verifier challenge `lam ≠ 0` and ANY secret witness evaluations `v, v1, v2`
    over `BB4 = F_p[w]/(w^4 - 11)` (and likewise over `BB = Fin 2013265921`):
      (1) `rho ↦ (1 - lam) * v + lam * rho` is a BIJECTION (`Function.Bijective`) on `BB4`,
          with unique preimage `∃! rho, otpMask lam v rho = y` for every output `y : BB4`;
      (2) For ANY two secret activations/tokens `v1, v2 : BB4`, there is an explicit bijection
          `τ = otpReblind lam v1 v2` on `BB4` such that `∀ rho, otpMask lam v2 (τ rho) = otpMask lam v1 rho`,
          proving that under uniform `rho` the output distribution is identically uniform on `BB4`
          and 100% statistically/information-theoretically independent of the secret `v`;
      (3) Joint multi-opening generalization: across ANY `m` masked PCS openings
          (`QFP8V6`, `RMSNorm`, `SwiGLU`, `GQA`, `Affine`, `LM-Head`) with independent uniform
          masks `rho : Fin m → BB4`, `otpMaskVec lam v` is bijective on `Fin m → BB4` and
          perfectly indistinguishable for any two secret vectors `v1, v2 : Fin m → BB4`;
      (4) Base-field `BB = Fin BABYBEAR_P` bijection for all `lam ≠ 0`;
      (5) Necessity of the verifier's `lam ≠ 0` check: at `lam = 0`, `otpMask 0 v rho = v`
          (constant map, leaks `v` completely and is NOT bijective!). -/
theorem otp_masking_bijection_and_zk :
    -- (1) Single-opening BB4 bijection + unique preimage for every target `y`
    (∀ lam v : BB4, lam ≠ bb4Zero →
      Function.Bijective (otpMask lam v) ∧
      ∀ y : BB4, ∃ rho : BB4, otpMask lam v rho = y ∧ ∀ rho', otpMask lam v rho' = y → rho' = rho) ∧
    -- (2) Perfect simulator indistinguishability between ANY two secrets `v1, v2`
    (∀ lam v1 v2 : BB4, lam ≠ bb4Zero →
      Function.Bijective (otpReblind lam v1 v2) ∧
      ∀ rho : BB4, otpMask lam v2 (otpReblind lam v1 v2 rho) = otpMask lam v1 rho) ∧
    -- (3) Multi-opening vector bijection & secret-vector indistinguishability for any `m`
    (∀ (m : Nat) (lam : BB4) (v1 v2 : Fin m → BB4), lam ≠ bb4Zero →
      Function.Bijective (otpMaskVec lam v1) ∧
      ∃ τ : (Fin m → BB4) → (Fin m → BB4),
        Function.Bijective τ ∧ ∀ rho, otpMaskVec lam v2 (τ rho) = otpMaskVec lam v1 rho) ∧
    -- (4) Base-field `BB = Fin BABYBEAR_P` bijection
    (∀ lam v : BB, lam ≠ bbZero → Function.Bijective (otpMaskBB lam v)) ∧
    -- (5) Necessity of `lam ≠ 0`: at `lam = 0`, output equals secret `v` identically (not bijective)
    (∀ v rho : BB4, otpMask bb4Zero v rho = v ∧ ¬ Function.Bijective (otpMask bb4Zero v)) := by
  have h1 : ∀ lam v : BB4, lam ≠ bb4Zero →
      Function.Bijective (otpMask lam v) ∧
      ∀ y : BB4, ∃ rho : BB4, otpMask lam v rho = y ∧ ∀ rho', otpMask lam v rho' = y → rho' = rho := by
    intro lam v hlam
    have hinj : Function.Injective (otpMask lam v) := by
      intro r1 r2 h
      have := congrArg (otpUnmask lam v) h
      rwa [otpMask_left_inv lam v r1 hlam, otpMask_left_inv lam v r2 hlam] at this
    have hsurj : Function.Surjective (otpMask lam v) := fun y =>
      ⟨otpUnmask lam v y, otpMask_right_inv lam v y hlam⟩
    refine ⟨⟨hinj, hsurj⟩, fun y => ⟨otpUnmask lam v y, otpMask_right_inv lam v y hlam, ?_⟩⟩
    intro rho' h'
    exact hinj (h'.trans (otpMask_right_inv lam v y hlam).symm)
  have h2 : ∀ lam v1 v2 : BB4, lam ≠ bb4Zero →
      Function.Bijective (otpReblind lam v1 v2) ∧
      ∀ rho : BB4, otpMask lam v2 (otpReblind lam v1 v2 rho) = otpMask lam v1 rho := by
    intro lam v1 v2 hlam
    have hinv_l : ∀ rho, otpReblind lam v2 v1 (otpReblind lam v1 v2 rho) = rho := by
      intro rho
      unfold otpReblind
      rw [bb4Add_assoc, ← bb4Mul_add, ← bb4Mul_add]
      have hsub0 : bb4Add (bb4Sub v1 v2) (bb4Sub v2 v1) = bb4Zero := by
        rw [bb4Sub_eq_add_neg, bb4Sub_eq_add_neg, bb4Add_assoc,
            ← bb4Add_assoc (bb4Neg v2) v2, bb4Neg_add, bb4Zero_add, bb4Add_neg]
      rw [hsub0, bb4Mul_zero, bb4Mul_zero, bb4Add_zero]
    have hinv_r : ∀ rho, otpReblind lam v1 v2 (otpReblind lam v2 v1 rho) = rho := by
      intro rho
      unfold otpReblind
      rw [bb4Add_assoc, ← bb4Mul_add, ← bb4Mul_add]
      have hsub0 : bb4Add (bb4Sub v2 v1) (bb4Sub v1 v2) = bb4Zero := by
        rw [bb4Sub_eq_add_neg, bb4Sub_eq_add_neg, bb4Add_assoc,
            ← bb4Add_assoc (bb4Neg v1) v1, bb4Neg_add, bb4Zero_add, bb4Add_neg]
      rw [hsub0, bb4Mul_zero, bb4Mul_zero, bb4Add_zero]
    have hbij : Function.Bijective (otpReblind lam v1 v2) :=
      ⟨fun r1 r2 h => by
         have := congrArg (otpReblind lam v2 v1) h
         rwa [hinv_l r1, hinv_l r2] at this,
       fun y => ⟨otpReblind lam v2 v1 y, hinv_r y⟩⟩
    have hmap : ∀ rho, otpMask lam v2 (otpReblind lam v1 v2 rho) = otpMask lam v1 rho := by
      intro rho
      unfold otpMask otpReblind
      rw [bb4Mul_add, ← bb4Mul_assoc lam (bb4Inv lam), bb4Mul_inv lam hlam, bb4One_mul,
          bb4Add_comm (bb4Mul lam rho), ← bb4Add_assoc,
          ← bb4Mul_add (bb4Sub bb4One lam) v2 (bb4Sub v1 v2),
          bb4Add_comm v2 (bb4Sub v1 v2), bb4Sub_add_cancel]
    exact ⟨hbij, hmap⟩
  have h3 : ∀ (m : Nat) (lam : BB4) (v1 v2 : Fin m → BB4), lam ≠ bb4Zero →
      Function.Bijective (otpMaskVec lam v1) ∧
      ∃ τ : (Fin m → BB4) → (Fin m → BB4),
        Function.Bijective τ ∧ ∀ rho, otpMaskVec lam v2 (τ rho) = otpMaskVec lam v1 rho := by
    intro m lam v1 v2 hlam
    have hvbij : Function.Bijective (otpMaskVec lam v1) := by
      constructor
      · intro r1 r2 h
        funext i
        exact (h1 lam (v1 i) hlam).1.1 (congrFun h i)
      · intro y
        refine ⟨fun i => otpUnmask lam (v1 i) (y i), ?_⟩
        funext i
        exact otpMask_right_inv lam (v1 i) (y i) hlam
    let τ : (Fin m → BB4) → (Fin m → BB4) := fun rho i => otpReblind lam (v1 i) (v2 i) (rho i)
    refine ⟨hvbij, τ, ⟨?_, ?_⟩, ?_⟩
    · intro r1 r2 h
      funext i
      exact (h2 lam (v1 i) (v2 i) hlam).1.1 (congrFun h i)
    · intro y
      refine ⟨fun i => otpReblind lam (v2 i) (v1 i) (y i), ?_⟩
      funext i
      have heq := (h2 lam (v2 i) (v1 i) hlam).2 (y i)
      have heq2 := (h2 lam (v1 i) (v2 i) hlam).2 (otpReblind lam (v2 i) (v1 i) (y i))
      exact (h1 lam (v2 i) hlam).1.1 (heq2.trans heq)
    · intro rho
      funext i
      exact (h2 lam (v1 i) (v2 i) hlam).2 (rho i)
  have h4 : ∀ lam v : BB, lam ≠ bbZero → Function.Bijective (otpMaskBB lam v) := by
    intro lam v hlam
    refine ⟨fun r1 r2 h => ?_, fun y => ⟨otpUnmaskBB lam v y, otpMaskBB_right_inv lam v y hlam⟩⟩
    have := congrArg (otpUnmaskBB lam v) h
    rwa [otpMaskBB_left_inv lam v r1 hlam, otpMaskBB_left_inv lam v r2 hlam] at this
  have h5 : ∀ v rho : BB4, otpMask bb4Zero v rho = v ∧ ¬ Function.Bijective (otpMask bb4Zero v) := by
    intro v rho
    have hconst : ∀ r : BB4, otpMask bb4Zero v r = v := by
      intro r
      unfold otpMask
      rw [bb4Zero_mul, bb4Add_zero, bb4Sub_eq_add_neg]
      have hneg0 : bb4Neg bb4Zero = bb4Zero := by decide
      rw [hneg0, bb4Add_zero, bb4One_mul]
    refine ⟨hconst rho, ?_⟩
    intro hbij
    have hinj := hbij.1
    have h01 : bb4Zero = bb4One := hinj ((hconst bb4Zero).trans (hconst bb4One).symm)
    exact absurd (congrArg (fun x => x.c0.val) h01) (by decide)
  exact ⟨h1, h2, h3, h4, h5⟩

-- ============================================================================
-- 5. Theorem 17b: Folded RMSNorm `t1 = cross - M` Zero-Leakage (Attack 7)
--    (1-to-1 with `src/qwen_zk_links.glorious:2408-2410, 2544-2561`)
-- ============================================================================

/-- Folded RMSNorm transcript map `(M, cross) ↦ (v_slo, t1)` where:
      - `v_slo = (1 - lam) * S_lo + lam * M`
      - `t1    = cross - M`
    (matching `src/qwen_zk_links.glorious:2408` for `t1_lo`, `t1_mid`, `t1_hi`). -/
def foldedRmsTranscript (lam S_lo : BB4) (p : BB4 × BB4) : BB4 × BB4 :=
  (otpMask lam S_lo p.1, bb4Sub p.2 p.1)

/-- Explicit inverse of `foldedRmsTranscript` when `lam ≠ 0`:
    `(v_slo, t1) ↦ (M, t1 + M)` with `M = otpUnmask lam S_lo v_slo`. -/
def foldedRmsTranscriptInv (lam S_lo : BB4) (out : BB4 × BB4) : BB4 × BB4 :=
  let M := otpUnmask lam S_lo out.1
  (M, bb4Add out.2 M)

/-- Simulator re-blinding bijection `(M, cross) ↦ (M', cross + (M' - M))` proving that
    `(v_slo, t1)` has the EXACT same joint distribution for ANY two secrets `S_lo1, S_lo2`. -/
def foldedRmsReblind (lam S_lo1 S_lo2 : BB4) (p : BB4 × BB4) : BB4 × BB4 :=
  let delta := bb4Mul (bb4Inv lam) (bb4Mul (bb4Sub bb4One lam) (bb4Sub S_lo1 S_lo2))
  (bb4Add p.1 delta, bb4Add p.2 delta)

/-- Verifier's folded degree-3 sumcheck claim from `src/qwen_zk_links.glorious:2556`:
    `cl = (1 - lam) * v_slo + (1 - lam) * lam * t1 + lam^2 * t2`. -/
def foldedRmsClaim (lam v_slo t1 t2 : BB4) : BB4 :=
  bb4Add (bb4Mul (bb4Sub bb4One lam) v_slo)
    (bb4Add (bb4Mul (bb4Mul (bb4Sub bb4One lam) lam) t1) (bb4Mul (bb4Mul lam lam) t2))

/-- Unmasked ideal sumcheck claim `(1 - lam)^2 * S_lo + (1 - lam) * lam * cross + lam^2 * t2`. -/
def idealRmsClaim (lam S_lo cross t2 : BB4) : BB4 :=
  bb4Add (bb4Mul (bb4Mul (bb4Sub bb4One lam) (bb4Sub bb4One lam)) S_lo)
    (bb4Add (bb4Mul (bb4Mul (bb4Sub bb4One lam) lam) cross) (bb4Mul (bb4Mul lam lam) t2))

/-- Single-coordinate cross-term blinding map `rho_j ↦ rest + (2 * coeff) * rho_j`
    modeling `cross = ∑_i 2 * eq(r_blk, blk(i)) * h[i] * rho_h[i]`. -/
def crossTermBlind (rest coeff rho_j : BB4) : BB4 :=
  bb4Add rest (bb4Mul (bb4Mul (bb4FromBB bbTwo) coeff) rho_j)

/-- Helper cancellation identity `(A + B) + ((C - B) + D) = A + (C + D)` in `BB4`. -/
private theorem bb4_cancel_middle (A B C D : BB4) :
    bb4Add (bb4Add A B) (bb4Add (bb4Sub C B) D) = bb4Add A (bb4Add C D) := by
  calc bb4Add (bb4Add A B) (bb4Add (bb4Sub C B) D)
      = bb4Add A (bb4Add B (bb4Add (bb4Sub C B) D)) := bb4Add_assoc A B _
    _ = bb4Add A (bb4Add (bb4Add B (bb4Sub C B)) D) := by rw [← bb4Add_assoc B (bb4Sub C B) D]
    _ = bb4Add A (bb4Add C D) := by rw [bb4Add_comm B (bb4Sub C B), bb4Sub_add_cancel]

/-- Theorem 17b (Folded RMSNorm `t1 = cross - M` Zero-Leakage — Formal Proof of Attack 7 Fix):
    For ANY verifier challenge `lam ≠ 0`, ANY secret block-sum evaluation `S_lo, S_lo1, S_lo2 : BB4`,
    and ANY mask-squared term `t2 : BB4`:
      (1) Exact Algebraic Completeness (Exact Cancellation of `M`):
            `foldedRmsClaim lam (otpMask lam S_lo M) (cross - M) t2 = idealRmsClaim lam S_lo cross t2`
          — the `±(1 - lam) * lam * M` terms cancel identically so `M` never needs to be opened!
      (2) Exact Joint Bijection & Joint Uniformity (`Function.Bijective`):
            `(M, cross) ↦ ((1 - lam) * S_lo + lam * M, cross - M)` is a BIJECTION on `BB4 × BB4`,
            so whenever `(M, cross)` is jointly uniform, `(v_slo, t1)` is identically uniform on
            `BB4 × BB4` with ZERO mutual information with `S_lo` (including Layer 0, Pos 0!).
      (3) Joint Simulator Indistinguishability across ANY two secrets `S_lo1, S_lo2`:
            `foldedRmsReblind lam S_lo1 S_lo2` is a bijection on `BB4 × BB4` satisfying
            `foldedRmsTranscript lam S_lo2 (foldedRmsReblind lam S_lo1 S_lo2 p) = foldedRmsTranscript lam S_lo1 p`.
      (4) Exact Marginal Bijections & Independent Cross-Term Blinding:
            - For ANY fixed `S_lo`, `M ↦ otpMask lam S_lo M` is bijective on `BB4`;
            - For ANY fixed `cross`, `M ↦ cross - M` is bijective on `BB4`;
            - Whenever ANY active coordinate has `coeff = eq(r_blk, blk) * h_j ≠ 0`, the cross-term
              map `rho_j ↦ rest + 2 * coeff * rho_j` is a bijection on `BB4` (since `2 ≠ 0` in BabyBear!),
              making `cross` uniformly distributed on `BB4` independently of `M`.
      (5) Why Pre-Fix Attack 7 Leaked `S_lo`:
            If `M` were opened separately alongside `v_slo` (when `lam ≠ 1`), an adversary uniquely
            recovers `S_lo = (1 - lam)^{-1} * (v_slo - lam * M)`, proving why folding `-M` into
            `t1 = cross - M` is strictly necessary! -/
theorem folded_rmsnorm_t1_zero_leakage :
    -- (1) Exact algebraic cancellation of `M` in the folded sumcheck claim
    (∀ lam S_lo M cross t2 : BB4,
      foldedRmsClaim lam (otpMask lam S_lo M) (bb4Sub cross M) t2 =
      idealRmsClaim lam S_lo cross t2) ∧
    -- (2) Exact joint bijection `(M, cross) ↦ (v_slo, t1)` on `BB4 × BB4`
    (∀ lam S_lo : BB4, lam ≠ bb4Zero →
      Function.Bijective (foldedRmsTranscript lam S_lo)) ∧
    -- (3) Exact joint simulator bijection mapping `S_lo1` identically to `S_lo2`
    (∀ lam S_lo1 S_lo2 : BB4, lam ≠ bb4Zero →
      Function.Bijective (foldedRmsReblind lam S_lo1 S_lo2) ∧
      ∀ p : BB4 × BB4,
        foldedRmsTranscript lam S_lo2 (foldedRmsReblind lam S_lo1 S_lo2 p) =
        foldedRmsTranscript lam S_lo1 p) ∧
    -- (4) Individual uniform marginals + cross-term `rho_h` blinding bijection (since `2 ≠ 0` in BB)
    (∀ lam S_lo cross rest coeff : BB4, lam ≠ bb4Zero →
      Function.Bijective (otpMask lam S_lo) ∧
      Function.Bijective (fun M => bb4Sub cross M) ∧
      (coeff ≠ bb4Zero → Function.Bijective (crossTermBlind rest coeff))) ∧
    -- (5) Pre-fix Attack 7: revealing `M` separately alongside `v_slo` (`lam ≠ 1`) recovers `S_lo`
    (∀ lam S_lo M : BB4, lam ≠ bb4One →
      bb4Mul (bb4Inv (bb4Sub bb4One lam)) (bb4Sub (otpMask lam S_lo M) (bb4Mul lam M)) = S_lo) := by
  -- (1) Exact cancellation of `M`
  have h1 : ∀ lam S_lo M cross t2 : BB4,
      foldedRmsClaim lam (otpMask lam S_lo M) (bb4Sub cross M) t2 =
      idealRmsClaim lam S_lo cross t2 := by
    intro lam S_lo M cross t2
    unfold foldedRmsClaim idealRmsClaim otpMask
    rw [bb4Mul_add (bb4Sub bb4One lam), ← bb4Mul_assoc (bb4Sub bb4One lam) (bb4Sub bb4One lam),
        ← bb4Mul_assoc (bb4Sub bb4One lam) lam M,
        bb4Mul_sub (bb4Mul (bb4Sub bb4One lam) lam) cross M]
    exact bb4_cancel_middle _ _ _ _
  -- (2) Joint bijection
  have h2 : ∀ lam S_lo : BB4, lam ≠ bb4Zero →
      Function.Bijective (foldedRmsTranscript lam S_lo) := by
    intro lam S_lo hlam
    have hleft : ∀ p : BB4 × BB4,
        foldedRmsTranscriptInv lam S_lo (foldedRmsTranscript lam S_lo p) = p := by
      intro ⟨M, cross⟩
      simp only [foldedRmsTranscriptInv, foldedRmsTranscript]
      rw [otpMask_left_inv lam S_lo M hlam, bb4Sub_add_cancel]
    have hright : ∀ out : BB4 × BB4,
        foldedRmsTranscript lam S_lo (foldedRmsTranscriptInv lam S_lo out) = out := by
      intro ⟨v, t1⟩
      simp only [foldedRmsTranscript, foldedRmsTranscriptInv]
      rw [otpMask_right_inv lam S_lo v hlam, bb4Add_sub_cancel]
    exact ⟨fun p1 p2 h => by
             have := congrArg (foldedRmsTranscriptInv lam S_lo) h
             rwa [hleft p1, hleft p2] at this,
           fun out => ⟨foldedRmsTranscriptInv lam S_lo out, hright out⟩⟩
  -- (3) Joint simulator re-blinding bijection
  have h3 : ∀ lam S_lo1 S_lo2 : BB4, lam ≠ bb4Zero →
      Function.Bijective (foldedRmsReblind lam S_lo1 S_lo2) ∧
      ∀ p : BB4 × BB4,
        foldedRmsTranscript lam S_lo2 (foldedRmsReblind lam S_lo1 S_lo2 p) =
        foldedRmsTranscript lam S_lo1 p := by
    intro lam S_lo1 S_lo2 hlam
    have hdelta_cancel :
        bb4Add (bb4Mul (bb4Inv lam) (bb4Mul (bb4Sub bb4One lam) (bb4Sub S_lo1 S_lo2)))
               (bb4Mul (bb4Inv lam) (bb4Mul (bb4Sub bb4One lam) (bb4Sub S_lo2 S_lo1))) = bb4Zero := by
      rw [← bb4Mul_add, ← bb4Mul_add]
      have hsub0 : bb4Add (bb4Sub S_lo1 S_lo2) (bb4Sub S_lo2 S_lo1) = bb4Zero := by
        rw [bb4Sub_eq_add_neg, bb4Sub_eq_add_neg, bb4Add_assoc,
            ← bb4Add_assoc (bb4Neg S_lo2) S_lo2, bb4Neg_add, bb4Zero_add, bb4Add_neg]
      rw [hsub0, bb4Mul_zero, bb4Mul_zero]
    have hleft : ∀ p, foldedRmsReblind lam S_lo2 S_lo1 (foldedRmsReblind lam S_lo1 S_lo2 p) = p := by
      intro ⟨M, cross⟩
      simp only [foldedRmsReblind, bb4Add_assoc, hdelta_cancel, bb4Add_zero]
    have hright : ∀ p, foldedRmsReblind lam S_lo1 S_lo2 (foldedRmsReblind lam S_lo2 S_lo1 p) = p := by
      intro ⟨M, cross⟩
      simp only [foldedRmsReblind, bb4Add_assoc]
      rw [bb4Add_comm (bb4Mul (bb4Inv lam) (bb4Mul (bb4Sub bb4One lam) (bb4Sub S_lo2 S_lo1))),
          hdelta_cancel, bb4Add_zero, bb4Add_zero]
    have hbij : Function.Bijective (foldedRmsReblind lam S_lo1 S_lo2) :=
      ⟨fun p1 p2 h => by
         have := congrArg (foldedRmsReblind lam S_lo2 S_lo1) h
         rwa [hleft p1, hleft p2] at this,
       fun out => ⟨foldedRmsReblind lam S_lo2 S_lo1 out, hright out⟩⟩
    have hsub_shift : ∀ cross M delta : BB4, bb4Sub (bb4Add cross delta) (bb4Add M delta) = bb4Sub cross M := by
      intro cross M delta
      rw [bb4Sub_eq_add_neg, bb4Neg_add_dist, bb4Add_assoc,
          ← bb4Add_assoc delta (bb4Neg M), bb4Add_comm delta (bb4Neg M),
          bb4Add_assoc (bb4Neg M) delta (bb4Neg delta), bb4Add_neg, bb4Add_zero,
          ← bb4Sub_eq_add_neg]
    have hmap : ∀ p : BB4 × BB4,
        foldedRmsTranscript lam S_lo2 (foldedRmsReblind lam S_lo1 S_lo2 p) =
        foldedRmsTranscript lam S_lo1 p := by
      intro ⟨M, cross⟩
      simp only [foldedRmsTranscript, foldedRmsReblind]
      have hfst := otpMask_reblind lam S_lo1 S_lo2 M hlam
      have hsnd := hsub_shift cross M (bb4Mul (bb4Inv lam) (bb4Mul (bb4Sub bb4One lam) (bb4Sub S_lo1 S_lo2)))
      exact Prod.ext hfst hsnd
    exact ⟨hbij, hmap⟩
  -- (4) Individual marginals + cross-term blinding bijection
  have h4 : ∀ lam S_lo cross rest coeff : BB4, lam ≠ bb4Zero →
      Function.Bijective (otpMask lam S_lo) ∧
      Function.Bijective (fun M => bb4Sub cross M) ∧
      (coeff ≠ bb4Zero → Function.Bijective (crossTermBlind rest coeff)) := by
    intro lam S_lo cross rest coeff hlam
    refine ⟨otpMask_bijective lam S_lo hlam, ?_, ?_⟩
    · have hinv : ∀ M, bb4Sub cross (bb4Sub cross M) = M := by
        intro M
        rw [bb4Sub_eq_add_neg, bb4Sub_eq_add_neg, bb4Neg_add_dist, bb4Neg_neg,
            ← bb4Add_assoc, bb4Add_neg, bb4Zero_add]
      exact ⟨fun m1 m2 h => by
               have := congrArg (fun x => bb4Sub cross x) h
               rwa [hinv m1, hinv m2] at this,
             fun y => ⟨bb4Sub cross y, hinv y⟩⟩
    · intro hcoeff
      have h2c : bb4Mul (bb4FromBB bbTwo) coeff ≠ bb4Zero := by
        intro h0
        have h1 := congrArg (bb4Mul (bb4Inv (bb4FromBB bbTwo))) h0
        rw [← bb4Mul_assoc, bb4Inv_mul _ bb4_two_ne_zero, bb4One_mul, bb4Mul_zero] at h1
        exact hcoeff h1
      let inv2c := bb4Inv (bb4Mul (bb4FromBB bbTwo) coeff)
      let unblind : BB4 → BB4 := fun y => bb4Mul inv2c (bb4Sub y rest)
      have hL : ∀ r, unblind (crossTermBlind rest coeff r) = r := by
        intro r
        simp only [unblind, crossTermBlind]
        rw [bb4Add_comm rest, bb4Add_sub_cancel, ← bb4Mul_assoc, bb4Inv_mul _ h2c, bb4One_mul]
      have hR : ∀ y, crossTermBlind rest coeff (unblind y) = y := by
        intro y
        simp only [unblind, crossTermBlind]
        rw [← bb4Mul_assoc, bb4Mul_inv _ h2c, bb4One_mul, bb4Add_comm, bb4Sub_add_cancel]
      exact ⟨fun r1 r2 h => by
               have := congrArg unblind h
               rwa [hL r1, hL r2] at this,
             fun y => ⟨unblind y, hR y⟩⟩
  -- (5) Attack 7 recovery when `M` is leaked separately
  have h5 : ∀ lam S_lo M : BB4, lam ≠ bb4One →
      bb4Mul (bb4Inv (bb4Sub bb4One lam)) (bb4Sub (otpMask lam S_lo M) (bb4Mul lam M)) = S_lo := by
    intro lam S_lo M hlam1
    have h1mlam : bb4Sub bb4One lam ≠ bb4Zero := by
      intro h0
      have h1 := congrArg (fun x => bb4Add x lam) h0
      rw [bb4Sub_add_cancel, bb4Zero_add] at h1
      exact hlam1 h1.symm
    unfold otpMask
    rw [bb4Add_sub_cancel, ← bb4Mul_assoc, bb4Inv_mul _ h1mlam, bb4One_mul]
  exact ⟨h1, h2, h3, h4, h5⟩

-- ============================================================================
-- 6. Theorem 17c: Salted `embed_tree_root` Preimage Hiding & Unlinkability
--    in the Random-Oracle Model (`|SaltSpace| = 2^256`) + Attack 13 Failure
-- ============================================================================

/-- 256-bit fresh secret client salt space (`client_salt : [u8; 32]`). -/
abbrev SaltSpace := Fin (2 ^ 256)

/-- Random-oracle query transcript entry `(prompt, salt, digest)`. -/
structure ROQuery (Prompt Digest : Type) where
  prompt : Prompt
  salt : SaltSpace
  digest : Digest

/-- Random oracle consistency with an adversary's query transcript `log`. -/
def ConsistentWith {Prompt Digest : Type}
    (log : List (ROQuery Prompt Digest)) (ro : Prompt → SaltSpace → Digest) : Prop :=
  ∀ q ∈ log, ro q.prompt q.salt = q.digest

/-- Predicate stating that `salt` appears in the adversary's query log. -/
def SaltQueried {Prompt Digest : Type}
    (log : List (ROQuery Prompt Digest)) (s : SaltSpace) : Prop :=
  ∃ q ∈ log, q.salt = s

/-- Random-oracle involution swapping the outputs of `(p1, s)` and `(p2, s)` while
    leaving every other `(p, s')` entry identically unchanged. -/
def swapRO {Prompt Digest : Type} [DecidableEq Prompt]
    (p1 p2 : Prompt) (s : SaltSpace) (ro : Prompt → SaltSpace → Digest) :
    Prompt → SaltSpace → Digest :=
  fun p s' =>
    if s' = s then
      if p = p1 then ro p2 s
      else if p = p2 then ro p1 s
      else ro p s'
    else
      ro p s'

private theorem swapRO_involutive {Prompt Digest : Type} [DecidableEq Prompt]
    (p1 p2 : Prompt) (s : SaltSpace) (ro : Prompt → SaltSpace → Digest) :
    swapRO p1 p2 s (swapRO p1 p2 s ro) = ro := by
  funext p s'
  unfold swapRO
  by_cases hs : s' = s
  · subst hs
    simp only [↓reduceIte]
    by_cases hp1 : p = p1
    · subst hp1
      by_cases h12 : p = p2
      · subst h12; simp
      · have h21 : p2 ≠ p := Ne.symm h12
        simp [h21]
    · by_cases hp2 : p = p2
      · subst hp2; simp [hp1]
      · simp [hp1, hp2]
  · simp [hs]

private theorem swapRO_bijective {Prompt Digest : Type} [DecidableEq Prompt]
    (p1 p2 : Prompt) (s : SaltSpace) :
    Function.Bijective (swapRO (Digest := Digest) p1 p2 s) := by
  refine ⟨fun ro1 ro2 h => ?_, fun ro => ⟨swapRO p1 p2 s ro, swapRO_involutive p1 p2 s ro⟩⟩
  have := congrArg (swapRO p1 p2 s) h
  rwa [swapRO_involutive, swapRO_involutive] at this

private theorem swapRO_preserves_consistent {Prompt Digest : Type} [DecidableEq Prompt]
    (log : List (ROQuery Prompt Digest)) (p1 p2 : Prompt) (s : SaltSpace)
    (hunq : ¬ SaltQueried log s) (ro : Prompt → SaltSpace → Digest) :
    ConsistentWith log (swapRO p1 p2 s ro) ↔ ConsistentWith log ro := by
  have hneq : ∀ q ∈ log, q.salt ≠ s := fun q hq heq => hunq ⟨q, hq, heq⟩
  constructor
  · intro h q hq
    have hq' := h q hq
    have hs := hneq q hq
    simpa [swapRO, hs] using hq'
  · intro h q hq
    have hs := hneq q hq
    simpa [swapRO, hs] using h q hq

/-- Two-session oracle involution swapping `(p1, s1) ↔ (p1', s1)` and `(p2, s2) ↔ (p2', s2)`
    for two independent fresh unqueried salts `s1 ≠ s2`. -/
def swapRO2 {Prompt Digest : Type} [DecidableEq Prompt]
    (p1 p1' p2 p2' : Prompt) (s1 s2 : SaltSpace) (ro : Prompt → SaltSpace → Digest) :
    Prompt → SaltSpace → Digest :=
  swapRO p2 p2' s2 (swapRO p1 p1' s1 ro)

/-- Reprogram a random oracle at two distinct salt points `(p, s1) ↦ d1` and `(p, s2) ↦ d2`. -/
def reprogramRO2 {Prompt Digest : Type} [DecidableEq Prompt]
    (p : Prompt) (s1 : SaltSpace) (d1 : Digest) (s2 : SaltSpace) (d2 : Digest)
    (ro : Prompt → SaltSpace → Digest) : Prompt → SaltSpace → Digest :=
  fun q s =>
    if q = p ∧ s = s1 then d1
    else if q = p ∧ s = s2 then d2
    else ro q s

private theorem filter_ne_length_lt {α : Type} [DecidableEq α] (a : α) :
    ∀ (xs : List α), a ∈ xs → (xs.filter (fun x => decide (x ≠ a))).length < xs.length
  | [], h => absurd h List.not_mem_nil
  | x :: rest, h => by
      simp only [List.filter_cons, List.length_cons]
      by_cases hxa : x = a
      · subst hxa
        have hdec : decide (x ≠ x) = false := by simp
        rw [hdec]
        simp only [Bool.false_eq_true, ↓reduceIte]
        have hle := List.length_filter_le (fun y => decide (y ≠ x)) rest
        omega
      · have hdec : decide (x ≠ a) = true := decide_eq_true hxa
        rw [hdec]
        simp only [↓reduceIte, List.length_cons]
        have hmem : a ∈ rest := by
          rcases List.mem_cons.mp h with rfl | hrest
          · exact absurd rfl hxa
          · exact hrest
        have ih := filter_ne_length_lt a rest hmem
        omega

/-- Pure Lean 4 finite pigeonhole existence theorem: any list of fewer than `n` elements
    of `Fin n` omits at least one element of `Fin n`. -/
private theorem exists_not_mem_fin :
    ∀ {n : Nat} (xs : List (Fin n)), xs.length < n → ∃ x : Fin n, x ∉ xs
  | 0, _, hlt => absurd hlt (Nat.not_lt_zero _)
  | k + 1, xs, hlt => by
      let last : Fin (k + 1) := ⟨k, Nat.lt_succ_self k⟩
      by_cases hlast : last ∈ xs
      · let xs' := xs.filter (fun x => decide (x ≠ last))
        have hxs'_lt_xs : xs'.length < xs.length := filter_ne_length_lt last xs hlast
        have hxs'_lt_k : xs'.length < k := by omega
        let proj : Fin (k + 1) → Fin k := fun x =>
          if h : x.val < k then ⟨x.val, h⟩ else ⟨0, by omega⟩
        let ys : List (Fin k) := xs'.map proj
        have hys_lt : ys.length < k := by
          simp only [ys, List.length_map]
          exact hxs'_lt_k
        rcases exists_not_mem_fin ys hys_lt with ⟨z, hz⟩
        refine ⟨⟨z.val, Nat.lt_succ_of_lt z.isLt⟩, ?_⟩
        intro hmem
        have hne_last : (⟨z.val, Nat.lt_succ_of_lt z.isLt⟩ : Fin (k + 1)) ≠ last := by
          intro heq
          have hv := Fin.val_eq_of_eq heq
          dsimp [last] at hv
          have := z.isLt
          omega
        have hmem_xs' : (⟨z.val, Nat.lt_succ_of_lt z.isLt⟩ : Fin (k + 1)) ∈ xs' := by
          simp only [xs', List.mem_filter, ne_eq, decide_eq_true_eq]
          exact ⟨hmem, hne_last⟩
        have hproj_eq : proj ⟨z.val, Nat.lt_succ_of_lt z.isLt⟩ = z := by
          simp only [proj, z.isLt, ↓reduceDIte]
        have hz_in_ys : z ∈ ys := by
          rw [← hproj_eq]
          exact List.mem_map.mpr ⟨⟨z.val, Nat.lt_succ_of_lt z.isLt⟩, hmem_xs', rfl⟩
        exact hz hz_in_ys
      · exact ⟨last, hlast⟩

/-- Every query log with `log.length < 2^256` leaves at least one unqueried salt in `SaltSpace`. -/
theorem exists_unqueried_salt {Prompt Digest : Type}
    (log : List (ROQuery Prompt Digest)) (hlt : log.length < 2 ^ 256) :
    ∃ s : SaltSpace, ¬ SaltQueried log s := by
  let qs : List SaltSpace := log.map ROQuery.salt
  have hqs_lt : qs.length < 2 ^ 256 := by
    simp only [qs, List.length_map]; exact hlt
  rcases exists_not_mem_fin qs hqs_lt with ⟨s, hs⟩
  refine ⟨s, ?_⟩
  rintro ⟨q, hq, hsq⟩
  exact hs (List.mem_map.mpr ⟨q, hq, hsq⟩)

/-- Every query log with `log.length + 1 < 2^256` leaves at least two distinct unqueried salts. -/
theorem exists_two_distinct_unqueried_salts {Prompt Digest : Type}
    (log : List (ROQuery Prompt Digest)) (hlt : log.length + 1 < 2 ^ 256) :
    ∃ s1 s2 : SaltSpace, s1 ≠ s2 ∧ ¬ SaltQueried log s1 ∧ ¬ SaltQueried log s2 := by
  let qs : List SaltSpace := log.map ROQuery.salt
  have hqs_lt1 : qs.length < 2 ^ 256 := by
    simp only [qs, List.length_map]; omega
  rcases exists_not_mem_fin qs hqs_lt1 with ⟨s1, hs1⟩
  have hqs_lt2 : (s1 :: qs).length < 2 ^ 256 := by
    simp only [List.length_cons, qs, List.length_map]; exact hlt
  rcases exists_not_mem_fin (s1 :: qs) hqs_lt2 with ⟨s2, hs2⟩
  have hne : s1 ≠ s2 := fun heq => hs2 (heq ▸ List.mem_cons_self)
  have hs2_not_qs : s2 ∉ qs := fun hmem => hs2 (List.mem_cons_of_mem s1 hmem)
  refine ⟨s1, s2, hne, ?_, ?_⟩
  · rintro ⟨q, hq, hsq⟩; exact hs1 (List.mem_map.mpr ⟨q, hq, hsq⟩)
  · rintro ⟨q, hq, hsq⟩; exact hs2_not_qs (List.mem_map.mpr ⟨q, hq, hsq⟩)

/-- Theorem 17c (Salted `embed_tree_root` Preimage Hiding & Session Unlinkability — Attack 13):
    In the random-oracle commitment model `embed_tree_root(p, s) = RO(p, s)` with a fresh secret
    256-bit `client_salt : Fin (2^256)`:
      (1) **Single-Session Preimage Hiding Bijection:** For ANY adversary query log `log`, ANY
          two prompts `p1, p2`, and ANY unqueried fresh salt `s` (`¬ SaltQueried log s`),
          `swapRO p1 p2 s` is an involution (bijection) on random oracles that preserves exact
          consistency with `log` (`ConsistentWith log (swapRO p1 p2 s ro) ↔ ConsistentWith log ro`)
          and maps `RO(p1, s)` to `(swapRO p1 p2 s RO)(p2, s)` — proving ZERO leakage of the prompt
          whenever `s` is not queried!
      (2) **Two-Session Unlinkability Bijection:** For ANY two sessions with independent unqueried
          fresh salts `s1 ≠ s2` (`¬ SaltQueried log s1`, `¬ SaltQueried log s2`) and ANY prompt
          pairs `(p1, p2)` and `(p1', p2')` (including same-prompt `(p, p)` vs distinct `(p1', p2')`!),
          `swapRO2 p1 p1' p2 p2' s1 s2` is a bijection preserving `ConsistentWith log` that maps
          `(RO(p1, s1), RO(p2, s2))` identically to `(RO'(p1', s1), RO'(p2', s2))` — proving two
          sessions with fresh independent salts are 100% unlinkable!
      (3) **Finite 256-Bit Salt-Space Existence & Query-Hit Bounds Tied to `log.length`:**
            - Whenever `log.length < 2^256`, there strictly EXISTS an unqueried salt `s : SaltSpace`
              (`¬ SaltQueried log s`);
            - Whenever `log.length + 1 < 2^256`, there strictly EXIST two distinct unqueried salts
              `s1 ≠ s2` (`¬ SaltQueried log s1 ∧ ¬ SaltQueried log s2`);
            - Whenever `log.length ≤ 2^128`, `log.length * 2^128 ≤ 2^256` (hit probability `≤ 2^{-128}`)
              and `2 * log.length + 1 < 2^256` (two-session union bound strictly `< 1`)!
      (4) **Genuine Attack-13 Separation (Why Deterministic Salt Fails vs. Fresh Secret Salt):**
            - **Preimage-hiding failure in 1 query (`log.length = 1`):** For ANY known/deterministic
              salt `sDet` and ANY two prompts `p1, p2` with `ro p1 sDet ≠ ro p2 sDet`, the 1-entry
              offline dictionary log `log = [⟨p1, sDet, ro p1 sDet⟩]` satisfies `log.length = 1`,
              `SaltQueried log sDet`, `ConsistentWith log ro`, and strictly BREAKS the hiding
              involution: `¬ ConsistentWith log (swapRO p1 p2 sDet ro)`!
            - **Unlinkability separation:** Repeating prompt `p` under deterministic salt `sDet`
              ALWAYS collides (`ro p sDet = ro p sDet`), whereas under ANY two distinct unqueried
              fresh salts `s1 ≠ s2` and ANY distinct digests `d1 ≠ d2`, there exists an oracle `ro'`
              preserving `ConsistentWith log` such that `ro' p s1 = d1 ≠ d2 = ro' p s2`! -/
theorem salted_embed_tree_root_preimage_hiding
    {Prompt Digest : Type} [DecidableEq Prompt] :
    -- (1) Single-session preimage hiding involution on consistent random oracles
    (∀ (log : List (ROQuery Prompt Digest)) (p1 p2 : Prompt) (s : SaltSpace),
      ¬ SaltQueried log s →
      Function.Bijective (swapRO (Digest := Digest) p1 p2 s) ∧
      (∀ ro : Prompt → SaltSpace → Digest,
        ConsistentWith log (swapRO p1 p2 s ro) ↔ ConsistentWith log ro) ∧
      (∀ ro : Prompt → SaltSpace → Digest,
        swapRO p1 p2 s ro p1 s = ro p2 s ∧ swapRO p1 p2 s ro p2 s = ro p1 s)) ∧
    -- (2) Two-session unlinkability bijection for independent unqueried salts `s1 ≠ s2`
    (∀ (log : List (ROQuery Prompt Digest)) (p1 p1' p2 p2' : Prompt) (s1 s2 : SaltSpace),
      s1 ≠ s2 → ¬ SaltQueried log s1 → ¬ SaltQueried log s2 →
      Function.Bijective (swapRO2 (Digest := Digest) p1 p1' p2 p2' s1 s2) ∧
      (∀ ro : Prompt → SaltSpace → Digest,
        ConsistentWith log (swapRO2 p1 p1' p2 p2' s1 s2 ro) ↔ ConsistentWith log ro) ∧
      (∀ ro : Prompt → SaltSpace → Digest,
        swapRO2 p1 p1' p2 p2' s1 s2 ro p1' s1 = ro p1 s1 ∧
        swapRO2 p1 p1' p2 p2' s1 s2 ro p2' s2 = ro p2 s2)) ∧
    -- (3) Finite `SaltSpace = Fin (2^256)` unqueried-salt existence & query-hit bounds tied to `log.length`
    ((∀ (log : List (ROQuery Prompt Digest)),
        log.length < 2 ^ 256 → ∃ s : SaltSpace, ¬ SaltQueried log s) ∧
     (∀ (log : List (ROQuery Prompt Digest)),
        log.length + 1 < 2 ^ 256 →
        ∃ s1 s2 : SaltSpace, s1 ≠ s2 ∧ ¬ SaltQueried log s1 ∧ ¬ SaltQueried log s2) ∧
     (∀ (log : List (ROQuery Prompt Digest)),
        log.length ≤ 2 ^ 128 →
        log.length * 2 ^ 128 ≤ 2 ^ 256 ∧ 2 * log.length + 1 < 2 ^ 256)) ∧
    -- (4) Genuine Attack-13 separation: 1-query hiding failure on `sDet` + fresh-salt unlinkability separation
    ((∀ (ro : Prompt → SaltSpace → Digest) (sDet : SaltSpace) (p1 p2 : Prompt),
        ro p1 sDet ≠ ro p2 sDet →
        let log : List (ROQuery Prompt Digest) := [⟨p1, sDet, ro p1 sDet⟩]
        log.length = 1 ∧
        SaltQueried log sDet ∧
        ConsistentWith log ro ∧
        ¬ ConsistentWith log (swapRO p1 p2 sDet ro)) ∧
     (∀ (log : List (ROQuery Prompt Digest)) (ro : Prompt → SaltSpace → Digest)
        (p : Prompt) (s1 s2 : SaltSpace) (d1 d2 : Digest),
        ConsistentWith log ro →
        s1 ≠ s2 → ¬ SaltQueried log s1 → ¬ SaltQueried log s2 → d1 ≠ d2 →
        ∃ ro' : Prompt → SaltSpace → Digest,
          ConsistentWith log ro' ∧ ro' p s1 = d1 ∧ ro' p s2 = d2 ∧ ro' p s1 ≠ ro' p s2)) := by
  refine ⟨?_, ?_, ?_, ?_⟩
  · intro log p1 p2 s hunq
    refine ⟨swapRO_bijective p1 p2 s, swapRO_preserves_consistent log p1 p2 s hunq, ?_⟩
    intro ro
    constructor
    · simp [swapRO]
    · unfold swapRO
      by_cases h21 : p2 = p1
      · subst h21; simp
      · simp [h21]
  · intro log p1 p1' p2 p2' s1 s2 hne hunq1 hunq2
    have hbij : Function.Bijective (swapRO2 (Digest := Digest) p1 p1' p2 p2' s1 s2) := by
      have hb1 := swapRO_bijective (Digest := Digest) p1 p1' s1
      have hb2 := swapRO_bijective (Digest := Digest) p2 p2' s2
      exact ⟨fun r1 r2 h => hb1.1 (hb2.1 h), fun y => by
        rcases hb2.2 y with ⟨z, hz⟩
        rcases hb1.2 z with ⟨x, hx⟩
        exact ⟨x, by simp [swapRO2, hx, hz]⟩⟩
    have hcons : ∀ ro, ConsistentWith log (swapRO2 p1 p1' p2 p2' s1 s2 ro) ↔ ConsistentWith log ro := by
      intro ro
      unfold swapRO2
      exact (swapRO_preserves_consistent log p2 p2' s2 hunq2 _).trans
            (swapRO_preserves_consistent log p1 p1' s1 hunq1 ro)
    have hevals : ∀ ro : Prompt → SaltSpace → Digest,
        swapRO2 p1 p1' p2 p2' s1 s2 ro p1' s1 = ro p1 s1 ∧
        swapRO2 p1 p1' p2 p2' s1 s2 ro p2' s2 = ro p2 s2 := by
      intro ro
      constructor
      · unfold swapRO2 swapRO
        simp only [hne, ↓reduceIte]
        by_cases h1 : p1' = p1
        · subst h1; simp
        · simp [h1]
      · unfold swapRO2 swapRO
        have hne' : s2 ≠ s1 := Ne.symm hne
        by_cases h2 : p2' = p2
        · subst h2; simp [hne']
        · simp [h2, hne']
    exact ⟨hbij, hcons, hevals⟩
  · refine ⟨exists_unqueried_salt, exists_two_distinct_unqueried_salts, ?_⟩
    intro log hle
    have hmul : log.length * 2 ^ 128 ≤ 2 ^ 256 := by
      calc log.length * 2 ^ 128 ≤ 2 ^ 128 * 2 ^ 128 := Nat.mul_le_mul_right (2 ^ 128) hle
        _ = 2 ^ 256 := by decide
    have hlt2 : 2 * log.length + 1 < 2 ^ 256 := by
      have h128 : 2 * 2 ^ 128 + 1 < 2 ^ 256 := by decide
      omega
    exact ⟨hmul, hlt2⟩
  · refine ⟨?_, ?_⟩
    · intro ro sDet p1 p2 hne
      dsimp only
      refine ⟨rfl, ⟨⟨p1, sDet, ro p1 sDet⟩, List.mem_cons_self, rfl⟩, ?_, ?_⟩
      · intro q hq
        rcases List.mem_singleton.mp hq with rfl
        rfl
      · intro hcons_swap
        have hq := hcons_swap ⟨p1, sDet, ro p1 sDet⟩ List.mem_cons_self
        have hswap : swapRO p1 p2 sDet ro p1 sDet = ro p2 sDet := by simp [swapRO]
        rw [hswap] at hq
        exact hne hq.symm
    · intro log ro p s1 s2 d1 d2 hcons hne hunq1 hunq2 hdne
      let ro' := reprogramRO2 p s1 d1 s2 d2 ro
      refine ⟨ro', ?_, ?_, ?_, ?_⟩
      · intro q hq
        have hq1 : q.salt ≠ s1 := fun h => hunq1 ⟨q, hq, h⟩
        have hq2 : q.salt ≠ s2 := fun h => hunq2 ⟨q, hq, h⟩
        have hro := hcons q hq
        simpa [ro', reprogramRO2, hq1, hq2] using hro
      · simp [ro', reprogramRO2]
      · have hne' : s2 ≠ s1 := Ne.symm hne
        simp [ro', reprogramRO2, hne']
      · have hne' : s2 ≠ s1 := Ne.symm hne
        simp [ro', reprogramRO2, hne', hdne]

end SpotZK.ZeroKnowledgePrivacy
