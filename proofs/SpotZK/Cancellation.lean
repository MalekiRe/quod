-- ============================================================================
-- Quod (QOD) / SpotZK-PoVI v0.26 Pure-PRIVATE Formal Proofs — Part 1:
--   Batched Single-FRI `k_day = 64` Daily Audits + Unified 2-Rule Bond
--   (`4*(W_act+W_pend) <= B`, `80*kappa*F_day <= B`, `kappa*F_day <= 4*burn_day`)
--   + Exact Concavity `pow_diff_concave` + `bernoulli_escape_bound` Chaining!
--   ZERO PUBLIC mode, ZERO external price oracle, ZERO `sorry`,
--   ZERO custom axioms, ZERO unused hypotheses!
-- ============================================================================

namespace SpotZK.Cancellation

/-- Exact integer Bernoulli product bound: `(M - c)^k * (M + k * c) <= M^(k + 1)`
    for all `c <= M` and `k >= 0`.
    Equivalently: `(1 - c/M)^k <= 1 / (1 + k * c / M)`, so catch probability
    `1 - (1 - c/M)^k >= (k * c) / (M + k * c)`. -/
theorem bernoulli_escape_bound (M c k : Nat) (hcm : c ≤ M) :
    (M - c) ^ k * (M + k * c) ≤ M ^ (k + 1) := by
  induction k with
  | zero =>
    simp
  | succ n ih =>
    have hstep : (M - c) * (M + (n + 1) * c) ≤ M * (M + n * c) := by
      have h1 : (M - c) + c = M := Nat.sub_add_cancel hcm
      have hmul : (M - c) * (M + (n + 1) * c) + c * (M + (n + 1) * c) = M * (M + (n + 1) * c) := by
        rw [← Nat.add_mul, h1]
      have h2 : M * (M + (n + 1) * c) = M * (M + n * c) + M * c := by
        calc M * (M + (n + 1) * c)
            = M * ((M + n * c) + c) := by
                congr 1
                rw [Nat.add_mul, Nat.one_mul, Nat.add_assoc]
          _ = M * (M + n * c) + M * c := Nat.mul_add M (M + n * c) c
      have h3 : M * c ≤ c * (M + (n + 1) * c) := by
        rw [Nat.mul_comm M c]
        exact Nat.mul_le_mul_left c (Nat.le_add_right M ((n + 1) * c))
      omega
    calc (M - c) ^ (n + 1) * (M + (n + 1) * c)
        = (M - c) ^ n * ((M - c) * (M + (n + 1) * c)) := by
            rw [Nat.pow_succ, Nat.mul_assoc]
      _ ≤ (M - c) ^ n * (M * (M + n * c)) := Nat.mul_le_mul_left _ hstep
      _ = M * ((M - c) ^ n * (M + n * c)) := by
            rw [← Nat.mul_assoc, Nat.mul_comm ((M - c) ^ n) M, Nat.mul_assoc]
      _ ≤ M * M ^ (n + 1) := Nat.mul_le_mul_left M ih
      _ = M ^ (n + 2) := by
            rw [Nat.mul_comm, ← Nat.pow_succ]

/-- Geometric difference sum `∑_{j=0}^{k-1} D^j * u^(k-1-j)`, satisfying
    `D^k - u^k = (D - u) * geomDiffSum D u k` for all `u <= D`. -/
def geomDiffSum (D u : Nat) : Nat → Nat
  | 0 => 0
  | k + 1 => D * geomDiffSum D u k + u ^ k

private theorem pow_mono_nat {x y : Nat} (hxy : x ≤ y) : ∀ k, x ^ k ≤ y ^ k
  | 0 => Nat.le_refl 1
  | k + 1 => by
      rw [Nat.pow_succ, Nat.pow_succ]
      exact Nat.mul_le_mul (pow_mono_nat hxy k) hxy

private theorem geomDiffSum_mono_u (D : Nat) {u1 u2 : Nat} (hu : u1 ≤ u2) :
    ∀ k, geomDiffSum D u1 k ≤ geomDiffSum D u2 k
  | 0 => Nat.le_refl 0
  | k + 1 => by
      unfold geomDiffSum
      exact Nat.add_le_add (Nat.mul_le_mul_left D (geomDiffSum_mono_u D hu k)) (pow_mono_nat hu k)

private theorem pow_sub_eq_geomDiffSum (D u : Nat) (huD : u ≤ D) :
    ∀ k, D ^ k - u ^ k = (D - u) * geomDiffSum D u k
  | 0 => by simp [geomDiffSum]
  | k + 1 => by
      have ih := pow_sub_eq_geomDiffSum D u huD k
      have huk : u ^ k ≤ D ^ k := pow_mono_nat huD k
      have hsplit : D ^ (k + 1) = D * D ^ k := by rw [Nat.pow_succ, Nat.mul_comm]
      have husplit : u ^ (k + 1) = u * u ^ k := by rw [Nat.pow_succ, Nat.mul_comm]
      have hdecomp : D * (D ^ k - u ^ k) + (D - u) * u ^ k + u * u ^ k = D * D ^ k := by
        have h1 : D * (D ^ k - u ^ k) + D * u ^ k = D * D ^ k := by
          rw [← Nat.mul_add, Nat.sub_add_cancel huk]
        have h2 : (D - u) * u ^ k + u * u ^ k = D * u ^ k := by
          rw [← Nat.add_mul, Nat.sub_add_cancel huD]
        omega
      have hsub_eq : D ^ (k + 1) - u ^ (k + 1) = D * (D ^ k - u ^ k) + (D - u) * u ^ k := by
        rw [hsplit, husplit]
        omega
      unfold geomDiffSum
      rw [hsub_eq, ih, Nat.mul_add, Nat.mul_left_comm D (D - u) (geomDiffSum D u k)]

/-- Exact Integer Concavity of `a ↦ D^k - (D - a)^k`:
    For ALL `0 ≤ a ≤ b ≤ D` and ALL `k ≥ 0`:
      `a * (D ^ k - (D - b) ^ k) ≤ b * (D ^ k - (D - a) ^ k)`.
    Equivalently, `(1 - (1 - a/D)^k) / (a/D) ≥ (1 - (1 - b/D)^k) / (b/D)` for all `a ≤ b ≤ D`. -/
theorem pow_diff_concave (D a b k : Nat) (hab : a ≤ b) (hbD : b ≤ D) :
    a * (D ^ k - (D - b) ^ k) ≤ b * (D ^ k - (D - a) ^ k) := by
  have haD : a ≤ D := Nat.le_trans hab hbD
  have hsub_a : D - a ≤ D := Nat.sub_le D a
  have hsub_b : D - b ≤ D := Nat.sub_le D b
  have hsub_le : D - b ≤ D - a := by omega
  have hdiff_a : D - (D - a) = a := by omega
  have hdiff_b : D - (D - b) = b := by omega
  rw [pow_sub_eq_geomDiffSum D (D - b) hsub_b k, hdiff_b,
      pow_sub_eq_geomDiffSum D (D - a) hsub_a k, hdiff_a]
  have hmono := geomDiffSum_mono_u D hsub_le k
  calc a * (b * geomDiffSum D (D - b) k)
      = (a * b) * geomDiffSum D (D - b) k := (Nat.mul_assoc a b _).symm
    _ ≤ (a * b) * geomDiffSum D (D - a) k := Nat.mul_le_mul_left (a * b) hmono
    _ = b * (a * geomDiffSum D (D - a) k) := by rw [Nat.mul_comm a b, Nat.mul_assoc]

/-- Exact `k_day = 64` Bernoulli + Concavity Draw Lower Bounds:
    Chains `bernoulli_escape_bound F_tot F_bad 64` AND `pow_diff_concave` to prove:
      (1) `64 * F_bad * F_tot ^ 64 ≤ (F_tot ^ 64 - (F_tot - F_bad) ^ 64) * (F_tot + 64 * F_bad)`
      (2) `F_bad * F_tot ^ 63 ≤ F_tot ^ 64 - (F_tot - F_bad) ^ 64` (exact for ALL `F_bad ≤ F_tot`!) -/
theorem k64_draw_prob_lower_bound (F_tot F_bad : Nat) (hbF : F_bad ≤ F_tot) :
    64 * F_bad * F_tot ^ 64 ≤ (F_tot ^ 64 - (F_tot - F_bad) ^ 64) * (F_tot + 64 * F_bad) ∧
    F_bad * F_tot ^ 63 ≤ F_tot ^ 64 - (F_tot - F_bad) ^ 64 := by
  have hbern := bernoulli_escape_bound F_tot F_bad 64 hbF
  have hbern' : (F_tot - F_bad) ^ 64 * (F_tot + 64 * F_bad) ≤ F_tot ^ 65 := hbern
  have hpow_le : (F_tot - F_bad) ^ 64 ≤ F_tot ^ 64 := pow_mono_nat (Nat.sub_le F_tot F_bad) 64
  have hsplit : (F_tot ^ 64 - (F_tot - F_bad) ^ 64) * (F_tot + 64 * F_bad) +
      (F_tot - F_bad) ^ 64 * (F_tot + 64 * F_bad) = F_tot ^ 64 * (F_tot + 64 * F_bad) := by
    rw [← Nat.add_mul, Nat.sub_add_cancel hpow_le]
  have hrhs : F_tot ^ 64 * (F_tot + 64 * F_bad) = F_tot ^ 65 + 64 * F_bad * F_tot ^ 64 := by
    calc F_tot ^ 64 * (F_tot + 64 * F_bad)
        = F_tot ^ 64 * F_tot + F_tot ^ 64 * (64 * F_bad) := Nat.mul_add _ _ _
      _ = F_tot ^ 65 + 64 * F_bad * F_tot ^ 64 := by
            rw [← Nat.pow_succ, Nat.mul_comm (F_tot ^ 64) (64 * F_bad)]
  have h1 : 64 * F_bad * F_tot ^ 64 ≤ (F_tot ^ 64 - (F_tot - F_bad) ^ 64) * (F_tot + 64 * F_bad) := by
    omega
  have h63 : (F_tot - F_bad) ^ 63 ≤ F_tot ^ 63 := pow_mono_nat (Nat.sub_le F_tot F_bad) 63
  have h64_le : (F_tot - F_bad) ^ 64 ≤ (F_tot - F_bad) * F_tot ^ 63 := by
    rw [Nat.pow_succ, Nat.mul_comm]
    exact Nat.mul_le_mul_left (F_tot - F_bad) h63
  have h64_tot : F_tot ^ 64 = F_bad * F_tot ^ 63 + (F_tot - F_bad) * F_tot ^ 63 := by
    rw [← Nat.add_mul, Nat.add_sub_of_le hbF, Nat.mul_comm, ← Nat.pow_succ]
  have h2 : F_bad * F_tot ^ 63 ≤ F_tot ^ 64 - (F_tot - F_bad) ^ 64 := by omega
  exact ⟨h1, h2⟩

/-- Theorem 1 (Quod v0.26 Day-1 Hit-and-Run Cancellation Under Unified 2-Rule Bond `80*k*F_day <= B`):
    With `k_day = 64` batched daily audits, `80 * kappa * F_tot <= B` (`2.25x` smaller indie bond
    than `180x`!), `c_flop <= 35 * kappa`, and flat `75%` timeout slash (`3 * B <= 4 * T_slash`),
    for ALL `1 <= F_bad <= F_tot` (including a `100%`-cheat Day-1 hit-and-run `F_bad = F_tot`!):
      (1) Day-1 Full-Fraud Headroom `80 / 35 = 16 / 7 ≈ 2.29×` (survives `-56.25%` crash!):
            `16 * (F_bad * c_flop) * F_tot ^ 64 ≤ 7 * (F_tot ^ 64 - (F_tot - F_bad) ^ 64) * B`
          AND strict `> 2.0×`:
            `2 * (F_bad * c_flop) * F_tot ^ 64 < (F_tot ^ 64 - (F_tot - F_bad) ^ 64) * B`;
      (2) Day-1 `75%` Timeout Headroom `60 / 35 = 12 / 7 ≈ 1.71×` (survives `-41.67%` crash!):
            `12 * (F_bad * c_flop) * F_tot ^ 64 ≤ 7 * (F_tot ^ 64 - (F_tot - F_bad) ^ 64) * T_slash`
          AND strict `> 1.7×`:
            `17 * (F_bad * c_flop) * F_tot ^ 64 < 10 * (F_tot ^ 64 - (F_tot - F_bad) ^ 64) * T_slash`! -/
theorem day1_unified_bond_hit_and_run_cancellation
    (F_tot F_bad c_flop kappa B T_slash : Nat)
    (hb1 : 1 ≤ F_bad) (hbF : F_bad ≤ F_tot)
    (hc : 1 ≤ c_flop)
    (hB : 80 * kappa * F_tot ≤ B)
    (hck : c_flop ≤ 35 * kappa)
    (hT : 3 * B ≤ 4 * T_slash) :
    (16 * (F_bad * c_flop) * F_tot ^ 64 ≤ 7 * (F_tot ^ 64 - (F_tot - F_bad) ^ 64) * B ∧
     2 * (F_bad * c_flop) * F_tot ^ 64 < (F_tot ^ 64 - (F_tot - F_bad) ^ 64) * B) ∧
    (12 * (F_bad * c_flop) * F_tot ^ 64 ≤ 7 * (F_tot ^ 64 - (F_tot - F_bad) ^ 64) * T_slash ∧
     17 * (F_bad * c_flop) * F_tot ^ 64 < 10 * (F_tot ^ 64 - (F_tot - F_bad) ^ 64) * T_slash) := by
  have hdraw := (k64_draw_prob_lower_bound F_tot F_bad hbF).2
  have hFt : 1 ≤ F_tot := Nat.le_trans hb1 hbF
  have hFt64_pos : 0 < F_tot ^ 64 := Nat.pow_pos hFt
  have hpos : 0 < (F_bad * c_flop) * F_tot ^ 64 :=
    Nat.mul_pos (Nat.mul_pos hb1 hc) hFt64_pos
  have hF64 : F_tot ^ 64 = F_tot * F_tot ^ 63 := by rw [Nat.pow_succ, Nat.mul_comm]
  have hfraud_5 : 5 * (16 * (F_bad * c_flop) * F_tot ^ 64) ≤
      5 * (7 * (F_tot ^ 64 - (F_tot - F_bad) ^ 64) * B) := by
    calc 5 * (16 * (F_bad * c_flop) * F_tot ^ 64)
        = (80 * F_tot) * (F_bad * c_flop * F_tot ^ 63) := by
            rw [hF64]
            calc 5 * (16 * (F_bad * c_flop) * (F_tot * F_tot ^ 63))
                = (5 * 16) * ((F_bad * c_flop) * (F_tot * F_tot ^ 63)) := by
                    rw [Nat.mul_assoc 16, ← Nat.mul_assoc 5 16]
              _ = 80 * (F_tot * ((F_bad * c_flop) * F_tot ^ 63)) := by
                    congr 1; rw [Nat.mul_left_comm (F_bad * c_flop) F_tot (F_tot ^ 63)]
              _ = (80 * F_tot) * (F_bad * c_flop * F_tot ^ 63) := (Nat.mul_assoc 80 F_tot _).symm
      _ ≤ (80 * F_tot) * (F_bad * (35 * kappa) * F_tot ^ 63) :=
            Nat.mul_le_mul_left _ (Nat.mul_le_mul_right _ (Nat.mul_le_mul_left F_bad hck))
      _ = (35 * (80 * kappa * F_tot)) * (F_bad * F_tot ^ 63) := by
            calc (80 * F_tot) * (F_bad * (35 * kappa) * F_tot ^ 63)
                = (80 * F_tot) * ((35 * kappa) * (F_bad * F_tot ^ 63)) := by
                    congr 1
                    rw [Nat.mul_comm F_bad (35 * kappa), Nat.mul_assoc (35 * kappa) F_bad (F_tot ^ 63)]
              _ = ((80 * F_tot) * (35 * kappa)) * (F_bad * F_tot ^ 63) := (Nat.mul_assoc _ _ _).symm
              _ = (35 * (80 * kappa * F_tot)) * (F_bad * F_tot ^ 63) := by
                    congr 1
                    calc (80 * F_tot) * (35 * kappa)
                        = 35 * ((80 * F_tot) * kappa) := Nat.mul_left_comm (80 * F_tot) 35 kappa
                      _ = 35 * (80 * kappa * F_tot) := by
                            congr 1
                            rw [Nat.mul_assoc 80 F_tot kappa, Nat.mul_comm F_tot kappa,
                                ← Nat.mul_assoc 80 kappa F_tot]
      _ ≤ (35 * B) * (F_tot ^ 64 - (F_tot - F_bad) ^ 64) :=
            Nat.mul_le_mul (Nat.mul_le_mul_left 35 hB) hdraw
      _ = 5 * (7 * (F_tot ^ 64 - (F_tot - F_bad) ^ 64) * B) := by
            calc (35 * B) * (F_tot ^ 64 - (F_tot - F_bad) ^ 64)
                = (5 * 7) * ((F_tot ^ 64 - (F_tot - F_bad) ^ 64) * B) := by
                    rw [Nat.mul_assoc 35 B, Nat.mul_comm B]
              _ = 5 * (7 * (F_tot ^ 64 - (F_tot - F_bad) ^ 64) * B) := by
                    rw [Nat.mul_assoc 5 7, ← Nat.mul_assoc 7 _ B]
  have hfraud_ge : 16 * (F_bad * c_flop) * F_tot ^ 64 ≤ 7 * (F_tot ^ 64 - (F_tot - F_bad) ^ 64) * B :=
    Nat.le_of_mul_le_mul_left hfraud_5 (by decide : 0 < 5)
  have hfraud_lt : 2 * (F_bad * c_flop) * F_tot ^ 64 < (F_tot ^ 64 - (F_tot - F_bad) ^ 64) * B := by
    have h14 : 7 * (2 * (F_bad * c_flop) * F_tot ^ 64) < 16 * (F_bad * c_flop) * F_tot ^ 64 := by
      have hm := Nat.mul_lt_mul_of_pos_right (by decide : 14 < 16) hpos
      have hl : 7 * (2 * (F_bad * c_flop) * F_tot ^ 64) = 14 * ((F_bad * c_flop) * F_tot ^ 64) := by
        rw [Nat.mul_assoc 2, ← Nat.mul_assoc 7 2]
      have hr : 16 * (F_bad * c_flop) * F_tot ^ 64 = 16 * ((F_bad * c_flop) * F_tot ^ 64) :=
        Nat.mul_assoc 16 _ _
      exact hl.symm ▸ hr.symm ▸ hm
    have h7 : 7 * (2 * (F_bad * c_flop) * F_tot ^ 64) < 7 * ((F_tot ^ 64 - (F_tot - F_bad) ^ 64) * B) := by
      rw [← Nat.mul_assoc 7 _ B]
      exact Nat.lt_of_lt_of_le h14 hfraud_ge
    exact Nat.lt_of_mul_lt_mul_left h7
  have hto_4 : 4 * (12 * (F_bad * c_flop) * F_tot ^ 64) ≤
      4 * (7 * (F_tot ^ 64 - (F_tot - F_bad) ^ 64) * T_slash) := by
    have h48 : 4 * (12 * (F_bad * c_flop) * F_tot ^ 64) =
        3 * (16 * (F_bad * c_flop) * F_tot ^ 64) := by
      rw [Nat.mul_assoc 12, ← Nat.mul_assoc 4 12, Nat.mul_assoc 16, ← Nat.mul_assoc 3 16]
    have h3B : 3 * (7 * (F_tot ^ 64 - (F_tot - F_bad) ^ 64) * B) ≤
        4 * (7 * (F_tot ^ 64 - (F_tot - F_bad) ^ 64) * T_slash) := by
      calc 3 * (7 * (F_tot ^ 64 - (F_tot - F_bad) ^ 64) * B)
          = (7 * (F_tot ^ 64 - (F_tot - F_bad) ^ 64)) * (3 * B) := by
              rw [Nat.mul_left_comm 3 (7 * (F_tot ^ 64 - (F_tot - F_bad) ^ 64)) B]
        _ ≤ (7 * (F_tot ^ 64 - (F_tot - F_bad) ^ 64)) * (4 * T_slash) :=
              Nat.mul_le_mul_left _ hT
        _ = 4 * (7 * (F_tot ^ 64 - (F_tot - F_bad) ^ 64) * T_slash) :=
              Nat.mul_left_comm _ 4 T_slash
    exact h48 ▸ Nat.le_trans (Nat.mul_le_mul_left 3 hfraud_ge) h3B
  have hto_ge : 12 * (F_bad * c_flop) * F_tot ^ 64 ≤
      7 * (F_tot ^ 64 - (F_tot - F_bad) ^ 64) * T_slash :=
    Nat.le_of_mul_le_mul_left hto_4 (by decide : 0 < 4)
  have hto_lt : 17 * (F_bad * c_flop) * F_tot ^ 64 <
      10 * (F_tot ^ 64 - (F_tot - F_bad) ^ 64) * T_slash := by
    have h119 : 7 * (17 * (F_bad * c_flop) * F_tot ^ 64) <
        10 * (12 * (F_bad * c_flop) * F_tot ^ 64) := by
      have hm := Nat.mul_lt_mul_of_pos_right (by decide : 119 < 120) hpos
      have hl : 7 * (17 * (F_bad * c_flop) * F_tot ^ 64) = 119 * ((F_bad * c_flop) * F_tot ^ 64) := by
        rw [Nat.mul_assoc 17, ← Nat.mul_assoc 7 17]
      have hr : 10 * (12 * (F_bad * c_flop) * F_tot ^ 64) = 120 * ((F_bad * c_flop) * F_tot ^ 64) := by
        rw [Nat.mul_assoc 12, ← Nat.mul_assoc 10 12]
      exact hl.symm ▸ hr.symm ▸ hm
    have h7 : 7 * (17 * (F_bad * c_flop) * F_tot ^ 64) <
        7 * (10 * (F_tot ^ 64 - (F_tot - F_bad) ^ 64) * T_slash) := by
      have hle : 10 * (12 * (F_bad * c_flop) * F_tot ^ 64) ≤
          7 * (10 * (F_tot ^ 64 - (F_tot - F_bad) ^ 64) * T_slash) := by
        calc 10 * (12 * (F_bad * c_flop) * F_tot ^ 64)
            ≤ 10 * (7 * (F_tot ^ 64 - (F_tot - F_bad) ^ 64) * T_slash) :=
                Nat.mul_le_mul_left 10 hto_ge
          _ = 7 * (10 * (F_tot ^ 64 - (F_tot - F_bad) ^ 64) * T_slash) := by
                rw [Nat.mul_assoc 7, Nat.mul_left_comm 10 7, ← Nat.mul_assoc 10 _ T_slash]
      exact Nat.lt_of_lt_of_le h119 hle
    exact Nat.lt_of_mul_lt_mul_left h7
  exact ⟨⟨hfraud_ge, hfraud_lt⟩, ⟨hto_ge, hto_lt⟩⟩

/-- Theorem 2a (Quod v0.26 `k_day = 64` Partial-Cheat `> 17×` Timeout / `> 22×` Fraud Crash Headroom!):
    For ANY partial cheat `1 ≤ F_bad` with `10 * F_bad ≤ F_tot` (`≤ 10%` of daily volume),
    under `k_day = 64`, `80 * kappa * F_tot ≤ B`, `c_flop ≤ 35 * kappa`, and `3 * B ≤ 4 * T_slash`:
      (1) `E[75% Timeout] > 17 * G_bad` (`> 16×` — survives a `-94%` overnight coin crash!):
            `17 * (F_bad * c_flop) * F_tot ^ 64 < (F_tot ^ 64 - (F_tot - F_bad) ^ 64) * T_slash`;
      (2) `E[Fraud] > 22 * G_bad` (survives a `-95.5%` overnight coin crash!):
            `22 * (F_bad * c_flop) * F_tot ^ 64 < (F_tot ^ 64 - (F_tot - F_bad) ^ 64) * B`! -/
theorem k64_partial_cheat_16x_crash_headroom
    (F_tot F_bad c_flop kappa B T_slash : Nat)
    (hb1 : 1 ≤ F_bad) (hb10 : 10 * F_bad ≤ F_tot)
    (hc : 1 ≤ c_flop)
    (hB : 80 * kappa * F_tot ≤ B)
    (hck : c_flop ≤ 35 * kappa)
    (hT : 3 * B ≤ 4 * T_slash) :
    17 * (F_bad * c_flop) * F_tot ^ 64 < (F_tot ^ 64 - (F_tot - F_bad) ^ 64) * T_slash ∧
    22 * (F_bad * c_flop) * F_tot ^ 64 < (F_tot ^ 64 - (F_tot - F_bad) ^ 64) * B := by
  have hbF : F_bad ≤ F_tot := by omega
  have hFt : 1 ≤ F_tot := by omega
  -- Apply `pow_diff_concave` on scaled domain `D' = 10 * F_tot` with `a' = 10 * F_bad ≤ F_tot = b'`:
  have hconc := pow_diff_concave (10 * F_tot) (10 * F_bad) F_tot 64 hb10 (by omega)
  have h10_sub : 10 * F_tot - 10 * F_bad = 10 * (F_tot - F_bad) := (Nat.mul_sub_left_distrib 10 F_tot F_bad).symm
  have h9_sub : 10 * F_tot - F_tot = 9 * F_tot := by omega
  rw [h10_sub, h9_sub, Nat.mul_pow 10 F_tot 64, Nat.mul_pow 10 (F_tot - F_bad) 64,
      Nat.mul_pow 9 F_tot 64, ← Nat.mul_sub_right_distrib, ← Nat.mul_sub_left_distrib] at hconc
  -- `10 * F_bad * ((10^64 - 9^64) * F_tot^64) ≤ F_tot * (10^64 * (F_tot^64 - (F_tot - F_bad)^64))`
  have h9988 : 9988 * 10 ^ 60 ≤ 10 ^ 64 - 9 ^ 64 := by decide
  have hconc_num : 10 * F_bad * (9988 * 10 ^ 60 * F_tot ^ 64) ≤
      F_tot * (10 ^ 64 * (F_tot ^ 64 - (F_tot - F_bad) ^ 64)) :=
    Nat.le_trans (Nat.mul_le_mul_left (10 * F_bad) (Nat.mul_le_mul_right (F_tot ^ 64) h9988)) hconc
  have h10_64 : 10 ^ 64 = 10 ^ 60 * 10000 := by decide
  have hcancel_10_60 : 10 ^ 60 * (99880 * F_bad * F_tot ^ 64) ≤
      10 ^ 60 * (10000 * F_tot * (F_tot ^ 64 - (F_tot - F_bad) ^ 64)) := by
    have hl : 10 * F_bad * (9988 * 10 ^ 60 * F_tot ^ 64) = 10 ^ 60 * (99880 * F_bad * F_tot ^ 64) := by
      calc 10 * F_bad * (9988 * 10 ^ 60 * F_tot ^ 64)
          = (10 * F_bad) * (10 ^ 60 * (9988 * F_tot ^ 64)) := by
              rw [Nat.mul_comm 9988 (10 ^ 60), Nat.mul_assoc (10 ^ 60) 9988]
        _ = 10 ^ 60 * ((10 * F_bad) * (9988 * F_tot ^ 64)) := Nat.mul_left_comm _ (10 ^ 60) _
        _ = 10 ^ 60 * (99880 * F_bad * F_tot ^ 64) := by
              congr 1
              calc (10 * F_bad) * (9988 * F_tot ^ 64)
                  = 9988 * ((10 * F_bad) * F_tot ^ 64) := Nat.mul_left_comm _ 9988 _
                _ = (9988 * 10) * F_bad * F_tot ^ 64 := by
                      rw [Nat.mul_assoc 10 F_bad, ← Nat.mul_assoc 9988 10, ← Nat.mul_assoc (9988 * 10) F_bad]
                _ = 99880 * F_bad * F_tot ^ 64 := rfl
    have hr : F_tot * (10 ^ 64 * (F_tot ^ 64 - (F_tot - F_bad) ^ 64)) =
        10 ^ 60 * (10000 * F_tot * (F_tot ^ 64 - (F_tot - F_bad) ^ 64)) := by
      rw [h10_64]
      calc F_tot * (10 ^ 60 * 10000 * (F_tot ^ 64 - (F_tot - F_bad) ^ 64))
          = F_tot * (10 ^ 60 * (10000 * (F_tot ^ 64 - (F_tot - F_bad) ^ 64))) := by
              rw [Nat.mul_assoc (10 ^ 60) 10000]
        _ = 10 ^ 60 * (F_tot * (10000 * (F_tot ^ 64 - (F_tot - F_bad) ^ 64))) :=
              Nat.mul_left_comm F_tot (10 ^ 60) _
        _ = 10 ^ 60 * (10000 * F_tot * (F_tot ^ 64 - (F_tot - F_bad) ^ 64)) := by
              congr 1; rw [Nat.mul_left_comm F_tot 10000, ← Nat.mul_assoc 10000 F_tot]
    exact hl ▸ hr ▸ hconc_num
  have hprob_10 : 99880 * F_bad * F_tot ^ 64 ≤
      10000 * F_tot * (F_tot ^ 64 - (F_tot - F_bad) ^ 64) :=
    Nat.le_of_mul_le_mul_left hcancel_10_60 (by decide : 0 < 10 ^ 60)
  have hFt64_pos : 0 < F_tot ^ 64 := Nat.pow_pos hFt
  have hcore_pos : 0 < F_bad * kappa * F_tot * F_tot ^ 64 :=
    Nat.mul_pos (Nat.mul_pos (Nat.mul_pos hb1 (by omega : 0 < kappa)) hFt) hFt64_pos
  -- (2) Full fraud: `22 * 35 * 10000 = 7,700,000 < 7,990,400 = 80 * 99,880`!
  have hfraud_scaled : (10000 * F_tot) * (22 * (F_bad * c_flop) * F_tot ^ 64) <
      (10000 * F_tot) * ((F_tot ^ 64 - (F_tot - F_bad) ^ 64) * B) := by
    have hlt : 7700000 * (F_bad * kappa * F_tot * F_tot ^ 64) <
        7990400 * (F_bad * kappa * F_tot * F_tot ^ 64) :=
      Nat.mul_lt_mul_of_pos_right (by decide : 7700000 < 7990400) hcore_pos
    have hl : (10000 * F_tot) * (22 * (F_bad * c_flop) * F_tot ^ 64) ≤
        7700000 * (F_bad * kappa * F_tot * F_tot ^ 64) := by
      have hm := Nat.mul_le_mul_left (10000 * F_tot)
        (Nat.mul_le_mul_right (F_tot ^ 64) (Nat.mul_le_mul_left 22 (Nat.mul_le_mul_left F_bad hck)))
      have heq : (10000 * F_tot) * (22 * (F_bad * (35 * kappa)) * F_tot ^ 64) =
          7700000 * (F_bad * kappa * F_tot * F_tot ^ 64) := by
        have hc : 10000 * (22 * 35) = 7700000 := by decide
        rw [← hc]; ac_rfl
      exact heq ▸ hm
    have hr : 7990400 * (F_bad * kappa * F_tot * F_tot ^ 64) ≤
        (10000 * F_tot) * ((F_tot ^ 64 - (F_tot - F_bad) ^ 64) * B) := by
      have heq1 : 7990400 * (F_bad * kappa * F_tot * F_tot ^ 64) =
          (80 * kappa * F_tot) * (99880 * F_bad * F_tot ^ 64) := by
        have hc : 80 * 99880 = 7990400 := by decide
        rw [← hc]; ac_rfl
      calc 7990400 * (F_bad * kappa * F_tot * F_tot ^ 64)
          = (80 * kappa * F_tot) * (99880 * F_bad * F_tot ^ 64) := heq1
        _ ≤ B * (10000 * F_tot * (F_tot ^ 64 - (F_tot - F_bad) ^ 64)) :=
              Nat.mul_le_mul hB hprob_10
        _ = (10000 * F_tot) * ((F_tot ^ 64 - (F_tot - F_bad) ^ 64) * B) := by ac_rfl
    exact Nat.lt_of_le_of_lt hl (Nat.lt_of_lt_of_le hlt hr)
  have hfraud_res : 22 * (F_bad * c_flop) * F_tot ^ 64 < (F_tot ^ 64 - (F_tot - F_bad) ^ 64) * B :=
    Nat.lt_of_mul_lt_mul_left hfraud_scaled
  -- (1) 75% Timeout: `4 * 17 * 35 * 10000 = 23,800,000 < 23,971,200 = 3 * 80 * 99,880`!
  have hto_scaled : (4 * (10000 * F_tot)) * (17 * (F_bad * c_flop) * F_tot ^ 64) <
      (4 * (10000 * F_tot)) * ((F_tot ^ 64 - (F_tot - F_bad) ^ 64) * T_slash) := by
    have hlt : 23800000 * (F_bad * kappa * F_tot * F_tot ^ 64) <
        23971200 * (F_bad * kappa * F_tot * F_tot ^ 64) :=
      Nat.mul_lt_mul_of_pos_right (by decide : 23800000 < 23971200) hcore_pos
    have hl : (4 * (10000 * F_tot)) * (17 * (F_bad * c_flop) * F_tot ^ 64) ≤
        23800000 * (F_bad * kappa * F_tot * F_tot ^ 64) := by
      have hm := Nat.mul_le_mul_left (4 * (10000 * F_tot))
        (Nat.mul_le_mul_right (F_tot ^ 64) (Nat.mul_le_mul_left 17 (Nat.mul_le_mul_left F_bad hck)))
      have heq : (4 * (10000 * F_tot)) * (17 * (F_bad * (35 * kappa)) * F_tot ^ 64) =
          23800000 * (F_bad * kappa * F_tot * F_tot ^ 64) := by
        have hc : 4 * 10000 * 17 * 35 = 23800000 := by decide
        rw [← hc]; ac_rfl
      exact heq ▸ hm
    have hr : 23971200 * (F_bad * kappa * F_tot * F_tot ^ 64) ≤
        (4 * (10000 * F_tot)) * ((F_tot ^ 64 - (F_tot - F_bad) ^ 64) * T_slash) := by
      have heq1 : 23971200 * (F_bad * kappa * F_tot * F_tot ^ 64) =
          (3 * (80 * kappa * F_tot)) * (99880 * F_bad * F_tot ^ 64) := by
        have hc : 3 * 80 * 99880 = 23971200 := by decide
        rw [← hc]; ac_rfl
      calc 23971200 * (F_bad * kappa * F_tot * F_tot ^ 64)
          = (3 * (80 * kappa * F_tot)) * (99880 * F_bad * F_tot ^ 64) := heq1
        _ ≤ (3 * B) * (10000 * F_tot * (F_tot ^ 64 - (F_tot - F_bad) ^ 64)) :=
              Nat.mul_le_mul (Nat.mul_le_mul_left 3 hB) hprob_10
        _ ≤ (4 * T_slash) * (10000 * F_tot * (F_tot ^ 64 - (F_tot - F_bad) ^ 64)) :=
              Nat.mul_le_mul_right _ hT
        _ = (4 * (10000 * F_tot)) * ((F_tot ^ 64 - (F_tot - F_bad) ^ 64) * T_slash) := by ac_rfl
    exact Nat.lt_of_le_of_lt hl (Nat.lt_of_lt_of_le hlt hr)
  exact ⟨Nat.lt_of_mul_lt_mul_left hto_scaled, hfraud_res⟩

/-- Theorem 2b (Quod v0.26 `k_day = 64` Stealth-Chain Day-1 Catch & Parameterized Detection Threshold!):
    Directly removes the `p_detect = 1` assumption under `k_day = 64` batched daily audits:
      (1) For ANY per-audit catch probability `p_detect = p_num / p_den ≥ 7%` (`7 * p_den ≤ 100 * p_num`),
          Day-1 catch across `k_day = 64` audits is strictly `> 99%` (`1 - 0.93^64 = 99.04%`);
      (2) For ANY per-audit catch probability `≥ 20.3%` (`[R7-HIGH-1]` live empirical rate),
          Day-1 catch across `k_day = 64` audits is strictly `> 99.9999%` (`99.99995%` exact!);
      (3) For ANY `1 ≤ F_bad ≤ F_tot` and ANY `p_detect ≥ 7%`, under `80 * kappa * F_tot ≤ B`,
          `c_flop ≤ 35 * kappa`, and `3 * B ≤ 4 * T_slash`, expected `75%` timeout slash strictly
          exceeds `1.69 × G_bad` (survives `-40%` crash EVEN at `7%` single-audit catch!):
            `169 * (F_bad * c_flop) * (F_tot * p_den) ^ 64 <
              100 * ((F_tot * p_den) ^ 64 - (F_tot * p_den - F_bad * p_num) ^ 64) * T_slash`! -/
theorem k64_stealth_chain_99pct_catch_and_spot_threshold
    (F_tot F_bad c_flop kappa B T_slash p_num p_den : Nat)
    (hb1 : 1 ≤ F_bad) (hbF : F_bad ≤ F_tot)
    (hc : 1 ≤ c_flop)
    (hB : 80 * kappa * F_tot ≤ B)
    (hck : c_flop ≤ 35 * kappa)
    (hT : 3 * B ≤ 4 * T_slash)
    (hp_pos : 1 ≤ p_den) (hp_le : p_num ≤ p_den)
    (hp7 : 7 * p_den ≤ 100 * p_num) :
    (99 * p_den ^ 64 < 100 * (p_den ^ 64 - (p_den - p_num) ^ 64)) ∧
    (203 * p_den ≤ 1000 * p_num →
      999999 * p_den ^ 64 < 1000000 * (p_den ^ 64 - (p_den - p_num) ^ 64)) ∧
    (169 * (F_bad * c_flop) * (F_tot * p_den) ^ 64 <
      100 * ((F_tot * p_den) ^ 64 - (F_tot * p_den - F_bad * p_num) ^ 64) * T_slash) := by
  have hpd64_pos : 0 < p_den ^ 64 := Nat.pow_pos hp_pos
  -- (1) `p_detect ≥ 7%` ⇒ `100 * (p_den - p_num) ≤ 93 * p_den` ⇒ `1 - (1 - p)^64 > 99%`
  have hsub93 : 100 * (p_den - p_num) ≤ 93 * p_den := by omega
  have hpow93 : (100 * (p_den - p_num)) ^ 64 ≤ (93 * p_den) ^ 64 := pow_mono_nat hsub93 64
  rw [Nat.mul_pow 100 (p_den - p_num) 64, Nat.mul_pow 93 p_den 64] at hpow93
  have h93_lt : 100 * 93 ^ 64 < 100 ^ 64 := by decide
  have h100_pow_pos : 0 < 100 ^ 64 := by decide
  have h1_scaled : 100 ^ 64 * (99 * p_den ^ 64) <
      100 ^ 64 * (100 * (p_den ^ 64 - (p_den - p_num) ^ 64)) := by
    have hsplit : 100 ^ 64 * (100 * (p_den ^ 64 - (p_den - p_num) ^ 64)) +
        100 * (100 ^ 64 * (p_den - p_num) ^ 64) = 100 ^ 64 * (100 * p_den ^ 64) := by
      have hle : (p_den - p_num) ^ 64 ≤ p_den ^ 64 := pow_mono_nat (Nat.sub_le p_den p_num) 64
      have h2 : 100 * (100 ^ 64 * (p_den - p_num) ^ 64) = 100 ^ 64 * (100 * (p_den - p_num) ^ 64) :=
        Nat.mul_left_comm 100 (100 ^ 64) _
      rw [h2, ← Nat.mul_add, ← Nat.mul_add, Nat.sub_add_cancel hle]
    have hbound : 100 * (100 ^ 64 * (p_den - p_num) ^ 64) < 100 ^ 64 * p_den ^ 64 := by
      calc 100 * (100 ^ 64 * (p_den - p_num) ^ 64)
          ≤ 100 * (93 ^ 64 * p_den ^ 64) := Nat.mul_le_mul_left 100 hpow93
        _ = (100 * 93 ^ 64) * p_den ^ 64 := (Nat.mul_assoc 100 (93 ^ 64) _).symm
        _ < 100 ^ 64 * p_den ^ 64 := Nat.mul_lt_mul_of_pos_right h93_lt hpd64_pos
    have h100_split : 100 ^ 64 * (100 * p_den ^ 64) =
        100 ^ 64 * (99 * p_den ^ 64) + 100 ^ 64 * p_den ^ 64 := by
      rw [← Nat.mul_add]; congr 1; omega
    omega
  have hcatch99 : 99 * p_den ^ 64 < 100 * (p_den ^ 64 - (p_den - p_num) ^ 64) :=
    Nat.lt_of_mul_lt_mul_left h1_scaled
  -- (2) `p_detect ≥ 20.3%` ⇒ `1 - (1 - p)^64 > 99.9999%` (`999999 / 1000000`)
  have hcatch_203 : 203 * p_den ≤ 1000 * p_num →
      999999 * p_den ^ 64 < 1000000 * (p_den ^ 64 - (p_den - p_num) ^ 64) := by
    intro hp203
    have hsub797 : 1000 * (p_den - p_num) ≤ 797 * p_den := by omega
    have hpow797 : (1000 * (p_den - p_num)) ^ 64 ≤ (797 * p_den) ^ 64 := pow_mono_nat hsub797 64
    rw [Nat.mul_pow 1000 (p_den - p_num) 64, Nat.mul_pow 797 p_den 64] at hpow797
    have h797_lt : 1000000 * 797 ^ 64 < 1000 ^ 64 := by decide
    have h2_scaled : 1000 ^ 64 * (999999 * p_den ^ 64) <
        1000 ^ 64 * (1000000 * (p_den ^ 64 - (p_den - p_num) ^ 64)) := by
      have hsplit : 1000 ^ 64 * (1000000 * (p_den ^ 64 - (p_den - p_num) ^ 64)) +
          1000000 * (1000 ^ 64 * (p_den - p_num) ^ 64) = 1000 ^ 64 * (1000000 * p_den ^ 64) := by
        have hle : (p_den - p_num) ^ 64 ≤ p_den ^ 64 := pow_mono_nat (Nat.sub_le p_den p_num) 64
        have h2 : 1000000 * (1000 ^ 64 * (p_den - p_num) ^ 64) =
            1000 ^ 64 * (1000000 * (p_den - p_num) ^ 64) := Nat.mul_left_comm 1000000 (1000 ^ 64) _
        rw [h2, ← Nat.mul_add, ← Nat.mul_add, Nat.sub_add_cancel hle]
      have hbound : 1000000 * (1000 ^ 64 * (p_den - p_num) ^ 64) < 1000 ^ 64 * p_den ^ 64 := by
        calc 1000000 * (1000 ^ 64 * (p_den - p_num) ^ 64)
            ≤ 1000000 * (797 ^ 64 * p_den ^ 64) := Nat.mul_le_mul_left 1000000 hpow797
          _ = (1000000 * 797 ^ 64) * p_den ^ 64 := (Nat.mul_assoc 1000000 (797 ^ 64) _).symm
          _ < 1000 ^ 64 * p_den ^ 64 := Nat.mul_lt_mul_of_pos_right h797_lt hpd64_pos
      have h1m_split : 1000 ^ 64 * (1000000 * p_den ^ 64) =
          1000 ^ 64 * (999999 * p_den ^ 64) + 1000 ^ 64 * p_den ^ 64 := by
        rw [← Nat.mul_add]; congr 1; omega
      omega
    exact Nat.lt_of_mul_lt_mul_left h2_scaled
  -- (3) Combine `pow_diff_concave` + `hcatch99` + `80*kappa*F_tot <= B` + `75%` TO ⇒ `> 1.69× G_bad`!
  have hpn_pos : 0 < p_num := by omega
  have hFt : 1 ≤ F_tot := Nat.le_trans hb1 hbF
  have hconc := pow_diff_concave (F_tot * p_den) (F_bad * p_num) (F_tot * p_num) 64
    (Nat.mul_le_mul_right p_num hbF) (Nat.mul_le_mul_left F_tot hp_le)
  have hfac_b : F_tot * p_den - F_tot * p_num = F_tot * (p_den - p_num) :=
    (Nat.mul_sub_left_distrib F_tot p_den p_num).symm
  rw [hfac_b, Nat.mul_pow F_tot p_den 64, Nat.mul_pow F_tot (p_den - p_num) 64,
      ← Nat.mul_sub_left_distrib] at hconc
  -- Cancel `p_num > 0` from `F_bad * p_num * (...) ≤ F_tot * p_num * (...)`:
  have hconc_clean : F_bad * (F_tot ^ 64 * (p_den ^ 64 - (p_den - p_num) ^ 64)) ≤
      F_tot * ((F_tot ^ 64 * p_den ^ 64) - (F_tot * p_den - F_bad * p_num) ^ 64) := by
    have hpn_eq : p_num * (F_bad * (F_tot ^ 64 * (p_den ^ 64 - (p_den - p_num) ^ 64))) ≤
        p_num * (F_tot * ((F_tot ^ 64 * p_den ^ 64) - (F_tot * p_den - F_bad * p_num) ^ 64)) := by
      have hl : F_bad * p_num * (F_tot ^ 64 * (p_den ^ 64 - (p_den - p_num) ^ 64)) =
          p_num * (F_bad * (F_tot ^ 64 * (p_den ^ 64 - (p_den - p_num) ^ 64))) := by
        rw [Nat.mul_comm F_bad p_num, Nat.mul_assoc]
      have hr : F_tot * p_num * (F_tot ^ 64 * p_den ^ 64 - (F_tot * p_den - F_bad * p_num) ^ 64) =
          p_num * (F_tot * (F_tot ^ 64 * p_den ^ 64 - (F_tot * p_den - F_bad * p_num) ^ 64)) := by
        rw [Nat.mul_comm F_tot p_num, Nat.mul_assoc]
      exact hl ▸ hr ▸ hconc
    exact Nat.le_of_mul_le_mul_left hpn_eq hpn_pos
  -- Now chain `99 * p_den^64 ≤ 100 * (p_den^64 - (p_den - p_num)^64)` with `60 / 35 = 12 / 7`:
  -- `4 * 169 * 35 = 23,660 < 23,760 = 3 * 80 * 99`!
  have hcore_pos : 0 < F_bad * kappa * F_tot * (F_tot * p_den) ^ 64 :=
    Nat.mul_pos (Nat.mul_pos (Nat.mul_pos hb1 (by omega : 0 < kappa)) hFt)
      (Nat.pow_pos (Nat.mul_pos hFt hp_pos))
  have h3_scaled : (4 * F_tot) * (169 * (F_bad * c_flop) * (F_tot * p_den) ^ 64) <
      (4 * F_tot) * (100 * ((F_tot * p_den) ^ 64 - (F_tot * p_den - F_bad * p_num) ^ 64) * T_slash) := by
    have hlt : 23660 * (F_bad * kappa * F_tot * (F_tot * p_den) ^ 64) <
        23760 * (F_bad * kappa * F_tot * (F_tot * p_den) ^ 64) :=
      Nat.mul_lt_mul_of_pos_right (by decide : 23660 < 23760) hcore_pos
    have hl : (4 * F_tot) * (169 * (F_bad * c_flop) * (F_tot * p_den) ^ 64) ≤
        23660 * (F_bad * kappa * F_tot * (F_tot * p_den) ^ 64) := by
      have hm := Nat.mul_le_mul_left (4 * F_tot)
        (Nat.mul_le_mul_right ((F_tot * p_den) ^ 64)
          (Nat.mul_le_mul_left 169 (Nat.mul_le_mul_left F_bad hck)))
      have heq : (4 * F_tot) * (169 * (F_bad * (35 * kappa)) * (F_tot * p_den) ^ 64) =
          23660 * (F_bad * kappa * F_tot * (F_tot * p_den) ^ 64) := by
        have hc : 4 * 169 * 35 = 23660 := by decide
        rw [← hc]; ac_rfl
      exact heq ▸ hm
    have hcatch99_le : 99 * p_den ^ 64 ≤ 100 * (p_den ^ 64 - (p_den - p_num) ^ 64) := Nat.le_of_lt hcatch99
    have h99_chain : 99 * F_bad * (F_tot * p_den) ^ 64 ≤
        100 * F_tot * ((F_tot * p_den) ^ 64 - (F_tot * p_den - F_bad * p_num) ^ 64) := by
      rw [Nat.mul_pow F_tot p_den 64]
      calc 99 * F_bad * (F_tot ^ 64 * p_den ^ 64)
          = (F_bad * F_tot ^ 64) * (99 * p_den ^ 64) := by ac_rfl
        _ ≤ (F_bad * F_tot ^ 64) * (100 * (p_den ^ 64 - (p_den - p_num) ^ 64)) :=
              Nat.mul_le_mul_left _ hcatch99_le
        _ = 100 * (F_bad * (F_tot ^ 64 * (p_den ^ 64 - (p_den - p_num) ^ 64))) := by ac_rfl
        _ ≤ 100 * (F_tot * (F_tot ^ 64 * p_den ^ 64 - (F_tot * p_den - F_bad * p_num) ^ 64)) :=
              Nat.mul_le_mul_left 100 hconc_clean
        _ = 100 * F_tot * (F_tot ^ 64 * p_den ^ 64 - (F_tot * p_den - F_bad * p_num) ^ 64) := by ac_rfl
    have hr : 23760 * (F_bad * kappa * F_tot * (F_tot * p_den) ^ 64) ≤
        (4 * F_tot) * (100 * ((F_tot * p_den) ^ 64 - (F_tot * p_den - F_bad * p_num) ^ 64) * T_slash) := by
      have heq1 : 23760 * (F_bad * kappa * F_tot * (F_tot * p_den) ^ 64) =
          (3 * (80 * kappa * F_tot)) * (99 * F_bad * (F_tot * p_den) ^ 64) := by
        have hc : 3 * 80 * 99 = 23760 := by decide
        rw [← hc]; ac_rfl
      calc 23760 * (F_bad * kappa * F_tot * (F_tot * p_den) ^ 64)
          = (3 * (80 * kappa * F_tot)) * (99 * F_bad * (F_tot * p_den) ^ 64) := heq1
        _ ≤ (3 * B) * (100 * F_tot * ((F_tot * p_den) ^ 64 - (F_tot * p_den - F_bad * p_num) ^ 64)) :=
              Nat.mul_le_mul (Nat.mul_le_mul_left 3 hB) h99_chain
        _ ≤ (4 * T_slash) * (100 * F_tot * ((F_tot * p_den) ^ 64 - (F_tot * p_den - F_bad * p_num) ^ 64)) :=
              Nat.mul_le_mul_right _ hT
        _ = (4 * F_tot) * (100 * ((F_tot * p_den) ^ 64 - (F_tot * p_den - F_bad * p_num) ^ 64) * T_slash) := by ac_rfl
    exact Nat.lt_of_le_of_lt hl (Nat.lt_of_lt_of_le hlt hr)
  exact ⟨hcatch99, hcatch_203, Nat.lt_of_mul_lt_mul_left h3_scaled⟩

/-- Theorem 3 (External-Price-Oracle-Free Coin-Price Scaling Invariance — Unified 2-Rule Bond
    `4*(w_act + w_pend) <= bond`, `80 * kappa * F_tot <= bond`, & `kappa * F_tot <= 4 * burn_day`!):
    Scaling the native coin's fiat exchange rate by ANY `p >= 1` leaves all native-coin
    constraints identically preserved! -/
theorem oracle_free_coin_price_invariance
    (p bond w_act w_pend burn_day kappa F_tot : Nat)
    (hp : 1 ≤ p) :
    (4 * (w_act + w_pend) ≤ bond ∧
     80 * kappa * F_tot ≤ bond ∧ kappa * F_tot ≤ 4 * burn_day) ↔
    (4 * (p * w_act + p * w_pend) ≤ p * bond ∧
     80 * (p * kappa) * F_tot ≤ p * bond ∧
     (p * kappa) * F_tot ≤ 4 * (p * burn_day)) := by
  have hp0 : 0 < p := hp
  constructor
  · intro ⟨h1, h2, h3⟩
    refine ⟨?_, ?_, ?_⟩
    · have hm := Nat.mul_le_mul_left p h1
      rw [Nat.mul_left_comm p 4, Nat.mul_add p w_act w_pend] at hm
      exact hm
    · have hm := Nat.mul_le_mul_left p h2
      calc 80 * (p * kappa) * F_tot
          = (p * (80 * kappa)) * F_tot := by rw [Nat.mul_left_comm 80 p kappa]
        _ = p * (80 * kappa * F_tot) := Nat.mul_assoc p (80 * kappa) F_tot
        _ ≤ p * bond := hm
    · have hm := Nat.mul_le_mul_left p h3
      rw [Nat.mul_left_comm p 4 burn_day] at hm
      calc (p * kappa) * F_tot
          = p * (kappa * F_tot) := Nat.mul_assoc p kappa F_tot
        _ ≤ 4 * (p * burn_day) := hm
  · intro ⟨h1, h2, h3⟩
    refine ⟨?_, ?_, ?_⟩
    · have h1' : p * (4 * (w_act + w_pend)) ≤ p * bond := by
        rw [Nat.mul_left_comm p 4, Nat.mul_add p w_act w_pend]
        exact h1
      exact Nat.le_of_mul_le_mul_left h1' hp0
    · have h2' : p * (80 * kappa * F_tot) ≤ p * bond := by
        calc p * (80 * kappa * F_tot)
            = (p * (80 * kappa)) * F_tot := (Nat.mul_assoc p (80 * kappa) F_tot).symm
          _ = 80 * (p * kappa) * F_tot := by rw [Nat.mul_left_comm p 80 kappa]
          _ ≤ p * bond := h2
      exact Nat.le_of_mul_le_mul_left h2' hp0
    · have h3' : p * (kappa * F_tot) ≤ p * (4 * burn_day) := by
        rw [Nat.mul_left_comm p 4 burn_day]
        calc p * (kappa * F_tot)
            = (p * kappa) * F_tot := (Nat.mul_assoc p kappa F_tot).symm
          _ ≤ 4 * (p * burn_day) := h3
      exact Nat.le_of_mul_le_mul_left h3' hp0

end SpotZK.Cancellation
