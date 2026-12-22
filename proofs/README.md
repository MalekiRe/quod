# Quod (QOD) / SpotZK-PoVI Formal Proofs (Lean 4)

Machine-checked Lean 4 proofs covering Quod's economic cancellation, Spot-ZK audit soundness, L1 protocol state-machine invariants & hardened economics, exact-integer BabyBear block-split RMSNorm soundness, and formal Zero-Knowledge privacy over `BB` / `BB4`.

All proofs compile with `-DwarningAsError=true -DautoImplicit=false`, **zero** `sorry`, **zero** custom `axiom`s, and **zero** external library dependencies (pure Lean 4 core).

---

## Modules & Theorems Proved

### 1. `SpotZK/Cancellation.lean` — Economic Cancellation & Coin-Price Invariance
- `bernoulli_escape_bound`: Exact integer Bernoulli bound `(M - c)^k * (M + k * c) ≤ M^(k + 1)`.
- `pow_diff_concave`: Exact integer concavity of `a ↦ D^k - (D - a)^k`.
- `k64_draw_prob_lower_bound`: Batched `k_day = 64` draw probability lower bounds.
- `day1_unified_bond_hit_and_run_cancellation` (**Theorem 1**): Day-1 `16/7 ≈ 2.29×` full-fraud and `12/7 ≈ 1.71×` `75%`-timeout negative-EV headroom under `80 * kappa * F_tot ≤ B`.
- `k64_partial_cheat_16x_crash_headroom` (**Theorem 2a**): Partial-cheat (`≤ 10%`) `> 17×` timeout / `> 22×` fraud crash headroom.
- `k64_stealth_chain_99pct_catch_and_spot_threshold` (**Theorem 2b**): Parameterized detection-probability catch bounds (`≥ 7%` ⇒ `> 99%` daily catch; `≥ 20.3%` ⇒ `> 99.9999%`; `> 1.69×` timeout headroom).
- `oracle_free_coin_price_invariance` (**Theorem 3**): Scaling invariance of the native-coin bond and burn constraints without any external fiat price oracle.

### 2. `SpotZK/SpotSoundness.lean` — Spot-ZK Coverage, Prefix Registry, & Freshness
- `single_layer_skip_64L_negative_ev` (**Theorem 4a**): Single-layer skip negative-EV bound under `k_day = 64` and `80 * kappa * F_tot ≤ B`.
- `partial_token_seam_splice_all_depth_timeout_negative_ev` (**Theorem 4b**): All-depth partial-token seam-splice `> 1.71×` timeout crash headroom.
- `rank_sound_head_subsampling_gamma_cancellation` (**Theorem 4c**): Exact hypergeometric concavity, `k = 1` `r_h`-fold amplification, and `gamma`-cancelling negative-EV bound.
- `epoch_bound_prefix_zero_eviction_gap_and_invariance` (**Theorem 5a**): 7-token epoch-bound prefix invariance and zero 2-epoch eviction gap.
- `inclusion_registry_prevents_double_credit` (**Theorem 5b**): Inductive state-machine proof that the 2-epoch inclusion-time `PrefixWindowRegistry` prevents double-credit forever (`credited.Nodup`) while guaranteeing cross-provider non-interference.
- `token_prefix_mutation_forces_recompute` (**Theorem 6a**): Canonical `< V` token-ID mutation forces recomputation across all post-prefix positions.
- `dyadic_cascade_covers_every_splice_point` (**Theorem 6b**): Log-uniform dyadic cascade covers every adaptive splice point with `≥ 25%` changed keys and `< 2 * T` total attention prefix work.
- `dual_key_value_sink_catch_bound` (**Theorem 6c**): Dual key-mass + value-mass prefix KV catch bound and triangle-inequality output error bridge.
- `upper_layer_coverage_exact` (**Theorem 6d**): Exact upper-layer distinct spot count `L - 1 ≤ 4 * s_upper(L)`.
- `ancestor_chain_catch_bound` (**Theorem 6e**): First forged layer transition well-ordering, multi-layer Bernoulli amplification, and telescoping upper-layer product bound.
- `realized_surprisal_freshness_bound` (**Theorem 6f**): Realized surprisal `S_cum ≥ 64` bits ⇒ path reproduction probability `≤ 2^{-64}`, zero credit below 64 bits or in unsubsidized mode, and exact post-cone / post-`[sid]` fresh FLOPs credit.

### 3. `SpotZK/Core.lean` — Unified 2-Rule Bond, Lease Decay, Kappa Voting, & PQ Finality
- `unified_two_rule_bond_implies_cancellation_and_subsumption` (**Theorem 7**): Unified 2-rule bond (`4*(w_act+w_pend) ≤ B`, `80*kappa*F_tot ≤ B`, `kappa*F_tot ≤ 4*burn_day`) implies weight cap, nonzero burn, cancellation headroom, and conditional steady-state subsumption.
- `lease_steady_state_reaches_subsumption` (**Theorem 7b**): Exact finite-sum proof (`leaseDecaySum 120 120 = 7260`) that 120-epoch linear lease decay reaches steady-state consensus-stake subsumption under full burn-matched throughput (`burn_ep ≥ kappa * F_ep`).
- `unified_kappa_stake_voting_and_clamp_safety` (**Theorem 8**): Abstain-safe weighted-median pinning against `< 50%` adversarial stake and `±5%` single-epoch clamp safety.
- `weighted_pq_quorum_intersection` (**Theorem 9**): Weighted Top-256 finality quorum intersection (`≥ 86 / 256`).
- `adaptive_committee_slash_lower_bound` (**Theorem 10**): Adaptive committee slash lower bound (`≥ 344` bond-units).

### 4. `SpotZK/ProtocolSafety.lean` — L1 State-Machine Invariants (`src/ledger.glorious`)
Directly models the actual L1 governance & audit transitions (`GOV_OP_SUBMIT_INFERENCE_WORK`, `GOV_OP_FINALIZE_INFERENCE_WORK`, `GOV_OP_OPEN_AUDIT_CHALLENGE`, `GOV_OP_ANSWER_AUDIT_CHALLENGE`, `GOV_OP_TIMEOUT_AUDIT_CHALLENGE`), `ledger_provider_inference_weight`, and `ledger_slash_provider_bond_fraction`:

- `commit_then_prove_finality_and_trace_safety` (**Theorem 11 — Attack 10**):
  - Rejects inline proofs on `submitWork` (`inlineProofLen > 0`).
  - At commitment height `H`, `beaconAt H = none`, and no session committed at `H` can be finalized at any height `≤ H`.
  - Finalization requires `ws.submittedHeight < st.height` and binds strictly to the post-commit beacon `beaconAt H` published on block close (two distinct post-commit block closures `b1, b2` strictly force `b1' = b1`, `b2' = b2`, and `deriveSpot b1 cid ≠ deriveSpot b2 cid → deriveSpot b1' cid ≠ deriveSpot b2' cid`).
  - Inductive multi-step trace invariant: in every reachable state from genesis, every audited session satisfies `ws.submittedHeight < ws.auditedHeight ≤ st.height`.
- `client_nullifier_single_use_and_trace_nodup` (**Theorem 12 — Attack 11**):
  - Consuming `ClientNullifier = (clientPk, reqNonce)` in either `finalizeWork` or `answerChallengeValid` inserts it into `consumedNullifiers`.
  - Any subsequent `finalizeWork` or `answerChallengeValid` attempting to reuse a consumed nullifier is strictly rejected.
  - Across any unbounded multi-step trace from genesis, `consumedNullifiers` is monotonic and duplicate-free (`Nodup`).
- `per_session_weight_expiry_and_spam_non_extension` (**Theorem 13 — Attacks 4 & 12**):
  - Any session with `height ≥ ws.auditedHeight + window` (including `height > ws.auditedHeight + window`, `window = 1440`) contributes strictly `0` FLOPs and `0` burn.
  - If all audited sessions of a provider are expired, `providerInferenceWeight = 0`.
  - Prepending arbitrary unaudited work submissions (`ws.audited = false`) leaves `providerActiveFlops`, `providerActiveBurn`, and `providerInferenceWeight` identically unchanged.
  - Executing any `ProtocolStep st (submitWork ...) st'` preserves every prior session (including its `auditedHeight`) in `st'.sessions` and leaves `providerInferenceWeight` identically unchanged.
  - Even adding newer audited sessions never extends the expiry of a prior expired session.
- `slashing_semantics_and_supply_conservation` (**Theorem 14 — Attack 15 & Slashing Rules**) plus `protocolStep_preserves_terminal_challenge`, `protocolTrace_preserves_terminal_challenge`:
  - Exact slashing arithmetic (`slashFraction_one_one`, `slashFraction_three_four`, `slash_split_exact_conservation`): invalid proof slashes `1/1 = 100%` of slashable bond and sets status `slashedFraud100`; timeout slashes `3/4 = 75%` (`(3 * avail) / 4`) and sets status `slashedTimeout75`; exact split into challenger bounty (10% when distinct & nonzero, `0` if self) + burned/recycled portion with `(avail - slashed) + bounty + burned = avail`.
  - Exact global supply conservation (`totalBondSupply + totalLiquidSupply + totalBurned`) across every step and multi-step trace (zero inflation).
  - Self-challenge (`challengerPk = providerPk`) is rejected.
  - Already-audited sessions (`ws.audited = true`) cannot be re-challenged (Attack 15).
  - Already-resolved challenges (`status ≠ openChallenge`) cannot be answered or timed out again.
  - Terminal slash statuses (`slashedFraud100`, `slashedTimeout75`) are permanently immutable across every `ProtocolStep` and `ProtocolTrace` (`finalizeWork` only closes matching open `(providerPk, sessionStateRoot)` challenges, never overwriting terminal or unrelated challenges).
  - Both fraud and timeout slashes zero the provider's active inference weight.
- `bond_and_burn_gated_weight_caps` (**Theorem 15**):
  - Unconditional caps directly from `providerInferenceWeight`: `W ≤ kappa * fActive`, `W ≤ 4 * burnActive`, `20 * W ≤ activeBond` (`W ≤ activeBond / 20`), `activeBond < minProposerBond → W = 0`, and `burnActive = 0 → W = 0`.
  - Under Rule 2 solvency (`80 * kappa * fActive ≤ activeBond`, enforced on every accepted `submitWork`), `80 * W ≤ activeBond` (`W ≤ activeBond / 80`).
- `weight_coupled_subsidy_wash_burn_unprofitable` (**Theorem 18 — Hardened L1 Economics `f49bd42` / Attack 19**):
  - Proves `weightCoupledSubsidy W_tot = (85 * W_tot) / (100 * 4 * 1440)` and proves over exact `ℕ` that under `S_block_eff ≤ (85 * W_tot) / (100 * 4 * 1440)` and Rule 1 `W_A ≤ 4 * b_A`, across any `1440`-block day an attacker burning `b_A` captures strictly `≤ (85 * b_A) / 100 < b_A` (strictly negative EV with `≥ 15%` guaranteed loss for all `b_A ≥ 2`, invariant at ANY positive QOD/USD price `P > 0`, including 100%-monopoly `W_A = W_tot` and `W_tot = 0`).
- `bip9_hardened_slash_100_conservation` & `bip9_timeout_slash_v1_v2_conservation` (**Theorem 19 — BIP-9 `BIT 0` 100% Timeout Slash & Sibling Escrow Auto-Refund `f49bd42`**):
  - Directly models `applyBip9TimeoutSlash` dispatching on `bit0HardenedSlash100Active` (`false` → `3/4` = 75% `slashedTimeout75`; `true` → `1/1` = 100% `slashedTimeout100`) plus `ledger_close_and_refund_remaining_open_challenges` whenever remaining bond hits `0`, across all four supply pools (`totalBondSupply + totalEscrowSupply + totalLiquidSupply + totalBurned`).
  - Proves exact 100% bond slash (`slashFraction avail 1 1 = avail`, `bondOf p = 0`, zero active weight), exact global supply conservation in both v1 and v2, exact per-account `liquidOf` refund accounting (`refundMatchingEscrowsToLiquid_apply`: every primary & sibling challenger receives 100% of their open escrows targeting `p` and bystanders are untouched), zero bricked sibling challenger escrows (`openEscrowSumForProvider p = 0`), non-interference with other providers & terminal challenges, inductive escrow-accounting preservation, and idempotent conservation on already-slashed (`avail = 0`) providers.

### 5. `SpotZK/RmsNormSoundness.lean` — Block-Split RMSNorm No-Wraparound Soundness (Attack 6)
Directly models all three block-split RMSNorm circuits over BabyBear `p = 2013265921 = 15 * 2^27 + 1`:

- `mod_eq_implies_eq_of_lt`, `no_kp_forgery_of_lt`: Core exact-integer lifting lemmas ruling out `s_sq + k * p` forgeries for all `k ≥ 1`.
- `rmsnorm_single_limb_block_split_soundness` & `rmsnorm_multiblock_range_soundness` (**Theorem 16a** — `src/layer_link_zk.glorious` `RmsNormQuantZkProof`):
  - For every block of length `≤ 1024` with range-checked signed entries in `[-1024, +1023]`: exact block sum `≤ 1,073,741,824 < p`; committed 4-byte block witness with modular top-byte cap `b3 + b3_cap ≡ 64 (mod p)` satisfies `≤ 1,090,519,039 < p`; modular sumcheck congruence forces exact integer equality (`listSumSq h = blk.val`).
  - Across up to `64` blocks (`d ≤ 65536`), the 8 modular carry/borrow/diff linear equations from `build_rmsnorm_lin_coeffs` all hold without wraparound over `ℕ` and imply exact integer bounds `s_lo ≤ sumBlocksTotal blks ≤ s_hi`.
- `rmsnorm_two_limb_qwen_block_split_soundness` & `rmsnorm_two_limb_qwen_32block_range_soundness` (**Theorem 16b** — `src/qwen_zk_links.glorious` 32-block `B_H = 1024` circuit):
  - **Per-block (`rmsnorm_two_limb_qwen_block_split_soundness`)**: For every Qwen2.5-7B block of length `≤ 128` with 2-limb entries `h = 1024 * h_hi + h_lo` (`h_lo ∈ [0, 1023]`, `h_hi ∈ [-2048, +2047]`): proves `S_lo ≤ 133,955,712 < p`, `S_mid_u = S_mid + 2^28 ∈ [262,144, 536,477,824] ⊂ [0, p)`, and `S_hi ≤ 536,870,912 < p`; upper-byte slack checks (`8`, `32`, `32`) keep all 4-byte committed block values `< p`, so modular sumcheck congruence forces exact integer equality for all three partial sums (ruling out every `k * p` forgery) and satisfies the exact algebraic identity `blockExactSqInt xs + 2^11 * 2^28 = S_lo + 2^11 * S_mid_u + 2^20 * S_hi`.
  - **Full 32-block byte-column carry & range (`rmsnorm_two_limb_qwen_32block_range_soundness`)**: Models all 7 modular byte-column carry equations (`col[c] + car_in ≡ sp[c] + 256 * car_out mod p`, with 2-byte carry witnesses `car[c] ≤ 65535`), all 12 modular borrow-bit cap equations (`bor + inv ≡ 1 mod p`), and all 14 modular 7-byte `d_lo`/`d_hi` subtraction equations, proving `car[c] < 1000`, `col[c] + car_in < 250,000 < p`, exact reconstruction `bytes7Val sp = (∑_k blockExactSqInt) + 2^44`, and exact range `(sLoBound : Int) ≤ totalTwoLimbExactSqInt blks ≤ (sHiBound : Int)`.
- `h_hi_bound_of_sq_le` & `rmsnorm_128block_4096_qwen_soundness` (**Theorem 16c** — live upgraded `src/qwen_zk_links.glorious:1912-2258` 128-block × 32 `B_H = 4096` circuit):
  - Models `h = 4096 * h_hi + h_lo` (`h_lo ∈ [0..4095]`, `h_hi ∈ [-4096..+4095]`), 128 blocks × 32 elements, `MID_BIAS_29 = 2^29`, `BIAS_49 = 2^49 = 562,949,953,421,312`, upper-byte slacks `(31, 63, 32)`, 8-byte `s_plus`, 7 two-byte carries (`car[c] < 5000 < 65535`), all 8 modular byte-column carry equations (`col[c] + car_in < 1,100,000 < BABYBEAR_P`), 14 modular borrow-bit caps, and 16 modular 8-byte `d_lo`/`d_hi` subtraction equations.
  - Proves zero BabyBear wraparound, exact reconstruction `(bytes8Val sp : Int) = totalTwoLimb4096ExactSqInt blks + 2^49`, exact range `(sLoBound : Int) ≤ totalTwoLimb4096ExactSqInt blks ≤ (sHiBound : Int)`, exact per-element bound `∀ i, |h_hi[i]| ≤ h_hi_bound = clamp((isqrt(s_hi_b) + 4095) / 4096, 1, 4096)`, and downstream norm-check no-wraparound `|c_hi * h_hi + c_lo * h_lo| ≤ 636,875,007 < BABYBEAR_P / 2`.

### 6. `SpotZK/ZeroKnowledgePrivacy.lean` — Formal Zero-Knowledge Privacy over `BB` & `BB4` (Item 7)
Self-contained primality proof (`babybear_p_prime`, Pratt/Lucas certificate with `g = 31`), exact field arithmetic & inversion over `BB = Fin 2013265921` and `BB4 = F_p[w] / (w^4 - 11)` (`bb4Mul_inv`, matching `src/bb31.glorious` 1-to-1), and formal ZK privacy theorems:

- `otp_masking_bijection_and_zk` (**Theorem 17a** — One-Time-Pad Masking Bijection for `lam ≠ 0`):
  - Proves `rho ↦ (1 - lam) * v + lam * rho` is `Function.Bijective` on `BB4` (and `BB`) for every `lam ≠ 0` and secret `v`, with a unique preimage for every target output `y`.
  - Exhibits an explicit simulator re-blinding bijection `otpReblind lam v1 v2` mapping any two secret evaluations `v1, v2` identically, and generalizes to arbitrary `m`-opening vectors (`QFP8V6`, `RMSNorm`, `SwiGLU`, `GQA`, `Affine`, `LM-Head`), plus proves that `lam = 0` leaks `v` completely (not bijective).
- `folded_rmsnorm_t1_zero_leakage` (**Theorem 17b** — Folded RMSNorm `t1 = cross - M` Zero-Leakage, Attack 7):
  - Proves exact algebraic cancellation of `M` in `foldedRmsClaim` (`src/qwen_zk_links.glorious:2556`), exact joint bijection `(M, cross) ↦ ((1 - lam) * S_lo + lam * M, cross - M)` on `BB4 × BB4` (`lam ≠ 0`), exact joint simulator re-blinding across any two secrets `S_lo1, S_lo2`, individual uniform marginals + cross-term `rho_h` blinding bijection (since `2 ≠ 0` in BabyBear), and proves that leaking `M` separately alongside `v_slo` (`lam ≠ 1`) uniquely recovers `S_lo`.
- `salted_embed_tree_root_preimage_hiding`, `exists_unqueried_salt`, & `exists_two_distinct_unqueried_salts` (**Theorem 17c** — Salted `embed_tree_root` Preimage Hiding & Unlinkability, Attack 13):
  - Formalizes the random-oracle commitment model over `SaltSpace = Fin (2^256)` (`client_salt : [u8; 32]`): proves single-session preimage-hiding involution (`swapRO`) and two-session unlinkability bijection (`swapRO2`) preserving adversary query-log consistency (`ConsistentWith log`) for unqueried fresh independent salts `s1 ≠ s2`.
  - Proves finite-space existence directly tied to `log.length` (`log.length < 2^256 → ∃ s, ¬ SaltQueried log s`; `log.length + 1 < 2^256 → ∃ s1 ≠ s2, ¬ SaltQueried log s1 ∧ ¬ SaltQueried log s2`; `log.length ≤ 2^128 ⇒ log.length * 2^128 ≤ 2^256 ∧ 2 * log.length + 1 < 2^256`).
  - Proves the genuine Attack-13 separation: under any deterministic/known salt `sDet`, a 1-entry log `log = [⟨p1, sDet, ro p1 sDet⟩]` (`log.length = 1`, `SaltQueried log sDet`) strictly breaks consistency of `swapRO p1 p2 sDet ro` whenever `ro p1 sDet ≠ ro p2 sDet`, whereas for any two distinct unqueried salts `s1 ≠ s2` and distinct digests `d1 ≠ d2`, `reprogramRO2` produces a consistent oracle `ro'` with `ro' p s1 = d1 ≠ d2 = ro' p s2`.

---

## Scope & Trust Boundary (What Is vs. Is Not Proved in Lean 4)

### Formally Proved (Machine-Checked in Lean 4)
- All exact integer arithmetic inequalities, concavity/Bernoulli/hypergeometric probability bounds, and coin-price scaling invariance.
- All L1 protocol state-machine transitions, multi-step trace invariants (`Nodup` nullifiers, strict post-commit finalization heights, per-session expiry, spam non-extension, non-rechallengeability of passed sessions, self-challenge rejection, slashing fractions, global supply conservation, and bond/burn weight caps) for the formalized state machine.
- Exact-integer no-wraparound soundness of the block-split RMSNorm range & carry/borrow equations modulo BabyBear `p = 2013265921` (including the live 128×32 `B_H = 4096` circuit and `h_hi_bound` implication).
- BabyBear primality (`p = 15 * 2^27 + 1`), `BB4 = F_p[w]/(w^4 - 11)` field inversion, one-time-pad masking & folded RMSNorm `t1 = cross - M` bijections/re-blinding over uniform `BB4`/`BB` field masks, and random-oracle preimage hiding & unlinkability over `SaltSpace = Fin (2^256)`.

### Outside the Lean 4 Formal Model (Trusted / Verified by Separate Mechanisms)
1. **Cryptographic hardness, mask-distribution refinement, & proof-system soundness assumptions:**
   - BLAKE3 collision/preimage resistance and Fiat–Shamir random-oracle security (Theorem 17c is proved in the idealized random-oracle model).
   - SLH-DSA-BLAKE3-128s EUF-CMA signature unforgeability and XMSS/WOTS one-time security.
   - BabyBear / BB4 (`p = 2013265921`, extension degree 4) FRI/BaseFold PCS, Sumcheck, and LogUp soundness (the Lean 4 RMSNorm theorems assume the verified modular congruences and LogUp range checks hold, and prove they lift to exact integer inequalities with zero mod-`p` wraparound).
   - **Mask distribution boundary (Theorems 17a & 17b):** Theorems 17a and 17b prove exact bijection and simulator re-blinding for **uniform** `BB4`/`BB` field masks (such as `rho_h`, `rho_out`, and full-field evaluations); in the live `src/qwen_zk_links.glorious` prover, range-checked witness masks (e.g., `rho_b ∈ [0..255]`, `rho_hlo ∈ [0..4095]`, `rho_hhi ∈ [-4096..+4095]`) are drawn from range-table-safe subsets rather than uniform over all of `BB4` so that masked LogUp queries stay within their tables (evaluated at random `BB4` challenges `r_blk, alpha_n`, this is distinct from uniform `BB4` one-time-padding and sits outside the uniform-mask bijection theorem).
   - Verifiable randomness / unpredictability of the block beacon `eta` under honest proposer majority.
2. **Code-to-model refinement & compiler/runtime correctness:**
   - Refinement equivalence between the Glorious source (`src/ledger.glorious`, `src/layer_link_zk.glorious`, `src/qwen_zk_links.glorious`), the Glorious compiler/lowerer, and the Lean 4 state-machine definitions.
   - Ring-buffer eviction caps (`MAX_ONCHAIN_REG_ENTRIES = 65536`, `MAX_RECENT_BEACONS = 32`) and fixed-width `u64`/`u128` checked-arithmetic overflow guards (Lean models unbounded `Nat`/`Int`).
   - Floating-point rounding tolerances in `qzk_rmsnorm_s_bounds_from_inv_q` (`f32` `inv_rms_q` quantization bounds) vs. exact integer fixed-point checks (`check_inv_rms_fixed_point`).
3. **CUDA kernel lowering & hardware execution:**
   - Correctness of PTX/CUDA GPU prover kernels (`cuda_prover`, `qwen_zk_links`), memory safety, and CPU/GPU parity (verified separately via CPU verifier checks and adversarial exploit tests; soundness relies only on the CPU verifier).
4. **Network, P2P, & Liveness:**
   - Asynchronous P2P propagation delays, eclipse/DoS resistance, mempool eviction, fork-choice reorg handling, and liveness under network partitions.

---

## Building & Verifying Axioms

```bash
cd proofs
lake build
```

Verify zero `sorry` / custom `axiom`s and confirm only standard Lean 4 kernel axioms (`propext`, `Classical.choice`, `Quot.sound` — or even fewer):

```bash
lake env lean --stdin <<'EOF'
import SpotZK
#print axioms SpotZK.ProtocolSafety.commit_then_prove_finality_and_trace_safety
#print axioms SpotZK.ProtocolSafety.client_nullifier_single_use_and_trace_nodup
#print axioms SpotZK.ProtocolSafety.per_session_weight_expiry_and_spam_non_extension
#print axioms SpotZK.ProtocolSafety.protocolStep_preserves_terminal_challenge
#print axioms SpotZK.ProtocolSafety.protocolTrace_preserves_terminal_challenge
#print axioms SpotZK.ProtocolSafety.slashing_semantics_and_supply_conservation
#print axioms SpotZK.ProtocolSafety.bond_and_burn_gated_weight_caps
#print axioms SpotZK.ProtocolSafety.weight_coupled_subsidy_wash_burn_unprofitable
#print axioms SpotZK.ProtocolSafety.refundMatchingEscrowsToLiquid_apply
#print axioms SpotZK.ProtocolSafety.bip9_timeout_slash_v1_v2_conservation
#print axioms SpotZK.ProtocolSafety.bip9_hardened_slash_100_conservation
#print axioms SpotZK.RmsNormSoundness.rmsnorm_single_limb_block_split_soundness
#print axioms SpotZK.RmsNormSoundness.rmsnorm_multiblock_range_soundness
#print axioms SpotZK.RmsNormSoundness.rmsnorm_two_limb_qwen_block_split_soundness
#print axioms SpotZK.RmsNormSoundness.rmsnorm_two_limb_qwen_32block_range_soundness
#print axioms SpotZK.RmsNormSoundness.rmsnorm_128block_4096_qwen_soundness
#print axioms SpotZK.ZeroKnowledgePrivacy.babybear_p_prime
#print axioms SpotZK.ZeroKnowledgePrivacy.bb4Mul_inv
#print axioms SpotZK.ZeroKnowledgePrivacy.otp_masking_bijection_and_zk
#print axioms SpotZK.ZeroKnowledgePrivacy.folded_rmsnorm_t1_zero_leakage
#print axioms SpotZK.ZeroKnowledgePrivacy.exists_unqueried_salt
#print axioms SpotZK.ZeroKnowledgePrivacy.exists_two_distinct_unqueried_salts
#print axioms SpotZK.ZeroKnowledgePrivacy.salted_embed_tree_root_preimage_hiding
EOF
```
