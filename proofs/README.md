# Quod (QOD) / SpotZK-PoVI Formal Proofs (Lean 4)

Machine-checked Lean 4 proofs covering Quod's economic cancellation, Spot-ZK audit soundness, L1 protocol state-machine invariants, and exact-integer BabyBear block-split RMSNorm soundness.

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

### 5. `SpotZK/RmsNormSoundness.lean` — Block-Split RMSNorm No-Wraparound Soundness (Attack 6)
Directly models both block-split RMSNorm circuits over BabyBear `p = 2013265921 = 15 * 2^27 + 1`:

- `mod_eq_implies_eq_of_lt`, `no_kp_forgery_of_lt`: Core exact-integer lifting lemmas ruling out `s_sq + k * p` forgeries for all `k ≥ 1`.
- `rmsnorm_single_limb_block_split_soundness` & `rmsnorm_multiblock_range_soundness` (**Theorem 16a** — `src/layer_link_zk.glorious` `RmsNormQuantZkProof`):
  - For every block of length `≤ 1024` with range-checked signed entries in `[-1024, +1023]`: exact block sum `≤ 1,073,741,824 < p`; committed 4-byte block witness with modular top-byte cap `b3 + b3_cap ≡ 64 (mod p)` satisfies `≤ 1,090,519,039 < p`; modular sumcheck congruence forces exact integer equality (`listSumSq h = blk.val`).
  - Across up to `64` blocks (`d ≤ 65536`), the 8 modular carry/borrow/diff linear equations from `build_rmsnorm_lin_coeffs` all hold without wraparound over `ℕ` and imply exact integer bounds `s_lo ≤ sumBlocksTotal blks ≤ s_hi`.
- `rmsnorm_two_limb_qwen_block_split_soundness` & `rmsnorm_two_limb_qwen_32block_range_soundness` (**Theorem 16b** — `src/qwen_zk_links.glorious` `MaskedRmsNormQuantV6Proof` & `build_rmsnorm_bvec_rlc`):
  - **Per-block (`rmsnorm_two_limb_qwen_block_split_soundness`)**: For every Qwen2.5-7B block of length `≤ 128` with 2-limb entries `h = 1024 * h_hi + h_lo` (`h_lo ∈ [0, 1023]`, `h_hi ∈ [-2048, +2047]`): proves `S_lo ≤ 133,955,712 < p`, `S_mid_u = S_mid + 2^28 ∈ [262,144, 536,477,824] ⊂ [0, p)`, and `S_hi ≤ 536,870,912 < p`; upper-byte slack checks (`8`, `32`, `32`) keep all 4-byte committed block values `< p`, so modular sumcheck congruence forces exact integer equality for all three partial sums (ruling out every `k * p` forgery) and satisfies the exact algebraic identity `blockExactSqInt xs + 2^11 * 2^28 = S_lo + 2^11 * S_mid_u + 2^20 * S_hi`.
  - **Full 32-block byte-column carry & range (`rmsnorm_two_limb_qwen_32block_range_soundness`)**: Models all 7 modular byte-column carry equations (`col[c] + car_in ≡ sp[c] + 256 * car_out mod p`, with 2-byte carry witnesses `car[c] ≤ 65535`), all 12 modular borrow-bit cap equations (`bor + inv ≡ 1 mod p`), and all 14 modular 7-byte `d_lo`/`d_hi` subtraction equations from `build_rmsnorm_bvec_rlc` (`src/qwen_zk_links.glorious:2150-2258`), proving:
    1. Inductively `car[c] < 1000`, `col[c] + car_in < 250,000 < p`, and all 7 carry equations lift without mod-`p` wraparound over `ℕ`;
    2. Exact 32-block integer reconstruction `bytes7Val sp = ∑_k (S_lo[k] + 2^11 S_mid_u[k] + 2^20 S_hi[k]) = (∑_k blockExactSqInt) + 2^44`;
    3. Exact integer range soundness `(sLoBound : Int) ≤ totalTwoLimbExactSqInt blks ≤ (sHiBound : Int)`.

---

## Scope & Trust Boundary (What Is vs. Is Not Proved in Lean 4)

### Formally Proved (Machine-Checked in Lean 4)
- All exact integer arithmetic inequalities, concavity/Bernoulli/hypergeometric probability bounds, and coin-price scaling invariance.
- All L1 protocol state-machine transitions, multi-step trace invariants (`Nodup` nullifiers, strict post-commit finalization heights, per-session expiry, spam non-extension, non-rechallengeability of passed sessions, self-challenge rejection, slashing fractions, global supply conservation, and bond/burn weight caps) for the formalized state machine.
- Exact-integer no-wraparound soundness of the block-split RMSNorm range & carry/borrow equations modulo BabyBear `p = 2013265921`.

### Outside the Lean 4 Formal Model (Trusted / Verified by Separate Mechanisms)
1. **Cryptographic hardness & proof-system soundness assumptions:**
   - BLAKE3 collision/preimage resistance and Fiat–Shamir random-oracle security.
   - SLH-DSA-BLAKE3-128s EUF-CMA signature unforgeability and XMSS/WOTS one-time security.
   - BabyBear / BB4 (`p = 2013265921`, extension degree 4) FRI/BaseFold PCS, Sumcheck, and LogUp soundness (the Lean 4 RMSNorm theorems assume the verified modular congruences and LogUp range checks hold, and prove they lift to exact integer inequalities with zero mod-`p` wraparound).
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
#print axioms SpotZK.RmsNormSoundness.rmsnorm_single_limb_block_split_soundness
#print axioms SpotZK.RmsNormSoundness.rmsnorm_multiblock_range_soundness
#print axioms SpotZK.RmsNormSoundness.rmsnorm_two_limb_qwen_block_split_soundness
#print axioms SpotZK.RmsNormSoundness.rmsnorm_two_limb_qwen_32block_range_soundness
EOF
```
