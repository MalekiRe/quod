# Quod (QOD) Adversarial Economic & Game-Theoretic Audit Report (Item 13)

**Verdict (Brutally Honest):** Under the **current** constants and rules in `src/ledger.glorious` (and `quod-items14/src/ledger.glorious`), **all five adversarial/economic vectors (Attacks A–E) plus multi-VRF-key registration and rolling `last_work_height` refresh are critically broken or massively profitable across most or all QOD/USD prices ($0.001 – $1,000)**. Specifically:

1. **Attack A (Pure Self-Inference Farming + Rolling Refresh + Multi-VRF-Key Lottery):** **PROFITABLE across all 7 QOD/USD prices ($0.001 – $1,000)** whenever honest network burn $b_H < S_{\text{day}} \approx 474{,}758\text{ QOD/day}$ (56/84 tested scenarios profitable; up to **+1,017,065.2% daily ROI** at 1% capital share / **+130,002.5%** at 10% share in bootstrap, **+1,952.9%–4,053.8% ROI** across 1%–51% shares [`+1,952.9%–3,676.2%` across 10%–51%] in moderate load, and **86.3% of daily emission destroyed** in free-entry wash-trading Nash equilibrium). Even a mature **$10M/day** real AI inference market becomes profitable to wash-farm at $\text{QOD} \ge \$10$. Moreover, **both** main `src/ledger.glorious`'s rolling `last_work_height` refresh (`:2535-2536, 6720-6724, 6818, 6826, 6938`) AND `GOV_OP_REGISTER_VRF_KEY`'s unbounded `vrf_root`s per `provider_pk` (`:6977-7012`) **break even subsidy-burn coupling** unless explicitly closed!
2. **Attack B (Partial Cheating, 10%–50% Skipped Work + `B/20` Unbond):** Vulnerable under `CURRENT_MAINNET` (`k = 1`, 75% timeout slash, no auto-finalization slash, 16-block unbond lock, `quod-items14` `B/20` weight cap) via **four independent loopholes**: (i) severe crash $c_{\text{flop}}/P > 60\kappa$ makes $k=1$ profitable; (ii) `quod-items14` abort-finalization escapes slashing with probability $1 - p_{\text{watch}}$ (profitable at $p_{\text{watch}} = 0.25$ even at Lean's $35\kappa$); (iii) `MIN_BOND_UNBOND_LOCK_BLOCKS = 16` vs `AUDIT_CHALLENGE_TIMEOUT_BLOCKS = 12` with no bond freeze in `ledger_utxo_is_spendable` lets a cheater withdraw 100% of their bond before timeout; (iv) `quod-items14:2574-2582` caps weight at `active_b / 20` without re-checking `80 * kf <= active_b`, allowing partial unbonding to cut slashable backing 4× (`80 -> 20`, flipping even `k = 4` profitable at `c = 100*kappa, f >= 0.30`).
3. **Attack C (Low-Traffic Takeover):** **84/84 post-bootstrap scenarios profitable.** A **single attacker with just 25 QOD bond + 0.00025 QOD burn** (1 tiny 1-GFLOP session) becomes 100% of `ledger_total_inference_weight`, wins 100% of VRF slots, and uses `CONSENSUS_KIND_INFERENCE_VRF`'s **4× fork-choice weight** (`block_difficulty_weight`) to orphan ALL honest PoR (1×) & Bonded-VRF (1) miners indefinitely, capturing **100% of 474,758 QOD/day**!
4. **Attack D (Challenge-Spam, Asymmetric Sybil DoS, 3-Provider Pigeonhole DoS, Non-Audit Block-Stuffing, & Global-Cap Squatting):** **7/7 prices vulnerable.** `GOV_OP_OPEN_AUDIT_CHALLENGE` requires `0 QOD` challenger bond and has no congestion protection. Critically, a `0.5%` challenger bond alone does **NOT** stop multi-provider DoS (2× `$600` Sybils + `$12,000` H100 nets `+$1,164` / `+3,233%` ROI; 3-provider symmetric pigeonhole `13 × 3 = 39 > 24` nets `+0.08 * B` / `+66.7%` ROI), an audit-only pause trigger is bypassed by stuffing `550 KiB` of ordinary spend txs (`0%` audit bytes), and a hard global challenge cap lets a cheating whale squat all global slots on own Sybils to censor external watchers! Closing ALL five vectors cleanly requires **(a) reserved audit-answer block priority**, **(b) pausing timeout clocks whenever remaining free block bytes `< audit_answer_bytes` counting ALL tx types**, **(c) per-provider cap `<= 8` (NO squattable global cap)**, and **(d) `0.5%` challenger bond**.
5. **Attack E (80× Bond Lockup, Fixed `kappa`, & Circular `kappa` Ratchet):** **0/21 honest provider configs viable under current constants.** Hardcoded `ONCHAIN_KAPPA_ATTO_PER_GFLOP = 10^15` (`0.001 QOD/GFLOP`) is **5–8 orders of magnitude too high** for real LLM inference (`~$1.43e-8 USD/GFLOP`): one busy H100 (`150 TFLOP/s = 1.296e10 GFLOP/day`) requires **`1.0368 billion QOD` > `1.0 billion QOD MAX_SUPPLY`!** Furthermore, circular `burn`-fed `kappa` collapses to `1 atto-QOD` and `W`-fed `kappa` explodes to `1 QOD`; price discovery MUST feed **exogenous client-signed settled inference fees (`fee_paid / verified_flops`)**.

With the **7 concrete protocol changes** detailed in Section 4 (`ProtocolConfig.hardened()`), **every single attack (Attacks A–D + rolling refresh + multi-VRF-key + all 5 DoS/censorship vectors) drops to strictly `EV < 0` across ALL 7 QOD/USD prices ($0.001 – $1,000), fair-launch genesis never deadlocks even at `$0.001` or `$0.01`, and honest RTX 3080, owned H100, and high-utilization cloud H100 providers are profitably viable (21/21) across all 6 orders of magnitude of QOD/USD with zero external price oracle!**

---

## 1. Exact Constants Audited (Source-Verified)

| Constant / Rule | Exact Value | Source Location |
|---|---|---|
| `ONE_QOD` / `MAX_SUPPLY` | `10^18` atto / `1,000,000,000 QOD` (`10^27` atto) | `src/ledger.glorious:47-48` |
| `BLOCKS_PER_DAY` / `TARGET_BLOCK_TIME_SECS` | `1,440` blocks/day / `60s` | `src/ledger.glorious:50,66` |
| `EMISSION_HALF_LIFE_DIVISOR` / `ledger_block_max_subsidy` | `3,033,122` (smooth 4-yr half-life) | `src/ledger.glorious:53,1807` |
| Genesis `block_reward` / `daily_subsidy` | `329.6933 QOD/blk` / `474,758.35 QOD/day` | `src/ledger.glorious:1807` |
| Year 1 / Year 4 / Year 8 `daily_subsidy` | `399,222.58` / `237,379.15` / `118,689.56 QOD/day` | Exact integer recurrence |
| `MIN_BOND_UNBOND_LOCK_BLOCKS` / `AUDIT_CHALLENGE_TIMEOUT_BLOCKS` | `16` blocks (16m) / `12` blocks (12m) | `src/ledger.glorious:57,88` |
| `INFERENCE_WORK_WINDOW_BLOCKS` | `1,440` blocks (24h rolling) | `src/ledger.glorious:89` |
| `ONCHAIN_KAPPA_ATTO_PER_GFLOP` | `10^15` (`0.001 QOD/GFLOP`, fixed!) | `src/ledger.glorious:94` |
| `MIN_PROPOSER_BOND` / `MIN_INFERENCE_BOND` | `25 QOD` (ledger) / `250 QOD` (audit_rules) | `src/ledger.glorious:114-115` |
| Genesis Qwen-7B / `flops_per_token=14` / `seq_len <= 64` | `8.7 GB`, `14 GFLOP/tok`, `seq_len <= 64` | `src/ledger.glorious:1689-1691,7080,7095,7299,7304` |
| Rule 1 / Rule 2 / `last_work_height` refresh bug | $\kappa F \le 4\cdot\text{burn}$, $80\kappa F \le B$, $W \le B/20$ | `src/ledger.glorious:2523-2556,6720-6724,6818,6826,6938`; `quod-items14:2539-2583` |
| Fork-choice weights (`block_difficulty_weight`) | `INFERENCE_VRF = 4 * base_por`, `POR = base_por`, `BONDED_VRF = 1` | `src/ledger.glorious:3429-3444` |
| `GOV_OP_OPEN_AUDIT_CHALLENGE` challenger bond | `0 QOD` (free!) | `src/ledger.glorious:6830`, `quod-items14:6924` |
| `GOV_OP_REGISTER_VRF_KEY` key limit | Unbounded `vrf_root`s per `provider_pk`! | `src/ledger.glorious:6977-7012` |
| On-chain audited cells per session (`derive_audit_spot`) | `k = 1` | `src/ledger.glorious:7220` |
| Slashing fractions / bounty / burn | `100%` fraud (`:6948`), `75%` timeout (`:6972`); `10%` bounty / `90%` burn (`:7462`) | `src/ledger.glorious:6948,6972,7462` |
| `K_DAY_BATCH_AUDITS` / `weighted_median_f64` / `update_weighted_median_kappa` | `64` draws/day / ±5% clamp (`[0.5x, 2.0x]`) | `src/audit_rules.glorious:323,571,617` |

---

## 2. Quantitative Summary Table (Current Mainnet vs Hardened Proposed)

Run `python3 scripts/econ_sim/sim_quod_economics.py` and `python3 scripts/econ_sim/test_econ_invariants.py` to reproduce every figure below.

| Attack Class | Metric / Stress Grid | `CURRENT_MAINNET` | `HARDENED_PROPOSED` | Root Cause & Fix |
|---|---|---:|---:|---|
| **A. Self-Inference + 30d Refresh** | 7 prices × loads × 4 shares (`1%–51%`) | **56 / 84 PROFITABLE** (Boot max `+1,017,065.2%` @ 1% / `+130,002.5%` @ 10%; Mod `+1,952.9%–4,053.8%`) | **0 / 112 PROFITABLE** | Decoupled subsidy + `last_work_height` refresh. Fix: $S_{\text{day}}^{\text{eff}} = \min(S_{\max}, 0.85 \cdot W_{\text{tot}}/4)$ + per-session expiry |
| **A2. Multi-VRF-Key Exploit** | $K = 50$ `vrf_root`s under 1 `provider_pk` | **7 / 7 PROFITABLE** (`+158,139.6 QOD/d` @ $1) | **0 / 7 PROFITABLE** (`-35.9 QOD/d` @ $1) | Unbounded VRF keys amplify draws $K\times$ (breaks subsidy coupling!). Fix: **1 active `vrf_root` per `provider_pk`** |
| **B. Partial Cheating + `B/20` Unbond** | $f \in [10\%, 50\%]$, $c/\kappa \in \{35, 100\}$, $p_w \in \{0.25, 1\}$ | **20 / 20 PROFITABLE** (`15/20` at `80x`; `20/20` with `B/20` unbond, `+25.50` @ `100k, f=0.30`) | **0 / 45 PROFITABLE** (`-30.79` @ `100k, f=0.30`) | $k=1$ + 75% TO + watcher gap + 16-blk unbond + `B/20` cap. Fix: $k \ge 4$ (`k_day=64`), 100% auto-slash, bond freeze, `active_b / 80` cap |
| **C. Day-7 & Steady Takeover** | Day-7 (`66.5k QOD` boot) & steady (`100M QOD`) × 7 prices × 4 shares | **84 / 84 PROFITABLE** (`25 QOD → +474.8k QOD/d`) | **0 / 168 PROFITABLE** (`8*min_bond <= 25%` boot_supply @ `$0.001..$1k`, **ZERO deadlock!**) | 7-day 2% PoR bootstrap (`66.5k QOD`) → `0` fallback subsidy + `min(kappa_min_bond, circ/32)` ramp + 8-provider quorum |
| **D. All 5 DoS & Squatting Vectors** | 1-prov, Asymmetric Sybil, 3-prov pigeonhole, 550KiB stuffing, global squat | **7 / 7 VULNERABLE** (`+750`..`+1,500 QOD` DoS EV) | **0 / 21 VULNERABLE** (`EV < 0` on all 5 vectors, `Squat=False`, provider profits!) | Reserved audit priority + pause timeout when free block bytes `< audit_answer_bytes` (ALL txs!) + `<= 8`/prov (NO global cap) + `0.5%` ch_bond |
| **E. Honest Provider Viability** | `circ = 100M QOD`, RTX 3080 ($10/d), H100 own & cloud ($100/d) × 7 prices | **0 / 21 VIABLE** (1 busy H100 needs **1.037B QOD > 1B!**) | **21 / 21 VIABLE** (3080 `+$6.10..+$7.15/d`, H100 own `+$43.52..+$54.03/d`, H100 cloud `+$18.93..+$29.44/d`) | Non-circular client-settled fee `kappa(P)` + supply-ramped `kappa`-indexed min bond *(see H100 cloud breakeven note below)* |
| **Kappa Dynamics** | 600-epoch sim under 45% Byzantine cartel | Circular burn → `1.00e-18`; circular weight → `1.00` | Client-settled `fee_paid / F` converges `<5%` to `1.5 * p_hon / P` across all 7 prices! | Exogenous client-signed settled fees eliminate circular ratchet while preserving `Core.lean` Thm 8 pinning |

---

## 3. Deep-Dive Findings & Edge-Case Analysis

### Attack A: Mandatory L1 Preconditions for Subsidy-Weight Coupling
* Weight-coupled subsidy $S_{\text{day}}^{\text{eff}} = \min(S_{\max}, 0.85 \cdot W_{\text{tot}} / 4)$ proves $\text{Payout}_A \le 0.85 \cdot b_A < b_A$ across all prices $P \in (0, \infty)$ **IF AND ONLY IF** two L1 preconditions are enforced in code:
  1. **Per-session weight expiry (`per_session_weight_expiry = True`):** If main `src/ledger.glorious`'s aggregate `last_work_height` refresh (`:2535-2536, 6720-6724, 6818, 6826, 6938`) remains unpatched, a 1-GFLOP dust submission every 1,439 blocks keeps a Day-0 burn alive for 30+ days, dropping daily amortized burn to $b_A / 30$ and flipping even subsidy-coupled `HARDENED_PROPOSED` to **PROFITABLE (+400% ROI)**!
  2. **Single active VRF key per `provider_pk` (`max_vrf_keys_per_provider = 1`):** Without this (`src/ledger.glorious:6977-7012`), registering $K = 10$ `vrf_root`s under one `provider_pk` lifts effective block share to $\frac{K W_A}{W_H + K W_A}$ and payout to $\sim 0.85 \cdot K \cdot b_A > b_A$, breaking subsidy coupling completely!

### Attack B: `B/20` Partial Unbond & Batched Production Proving
* Disabling `enforce_bond_rule2_in_weight` (matching `quod-items14:2574-2582`, which caps weight at `active_b / 20` instead of `active_b / 80`) lets a provider partially unbond from $80\kappa F$ down to $20\kappa F$, cutting slashable backing **4×** and flipping even `k = 4` `HARDENED_PROPOSED` from `-30.79` (UNPROFITABLE) to **`+14.80` (PROFITABLE)** at `c = 100*kappa, f = 0.30`!
* **Production Proving Overhead:** Per-session proving (`2.85s` GPU per 64-tok session) costs 4.6×–91× market inference revenue (257 GPU-days/day per H100). Production L1 MUST batch daily sessions under a Merkle root audited via `K_DAY_BATCH_AUDITS = 64` draws/day (`182s/day = 0.21%` GPU overhead, 99.88% catch rate at $f = 10\%$, **22.83×** headroom at $35\kappa$).

### Attack C: Zero-Deadlock Bootstrap Transition Across All 7 Prices
* A naive `kappa`-indexed `$600/P` minimum bond equals `600,000 QOD` at `$0.001` (`4.8M QOD` for 8 providers) and `60,000 QOD` at `$0.01` (`480k QOD` for 8 providers) — causing a **permanent chain deadlock** at block `10,080` when Day-7 bootstrap supply is `66,466.2 QOD`!
* Capping `effective_min_bond_qod(P, circ) = min(kappa_min_bond(P), circ / 32.0)` with `W_quorum = 8 * effective_min_bond / 80` guarantees **8 honest providers NEVER exceed 25% of circulating supply** (`<= 16,616.5 QOD` at Day 7 across ALL 7 prices `$0.001..$1,000`, ramping seamlessly to full `$600/P` / `$4,800` quorum once `circ >= 19.2M QOD`), while keeping Attack C1/C2/C3 strictly `EV < 0` on Day 7 AND at steady state!

### Attack D: Why `0.5%` Bond Alone, Audit-Only Pause, and Hard Global Caps ALL Fail — and What Works
* **Why `0.5%` challenger bond alone fails:** At `k = 4` (`360 KiB`/answer, `block_cap = 24` answers/12 blocks):
  - *Asymmetric-bond Sybil DoS:* Challenging 2× `$600` Sybils (24 slots, net burn `24 * 0.5 * $3 = $36`) + 1 challenge on a `$12,000` H100 (`+$1,200` bounty) nets **`+$1,164` (`+3,233%` ROI)**!
  - *3-Provider Symmetric Pigeonhole DoS:* Flooding `13` challenges each on 3 equal-bond providers (`39` total; `2 * 13 = 26 > 24`) guarantees $\ge 2$ timeouts $\implies \ge 2(0.10 B) - 24(0.005 B) = \mathbf{+0.08 B}$ (`+66.7%` ROI)!
* **Why audit-only pause fails:** Stuffing `550 KiB` of ordinary spend txs leaves `350 KiB < 360 KiB` free while audit occupancy is `0% < 50%` — timeout clocks never pause and the victim gets slashed!
* **Why a hard global cap fails:** A cheating whale squats all `16` global slots on 2 own `$600` Sybils (`$24` per 11 blocks) to censor external watchers from opening real fraud challenges!
* **Clean Congestion-Proof Fix (`HARDENED_PROPOSED`):** (1) Reserved audit-answer block priority when `open_challenges > 0`, (2) pause ALL open challenge timeout clocks whenever remaining free block bytes `< audit_answer_bytes` (**counting ALL tx types**), (3) per-provider cap `<= 8` (`91.2s << 720s` GPU time, **NO squattable global cap**), and (4) `0.5%` challenger bond (50% paid to honest provider, 50% burned; honest watcher breakeven `4.76%`). All 5 Attack D vectors drop strictly to `EV < 0` with `Squat = False` across all 7 prices!

### Attack E: Owned GPU & `H100_CLOUD` Viability Boundaries (`circ = 100M QOD`, `10B tok/d` network)
* **RTX 3080 owned** (`50M` tok/d = `$10/d` rev, `$1.79/d` GPU, `$1,200` bond): **`+$6.10/d`** at `$0.001` (`+$6.34/d` at genesis), **`+$7.15/d`** at `$0.01..$1,000` (**VIABLE across all 7 prices**).
* **H100 owned** (`500M` tok/d = `$100/d` rev, `$35.41/d` GPU, `$12,000` bond): **`+$43.52/d`** at `$0.001` (`+$45.89/d` at genesis), **`+$54.03/d`** at `$0.01..$1,000` (**VIABLE across all 7 prices**).
* **H100 cloud** (`$2.50/hr` = `$60/d` rental, `$12,000` bond): at `500M` tok/d (`$100/d` rev) nets **`+$18.93/d`** at `$0.001` (`+$21.31/d` at genesis) and **`+$29.44/d`** at `$0.01..$1,000` (**VIABLE**). At low utilization (`200M` tok/d = `$40/d < $60/d` rental), `H100_CLOUD` honestly loses **`-$28.43/d`** at `$0.001` (`-$27.48/d` at genesis) and **`-$24.22/d`** at `$0.01..$1,000` (breakeven utilization: `~336M` tok/d at `$0.01..$1,000`, `~380M` tok/d at `$0.001` [`~369M` at genesis]).

---

## 4. Concrete Protocol & Code Changes Required in `src/ledger.glorious` (7 Fixes)

1. **Port Per-Session Weight Expiry (`quod-items14:2548-2561` → `src/ledger.glorious:2523-2556`) & Enforce `active_b / 80` (`quod-items14:2574`):**
   - Compute active weight strictly from unexpired audited `work_sessions` (`height - ws.audited_height < 1440`), removing `last_work_height` refresh (`:6720-6724, 6818, 6826, 6938`), and replace `active_b / 20u128` with `active_b / 80u128` in `ledger_provider_inference_weight`.
2. **Enforce Single Active VRF Key Per `provider_pk` (`src/ledger.glorious:6977-7012`):**
   - Reject registering a second active `vrf_root` for an existing `provider_pk` in `GOV_OP_REGISTER_VRF_KEY` (support rotation only via explicit replacement + 1-epoch activation delay where the old key is immediately revoked).
3. **Couple Inference Block Subsidy to Active Weight & Bound Fair-Launch Bootstrap (`validate_coinbase_tx`, `ledger_block_max_subsidy`):**
   - For `CONSENSUS_KIND_INFERENCE_VRF`: `effective_max_subsidy = min(ledger_block_max_subsidy(ledger), (85 * ledger_total_inference_weight(ledger)) / (100 * 4 * INFERENCE_WORK_WINDOW_BLOCKS))`.
   - For `CONSENSUS_KIND_POR` / `CONSENSUS_KIND_BONDED_VRF`: cap PoR bootstrap subsidy at `2%` of `max_subsidy` strictly for `height < 10_080` (7-day fair-launch window, 0-bond PoR allowed only during bootstrap), then `0` subsidy (tx fees only) for `height >= 10_080`.
4. **Wire Non-Circular Client-Settled Fee `kappa` Discovery & Circulating-Supply-Safe Bond Ramp (`src/ledger.glorious` + `src/audit_rules.glorious:571,617`):**
   - Bind client-signed settled payment `fee_paid` into `verify_inference_request_commit_v3` and feed `fee_paid / verified_flops` (NEVER Rule-1-clamped `burn` or `W`) into `update_weighted_median_kappa` (±5%/epoch clamp, wide `[1u128, ONE_QOD]` atto-QOD bounds).
   - Set `effective_min_bond = min(350_000_000 * 80 * current_kappa, ledger_circulating_supply(ledger) / 32)` and `min_challenger_bond = 1_000_000 * current_kappa` (zero external oracle, zero bootstrap deadlock!).
5. **Close All Attack B Loopholes (`GOV_OP_SUBMIT/FINALIZE/TIMEOUT_AUDIT_CHALLENGE` & `ledger_utxo_is_spendable`):**
   - Upgrade from `k = 1` to `k >= 4` cells/session (and wire daily batched `K_DAY_BATCH_AUDITS = 64` Merkle-batch finalization for mainnet throughput).
   - Equalize `GOV_OP_TIMEOUT_AUDIT_CHALLENGE` (`:6972`) from `3/4` (75%) to `1/1` (100%), add permissionless `GOV_OP_SLASH_UNFINALIZED_WORK` after `submitted_height + 12` blocks (`100%` slash, `10%` bounty), increase `MIN_BOND_UNBOND_LOCK_BLOCKS` from `16` to `1504`, and freeze provider bond UTXOs in `ledger_utxo_is_spendable` while any open challenge or unexpired session exists.
6. **Harden Low-Traffic Consensus Transition (`verify_por_consensus_proof`, `block_difficulty_weight`):**
   - Require `ledger_active_bond >= effective_min_bond` in `verify_por_consensus_proof` for `height >= 10_080`.
   - Grant `CONSENSUS_KIND_INFERENCE_VRF` its `4x` fork-choice dominance ONLY when active distinct inference providers `>= 8` AND `ledger_total_inference_weight >= 8 * (effective_min_bond / 80)`.
7. **Defeat All 5 Attack D DoS & Squatting Vectors (`GOV_OP_OPEN_AUDIT_CHALLENGE`, `GOV_OP_ANSWER_AUDIT_CHALLENGE`, Block Assembly):**
   - Reserve priority block-space quota for valid `GOV_OP_ANSWER_AUDIT_CHALLENGE` ops whenever `open_challenges > 0`.
   - Pause ALL open challenge timeout clocks (`deadline_height += 1`) on any block where remaining free block bytes `< audit_answer_bytes` (**counting ALL tx types**, blocking 550 KiB ordinary-tx block stuffing, asymmetric Sybil floods, and 3-provider pigeonhole floods!).
   - Enforce per-provider concurrency cap `MAX_CONCURRENT_CHALLENGES_PER_PROVIDER = 8` with **NO squattable global cap**, plus `ch_bond = max(1_000_000 * current_kappa, target_bond / 200)` (`0.50%`, forfeited `50%` to honest provider / `50%` burned on valid answer).
