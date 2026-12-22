#!/usr/bin/env python3
"""
Automated Adversarial Economic Invariant Test Suite for Quod (Item 13)
======================================================================
Verifies EVERY closed-form economic boundary, exposes EVERY profitable attack
regime in current `src/ledger.glorious` + `quod-items14` constants, and proves
that the recommended hardened protocol configuration achieves strictly negative
adversarial expected value (EV < 0) across ALL 6 orders of magnitude of QOD/USD
($0.001 .. $1,000) while preserving honest provider profitability.

Includes regression tests for:
  1. Asymmetric-bond Sybil DoS, 3-provider symmetric pigeonhole DoS, 550 KiB
     non-audit tx block-stuffing DoS, & global-cap censorship squatting (Attack D)
  2. Fair-launch 0%-premine genesis bootstrap Day-7 transition liveness at $0.001
     & $0.01 (circulating-supply-aware min_bond ramp, zero deadlock!) (Attack C)
  3. Wired L1 preconditions: `per_session_weight_expiry` (rolling `last_work_height`
     dust refresh), `enforce_bond_rule2_in_weight` (B/20 4x partial-unbond slash
     reduction), and `max_vrf_keys_per_provider == 1` (multi-VRF-key lottery exploit)
  4. Circular burn/weight `kappa` collapse/explosion vs non-circular client-settled
     fee convergence under 45% Byzantine cartel
  5. Owned RTX 3080 / H100 & cloud-rented H100 viability boundaries

Compatible with both `python3 -m unittest` and `pytest`.
"""

from __future__ import annotations

import dataclasses
import math
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import sim_quod_economics as sim


class TestEmissionSchedule(unittest.TestCase):
    """Exact parity with `ledger_block_max_subsidy` in src/ledger.glorious:1807."""

    def test_genesis_subsidy_exact_integer_division(self) -> None:
        expected_atto = sim.MAX_SUPPLY_ATTO // sim.EMISSION_HALF_LIFE_DIVISOR
        self.assertEqual(sim.block_max_subsidy_atto(0), expected_atto)
        self.assertAlmostEqual(sim.block_max_subsidy_qod(0.0), 329.6932995111967, places=6)
        self.assertAlmostEqual(sim.daily_max_subsidy_qod(0.0), 474_758.3512961233, places=2)

    def test_four_year_half_life(self) -> None:
        sched = sim.simulate_emission_schedule(years=8, founder_alloc=False)
        self.assertAlmostEqual(sched[4]["circ_qod"] / sim.MAX_SUPPLY_QOD, 0.50, places=4)
        self.assertAlmostEqual(sched[8]["circ_qod"] / sim.MAX_SUPPLY_QOD, 0.75, places=4)
        self.assertAlmostEqual(
            sched[4]["daily_subsidy_qod"] / sched[0]["daily_subsidy_qod"], 0.50, places=4
        )


class TestAttackASelfInferenceAndPreconditions(unittest.TestCase):
    """Attack A: Self-inference farming, rolling refresh precondition, & multi-VRF-key exploit."""

    def test_closed_form_matches_numerical_grid_search(self) -> None:
        curr = sim.ProtocolConfig.current_mainnet()
        s_max = sim.daily_max_subsidy_qod(0.0)
        for p in [0.001, 1.0, 1000.0]:
            for bh in [10.0, 10_000.0]:
                res = sim.evaluate_attack_a(curr, p, "test", bh, 0.51, hw=sim.RTX_3080_OWNED)
                alpha, _, _, _ = sim.attack_a_marginal_cost_per_weight(curr, p, sim.RTX_3080_OWNED)
                w_h = curr.burn_weight_mult * bh
                w_cap = res.attacker_bond_cap_qod / curr.bond_rule2_mult
                best_num = 0.0
                for i in range(1, 20_001):
                    w = w_cap * (i / 20_000.0)
                    pi = s_max * (w / (w_h + w)) - alpha * w
                    if pi > best_num:
                        best_num = pi
                self.assertAlmostEqual(res.net_profit_qod_day, best_num, delta=max(1.0, 1e-4 * best_num))

    def test_current_mainnet_profitable_when_network_burn_below_subsidy(self) -> None:
        curr = sim.ProtocolConfig.current_mainnet()
        for p in sim.PRICE_GRID_USD:
            for lbl, bh in [("Bootstrap_10QOD", 10.0), ("Moderate_10kQOD", 10_000.0)]:
                for share in sim.CAPITAL_SHARES:
                    r = sim.evaluate_attack_a(curr, p, lbl, bh, share, hw=sim.RTX_3080_OWNED)
                    self.assertGreater(r.burn_1qod_captures_qod, 1.0)
                    self.assertTrue(r.profitable)

        s_day = sim.daily_max_subsidy_qod(0.0)
        r_quarter = sim.evaluate_attack_a(curr, 1.0, "QuarterSub", s_day / 4.0, 0.33)
        self.assertGreater(r_quarter.burn_1qod_captures_qod, 3.99)
        self.assertTrue(r_quarter.profitable)

        eq = sim.attack_a_nash_equilibrium_wash_burn(curr, 1.0, honest_burn_qod=10_000.0)
        self.assertGreater(eq["wash_burn_pct_of_subsidy"], 80.0)

    def test_current_mainnet_usd_anchored_demand_vulnerable_at_high_prices(self) -> None:
        curr = sim.ProtocolConfig.current_mainnet()
        burn_usd_day = 2_000_000.0
        r_10 = sim.evaluate_attack_a(curr, 10.0, "Mature_$10M/d", burn_usd_day / 10.0, 0.33)
        self.assertTrue(r_10.profitable)
        r_1000 = sim.evaluate_attack_a(curr, 1000.0, "Mature_$10M/d", burn_usd_day / 1000.0, 0.33)
        self.assertTrue(r_1000.profitable)
        self.assertGreater(r_1000.roi_pct, 5000.0)

    def test_hardened_strictly_unprofitable_across_all_prices_loads_shares_hw_and_ratios(self) -> None:
        hard = sim.ProtocolConfig.hardened()
        loads = [
            ("Monopoly_0QOD", 0.0),
            ("Bootstrap_10QOD", 10.0),
            ("Moderate_10kQOD", 10_000.0),
            ("Mature_500kQOD", 500_000.0),
        ]
        for p in sim.PRICE_GRID_USD + [1_000_000.0]:
            for lbl, bh in loads:
                for share in sim.CAPITAL_SHARES:
                    for hw in [sim.RTX_3080_OWNED, sim.H100_OWNED, sim.H100_CLOUD]:
                        for hon_ratio in [0.25, 1.0]:
                            r = sim.evaluate_attack_a(
                                hard, p, lbl, bh, share, hw=hw, honest_burn_ratio_to_kf=hon_ratio
                            )
                            self.assertFalse(r.profitable)
                            self.assertLess(r.net_profit_qod_day, 0.0)
                            self.assertLessEqual(r.burn_1qod_captures_qod, hard.subsidy_burn_gamma + 1e-9)

        for bh in [0.0, 10.0, 10_000.0]:
            eq = sim.attack_a_nash_equilibrium_wash_burn(hard, 1.0, bh)
            self.assertEqual(eq["wash_burn_qod_day"], 0.0)

    def test_wired_per_session_expiry_flag_flips_attack_a_profitability(self) -> None:
        """
        Proves `per_session_weight_expiry` is genuinely wired into Attack A math:
        - Disabling `per_session_weight_expiry` on HARDENED_PROPOSED allows 1-GFLOP dust
          refreshing `last_work_height` for 30 days, amortizing burn 30x and flipping
          even subsidy-coupled HARDENED from UNPROFITABLE -> PROFITABLE (+200%+ ROI)!
        - Enabling `per_session_weight_expiry=True` forces eff_days=1 and keeps EV < 0!
        """
        hard = sim.ProtocolConfig.hardened()
        hard_no_expiry = dataclasses.replace(hard, per_session_weight_expiry=False)
        for p in sim.PRICE_GRID_USD:
            r_broken = sim.evaluate_attack_a(hard_no_expiry, p, "Refresh30d", 10_000.0, 0.33, rolling_refresh_days=30)
            self.assertEqual(r_broken.effective_refresh_days, 30)
            self.assertTrue(r_broken.profitable, f"Disabling per_session_weight_expiry must flip profitable @ ${p}")
            self.assertGreater(r_broken.roi_pct, 200.0)

            r_fixed = sim.evaluate_attack_a(hard, p, "Refresh30d", 10_000.0, 0.33, rolling_refresh_days=30)
            self.assertEqual(r_fixed.effective_refresh_days, 1)
            self.assertFalse(r_fixed.profitable)
            self.assertLess(r_fixed.net_profit_qod_day, 0.0)

    def test_multi_vrf_key_lottery_exploit_and_single_key_fix(self) -> None:
        curr = sim.ProtocolConfig.current_mainnet()
        hard = sim.ProtocolConfig.hardened()
        hard_no_vrf_cap = dataclasses.replace(hard, max_vrf_keys_per_provider=0)

        for p in sim.PRICE_GRID_USD:
            r_curr = sim.evaluate_multi_vrf_key_attack(curr, p, 10_000.0, 100.0, attempted_vrf_keys=50)
            self.assertTrue(r_curr.profitable)
            self.assertEqual(r_curr.effective_vrf_keys, 50)

            r_broken = sim.evaluate_multi_vrf_key_attack(hard_no_vrf_cap, p, 10_000.0, 100.0, attempted_vrf_keys=10)
            self.assertTrue(r_broken.profitable)

            for k_try in [2, 10, 50, 1000]:
                r_hard = sim.evaluate_multi_vrf_key_attack(hard, p, 10_000.0, 100.0, attempted_vrf_keys=k_try)
                self.assertEqual(r_hard.effective_vrf_keys, 1)
                self.assertFalse(r_hard.profitable)
                self.assertLess(r_hard.net_profit_qod_day, 0.0)


class TestAttackBPartialCheatingAndB20Unbond(unittest.TestCase):
    """Attack B: Partial cheating across k = 1..64 + wired B/20 partial-unbond exploit."""

    def test_monte_carlo_matches_closed_form(self) -> None:
        hard = sim.ProtocolConfig.hardened()
        for f in [0.10, 0.30, 0.50]:
            for k in [1, 4, 8]:
                ana = sim.evaluate_attack_b(hard, f, k, c_flop_over_kappa=35.0, watcher_prob=1.0)
                mc_p, mc_ev = sim.monte_carlo_attack_b(
                    hard, f, k, c_flop_over_kappa=35.0, watcher_prob=1.0, trials=25_000, seed=42 + k
                )
                se_p = math.sqrt(max(1e-9, ana.p_catch_session * (1.0 - ana.p_catch_session)) / 25_000.0)
                self.assertAlmostEqual(mc_p, ana.p_catch_session, delta=max(0.005, 4.0 * se_p))
                self.assertAlmostEqual(mc_ev, ana.ev_per_kf, delta=max(0.5, 4.0 * se_p * 80.0))

    def test_lean_core_headroom_constants(self) -> None:
        curr = sim.ProtocolConfig.current_mainnet()
        hard = sim.ProtocolConfig.hardened()
        r_curr = sim.evaluate_attack_b(curr, 0.10, 1, 35.0, watcher_prob=1.0)
        self.assertAlmostEqual(r_curr.headroom_ratio, 60.0 / 35.0, places=6)
        r_k64 = sim.evaluate_attack_b(hard, 0.10, 64, 35.0, watcher_prob=1.0)
        self.assertGreater(r_k64.headroom_ratio, 22.0)

    def test_current_mainnet_vulnerabilities_exposed(self) -> None:
        curr = sim.ProtocolConfig.current_mainnet()
        for f in sim.SKIP_FRACTIONS:
            r = sim.evaluate_attack_b(curr, f, k_cells=1, c_flop_over_kappa=100.0, watcher_prob=1.0)
            self.assertTrue(r.profitable)
        self.assertTrue(sim.evaluate_attack_b(curr, 0.20, 1, 35.0, watcher_prob=0.25).profitable)
        r_unbond = sim.evaluate_attack_b(curr, 0.20, 1, 35.0, watcher_prob=1.0, unbond_frontrun_attempt=True)
        self.assertTrue(r_unbond.unbond_frontrun_possible)
        self.assertTrue(r_unbond.profitable)

    def test_wired_enforce_bond_rule2_in_weight_flag_impacts_attack_b(self) -> None:
        """
        Proves `enforce_bond_rule2_in_weight` is genuinely wired into Attack B math:
        - Disabling `enforce_bond_rule2_in_weight` on HARDENED_PROPOSED (`quod-items14:2574` B/20 bug)
          allows partial unbond from 80*kf down to 20*kf, cutting slash backing 4x and flipping
          `c/kappa = 100, f = 0.30..0.50` from UNPROFITABLE (-30.79) -> PROFITABLE (+14.80)!
        - Enabling `enforce_bond_rule2_in_weight=True` keeps effective_bond_mult=80 and EV < 0!
        """
        hard = sim.ProtocolConfig.hardened()
        hard_b20 = dataclasses.replace(hard, enforce_bond_rule2_in_weight=False)
        for f in [0.30, 0.40, 0.50]:
            r_broken = sim.evaluate_attack_b(hard_b20, f, 4, 100.0, watcher_prob=1.0, partial_unbond_to_b20=True)
            self.assertEqual(r_broken.effective_bond_mult, 20.0)
            self.assertTrue(r_broken.b20_partial_unbond_possible)
            self.assertTrue(r_broken.profitable, f"Disabling enforce_bond_rule2_in_weight must flip profitable at f={f}")

            r_fixed = sim.evaluate_attack_b(hard, f, 4, 100.0, watcher_prob=1.0, partial_unbond_to_b20=True)
            self.assertEqual(r_fixed.effective_bond_mult, 80.0)
            self.assertFalse(r_fixed.b20_partial_unbond_possible)
            self.assertFalse(r_fixed.profitable)
            self.assertLess(r_fixed.ev_per_kf, 0.0)

    def test_hardened_unprofitable_across_all_skip_fractions_and_loopholes(self) -> None:
        hard = sim.ProtocolConfig.hardened()
        for f in sim.SKIP_FRACTIONS:
            for c_over_k in [1.0, 35.0, 100.0, 140.0]:
                r = sim.evaluate_attack_b(
                    hard, f, hard.k_cells_per_session, c_over_k,
                    watcher_prob=0.0, unbond_frontrun_attempt=True, partial_unbond_to_b20=True,
                )
                self.assertFalse(r.unbond_frontrun_possible)
                self.assertFalse(r.b20_partial_unbond_possible)
                self.assertFalse(r.profitable)
                self.assertLess(r.ev_per_kf, 0.0)


class TestAttackCLowTrafficAndBootstrapRamp(unittest.TestCase):
    """Attack C: Low-traffic takeover + zero-deadlock Day-7 bootstrap transition at ALL prices."""

    def test_current_mainnet_all_three_takeover_vectors_profitable(self) -> None:
        curr = sim.ProtocolConfig.current_mainnet()
        for p in sim.PRICE_GRID_USD:
            for share in sim.CAPITAL_SHARES:
                results = sim.evaluate_attack_c(curr, p, share, circulating_qod=0.0, in_bootstrap_phase=False)
                for r in results:
                    self.assertTrue(r.profitable)
                c3 = [r for r in results if r.sub_attack == "C3_Inference_VRF_Hijack"][0]
                self.assertAlmostEqual(c3.required_bond_qod, 25.0, places=6)
                self.assertGreater(c3.net_profit_qod_day, 474_000.0)

    def test_bootstrap_day7_zero_deadlock_at_low_prices_and_attack_c_unprofitable(self) -> None:
        """
        Regression test for Day-7 bootstrap hard-deadlock at $0.001 & $0.01:
        - With circulating-supply-aware `min_bond = min(kappa_indexed, circ / 32)`,
          at block 10,080 (`boot_supply = 66,466.2 QOD`), 8 honest providers require
          AT MOST 25% of `boot_supply` (`<= 16,616.5 QOD`) across ALL 7 prices ($0.001..$1,000)!
        - Simultaneously, ALL 3 post-bootstrap Attack C vectors (C1/C2/C3) at `circ = boot_supply`
          have strictly `EV < 0` across ALL 7 prices & ALL 4 shares!
        """
        hard = sim.ProtocolConfig.hardened()
        boot_supply = hard.bootstrap_total_emission_qod()
        self.assertGreater(boot_supply, 10_000.0)
        self.assertLess(boot_supply / sim.MAX_SUPPLY_QOD, 0.0001)

        for p in sim.PRICE_GRID_USD:
            min_b_day7 = hard.effective_min_bond_qod(p, circulating_qod=boot_supply)
            # Zero-deadlock invariant: 8 providers <= 25% of Day-7 bootstrap circulating supply!
            self.assertLessEqual(8.0 * min_b_day7, 0.25 * boot_supply + 1e-6)
            self.assertGreater(min_b_day7, 0.0)

            for share in sim.CAPITAL_SHARES:
                results = sim.evaluate_attack_c(
                    hard, p, share, circulating_qod=boot_supply, in_bootstrap_phase=False
                )
                for r in results:
                    self.assertFalse(r.profitable, f"Day-7 post-boot {r.sub_attack} profitable @ ${p}: {r}")
                    self.assertLess(r.net_profit_qod_day, 0.0)

    def test_steady_state_price_invariant_quorum_and_attack_c_unprofitable(self) -> None:
        hard = sim.ProtocolConfig.hardened()
        for p in sim.PRICE_GRID_USD:
            for share in sim.CAPITAL_SHARES:
                results = sim.evaluate_attack_c(
                    hard, p, share, circulating_qod=100_000_000.0, in_bootstrap_phase=False
                )
                for r in results:
                    self.assertFalse(r.profitable)
                    self.assertLess(r.net_profit_qod_day, 0.0)
                c3 = [r for r in results if r.sub_attack == "C3_Inference_VRF_Hijack"][0]
                self.assertAlmostEqual(c3.required_bond_usd, 4_800.0, delta=5.0)
                self.assertLess(c3.required_bond_usd, 8 * 1_200.0)


class TestAttackDAllFiveDoSAndCensorshipVectors(unittest.TestCase):
    """Attack D: Single-prov, Asymmetric Sybil, 3-Prov Pigeonhole, 550KiB Stuffing, & Squatting."""

    def test_current_mainnet_vulnerable_across_all_prices(self) -> None:
        curr = sim.ProtocolConfig.current_mainnet()
        for p in sim.PRICE_GRID_USD:
            r = sim.evaluate_attack_d(curr, p, target_bond_qod=10_000.0, hw=sim.H100_CLOUD)
            self.assertEqual(r.challenger_bond_qod, 0.0)
            self.assertTrue(math.isinf(r.griefing_ratio))
            self.assertTrue(r.single_provider_dos_possible)
            self.assertTrue(r.asymmetric_sybil_dos_possible)
            self.assertTrue(r.three_provider_pigeonhole_dos_possible)
            self.assertTrue(r.non_audit_block_stuffing_dos_possible)
            self.assertGreater(r.single_provider_dos_ev_qod, 740.0)
            self.assertTrue(r.griefing_profitable_or_asymmetric)

    def test_reproduce_all_four_legacy_hardened_defects_and_verify_clean_fix(self) -> None:
        """
        Regression test reproducing ALL 4 re-auditor Attack D exploits against flawed designs
        and proving the clean HARDENED_PROPOSED fix defeats EVERY ONE of them:
          1. `ch_bond = 0.005` alone (no pause):
             - Asymmetric Sybil ($12,000 H100 + $600 Sybils) nets ~$1,164 (+3,233% ROI)!
             - 3-provider symmetric pigeonhole (13 each = 39 > 24) nets +0.08 * B (+66.7% ROI)!
          2. Audit-only timeout pause (`pause_timeout_audit_only=True`, no free-space pause/priority):
             - 550 KiB ordinary spend tx block-stuffing bypasses pause and nets +0.10 * B!
          3. Hard global cap (`max_global_open_challenges=16`):
             - Whale squats all 16 global slots on own Sybils to censor external watchers!
          4. Clean HARDENED_PROPOSED (reserved audit priority + pause on low free block bytes
             counting ALL tx types + per-provider cap 8 + NO global cap + 0.5% ch_bond):
             - ALL FIVE vectors strictly defeated (EV < 0, Squat=False, ProvNet > 0) across ALL 7 prices!
        """
        hard = sim.ProtocolConfig.hardened()

        # Defect 1: ch_bond=0.005 alone with no congestion pause (and per_prov_cap=16 so 13*3=39!)
        ch_bond_only = dataclasses.replace(
            hard,
            max_concurrent_challenges_per_provider=16,
            max_global_open_challenges=0,
            reserve_audit_block_priority=False,
            pause_timeout_on_low_free_space=False,
            pause_timeout_audit_only=False,
        )
        r_d1 = sim.evaluate_attack_d(ch_bond_only, 1.0, target_bond_qod=12_000.0, sybil_bond_qod=600.0, hw=sim.H100_CLOUD)
        # Asymmetric Sybil: +1,200 bounty - 24 * (0.5 * 3.0) = +$1,164!
        self.assertTrue(r_d1.asymmetric_sybil_dos_possible)
        self.assertAlmostEqual(r_d1.asymmetric_sybil_dos_ev_qod, 1_164.0, delta=1.0)
        # 3-Provider Pigeonhole: 2 * 1,200 - 24 * 60 = +960 (+0.08 * 12,000 = +66.7% ROI)!
        self.assertTrue(r_d1.three_provider_pigeonhole_dos_possible)
        self.assertAlmostEqual(r_d1.three_provider_pigeonhole_dos_ev_qod, 0.08 * 12_000.0, delta=1.0)

        # Defect 2: Audit-only timeout pause bypassed by 550 KiB non-audit spend tx block stuffing
        audit_only_pause = dataclasses.replace(
            hard,
            reserve_audit_block_priority=False,
            pause_timeout_on_low_free_space=False,
            pause_timeout_audit_only=True,
        )
        r_d2 = sim.evaluate_attack_d(audit_only_pause, 1.0, target_bond_qod=12_000.0, sybil_bond_qod=600.0, hw=sim.H100_CLOUD)
        self.assertTrue(r_d2.non_audit_block_stuffing_dos_possible)
        self.assertGreater(r_d2.non_audit_block_stuffing_dos_ev_qod, 1_190.0)

        # Defect 3: Hard global cap enables whale censorship squatting
        with_global_cap = dataclasses.replace(hard, max_global_open_challenges=16)
        r_d3 = sim.evaluate_attack_d(with_global_cap, 1.0, target_bond_qod=12_000.0, sybil_bond_qod=600.0, hw=sim.H100_CLOUD)
        self.assertTrue(r_d3.global_cap_squatting_censorship_possible)
        self.assertTrue(r_d3.griefing_profitable_or_asymmetric)

        # Clean Fix: HARDENED_PROPOSED defeats ALL 5 vectors across ALL 7 prices & bond sizes!
        for p in sim.PRICE_GRID_USD:
            for bond_usd in [600.0, 1_200.0, 12_000.0]:
                r = sim.evaluate_attack_d(
                    hard, p, target_bond_qod=bond_usd / p, sybil_bond_qod=600.0 / p, hw=sim.H100_CLOUD
                )
                self.assertFalse(r.griefing_profitable_or_asymmetric)
                self.assertFalse(r.single_provider_dos_possible)
                self.assertFalse(r.asymmetric_sybil_dos_possible)
                self.assertFalse(r.three_provider_pigeonhole_dos_possible)
                self.assertFalse(r.non_audit_block_stuffing_dos_possible)
                self.assertFalse(r.global_cap_squatting_censorship_possible)
                self.assertLess(r.single_grief_ev_qod, 0.0)
                self.assertLess(r.single_provider_dos_ev_qod, 0.0)
                self.assertLess(r.asymmetric_sybil_dos_ev_qod, 0.0)
                self.assertLess(r.three_provider_pigeonhole_dos_ev_qod, 0.0)
                self.assertLess(r.non_audit_block_stuffing_dos_ev_qod, 0.0)
                self.assertGreater(r.honest_provider_net_per_false_challenge_qod, 0.0)
                self.assertLess(r.honest_watcher_min_fraud_prob_breakeven, 0.05)


class TestAttackECapitalLockupAndHardwareEconomics(unittest.TestCase):
    """Attack E: 80x bond lockup + RTX 3080 / H100 owned / H100 cloud viability."""

    def test_current_mainnet_fixed_kappa_breaks_honest_providers_and_exceeds_max_supply(self) -> None:
        curr = sim.ProtocolConfig.current_mainnet()
        h100_busy_mtok = (150.0 * 1000.0 * 86_400.0) / (1e6 * sim.MODEL_7B_GFLOPS_PER_TOKEN)
        r_busy = sim.evaluate_honest_provider_economics(curr, sim.H100_OWNED, 1.0, daily_tokens_millions=h100_busy_mtok)
        self.assertTrue(r_busy.bond_exceeds_max_supply)
        self.assertGreater(r_busy.required_bond_qod, sim.MAX_SUPPLY_QOD)

        for p in sim.PRICE_GRID_USD:
            for hw, mtok in [(sim.RTX_3080_OWNED, 50.0), (sim.H100_OWNED, 500.0), (sim.H100_CLOUD, 500.0)]:
                self.assertFalse(sim.evaluate_honest_provider_economics(curr, hw, p, mtok).viable)

    def test_hardened_dynamic_kappa_viability_and_h100_cloud_boundary(self) -> None:
        hard = sim.ProtocolConfig.hardened()
        for p in sim.PRICE_GRID_USD:
            r3080 = sim.evaluate_honest_provider_economics(hard, sim.RTX_3080_OWNED, p, 50.0)
            rh100 = sim.evaluate_honest_provider_economics(hard, sim.H100_OWNED, p, 500.0)
            rcloud = sim.evaluate_honest_provider_economics(hard, sim.H100_CLOUD, p, 500.0)
            self.assertTrue(r3080.viable)
            self.assertTrue(rh100.viable)
            self.assertTrue(rcloud.viable)
            self.assertAlmostEqual(r3080.required_bond_usd, 1_200.0, delta=1.0)
            self.assertAlmostEqual(rh100.required_bond_usd, 12_000.0, delta=10.0)
            self.assertGreater(r3080.net_profit_usd_day, 5.0)
            self.assertGreater(rh100.net_profit_usd_day, 40.0)
            self.assertGreater(rcloud.net_profit_usd_day, 18.0)

        # Verify exact H100_CLOUD low-utilization losses @ 200M tok/d
        rcloud_200_1 = sim.evaluate_honest_provider_economics(hard, sim.H100_CLOUD, 1.0, 200.0)
        rcloud_200_001 = sim.evaluate_honest_provider_economics(hard, sim.H100_CLOUD, 0.001, 200.0)
        self.assertFalse(rcloud_200_1.viable)
        self.assertFalse(rcloud_200_001.viable)
        self.assertAlmostEqual(rcloud_200_1.net_profit_usd_day, -24.22, delta=0.05)
        self.assertLess(rcloud_200_001.net_profit_usd_day, -27.0)


class TestKappaConvergenceDynamics(unittest.TestCase):
    """Circular burn/weight ratchets vs non-circular client-settled fee convergence."""

    def test_circular_burn_collapses_and_circular_weight_explodes(self) -> None:
        k_burn = sim.simulate_kappa_convergence("CIRCULAR_BURN", 1.0, 1e-6, epochs=600, byzantine_stake_share=0.0)
        self.assertTrue(k_burn.collapsed_or_exploded)
        self.assertFalse(k_burn.converged_within_5pct)
        self.assertLess(k_burn.final_kappa, 1e-17)

        k_weight = sim.simulate_kappa_convergence("CIRCULAR_WEIGHT", 1.0, 1e-6, epochs=600, byzantine_stake_share=0.0)
        self.assertTrue(k_weight.collapsed_or_exploded)
        self.assertFalse(k_weight.converged_within_5pct)
        self.assertGreater(k_weight.final_kappa, 0.5)

    def test_non_circular_client_settled_fee_converges_under_45pct_byzantine_cartel(self) -> None:
        for p in sim.PRICE_GRID_USD:
            target = (1.5 * sim.MARKET_INFERENCE_USD_PER_GFLOP) / p
            for mult in [0.01, 100.0]:
                for direction in ["high", "low"]:
                    res = sim.simulate_kappa_convergence(
                        "NON_CIRCULAR_CLIENT_FEE", p, max(1e-18, target * mult),
                        epochs=250, byzantine_stake_share=0.45, byzantine_direction=direction,
                    )
                    self.assertTrue(res.converged_within_5pct)
                    self.assertFalse(res.collapsed_or_exploded)


def print_diagnostic_summary() -> None:
    curr = sim.ProtocolConfig.current_mainnet()
    hard = sim.ProtocolConfig.hardened()
    boot_supply = hard.bootstrap_total_emission_qod()

    print("\n" + "=" * 96)
    print("ECONOMIC INVARIANT DIAGNOSTIC SUMMARY (CURRENT MAINNET vs HARDENED PROPOSED)")
    print("=" * 96)

    curr_a = sum(
        1 for p in sim.PRICE_GRID_USD for bh in [10.0, 10_000.0, 500_000.0] for s in sim.CAPITAL_SHARES
        if sim.evaluate_attack_a(curr, p, "", bh, s).profitable
    )
    hard_a = sum(
        1 for p in sim.PRICE_GRID_USD for bh in [0.0, 10.0, 10_000.0, 500_000.0] for s in sim.CAPITAL_SHARES
        if sim.evaluate_attack_a(hard, p, "", bh, s, rolling_refresh_days=30).profitable
    )
    print(f"  Attack A (Self-Infer + 30d Refresh): CURRENT={curr_a}/84 profitable | HARDENED={hard_a}/112 profitable")

    curr_mv = sum(1 for p in sim.PRICE_GRID_USD if sim.evaluate_multi_vrf_key_attack(curr, p, attempted_vrf_keys=50).profitable)
    hard_mv = sum(1 for p in sim.PRICE_GRID_USD if sim.evaluate_multi_vrf_key_attack(hard, p, attempted_vrf_keys=50).profitable)
    print(f"  Attack A2 (Multi-VRF-Key K=50):      CURRENT={curr_mv}/7 profitable  | HARDENED={hard_mv}/7 profitable")

    curr_b = sum(
        1 for f in sim.SKIP_FRACTIONS for c in [35.0, 100.0] for pw in [0.25, 1.0]
        if sim.evaluate_attack_b(curr, f, 1, c, pw, partial_unbond_to_b20=True).profitable
    )
    hard_b = sum(
        1 for f in sim.SKIP_FRACTIONS for c in [35.0, 100.0, 140.0] for pw in [0.0, 0.25, 1.0]
        if sim.evaluate_attack_b(hard, f, 4, c, pw, unbond_frontrun_attempt=True, partial_unbond_to_b20=True).profitable
    )
    print(f"  Attack B (Partial Cheat + B/20):     CURRENT={curr_b}/20 profitable | HARDENED={hard_b}/45 profitable")

    curr_c = sum(
        1 for p in sim.PRICE_GRID_USD for s in sim.CAPITAL_SHARES
        for r in sim.evaluate_attack_c(curr, p, s, circulating_qod=0.0, in_bootstrap_phase=False) if r.profitable
    )
    hard_c = sum(
        1 for p in sim.PRICE_GRID_USD for s in sim.CAPITAL_SHARES
        for circ in [boot_supply, 100_000_000.0]
        for r in sim.evaluate_attack_c(hard, p, s, circulating_qod=circ, in_bootstrap_phase=False) if r.profitable
    )
    print(f"  Attack C (Day-7 & Steady Takeover):  CURRENT={curr_c}/84 profitable | HARDENED={hard_c}/168 profitable")

    curr_d = sum(1 for p in sim.PRICE_GRID_USD if sim.evaluate_attack_d(curr, p).griefing_profitable_or_asymmetric)
    hard_d = sum(
        1 for p in sim.PRICE_GRID_USD for b_usd in [600.0, 1_200.0, 12_000.0]
        if sim.evaluate_attack_d(hard, p, target_bond_qod=b_usd / p, sybil_bond_qod=600.0 / p).griefing_profitable_or_asymmetric
    )
    print(f"  Attack D (All 5 DoS/Squat Vectors):  CURRENT={curr_d}/7 vulnerable  | HARDENED={hard_d}/21 vulnerable")

    curr_e = sum(
        1 for p in sim.PRICE_GRID_USD
        for hw, mtok in [(sim.RTX_3080_OWNED, 50.0), (sim.H100_OWNED, 500.0), (sim.H100_CLOUD, 500.0)]
        if sim.evaluate_honest_provider_economics(curr, hw, p, mtok).viable
    )
    hard_e = sum(
        1 for p in sim.PRICE_GRID_USD
        for hw, mtok in [(sim.RTX_3080_OWNED, 50.0), (sim.H100_OWNED, 500.0), (sim.H100_CLOUD, 500.0)]
        if sim.evaluate_honest_provider_economics(hard, hw, p, mtok).viable
    )
    print(f"  Attack E (Honest Provider Viable):   CURRENT={curr_e}/21 viable     | HARDENED={hard_e}/21 viable")
    print("=" * 96)


if __name__ == "__main__":
    print_diagnostic_summary()
    unittest.main(verbosity=2)
