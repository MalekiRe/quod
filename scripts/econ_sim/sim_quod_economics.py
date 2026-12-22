#!/usr/bin/env python3
"""
Quod (QOD) Adversarial Economic & Game-Theoretic Simulator (Item 13)
====================================================================
Models exact on-chain constants and formulas from:
  - /home/malek/Projects/quod/src/ledger.glorious
  - /home/malek/Projects/quod/src/audit_rules.glorious
  - scratch/quod-items14/src/ledger.glorious (two-step commit-then-prove)

Evaluates honest inference providers vs adversarial attackers across:
  - 7 QOD/USD price regimes spanning 6 orders of magnitude ($0.001 .. $1,000)
  - 3 network inference load regimes (near-zero bootstrap, moderate, mature)
  - 4 attacker capital shares (1%, 10%, 33%, 51%)
  - 5 core attack classes + L1 structural preconditions + kappa dynamics:
      Attack A: Pure Self-Inference Farming + Multi-VRF-Key Exploit + Rolling Refresh Exploit
      Attack B: Partial Cheating (10%-50% skipped work) under k = 1, 2, 4, 8, 64 + B/20 Unbond Exploit
      Attack C: Low-Traffic PoR / Bonded-VRF / Inference-VRF Takeover
                (bounded fair-launch genesis bootstrap + circulating-supply-aware min_bond ramp)
      Attack D: Challenge-Spam Griefing, Asymmetric-Bond Sybil DoS, 3-Provider Pigeonhole DoS,
                Non-Audit Tx Block-Stuffing DoS, & Global-Cap Censorship Squatting
      Attack E: Capital Lockup (80x Bond) & Hardware Cost-of-Capital Economics
                (RTX 3080 owned, H100 owned, H100 cloud)
      Kappa Dynamics: Circular burn/weight collapse vs non-circular client-settled fee convergence

Pure Python 3 stdlib — zero external dependencies.
"""

from __future__ import annotations

import math
import random
from dataclasses import dataclass
from typing import Dict, List, Tuple


# ============================================================================
# 1. Exact On-Chain Protocol Constants (Mirrored 1:1 from src/ledger.glorious)
# ============================================================================

QOD_DECIMALS: int = 18
ONE_QOD_ATTO: int = 10**18                       # src/ledger.glorious:47
MAX_SUPPLY_QOD: int = 1_000_000_000              # src/ledger.glorious:48
MAX_SUPPLY_ATTO: int = MAX_SUPPLY_QOD * ONE_QOD_ATTO
FOUNDER_ALLOC_QOD: int = 1_000_000               # src/ledger.glorious:49
BLOCKS_PER_DAY: int = 1440                       # src/ledger.glorious:50
BLOCKS_PER_YEAR: int = 525_600                   # src/ledger.glorious:52
EMISSION_HALF_LIFE_DIVISOR: int = 3_033_122      # src/ledger.glorious:53
MIN_BOND_UNBOND_LOCK_BLOCKS: int = 16            # src/ledger.glorious:57 (current!)
TARGET_BLOCK_TIME_SECS: int = 60                 # src/ledger.glorious:66

AUDIT_CHALLENGE_TIMEOUT_BLOCKS: int = 12         # src/ledger.glorious:88
INFERENCE_WORK_WINDOW_BLOCKS: int = 1440         # src/ledger.glorious:89
ONCHAIN_KAPPA_ATTO_PER_GFLOP: int = 10**15       # src/ledger.glorious:94 (0.001 QOD/GFLOP)
ONCHAIN_KAPPA_QOD_PER_GFLOP: float = 0.001

BURN_WEIGHT_MULT_CURRENT: float = 4.0            # W <= 4 * burn (Rule 1)
BOND_WEIGHT_DIV_CURRENT: float = 20.0            # W <= active_bond / 20
BOND_RULE2_MULT_CURRENT: float = 80.0            # 80 * kappa * F <= active_bond

MIN_PROPOSER_BOND_QOD: float = 25.0              # src/ledger.glorious:114
MIN_INFERENCE_BOND_QOD: float = 250.0            # src/ledger.glorious:115
MAX_CONSENSUS_BLOCK_BYTES: int = 900_000         # src/ledger.glorious:68 (900 KiB cap)
TYPICAL_AUDIT_ANSWER_BYTES: int = 90_000         # ~90 KiB per cell FullLayerZkProof + SLH-DSA sig

FRAUD_SLASH_FRAC: float = 1.00                   # src/ledger.glorious:6948 (100% invalid-proof slash)
TIMEOUT_SLASH_FRAC_CURRENT: float = 0.75         # src/ledger.glorious:6972 (75% timeout slash = 3/4)
CHALLENGER_BOUNTY_FRAC: float = 0.10             # src/ledger.glorious:7482 (10% of slashed bond)
SLASH_BURN_FRAC: float = 0.90                    # 90% recycled to emission reserve

INFERENCE_VRF_FORK_MULT: int = 4                 # src/ledger.glorious:3434 (4x base_por)
POR_FORK_MULT: int = 1                           # 1x base_por
BONDED_VRF_FORK_WEIGHT: int = 1                  # fixed 1

K_DAY_BATCH_AUDITS: int = 64                     # src/audit_rules.glorious:323

# Standard sweep grids required by specification
PRICE_GRID_USD: List[float] = [0.001, 0.01, 0.10, 1.00, 10.00, 100.00, 1000.00]
CAPITAL_SHARES: List[float] = [0.01, 0.10, 0.33, 0.51]
SKIP_FRACTIONS: List[float] = [0.10, 0.20, 0.30, 0.40, 0.50]
AUDIT_K_VALUES: List[int] = [1, 2, 4, 8, 64]

# Realistic 7B FP8 LLM inference benchmark parameters
# Qwen-7B genesis model: src/ledger.glorious:1689-1691; flops_per_token=14: :7080,7095,7304; seq_len<=64: :7299
MODEL_7B_GFLOPS_PER_TOKEN: float = 14.0
SESSION_MAX_TOKENS: int = 64
SESSION_7B_GFLOPS: float = MODEL_7B_GFLOPS_PER_TOKEN * SESSION_MAX_TOKENS  # 896 GFLOP = 0.896 TFLOP
MARKET_INFERENCE_USD_PER_1M_TOK: float = 0.20    # Competitive 7B API market rate ($0.20 / 1M tok)
MARKET_INFERENCE_USD_PER_GFLOP: float = (
    MARKET_INFERENCE_USD_PER_1M_TOK / (1_000_000.0 * MODEL_7B_GFLOPS_PER_TOKEN)
)  # ~$1.4286e-8 USD/GFLOP (~$1.43e-5 USD/TFLOP)


# ============================================================================
# 2. Exact Emission Math (100% Integer Parity with src/ledger.glorious)
# ============================================================================

def block_max_subsidy_atto(circulating_atto: int) -> int:
    """Exact mirror of `ledger_block_max_subsidy` (src/ledger.glorious:1807)."""
    reserve = max(0, MAX_SUPPLY_ATTO - circulating_atto)
    return reserve // EMISSION_HALF_LIFE_DIVISOR


def block_max_subsidy_qod(circulating_qod: float = 0.0) -> float:
    """Block subsidy in QOD using exact integer division on atto-QOD."""
    circ_atto = int(round(circulating_qod * ONE_QOD_ATTO))
    return block_max_subsidy_atto(circ_atto) / ONE_QOD_ATTO


def daily_max_subsidy_qod(circulating_qod: float = 0.0) -> float:
    """Exact 1,440-block daily max subsidy at given circulating supply."""
    return BLOCKS_PER_DAY * block_max_subsidy_qod(circulating_qod)


def simulate_emission_schedule(years: int = 8, founder_alloc: bool = False) -> Dict[int, Dict[str, float]]:
    """Simulate exact integer circulating supply & subsidy across years (zero burn baseline)."""
    circ_atto = FOUNDER_ALLOC_QOD * ONE_QOD_ATTO if founder_alloc else 0
    snapshots: Dict[int, Dict[str, float]] = {}
    snapshots[0] = {
        "circ_qod": circ_atto / ONE_QOD_ATTO,
        "block_subsidy_qod": block_max_subsidy_atto(circ_atto) / ONE_QOD_ATTO,
        "daily_subsidy_qod": BLOCKS_PER_DAY * block_max_subsidy_atto(circ_atto) / ONE_QOD_ATTO,
    }
    for yr in range(1, years + 1):
        for _ in range(BLOCKS_PER_YEAR):
            sub = block_max_subsidy_atto(circ_atto)
            circ_atto += sub
        snapshots[yr] = {
            "circ_qod": circ_atto / ONE_QOD_ATTO,
            "block_subsidy_qod": block_max_subsidy_atto(circ_atto) / ONE_QOD_ATTO,
            "daily_subsidy_qod": BLOCKS_PER_DAY * block_max_subsidy_atto(circ_atto) / ONE_QOD_ATTO,
        }
    return snapshots


# ============================================================================
# 3. Hardware Profiles & Protocol Configurations
# ============================================================================

@dataclass(frozen=True)
class HardwareProfile:
    name: str
    capex_usd: float
    depreciation_years: float
    power_watts: float
    electricity_usd_per_kwh: float
    hosting_usd_per_hr: float
    cloud_rental_usd_per_hr: float  # if > 0, overrides capex+power+hosting
    effective_tflops_per_sec: float
    prove_time_secs: float          # GPU seconds per FullLayerZkProof (~2.85s benchmarked)

    @property
    def hourly_cost_usd(self) -> float:
        if self.cloud_rental_usd_per_hr > 0.0:
            return self.cloud_rental_usd_per_hr
        depr_hr = self.capex_usd / (self.depreciation_years * 365.0 * 24.0)
        power_hr = (self.power_watts / 1000.0) * self.electricity_usd_per_kwh
        return depr_hr + power_hr + self.hosting_usd_per_hr

    @property
    def per_sec_cost_usd(self) -> float:
        return self.hourly_cost_usd / 3600.0

    @property
    def raw_usd_per_gflop(self) -> float:
        return self.per_sec_cost_usd / (self.effective_tflops_per_sec * 1000.0)

    @property
    def prove_cost_usd_per_session(self) -> float:
        return self.prove_time_secs * self.per_sec_cost_usd

    def total_usd_per_gflop_with_proving(
        self,
        session_gflops: float = SESSION_7B_GFLOPS,
        k_cells_per_session: int = 1,
    ) -> float:
        """All-in GPU cost per GFLOP (raw inference + k full-layer ZK proofs per session)."""
        prove_per_gflop = (k_cells_per_session * self.prove_cost_usd_per_session) / session_gflops
        return self.raw_usd_per_gflop + prove_per_gflop


RTX_3080_OWNED = HardwareProfile(
    name="RTX_3080_owned",
    capex_usd=700.0,
    depreciation_years=3.0,
    power_watts=400.0,              # 320W GPU + 80W host
    electricity_usd_per_kwh=0.12,
    hosting_usd_per_hr=0.0,
    cloud_rental_usd_per_hr=0.0,
    effective_tflops_per_sec=50.0,  # ~42% MFU of 119 TFLOP/s FP16 tensor
    prove_time_secs=2.85,
)

H100_OWNED = HardwareProfile(
    name="H100_SXM_owned",
    capex_usd=30_000.0,
    depreciation_years=3.0,
    power_watts=840.0,              # 700W * 1.2 PUE
    electricity_usd_per_kwh=0.10,
    hosting_usd_per_hr=0.25,
    cloud_rental_usd_per_hr=0.0,
    effective_tflops_per_sec=600.0, # ~30% MFU of 1979 TFLOP/s FP8
    prove_time_secs=2.85,           # conservative benchmarked baseline
)

H100_CLOUD = HardwareProfile(
    name="H100_SXM_cloud",
    capex_usd=0.0,
    depreciation_years=3.0,
    power_watts=0.0,
    electricity_usd_per_kwh=0.0,
    hosting_usd_per_hr=0.0,
    cloud_rental_usd_per_hr=2.50,
    effective_tflops_per_sec=600.0,
    prove_time_secs=2.85,
)


@dataclass(frozen=True)
class ProtocolConfig:
    name: str
    # Burn/weight/bond rules
    burn_weight_mult: float
    bond_rule2_mult: float
    enforce_bond_rule2_in_weight: bool        # Wired into Attack B: False => partial unbond to B/20 cuts slash 4x!
    per_session_weight_expiry: bool           # Wired into Attack A: False => 1-GFLOP dust refreshes burn forever!
    max_vrf_keys_per_provider: int            # 0 = unbounded (current!), 1 = single active vrf_root
    min_proposer_bond_qod: float
    min_bond_gflops_indexed: float            # kappa-indexed target min_bond = min_bond_gflops_indexed * 80 * kappa
    circulating_supply_bond_cap_div: float    # if > 0, cap min_bond <= circulating_supply / div (prevents bootstrap deadlock!)
    min_bond_unbond_lock_blocks: int
    freeze_bond_on_open_audit_or_window: bool
    # Subsidy coupling & bounded genesis fair-launch bootstrap
    subsidy_burn_coupling: bool
    subsidy_burn_gamma: float                 # S_day_eff <= gamma * (W_tot / burn_weight_mult)
    bootstrap_duration_blocks: int            # Bounded fair-launch PoR bootstrap window
    bootstrap_fallback_subsidy_frac: float    # Max fraction of S_max_day during genesis bootstrap
    fallback_subsidy_cap_frac: float          # Post-bootstrap max fraction of S_max_day for PoR / Bonded-VRF
    por_requires_bond: bool                   # Post-bootstrap PoR bond requirement
    min_inference_quorum_providers: int       # Min distinct providers before INFERENCE_VRF 4x override
    quorum_weight_bond_mult: float            # W_quorum = N_min * (effective_min_bond / 80) * mult
    # Kappa pricing (non-circular client-settled fee discovery)
    dynamic_kappa: bool
    fixed_kappa_qod_per_gflop: float
    kappa_market_markup: float                # Core.lean Thm 8: kappa = 1.5 * p_hon
    # Audit & slashing rules
    k_cells_per_session: int
    timeout_slash_frac: float
    auto_finalize_deadline_slash: bool        # Auto-slash unfinalized sessions after deadline (p_watch -> 1)
    # Challenge anti-griefing & congestion-proof L1 DoS rules
    challenger_bond_gflops_indexed: float     # Floor = challenger_bond_gflops_indexed * kappa (zero-oracle!)
    challenger_bond_min_qod: float
    challenger_bond_frac_of_target: float     # 0.50% of target bond (deters griefing & Sybil spam)
    challenger_forfeit_provider_share: float  # 50% of forfeited challenger bond paid to honest provider
    max_concurrent_challenges_per_provider: int  # <= 8 bounds single-GPU load (no squattable global cap!)
    max_global_open_challenges: int              # 0 = NO global cap (prevents whale censorship squatting!)
    reserve_audit_block_priority: bool           # Reserve priority block space for valid audit answers when open_challenges > 0
    pause_timeout_on_low_free_space: bool        # Pause timeout clocks when free block bytes < audit_answer_bytes (ALL tx types!)
    pause_timeout_audit_only: bool               # Buggy legacy toggle (pauses ONLY on audit bytes >= 50%; bypassed by spend txs!)
    # Capital cost parameter
    annual_cost_of_capital: float = 0.15

    @staticmethod
    def current_mainnet() -> "ProtocolConfig":
        """Exact parameters currently live in src/ledger.glorious + quod-items14."""
        return ProtocolConfig(
            name="CURRENT_MAINNET",
            burn_weight_mult=BURN_WEIGHT_MULT_CURRENT,
            bond_rule2_mult=BOND_RULE2_MULT_CURRENT,
            enforce_bond_rule2_in_weight=False,  # quod-items14:2574 caps at B/20 in weight!
            per_session_weight_expiry=False,     # main src/ledger.glorious:2535,6720 refreshes last_work_height!
            max_vrf_keys_per_provider=0,         # src/ledger.glorious:6977 allows unbounded vrf_roots per provider_pk!
            min_proposer_bond_qod=MIN_PROPOSER_BOND_QOD,
            min_bond_gflops_indexed=0.0,
            circulating_supply_bond_cap_div=0.0,
            min_bond_unbond_lock_blocks=MIN_BOND_UNBOND_LOCK_BLOCKS,
            freeze_bond_on_open_audit_or_window=False,
            subsidy_burn_coupling=False,         # Decoupled! Pays 329.69 QOD/blk unconditionally!
            subsidy_burn_gamma=float("inf"),
            bootstrap_duration_blocks=0,
            bootstrap_fallback_subsidy_frac=1.0,
            fallback_subsidy_cap_frac=1.0,       # PoR & Bonded-VRF pay 100% subsidy forever!
            por_requires_bond=False,             # PoR requires 0 QOD bond!
            min_inference_quorum_providers=1,    # Single 25-QOD provider hijacks 4x fork choice!
            quorum_weight_bond_mult=0.0,
            dynamic_kappa=False,                 # Hardcoded 0.001 QOD/GFLOP!
            fixed_kappa_qod_per_gflop=ONCHAIN_KAPPA_QOD_PER_GFLOP,
            kappa_market_markup=1.5,
            k_cells_per_session=1,               # Single (l*, t*) cell per session!
            timeout_slash_frac=TIMEOUT_SLASH_FRAC_CURRENT,
            auto_finalize_deadline_slash=False,  # Requires external watcher to open challenge!
            challenger_bond_gflops_indexed=0.0,
            challenger_bond_min_qod=0.0,         # ZERO challenger bond!
            challenger_bond_frac_of_target=0.0,
            challenger_forfeit_provider_share=0.0,
            max_concurrent_challenges_per_provider=0,
            max_global_open_challenges=0,
            reserve_audit_block_priority=False,
            pause_timeout_on_low_free_space=False,
            pause_timeout_audit_only=False,
            annual_cost_of_capital=0.15,
        )

    @staticmethod
    def hardened() -> "ProtocolConfig":
        """Recommended hardened protocol closing ALL profitable attack regimes across ALL prices."""
        return ProtocolConfig(
            name="HARDENED_PROPOSED",
            burn_weight_mult=BURN_WEIGHT_MULT_CURRENT,
            bond_rule2_mult=BOND_RULE2_MULT_CURRENT,
            enforce_bond_rule2_in_weight=True,          # Enforce W <= B/80 in weight too!
            per_session_weight_expiry=True,             # Port quod-items14 per-session audited_height expiry!
            max_vrf_keys_per_provider=1,                # Strictly 1 active vrf_root per provider_pk!
            min_proposer_bond_qod=0.0,
            min_bond_gflops_indexed=3.5e8,              # 3.5e8 GFLOP * 80 * kappa ~= $600 USD-equiv (zero-oracle!)
            circulating_supply_bond_cap_div=32.0,       # min_bond <= circ / 32 => 8 providers <= 25% circ (ZERO bootstrap deadlock!)
            min_bond_unbond_lock_blocks=INFERENCE_WORK_WINDOW_BLOCKS + 64,  # 1504 blocks (~25h)
            freeze_bond_on_open_audit_or_window=True,   # Freeze bond while open challenges/window active
            subsidy_burn_coupling=True,                 # S_day_eff = min(S_max, gamma * W_tot / 4)
            subsidy_burn_gamma=0.85,                    # Strictly < 1.0 -> self-inference ALWAYS EV < 0!
            bootstrap_duration_blocks=7 * BLOCKS_PER_DAY,  # 10,080 blocks (7-day fair-launch PoR bootstrap)
            bootstrap_fallback_subsidy_frac=0.02,       # 2% of S_max (~9,495 QOD/d, 66.5k QOD total = 0.0066% MAX_SUPPLY)
            fallback_subsidy_cap_frac=0.0,              # Post-bootstrap: 0 subsidy for PoR/Bonded-VRF (tx fees only!)
            por_requires_bond=True,                     # Post-bootstrap PoR requires active slashable bond
            min_inference_quorum_providers=8,           # Prevent 1-provider 4x fork-choice hijack
            quorum_weight_bond_mult=1.0,                # W_quorum = 8 * (effective_min_bond / 80)
            dynamic_kappa=True,                         # Wide-range non-circular fee-settled weighted-median kappa(P)
            fixed_kappa_qod_per_gflop=ONCHAIN_KAPPA_QOD_PER_GFLOP,
            kappa_market_markup=1.5,
            k_cells_per_session=4,                      # k=4 cells/session (7.86x partial-cheat headroom @ 35*kappa)
            timeout_slash_frac=1.00,                    # Equalize timeout slash = 100% (kill 25% ghost discount)
            auto_finalize_deadline_slash=True,          # Auto-slash unfinalized sessions after 12 blocks
            challenger_bond_gflops_indexed=1.0e6,       # 1e6 GFLOP * kappa ~= $0.021 USD-equiv (> 2x H100 proving!)
            challenger_bond_min_qod=0.0,
            challenger_bond_frac_of_target=0.005,       # 0.50% deters single-target griefing & Sybil spam
            challenger_forfeit_provider_share=0.50,     # 50% to honest provider, 50% burned
            max_concurrent_challenges_per_provider=8,   # Bounds single-GPU load (8*4*2.85s = 91.2s << 720s)
            max_global_open_challenges=0,               # NO squattable global cap (prevents whale censorship!)
            reserve_audit_block_priority=True,          # Priority block space for valid audit answers when open_challenges > 0
            pause_timeout_on_low_free_space=True,       # Pause timeout clocks whenever free block bytes < audit_answer_bytes (ALL tx types!)
            pause_timeout_audit_only=False,
            annual_cost_of_capital=0.15,
        )

    def effective_kappa(self, qod_price_usd: float) -> float:
        """Return active kappa in QOD/GFLOP at given QOD/USD price."""
        if not self.dynamic_kappa:
            return self.fixed_kappa_qod_per_gflop
        k_ideal = (self.kappa_market_markup * MARKET_INFERENCE_USD_PER_GFLOP) / qod_price_usd
        return max(1e-18, k_ideal)

    def effective_min_bond_qod(
        self,
        qod_price_usd: float,
        circulating_qod: float = 100_000_000.0,
    ) -> float:
        """
        Minimum proposer/provider bond in QOD.
        Under HARDENED_PROPOSED: `min(kappa_indexed_min_bond, circulating_qod / 32.0)` so
        8 honest providers NEVER exceed 25% of circulating supply at ANY price (eliminating
        bootstrap deadlock at $0.001 and $0.01!), ramping smoothly to full $600/P as supply grows.
        """
        if self.min_bond_gflops_indexed > 0.0:
            raw = max(
                self.min_proposer_bond_qod,
                self.min_bond_gflops_indexed * self.bond_rule2_mult * self.effective_kappa(qod_price_usd),
            )
            if self.circulating_supply_bond_cap_div > 0.0 and circulating_qod > 0.0:
                return min(raw, circulating_qod / self.circulating_supply_bond_cap_div)
            return raw
        return self.min_proposer_bond_qod

    def effective_quorum_weight_qod(
        self,
        qod_price_usd: float,
        circulating_qod: float = 100_000_000.0,
    ) -> float:
        """Circulating-supply-safe, kappa-indexed total inference weight floor before 4x override."""
        if self.quorum_weight_bond_mult <= 0.0:
            return 0.0
        min_b = self.effective_min_bond_qod(qod_price_usd, circulating_qod)
        return self.min_inference_quorum_providers * (min_b / self.bond_rule2_mult) * self.quorum_weight_bond_mult

    def effective_challenger_bond_qod(self, qod_price_usd: float, target_bond_qod: float) -> float:
        """Minimum challenger bond in QOD (kappa-indexed floor + fraction of target bond)."""
        kappa_floor = (
            self.challenger_bond_gflops_indexed * self.effective_kappa(qod_price_usd)
            if self.challenger_bond_gflops_indexed > 0.0
            else 0.0
        )
        return max(
            self.challenger_bond_min_qod,
            kappa_floor,
            self.challenger_bond_frac_of_target * target_bond_qod,
        )

    def effective_daily_subsidy_qod(
        self,
        total_weight_qod: float,
        circulating_qod: float = 0.0,
    ) -> float:
        """Exact effective daily inference block subsidy (QOD/day)."""
        s_max = daily_max_subsidy_qod(circulating_qod)
        if not self.subsidy_burn_coupling:
            return s_max
        return min(s_max, self.subsidy_burn_gamma * (total_weight_qod / self.burn_weight_mult))

    def bootstrap_total_emission_qod(self) -> float:
        """Total QOD minted over the bounded fair-launch PoR bootstrap window."""
        if self.bootstrap_duration_blocks <= 0:
            return 0.0
        days = self.bootstrap_duration_blocks / BLOCKS_PER_DAY
        return days * daily_max_subsidy_qod(0.0) * self.bootstrap_fallback_subsidy_frac


# ============================================================================
# 4. Attack A: Pure Self-Inference Farming + Rolling Refresh + Multi-VRF-Key
# ============================================================================

@dataclass
class AttackAResult:
    config_name: str
    price_usd: float
    load_label: str
    capital_share: float
    honest_burn_qod: float
    honest_weight_qod: float
    attacker_bond_cap_qod: float
    marginal_cost_per_w_qod: float
    optimal_w_a_qod: float
    burn_a_qod: float
    gpu_cost_a_qod: float
    cap_cost_a_qod: float
    subsidy_captured_qod: float
    net_profit_qod_day: float
    net_profit_usd_day: float
    roi_pct: float
    burn_1qod_captures_qod: float
    effective_refresh_days: int
    profitable: bool


def attack_a_marginal_cost_per_weight(
    cfg: ProtocolConfig,
    qod_price_usd: float,
    hw: HardwareProfile = RTX_3080_OWNED,
    batched_daily_audits: bool = True,
    rolling_refresh_days: int = 1,
) -> Tuple[float, float, float, float]:
    """
    Exact marginal daily QOD cost per 1.0 QOD of daily consensus weight W_A:
      - When `cfg.per_session_weight_expiry == False` (main `src/ledger.glorious:2535-2536,
        6720-6724, 6818, 6826`), a provider can submit a 1-GFLOP dust op every 1,439 blocks
        to refresh `last_work_height` for `rolling_refresh_days` days, amortizing BOTH initial
        burn and initial GPU compute across `rolling_refresh_days` days!
      - When `cfg.per_session_weight_expiry == True` (porting `quod-items14:2548-2561`),
        each session expires strictly 1,440 blocks after its own `audited_height`, so
        `eff_days = 1` unconditionally!
    Returns (alpha_total, burn_part, gpu_part, bond_cap_part).
    """
    eff_days = 1 if cfg.per_session_weight_expiry else max(1, rolling_refresh_days)
    kappa = cfg.effective_kappa(qod_price_usd)
    burn_part = (1.0 / cfg.burn_weight_mult) / eff_days
    if batched_daily_audits:
        usd_per_gflop = hw.raw_usd_per_gflop
    else:
        usd_per_gflop = hw.total_usd_per_gflop_with_proving(
            session_gflops=SESSION_7B_GFLOPS,
            k_cells_per_session=cfg.k_cells_per_session,
        )
    gpu_part = ((usd_per_gflop / kappa) / qod_price_usd) / eff_days
    cap_part = cfg.bond_rule2_mult * (cfg.annual_cost_of_capital / 365.0)
    return (burn_part + gpu_part + cap_part, burn_part, gpu_part, cap_part)


def evaluate_attack_a(
    cfg: ProtocolConfig,
    qod_price_usd: float,
    load_label: str,
    honest_burn_qod: float,
    capital_share: float,
    hw: HardwareProfile = RTX_3080_OWNED,
    circulating_qod: float = 0.0,
    honest_burn_ratio_to_kf: float = 0.25,
    batched_daily_audits: bool = True,
    rolling_refresh_days: int = 1,
) -> AttackAResult:
    """Evaluate pure self-inference farming (and rolling `last_work_height` refresh exploit when `rolling_refresh_days > 1`)."""
    s_max = daily_max_subsidy_qod(circulating_qod)
    eff_days = 1 if cfg.per_session_weight_expiry else max(1, rolling_refresh_days)
    w_h = honest_burn_qod / max(1.0 / cfg.burn_weight_mult, honest_burn_ratio_to_kf)
    min_b = cfg.effective_min_bond_qod(qod_price_usd, circulating_qod if circulating_qod > 0.0 else 100_000_000.0)
    b_h = max(min_b, cfg.bond_rule2_mult * w_h)

    share_bond_qod = b_h * (capital_share / (1.0 - capital_share))
    external_bankroll_qod = capital_share * 1_000_000.0
    b_max = min(MAX_SUPPLY_QOD * 0.5, max(share_bond_qod, external_bankroll_qod))
    w_cap = b_max / cfg.bond_rule2_mult

    alpha, burn_p, gpu_p, cap_p = attack_a_marginal_cost_per_weight(
        cfg, qod_price_usd, hw, batched_daily_audits=batched_daily_audits, rolling_refresh_days=rolling_refresh_days
    )

    def profit(w_a: float) -> float:
        if w_a <= 0.0:
            return 0.0
        w_tot = w_h + w_a
        s_eff = cfg.effective_daily_subsidy_qod(w_tot, circulating_qod)
        rev = s_eff * (w_a / w_tot)
        return rev - alpha * w_a

    candidates = [0.0, w_cap]
    if not cfg.subsidy_burn_coupling:
        if w_h > 0.0:
            w_star = math.sqrt((s_max * w_h) / alpha) - w_h
            if 0.0 < w_star < w_cap:
                candidates.append(w_star)
        else:
            w_min = max(1e-6, cfg.effective_kappa(qod_price_usd))
            candidates.append(min(w_cap, w_min))
    else:
        w_kink = (cfg.burn_weight_mult * s_max) / cfg.subsidy_burn_gamma
        if w_kink > w_h:
            w_at_kink = w_kink - w_h
            if 0.0 < w_at_kink < w_cap:
                candidates.append(w_at_kink)
        if w_h > 0.0:
            w_star = math.sqrt((s_max * w_h) / alpha) - w_h
            if 0.0 < w_star < w_cap:
                candidates.append(w_star)

    w_probe = min(w_cap, cfg.burn_weight_mult * 1.0)
    if w_probe > 0.0:
        candidates.append(w_probe)
        w_tot_1 = w_h + cfg.burn_weight_mult * 1.0
        s_eff_1 = cfg.effective_daily_subsidy_qod(w_tot_1, circulating_qod)
        burn_1qod_captures = s_eff_1 * ((cfg.burn_weight_mult * 1.0) / w_tot_1)
    else:
        burn_1qod_captures = 0.0

    best_w = 0.0
    best_pi = 0.0
    for c in candidates:
        p = profit(c)
        if p > best_pi:
            best_pi = p
            best_w = c

    eval_w = best_w if best_pi > 0.0 else min(w_cap, max(1.0, cfg.burn_weight_mult * 1.0))
    w_tot = w_h + eval_w
    s_eff = cfg.effective_daily_subsidy_qod(w_tot, circulating_qod)
    rev = s_eff * (eval_w / w_tot) if w_tot > 0.0 else 0.0
    burn_a = eval_w * burn_p
    gpu_a = eval_w * gpu_p
    cap_a = eval_w * cap_p
    total_cost = burn_a + gpu_a + cap_a
    net_qod = rev - total_cost
    roi_pct = (net_qod / total_cost) * 100.0 if total_cost > 0.0 else 0.0

    return AttackAResult(
        config_name=cfg.name,
        price_usd=qod_price_usd,
        load_label=load_label,
        capital_share=capital_share,
        honest_burn_qod=honest_burn_qod,
        honest_weight_qod=w_h,
        attacker_bond_cap_qod=b_max,
        marginal_cost_per_w_qod=alpha,
        optimal_w_a_qod=best_w,
        burn_a_qod=burn_a,
        gpu_cost_a_qod=gpu_a,
        cap_cost_a_qod=cap_a,
        subsidy_captured_qod=rev,
        net_profit_qod_day=net_qod,
        net_profit_usd_day=net_qod * qod_price_usd,
        roi_pct=roi_pct,
        burn_1qod_captures_qod=burn_1qod_captures,
        effective_refresh_days=eff_days,
        profitable=(best_pi > 0.0),
    )


def attack_a_nash_equilibrium_wash_burn(
    cfg: ProtocolConfig,
    qod_price_usd: float,
    honest_burn_qod: float,
    hw: HardwareProfile = RTX_3080_OWNED,
    circulating_qod: float = 0.0,
) -> Dict[str, float]:
    """Free-entry Nash equilibrium of competitive self-inference wash-trading farmers."""
    s_max = daily_max_subsidy_qod(circulating_qod)
    w_h = cfg.burn_weight_mult * honest_burn_qod
    alpha, burn_p, _, _ = attack_a_marginal_cost_per_weight(cfg, qod_price_usd, hw)
    if cfg.subsidy_burn_coupling and cfg.per_session_weight_expiry:
        return {
            "eq_total_weight_qod": w_h,
            "wash_weight_qod": 0.0,
            "wash_burn_qod_day": 0.0,
            "wash_burn_pct_of_subsidy": 0.0,
        }
    w_eq = max(w_h, s_max / alpha)
    w_wash = max(0.0, w_eq - w_h)
    burn_wash = w_wash * burn_p
    return {
        "eq_total_weight_qod": w_eq,
        "wash_weight_qod": w_wash,
        "wash_burn_qod_day": burn_wash,
        "wash_burn_pct_of_subsidy": (burn_wash / s_max) * 100.0 if s_max > 0.0 else 0.0,
    }


@dataclass
class MultiVrfKeyAttackResult:
    config_name: str
    price_usd: float
    attempted_vrf_keys: int
    effective_vrf_keys: int
    honest_weight_qod: float
    attacker_weight_qod: float
    base_weight_share: float
    slot_eligibility_prob: float
    effective_block_share: float
    daily_cost_qod: float
    subsidy_captured_qod: float
    net_profit_qod_day: float
    roi_pct: float
    profitable: bool


def evaluate_multi_vrf_key_attack(
    cfg: ProtocolConfig,
    qod_price_usd: float,
    honest_burn_qod: float = 10_000.0,
    attacker_burn_qod: float = 100.0,
    attempted_vrf_keys: int = 50,
    hw: HardwareProfile = RTX_3080_OWNED,
    circulating_qod: float = 0.0,
) -> MultiVrfKeyAttackResult:
    """Model the `GOV_OP_REGISTER_VRF_KEY` (src/ledger.glorious:6977-7012) multi-VRF-key lottery exploit."""
    k_eff = (
        attempted_vrf_keys
        if cfg.max_vrf_keys_per_provider == 0
        else min(attempted_vrf_keys, cfg.max_vrf_keys_per_provider)
    )
    w_h = cfg.burn_weight_mult * honest_burn_qod
    w_a = cfg.burn_weight_mult * attacker_burn_qod
    w_tot = w_h + w_a
    p1 = w_a / w_tot if w_tot > 0.0 else 0.0
    slot_elig = 1.0 - (1.0 - p1) ** k_eff
    eff_block_share = (k_eff * w_a) / (w_h + k_eff * w_a) if (w_h + k_eff * w_a) > 0.0 else 0.0

    alpha, _, _, _ = attack_a_marginal_cost_per_weight(cfg, qod_price_usd, hw)
    cost_qod = alpha * w_a
    s_eff = cfg.effective_daily_subsidy_qod(w_tot, circulating_qod)
    rev_qod = s_eff * eff_block_share
    net_qod = rev_qod - cost_qod
    roi_pct = (net_qod / cost_qod) * 100.0 if cost_qod > 0.0 else 0.0

    return MultiVrfKeyAttackResult(
        config_name=cfg.name,
        price_usd=qod_price_usd,
        attempted_vrf_keys=attempted_vrf_keys,
        effective_vrf_keys=k_eff,
        honest_weight_qod=w_h,
        attacker_weight_qod=w_a,
        base_weight_share=p1,
        slot_eligibility_prob=slot_elig,
        effective_block_share=eff_block_share,
        daily_cost_qod=cost_qod,
        subsidy_captured_qod=rev_qod,
        net_profit_qod_day=net_qod,
        roi_pct=roi_pct,
        profitable=(net_qod > 0.0),
    )


# ============================================================================
# 5. Attack B: Partial Cheating (10%-50% Skipped Work) + B/20 Unbond Exploit
# ============================================================================

@dataclass
class AttackBResult:
    config_name: str
    skip_fraction: float
    k_cells: int
    c_flop_over_kappa: float
    watcher_prob: float
    slash_frac_used: float
    effective_bond_mult: float
    p_catch_session: float
    p_slash_effective: float
    gain_per_kf: float
    expected_slash_per_kf: float
    ev_per_kf: float
    headroom_ratio: float
    unbond_frontrun_possible: bool
    b20_partial_unbond_possible: bool
    profitable: bool


def evaluate_attack_b(
    cfg: ProtocolConfig,
    skip_fraction: float,
    k_cells: int,
    c_flop_over_kappa: float,
    watcher_prob: float = 1.0,
    unbond_frontrun_attempt: bool = False,
    partial_unbond_to_b20: bool = False,
) -> AttackBResult:
    """
    Exact expected value per unit `kappa * F_day` for partial cheating.
    - When `partial_unbond_to_b20=True` and `not cfg.enforce_bond_rule2_in_weight`
      (matching `quod-items14/src/ledger.glorious:2574-2582`, which caps weight at `active_b / 20`
      without re-checking `80 * kf <= active_b`), the provider can partially unbond down to `20 * kf`,
      retaining 100% consensus weight while slashing effective bond backing 4x (`80 -> 20`)!
    """
    p_catch = 1.0 - (1.0 - skip_fraction) ** k_cells
    eff_watch = 1.0 if cfg.auto_finalize_deadline_slash else watcher_prob
    slash_frac = min(FRAUD_SLASH_FRAC, cfg.timeout_slash_frac)

    unbond_frontrun_possible = (
        not cfg.freeze_bond_on_open_audit_or_window
        and cfg.min_bond_unbond_lock_blocks < (INFERENCE_WORK_WINDOW_BLOCKS + AUDIT_CHALLENGE_TIMEOUT_BLOCKS)
    )
    b20_possible = not cfg.enforce_bond_rule2_in_weight
    eff_bond_mult = BOND_WEIGHT_DIV_CURRENT if (partial_unbond_to_b20 and b20_possible) else cfg.bond_rule2_mult

    if unbond_frontrun_attempt and unbond_frontrun_possible:
        p_slash_eff = 0.0
    else:
        p_slash_eff = p_catch * eff_watch

    gain_per_kf = skip_fraction * c_flop_over_kappa
    expected_slash_per_kf = p_slash_eff * slash_frac * eff_bond_mult
    ev = gain_per_kf - expected_slash_per_kf
    headroom = (expected_slash_per_kf / gain_per_kf) if gain_per_kf > 0.0 else float("inf")

    return AttackBResult(
        config_name=cfg.name,
        skip_fraction=skip_fraction,
        k_cells=k_cells,
        c_flop_over_kappa=c_flop_over_kappa,
        watcher_prob=eff_watch,
        slash_frac_used=slash_frac,
        effective_bond_mult=eff_bond_mult,
        p_catch_session=p_catch,
        p_slash_effective=p_slash_eff,
        gain_per_kf=gain_per_kf,
        expected_slash_per_kf=expected_slash_per_kf,
        ev_per_kf=ev,
        headroom_ratio=headroom,
        unbond_frontrun_possible=unbond_frontrun_possible,
        b20_partial_unbond_possible=b20_possible,
        profitable=(ev > 0.0),
    )


def monte_carlo_attack_b(
    cfg: ProtocolConfig,
    skip_fraction: float,
    k_cells: int,
    c_flop_over_kappa: float,
    watcher_prob: float = 1.0,
    trials: int = 20_000,
    seed: int = 1337,
) -> Tuple[float, float]:
    """Monte Carlo validation of Attack B catch probability and EV per kappa*F."""
    rng = random.Random(seed)
    eff_watch = 1.0 if cfg.auto_finalize_deadline_slash else watcher_prob
    slash_frac = min(FRAUD_SLASH_FRAC, cfg.timeout_slash_frac)
    caught_count = 0
    ev_sum = 0.0
    gain = skip_fraction * c_flop_over_kappa
    slash_penalty = slash_frac * cfg.bond_rule2_mult
    for _ in range(trials):
        caught = any(rng.random() < skip_fraction for _ in range(k_cells))
        if caught:
            caught_count += 1
        slashed = caught and (rng.random() < eff_watch)
        ev_sum += gain - (slash_penalty if slashed else 0.0)
    return (caught_count / trials, ev_sum / trials)


# ============================================================================
# 6. Attack C: Low-Traffic Takeover (Bootstrap vs Post-Bootstrap + Supply Ramp)
# ============================================================================

@dataclass
class AttackCResult:
    config_name: str
    phase: str
    sub_attack: str
    price_usd: float
    capital_share: float
    circulating_qod: float
    required_bond_qod: float
    required_bond_usd: float
    daily_cost_qod: float
    block_share_captured: float
    daily_subsidy_captured_qod: float
    net_profit_qod_day: float
    net_profit_usd_day: float
    profitable: bool


def evaluate_attack_c(
    cfg: ProtocolConfig,
    qod_price_usd: float,
    capital_share: float,
    honest_total_bond_qod: float = 100_000.0,
    honest_por_replicas: int = 50,
    circulating_qod: float = 100_000_000.0,
    in_bootstrap_phase: bool = False,
) -> List[AttackCResult]:
    """Evaluate all 3 low-traffic takeover vectors in BOOTSTRAP or POST_BOOTSTRAP phase."""
    s_max = daily_max_subsidy_qod(circulating_qod)
    phase = "BOOTSTRAP" if in_bootstrap_phase else "POST_BOOTSTRAP"
    fallback_frac = cfg.bootstrap_fallback_subsidy_frac if in_bootstrap_phase else cfg.fallback_subsidy_cap_frac
    fallback_s_day = s_max * fallback_frac
    cap_rate_day = cfg.annual_cost_of_capital / 365.0
    min_b = cfg.effective_min_bond_qod(qod_price_usd, circulating_qod)
    results: List[AttackCResult] = []

    # --- C1: Sybil PoR Replica Takeover ---
    replica_storage_usd_day = 0.0067
    attacker_replicas = max(1, int(round(honest_por_replicas * capital_share / (1.0 - capital_share))))
    por_share = attacker_replicas / (honest_por_replicas + attacker_replicas)
    por_bond_req = cfg.por_requires_bond and (not in_bootstrap_phase)
    por_bond_qod = (attacker_replicas * min_b) if por_bond_req else 0.0
    por_cost_qod = (attacker_replicas * replica_storage_usd_day / qod_price_usd) + por_bond_qod * cap_rate_day
    por_rev_qod = fallback_s_day * por_share
    por_net = por_rev_qod - por_cost_qod
    results.append(AttackCResult(
        config_name=cfg.name,
        phase=phase,
        sub_attack="C1_Sybil_PoR",
        price_usd=qod_price_usd,
        capital_share=capital_share,
        circulating_qod=circulating_qod,
        required_bond_qod=por_bond_qod,
        required_bond_usd=por_bond_qod * qod_price_usd,
        daily_cost_qod=por_cost_qod,
        block_share_captured=por_share,
        daily_subsidy_captured_qod=por_rev_qod,
        net_profit_qod_day=por_net,
        net_profit_usd_day=por_net * qod_price_usd,
        profitable=(por_net > 0.0),
    ))

    # --- C2: Bonded-VRF Takeover (0 burn, 0 inference) ---
    bvrf_bond_qod = max(min_b, honest_total_bond_qod * capital_share / (1.0 - capital_share))
    bvrf_share = bvrf_bond_qod / (honest_total_bond_qod + bvrf_bond_qod)
    bvrf_cost_qod = (1.0 / qod_price_usd) + bvrf_bond_qod * cap_rate_day
    bvrf_rev_qod = (0.0 if (in_bootstrap_phase and cfg.bootstrap_duration_blocks > 0) else fallback_s_day * bvrf_share)
    bvrf_net = bvrf_rev_qod - bvrf_cost_qod
    results.append(AttackCResult(
        config_name=cfg.name,
        phase=phase,
        sub_attack="C2_Bonded_VRF",
        price_usd=qod_price_usd,
        capital_share=capital_share,
        circulating_qod=circulating_qod,
        required_bond_qod=bvrf_bond_qod,
        required_bond_usd=bvrf_bond_qod * qod_price_usd,
        daily_cost_qod=bvrf_cost_qod,
        block_share_captured=bvrf_share,
        daily_subsidy_captured_qod=bvrf_rev_qod,
        net_profit_qod_day=bvrf_net,
        net_profit_usd_day=bvrf_net * qod_price_usd,
        profitable=(bvrf_net > 0.0),
    ))

    # --- C3: 1-Session INFERENCE_VRF 4x Fork-Choice Hijack ---
    kappa = cfg.effective_kappa(qod_price_usd)
    w_quorum = cfg.effective_quorum_weight_qod(qod_price_usd, circulating_qod)
    w_hijack = max(kappa * 1.0, w_quorum)
    n_sybils = cfg.min_inference_quorum_providers
    bond_hijack = max(n_sybils * min_b, cfg.bond_rule2_mult * w_hijack)
    burn_hijack = w_hijack / cfg.burn_weight_mult
    gpu_usd = (w_hijack / kappa) * RTX_3080_OWNED.raw_usd_per_gflop
    cost_hijack_qod = burn_hijack + (gpu_usd / qod_price_usd) + bond_hijack * cap_rate_day
    rev_hijack_qod = cfg.effective_daily_subsidy_qod(w_hijack, circulating_qod)
    net_hijack = rev_hijack_qod - cost_hijack_qod
    results.append(AttackCResult(
        config_name=cfg.name,
        phase=phase,
        sub_attack="C3_Inference_VRF_Hijack",
        price_usd=qod_price_usd,
        capital_share=capital_share,
        circulating_qod=circulating_qod,
        required_bond_qod=bond_hijack,
        required_bond_usd=bond_hijack * qod_price_usd,
        daily_cost_qod=cost_hijack_qod,
        block_share_captured=1.0,
        daily_subsidy_captured_qod=rev_hijack_qod,
        net_profit_qod_day=net_hijack,
        net_profit_usd_day=net_hijack * qod_price_usd,
        profitable=(net_hijack > 0.0),
    ))
    return results


# ============================================================================
# 7. Attack D: Griefing, Asymmetric-Bond DoS, 3-Provider Pigeonhole DoS,
#              Non-Audit Tx Block-Stuffing DoS, & Global-Cap Censorship Squatting
# ============================================================================

@dataclass
class AttackDResult:
    config_name: str
    price_usd: float
    target_bond_qod: float
    sybil_bond_qod: float
    challenger_bond_qod: float
    provider_prove_cost_qod: float
    single_grief_ev_qod: float
    honest_provider_net_per_false_challenge_qod: float
    griefing_ratio: float
    gpu_answers_cap_12_blocks: int
    global_block_answers_cap_12_blocks: int
    single_provider_dos_possible: bool
    single_provider_dos_ev_qod: float
    asymmetric_sybil_dos_possible: bool
    asymmetric_sybil_dos_ev_qod: float
    three_provider_pigeonhole_dos_possible: bool
    three_provider_pigeonhole_dos_ev_qod: float
    non_audit_block_stuffing_dos_possible: bool
    non_audit_block_stuffing_dos_ev_qod: float
    global_cap_squatting_censorship_possible: bool
    honest_watcher_min_fraud_prob_breakeven: float
    griefing_profitable_or_asymmetric: bool


def evaluate_attack_d(
    cfg: ProtocolConfig,
    qod_price_usd: float,
    target_bond_qod: float = 10_000.0,
    sybil_bond_qod: float | None = None,
    hw: HardwareProfile = H100_CLOUD,
) -> AttackDResult:
    """
    Rigorous multi-vector L1 challenge DoS & censorship model:
      1. Single-provider saturation DoS (`per_prov_cap > min(gpu_cap, block_cap)`)
      2. Asymmetric-bond Sybil DoS (e.g., 2 x $600 Sybils holding `block_cap` challenges +
         1 challenge on a $12,000 H100 victim! If timeout clocks do not pause on low free space
         and there is no global cap, attacker pays tiny Sybil bonds to steal +10% of the H100 bond!)
      3. 3-provider symmetric pigeonhole DoS (`13` challenges each on 3 providers = `39` total;
         since `block_cap = 24` and `2 * 13 = 26 > 24`, by pigeonhole >= 2 distinct providers
         suffer timeout -> `>= 2 * 0.10 * B - 24 * ch_bond`, defeating `0.005` alone!)
      4. Non-audit ordinary-tx block-stuffing DoS (filling 550 KiB/block with ordinary spend txs ->
         only 350 KiB < 360 KiB free, audit occupancy 0% < 50%, bypassing audit-only pause!)
      5. Global-cap squatting censorship (`max_global_open_challenges > 0` lets a cheating whale
         squat all global slots on own Sybils to censor external watchers!).

    Clean HARDENED fix (ALL 5 vectors strictly closed):
      - `reserve_audit_block_priority = True` (priority block space for valid audit answers)
      - `pause_timeout_on_low_free_space = True` (pause timeout clocks whenever remaining free
        block bytes < `audit_answer_bytes`, counting ALL tx types!)
      - `max_concurrent_challenges_per_provider = 8` (bounds single-GPU load to 91.2s << 720s)
      - `max_global_open_challenges = 0` (NO squattable global cap!)
      - `challenger_bond_frac = 0.005` (deters single-target griefing & Sybil spam; 50% to provider!)
    """
    answer_bytes = cfg.k_cells_per_session * TYPICAL_AUDIT_ANSWER_BYTES
    prove_usd = cfg.k_cells_per_session * hw.prove_cost_usd_per_session
    prove_qod = prove_usd / qod_price_usd

    min_b_qod = cfg.effective_min_bond_qod(qod_price_usd)
    eff_sybil_bond = sybil_bond_qod if sybil_bond_qod is not None else min(target_bond_qod, max(min_b_qod, 600.0 / qod_price_usd))

    ch_bond_target = cfg.effective_challenger_bond_qod(qod_price_usd, target_bond_qod)
    ch_bond_sybil = cfg.effective_challenger_bond_qod(qod_price_usd, eff_sybil_bond)

    provider_comp_qod = cfg.challenger_forfeit_provider_share * ch_bond_target
    provider_net_qod = provider_comp_qod - prove_qod
    single_grief_ev_qod = -ch_bond_target
    griefing_ratio = float("inf") if ch_bond_target == 0.0 else (-provider_net_qod) / ch_bond_target

    window_secs = AUDIT_CHALLENGE_TIMEOUT_BLOCKS * TARGET_BLOCK_TIME_SECS  # 720s
    gpu_cap = int(window_secs // (cfg.k_cells_per_session * hw.prove_time_secs))
    block_cap = AUDIT_CHALLENGE_TIMEOUT_BLOCKS * max(1, MAX_CONSENSUS_BLOCK_BYTES // answer_bytes)
    single_cap = min(gpu_cap, block_cap)

    bounty_target = CHALLENGER_BOUNTY_FRAC * cfg.timeout_slash_frac * target_bond_qod
    spam_cost_per_ch = (SESSION_MAX_TOKENS * MARKET_INFERENCE_USD_PER_1M_TOK / 1e6) / qod_price_usd

    per_prov_cap = cfg.max_concurrent_challenges_per_provider if cfg.max_concurrent_challenges_per_provider > 0 else (block_cap + 1)
    global_cap = cfg.max_global_open_challenges if cfg.max_global_open_challenges > 0 else (10 * block_cap)

    # Does the block-congestion pause protect against audit-flood saturation?
    audit_flood_paused = cfg.pause_timeout_on_low_free_space or cfg.pause_timeout_audit_only
    # Does the block-congestion pause protect against 550 KiB ordinary-tx block-stuffing?
    non_audit_stuffing_protected = cfg.pause_timeout_on_low_free_space or cfg.reserve_audit_block_priority

    # --- Vector 1: Single-provider saturation DoS ---
    # Note: GPU saturation cannot be fixed by block pause; per_prov_cap <= gpu_cap is required!
    eff_single_max = min(per_prov_cap, global_cap)
    single_gpu_dos = eff_single_max > gpu_cap
    single_block_dos = (eff_single_max > block_cap) and (not audit_flood_paused)
    single_dos_possible = single_gpu_dos or single_block_dos
    if single_dos_possible:
        n_answered = min(gpu_cap, block_cap) if not audit_flood_paused else gpu_cap
        single_dos_ev = bounty_target - (n_answered * ch_bond_target) - ((n_answered + 1) * spam_cost_per_ch)
    else:
        single_dos_ev = -(eff_single_max * ch_bond_target)

    # --- Vector 2: Asymmetric-bond Sybil DoS (fill `block_cap` with low-bond Sybils + 1 on high-bond victim) ---
    # Needs enough Sybil providers so `n_sybils * per_prov_cap >= block_cap` and `block_cap + 1 <= global_cap`
    asym_possible = (not audit_flood_paused) and (global_cap >= block_cap + 1)
    if asym_possible:
        # Sybils answer all `block_cap` slots; attacker only pays `ch_bond_sybil` on the Sybils
        # (and even gets 50% back to own Sybils!) -> net Sybil bond burned = (1 - forfeit_share) * ch_bond_sybil!
        net_sybil_loss = (1.0 - cfg.challenger_forfeit_provider_share) * ch_bond_sybil
        asym_ev = bounty_target - (block_cap * net_sybil_loss) - ((block_cap + 1) * spam_cost_per_ch)
    else:
        # Timeout pauses on congestion -> 0 timeouts! Attacker forfeits ch_bond on victim + burn share on Sybils.
        asym_ev = -ch_bond_target

    # --- Vector 3: 3-Provider Symmetric Pigeonhole DoS ---
    # Attack 3 equal-bond victims with `c_each = min(per_prov_cap, block_cap // 2 + 1)` challenges each:
    # If `3 * c_each > block_cap` AND `2 * c_each > block_cap` (guaranteed >= 2 timeouts across >= 2 victims!)
    # or more generally `min_timeouts_distinct = max(0, 3 - (block_cap // c_each))`!
    c_each = min(per_prov_cap, (block_cap // 2) + 1)
    max_3prov = min(3 * c_each, global_cap)
    pigeon_possible = (not audit_flood_paused) and (max_3prov > block_cap)
    if pigeon_possible:
        # Worst-case adversary guarantee: how many distinct providers MUST have >= 1 timeout?
        # Even if honest miners prioritize finishing full providers first, at most `block_cap // c_each`
        # providers can finish all `c_each` answers; the remaining `3 - floor(block_cap / c_each)` MUST time out!
        c_eff = max_3prov // 3
        max_completed_providers = block_cap // max(1, c_eff)
        guaranteed_timed_out_victims = max(1, 3 - max_completed_providers)
        pigeon_ev = (
            (guaranteed_timed_out_victims * bounty_target)
            - (block_cap * ch_bond_target)
            - (max_3prov * spam_cost_per_ch)
        )
    else:
        pigeon_ev = -(min(3 * c_each, 3 * per_prov_cap) * ch_bond_target)

    # --- Vector 4: 550 KiB Non-Audit Ordinary-Tx Block-Stuffing DoS ---
    # Attacker stuffs (MAX_CONSENSUS_BLOCK_BYTES - answer_bytes + 10_000) bytes of normal spend txs per block
    # for 12 blocks alongside 1 challenge on the victim (0% audit bytes -> bypasses audit-only pause!).
    # Ordinary spend tx fee burn is tiny (even assuming 0.01 QOD/block = 0.12 QOD over 12 blocks; in current ledger, 0!).
    stuffing_possible = not non_audit_stuffing_protected
    if stuffing_possible:
        # In current ledger spend txs require 0 mandatory min fee; model conservative 0 QOD tx fee floor
        stuffing_ev = bounty_target - spam_cost_per_ch
    else:
        stuffing_ev = -ch_bond_target

    # --- Vector 5: Global-Cap Squatting Censorship ---
    global_squat_possible = cfg.max_global_open_challenges > 0

    bounty_real = CHALLENGER_BOUNTY_FRAC * cfg.timeout_slash_frac * target_bond_qod
    min_p_fraud = (ch_bond_target / (bounty_real + ch_bond_target)) if (bounty_real + ch_bond_target) > 0.0 else 1.0

    vulnerable = (
        (single_dos_possible and single_dos_ev > 0.0)
        or (asym_possible and asym_ev > 0.0)
        or (pigeon_possible and pigeon_ev > 0.0)
        or (stuffing_possible and stuffing_ev > 0.0)
        or global_squat_possible
        or (ch_bond_target == 0.0)
        or (provider_net_qod < 0.0)
    )

    return AttackDResult(
        config_name=cfg.name,
        price_usd=qod_price_usd,
        target_bond_qod=target_bond_qod,
        sybil_bond_qod=eff_sybil_bond,
        challenger_bond_qod=ch_bond_target,
        provider_prove_cost_qod=prove_qod,
        single_grief_ev_qod=single_grief_ev_qod,
        honest_provider_net_per_false_challenge_qod=provider_net_qod,
        griefing_ratio=griefing_ratio,
        gpu_answers_cap_12_blocks=gpu_cap,
        global_block_answers_cap_12_blocks=block_cap,
        single_provider_dos_possible=single_dos_possible,
        single_provider_dos_ev_qod=single_dos_ev,
        asymmetric_sybil_dos_possible=asym_possible,
        asymmetric_sybil_dos_ev_qod=asym_ev,
        three_provider_pigeonhole_dos_possible=pigeon_possible,
        three_provider_pigeonhole_dos_ev_qod=pigeon_ev,
        non_audit_block_stuffing_dos_possible=stuffing_possible,
        non_audit_block_stuffing_dos_ev_qod=stuffing_ev,
        global_cap_squatting_censorship_possible=global_squat_possible,
        honest_watcher_min_fraud_prob_breakeven=min_p_fraud,
        griefing_profitable_or_asymmetric=vulnerable,
    )


# ============================================================================
# 8. Attack E: Capital Lockup & Honest Provider Economics Across All Prices
# ============================================================================

@dataclass
class ProviderEconResult:
    config_name: str
    hardware_name: str
    price_usd: float
    daily_tokens_millions: float
    daily_gflops: float
    user_fee_revenue_usd_day: float
    gpu_and_prove_cost_usd_day: float
    required_burn_qod_day: float
    required_burn_usd_day: float
    required_bond_qod: float
    required_bond_usd: float
    bond_exceeds_max_supply: bool
    bond_capital_cost_usd_day: float
    subsidy_rebate_usd_day: float
    net_profit_usd_day: float
    viable: bool


def evaluate_honest_provider_economics(
    cfg: ProtocolConfig,
    hw: HardwareProfile,
    qod_price_usd: float,
    daily_tokens_millions: float,
    network_total_tokens_millions: float = 10_000.0,  # 10B tok/day (~$2,000/day real inference volume)
    circulating_qod: float = 100_000_000.0,
) -> ProviderEconResult:
    """Evaluate realistic daily P&L of an honest provider serving real paying users."""
    daily_gflops = daily_tokens_millions * 1_000_000.0 * MODEL_7B_GFLOPS_PER_TOKEN
    user_rev_usd = daily_tokens_millions * MARKET_INFERENCE_USD_PER_1M_TOK
    gpu_cost_usd = 24.0 * hw.hourly_cost_usd

    kappa = cfg.effective_kappa(qod_price_usd)
    kf_qod = kappa * daily_gflops
    burn_qod = kf_qod / cfg.burn_weight_mult
    burn_usd = burn_qod * qod_price_usd
    bond_qod = max(cfg.effective_min_bond_qod(qod_price_usd, circulating_qod), cfg.bond_rule2_mult * kf_qod)
    bond_usd = bond_qod * qod_price_usd
    cap_cost_usd = bond_usd * (cfg.annual_cost_of_capital / 365.0)

    net_gflops = max(daily_gflops, network_total_tokens_millions * 1_000_000.0 * MODEL_7B_GFLOPS_PER_TOKEN)
    w_tot = kappa * net_gflops
    s_eff_qod = cfg.effective_daily_subsidy_qod(w_tot, circulating_qod)
    rebate_qod = s_eff_qod * (kf_qod / w_tot) if w_tot > 0.0 else 0.0
    rebate_usd = rebate_qod * qod_price_usd

    net_usd = user_rev_usd + rebate_usd - gpu_cost_usd - burn_usd - cap_cost_usd
    exceeds_supply = bond_qod > MAX_SUPPLY_QOD
    viable = (not exceeds_supply) and (net_usd > 0.0)

    return ProviderEconResult(
        config_name=cfg.name,
        hardware_name=hw.name,
        price_usd=qod_price_usd,
        daily_tokens_millions=daily_tokens_millions,
        daily_gflops=daily_gflops,
        user_fee_revenue_usd_day=user_rev_usd,
        gpu_and_prove_cost_usd_day=gpu_cost_usd,
        required_burn_qod_day=burn_qod,
        required_burn_usd_day=burn_usd,
        required_bond_qod=bond_qod,
        required_bond_usd=bond_usd,
        bond_exceeds_max_supply=exceeds_supply,
        bond_capital_cost_usd_day=cap_cost_usd,
        subsidy_rebate_usd_day=rebate_usd,
        net_profit_usd_day=net_usd,
        viable=viable,
    )


# ============================================================================
# 9. Non-Circular Weighted-Median `kappa` Multi-Epoch Convergence Simulator
# ============================================================================

def _weighted_median(pairs: List[Tuple[float, float]]) -> float:
    """Exact mirror of `weighted_median_f64` (src/audit_rules.glorious:571)."""
    valid = [(v, w) for v, w in pairs if w > 0.0 and math.isfinite(v) and math.isfinite(w)]
    valid.sort(key=lambda x: x[0])
    tot_w = sum(w for _, w in valid)
    half = 0.5 * tot_w
    acc = 0.0
    for v, w in valid:
        acc += w
        if acc >= half:
            return v
    return valid[-1][0]


@dataclass
class KappaTrajectoryResult:
    mode: str
    qod_price_usd: float
    initial_kappa: float
    target_kappa: float
    final_kappa: float
    epochs_run: int
    byzantine_stake_share: float
    converged_within_5pct: bool
    collapsed_or_exploded: bool


def simulate_kappa_convergence(
    mode: str,
    qod_price_usd: float,
    initial_kappa: float,
    epochs: int = 600,
    byzantine_stake_share: float = 0.45,
    byzantine_direction: str = "high",
    step_clamp_frac: float = 0.05,
    k_floor: float = 1e-18,
    k_ceil: float = 1.0,
) -> KappaTrajectoryResult:
    """
    Simulate multi-epoch dynamics of `update_weighted_median_kappa` (src/audit_rules.glorious:617):
      - `CIRCULAR_BURN`: burn/F = kappa/4 -> 0.375*kappa -> collapses to 1 atto-QOD!
      - `CIRCULAR_WEIGHT`: W/F = kappa -> 1.5*kappa -> explodes to 1 QOD!
      - `NON_CIRCULAR_CLIENT_FEE`: exogenous client-signed settled `fee_paid / verified_flops`
        -> converges monotonically to `1.5 * p_hon_usd / P` even under 45% Byzantine cartel!
    """
    p_hon_qod = MARKET_INFERENCE_USD_PER_GFLOP / qod_price_usd
    target_kappa = 1.5 * p_hon_qod
    k = initial_kappa
    honest_w = 1.0 - byzantine_stake_share
    adv_w = byzantine_stake_share
    adv_vote = k_ceil if byzantine_direction == "high" else k_floor

    for _ in range(epochs):
        if mode == "CIRCULAR_BURN":
            hon_vote = k / BURN_WEIGHT_MULT_CURRENT
        elif mode == "CIRCULAR_WEIGHT":
            hon_vote = k
        elif mode == "NON_CIRCULAR_CLIENT_FEE":
            hon_vote = p_hon_qod
        else:
            raise ValueError(f"Unknown kappa simulation mode: {mode}")

        votes = [
            (hon_vote * 0.98, honest_w * 0.30),
            (hon_vote * 1.00, honest_w * 0.40),
            (hon_vote * 1.02, honest_w * 0.30),
        ]
        if adv_w > 0.0:
            votes.append((adv_vote, adv_w))

        med = _weighted_median(votes)
        tk = med * 1.5
        lo = k * (1.0 - step_clamp_frac)
        hi = k * (1.0 + step_clamp_frac)
        stepped = max(lo, min(hi, tk))
        k = max(k_floor, min(k_ceil, stepped))

    rel_err = abs(k - target_kappa) / max(1e-30, target_kappa)
    collapsed_or_exploded = (k <= k_floor * 10.0) or (k >= k_ceil * 0.5)
    return KappaTrajectoryResult(
        mode=mode,
        qod_price_usd=qod_price_usd,
        initial_kappa=initial_kappa,
        target_kappa=target_kappa,
        final_kappa=k,
        epochs_run=epochs,
        byzantine_stake_share=byzantine_stake_share,
        converged_within_5pct=(rel_err <= 0.05),
        collapsed_or_exploded=collapsed_or_exploded,
    )


# ============================================================================
# 10. Full CLI Simulation Runner & Formatted Diagnostic Report
# ============================================================================

def run_full_simulation() -> None:
    curr = ProtocolConfig.current_mainnet()
    hard = ProtocolConfig.hardened()
    boot_supply = hard.bootstrap_total_emission_qod()

    print("=" * 102)
    print("QUOD (QOD) ADVERSARIAL ECONOMIC & GAME-THEORETIC SIMULATION (ITEM 13)")
    print("=" * 102)

    # --- 0. Exact Emission Schedule ---
    sched = simulate_emission_schedule(years=8, founder_alloc=False)
    print("\n[0] EXACT ON-CHAIN EMISSION SCHEDULE (src/ledger.glorious:1807, MAX=1B QOD, DIV=3,033,122)")
    for yr in [0, 1, 4, 8]:
        s = sched[yr]
        print(f"  Year {yr}: circ={s['circ_qod']:>14,.2f} QOD | blk={s['block_subsidy_qod']:>8.4f} | day={s['daily_subsidy_qod']:>10,.2f} QOD")

    # --- 1. Attack A (Self-Inference, Bootstrap Max ROI, Rolling Refresh, Multi-VRF) ---
    print("\n" + "=" * 102)
    print("[ATTACK A] SELF-INFERENCE FARMING, ROLLING REFRESH, & MULTI-VRF-KEY EXPLOIT")
    print("=" * 102)
    boot_1pct = max(evaluate_attack_a(curr, p, "Bootstrap_10QOD", 10.0, 0.01).roi_pct for p in PRICE_GRID_USD)
    boot_10pct = max(evaluate_attack_a(curr, p, "Bootstrap_10QOD", 10.0, 0.10).roi_pct for p in PRICE_GRID_USD)
    mod_all = [evaluate_attack_a(curr, p, "Moderate_10kQOD", 10_000.0, s).roi_pct for p in PRICE_GRID_USD for s in CAPITAL_SHARES]
    mod_10_51 = [evaluate_attack_a(curr, p, "Moderate_10kQOD", 10_000.0, s).roi_pct for p in PRICE_GRID_USD for s in [0.10, 0.33, 0.51]]
    print(f"  CURRENT Bootstrap max ROI: 1% share = +{boot_1pct:,.1f}% | 10% share = +{boot_10pct:,.1f}%")
    print(f"  CURRENT Moderate ROI:      1%-51% = [+{min(mod_all):,.1f}%, +{max(mod_all):,.1f}%] | 10%-51% = [+{min(mod_10_51):,.1f}%, +{max(mod_10_51):,.1f}%]")
    for cfg in [curr, hard]:
        mv = evaluate_multi_vrf_key_attack(cfg, 1.0, 10_000.0, 100.0, attempted_vrf_keys=50)
        rf = evaluate_attack_a(cfg, 1.0, "Refresh30d", 10_000.0, 0.33, rolling_refresh_days=30)
        print(
            f"  {cfg.name:<18} | Multi-VRF(K=50->eff {mv.effective_vrf_keys:>2}): net={mv.net_profit_qod_day:>+10,.1f} | "
            f"Refresh30d(eff_d={rf.effective_refresh_days:>2}): net={rf.net_profit_qod_day:>+10,.1f} ({'PROFITABLE' if rf.profitable else 'UNPROFIT'})"
        )

    # --- 2. Attack B (Partial Cheating + B/20 Unbond) ---
    print("\n" + "=" * 102)
    print("[ATTACK B] PARTIAL CHEATING (10%-50%) & B/20 PARTIAL-UNBOND / WATCHER / 16-BLK LOOPHOLES")
    print("=" * 102)
    for cfg in [curr, hard]:
        r35 = evaluate_attack_b(cfg, 0.10, cfg.k_cells_per_session, 35.0, watcher_prob=1.0)
        rb20 = evaluate_attack_b(cfg, 0.30, cfg.k_cells_per_session, 100.0, watcher_prob=1.0, partial_unbond_to_b20=True)
        print(
            f"  {cfg.name:<18} (k={cfg.k_cells_per_session}) | 35k HR={r35.headroom_ratio:>5.2f}x | "
            f"B/20 unbond @ 100k,f=0.30: eff_mult={rb20.effective_bond_mult:>4.0f}, EV={rb20.ev_per_kf:>+7.2f} "
            f"({'PROFITABLE' if rb20.profitable else 'UNPROFIT'})"
        )

    # --- 3. Attack C (Bootstrap Transition Liveness at Day 7 + Steady State) ---
    print("\n" + "=" * 102)
    print(f"[ATTACK C] DAY-7 BOOTSTRAP TRANSITION (supply={boot_supply:,.1f} QOD) & POST-BOOTSTRAP TAKEOVER")
    print("=" * 102)
    for p in [0.001, 0.01, 1.0, 1000.0]:
        mb_day7 = hard.effective_min_bond_qod(p, circulating_qod=boot_supply)
        c3_day7 = [r for r in evaluate_attack_c(hard, p, 0.51, circulating_qod=boot_supply, in_bootstrap_phase=False) if r.sub_attack == "C3_Inference_VRF_Hijack"][0]
        print(
            f"  HARDENED Day-7 @ ${p:>8.3f} | 8*min_bond={8*mb_day7:>9,.1f} QOD ({8*mb_day7/boot_supply*100:>5.1f}% of boot_supply) | "
            f"C3 Net={c3_day7.net_profit_qod_day:>+8.2f} QOD/d ({'PROFITABLE' if c3_day7.profitable else 'UNPROFIT'})"
        )

    # --- 4. Attack D (All 5 DoS & Censorship Vectors) ---
    print("\n" + "=" * 102)
    print("[ATTACK D] GRIEFING, ASYMMETRIC SYBIL, 3-PROV PIGEONHOLE, 550KiB STUFFING, & SQUATTING")
    print("=" * 102)
    for cfg in [curr, hard]:
        p = 1.0
        b_qod = 10_000.0 if cfg is curr else 12_000.0  # H100 $12,000 victim
        r = evaluate_attack_d(cfg, p, target_bond_qod=b_qod, sybil_bond_qod=600.0, hw=H100_CLOUD)
        print(
            f"  {cfg.name:<18} | 1-Prov={r.single_provider_dos_ev_qod:>+8.1f} | AsymSybil={r.asymmetric_sybil_dos_ev_qod:>+8.1f} | "
            f"3-ProvPig={r.three_provider_pigeonhole_dos_ev_qod:>+8.1f} | Stuff550K={r.non_audit_block_stuffing_dos_ev_qod:>+8.1f} | "
            f"Squat={str(r.global_cap_squatting_censorship_possible):<5} | {'VULNERABLE' if r.griefing_profitable_or_asymmetric else 'SAFE'}"
        )

    # --- 5. Attack E (RTX 3080, H100 Owned, H100 Cloud + 200M tok/d boundary) ---
    print("\n" + "=" * 102)
    print("[ATTACK E] HONEST PROVIDER HARDWARE ECONOMICS (INCLUDING H100_CLOUD BREAKEVEN BOUNDARY)")
    print("=" * 102)
    for hw, mtok in [(RTX_3080_OWNED, 50.0), (H100_OWNED, 500.0), (H100_CLOUD, 500.0), (H100_CLOUD, 200.0)]:
        r_low = evaluate_honest_provider_economics(hard, hw, 0.001, daily_tokens_millions=mtok)
        r_hi = evaluate_honest_provider_economics(hard, hw, 1.0, daily_tokens_millions=mtok)
        print(
            f"  HARDENED {hw.name:<15} @ {mtok:>5.0f}M tok/d | $0.001 net=${r_low.net_profit_usd_day:>+7.2f}/d | "
            f"$0.01..$1k net=${r_hi.net_profit_usd_day:>+7.2f}/d | viable={r_low.viable}"
        )

    # --- 6. Kappa Dynamics ---
    print("\n" + "=" * 102)
    print("[KAPPA DYNAMICS] CIRCULAR BURN/WEIGHT COLLAPSE vs NON-CIRCULAR CLIENT-FEE CONVERGENCE")
    print("=" * 102)
    for mode in ["CIRCULAR_BURN", "CIRCULAR_WEIGHT", "NON_CIRCULAR_CLIENT_FEE"]:
        kt = simulate_kappa_convergence(mode, qod_price_usd=1.0, initial_kappa=1e-6, epochs=600, byzantine_stake_share=0.45)
        print(
            f"  {mode:<25} | init={kt.initial_kappa:.2e} -> final={kt.final_kappa:.3e} (target={kt.target_kappa:.3e}) | "
            f"converged={kt.converged_within_5pct} | collapsed/exploded={kt.collapsed_or_exploded}"
        )


if __name__ == "__main__":
    run_full_simulation()
