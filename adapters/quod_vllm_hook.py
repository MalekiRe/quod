"""
Quod v0.33 Drop-In vLLM / SGLang / OpenAI-Compatible Serving-Engine Sidecar Hook.

Hardened Production Version (Milestone 5C):
  - Zero required third-party dependencies (pure Python 3 stdlib, with automatic
    optional interop for ``numpy``, ``torch``, ``vllm``, and ``sglang``).
  - Enforces exact ``active_vocab_cap`` masking before softmax/sampling.
  - Fails closed (raises ``ValueError`` + sets ``zero_drift_ok = False``) on
    non-finite logits (``NaN``/``Inf``) or ``p_tok <= 0.0`` (NEVER falls back
    to uniform or fabricates ``step_mb = 64000``).
  - Hashes raw ``bf16``/``fp8`` PyTorch tensor bytes directly via
    ``t.detach().contiguous().view(torch.uint8).cpu().numpy().tobytes()``
    (zero float32 cast!).
  - Isolates a fresh ``QuodLayerCommitmentTap`` per ``request_id`` inside
    ``VllmOpenAIMiddleware`` (zero cross-request mutable state sharing).
  - Defaults ``QuodSidecarClient`` to strict JSON, requires ``--wallet-file``
    and ``--state-dir``, passes passphrase via ``QUOD_WALLET_PASS`` env var,
    explicitly rejects ``provider_seed_hex`` in request dicts & CLI ``argv``,
    enforces ``timeout=30`` on all subprocess calls, and catches
    ``TimeoutExpired`` / ``JSONDecodeError`` cleanly.
"""

from __future__ import annotations

import json
import math
import os
import struct
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Tuple

# ============================================================================
# Quod v0.33 Protocol Constants (Exact Match to `src/audit_rules.glorious`)
# ============================================================================

MODE_C_PREFILL = 0
MODE_A_CONE = 1
MODE_UNSUBSIDIZED = 2

SPOTZK_MIN_SEQ_LEN = 48
SPOTZK_MAX_SEQ_LEN = 64
SPOTZK_MAX_ACTIVE_VOCAB_CAP = 0xFFFFFFFF
SPOTZK_MIN_TEMP_F64 = 1e-6
SPOTZK_MAX_TEMP_F64 = 1e6
SPOTZK_MIN_SURPRISAL_MILLIBITS = 64000

SPOTZK_EPOCH_PREFIX_TOKENS = 3
SPOTZK_NONCE_PREFIX_TOKENS = 4
SPOTZK_PREFIX_TOKENS = 7

# ============================================================================
# Spec-Compliant Pure-Python BLAKE3 (Bit-Exact Parity with `src/hash.glorious`)
# ============================================================================

_B3_IV = (
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
    0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
)

_B3_CHUNK_START = 1
_B3_CHUNK_END = 2
_B3_PARENT = 4
_B3_ROOT = 8

_B3_MSG_PERM = (2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8)
_MASK32 = 0xFFFFFFFF


def _rotr32(x: int, n: int) -> int:
    return ((x >> n) | ((x << (32 - n)) & _MASK32)) & _MASK32


def _b3_g(s: List[int], a: int, b: int, c: int, d: int, mx: int, my: int) -> None:
    s[a] = (s[a] + s[b] + mx) & _MASK32
    s[d] = _rotr32(s[d] ^ s[a], 16)
    s[c] = (s[c] + s[d]) & _MASK32
    s[b] = _rotr32(s[b] ^ s[c], 12)
    s[a] = (s[a] + s[b] + my) & _MASK32
    s[d] = _rotr32(s[d] ^ s[a], 8)
    s[c] = (s[c] + s[d]) & _MASK32
    s[b] = _rotr32(s[b] ^ s[c], 7)


def _b3_round(s: List[int], m: Sequence[int]) -> None:
    _b3_g(s, 0, 4, 8, 12, m[0], m[1])
    _b3_g(s, 1, 5, 9, 13, m[2], m[3])
    _b3_g(s, 2, 6, 10, 14, m[4], m[5])
    _b3_g(s, 3, 7, 11, 15, m[6], m[7])
    _b3_g(s, 0, 5, 10, 15, m[8], m[9])
    _b3_g(s, 1, 6, 11, 12, m[10], m[11])
    _b3_g(s, 2, 7, 8, 13, m[12], m[13])
    _b3_g(s, 3, 4, 9, 14, m[14], m[15])


def _b3_compress(
    cv: Sequence[int],
    block_words: Sequence[int],
    counter: int,
    block_len: int,
    flags: int,
) -> List[int]:
    s = [
        cv[0], cv[1], cv[2], cv[3],
        cv[4], cv[5], cv[6], cv[7],
        _B3_IV[0], _B3_IV[1], _B3_IV[2], _B3_IV[3],
        counter & _MASK32,
        (counter >> 32) & _MASK32,
        block_len & _MASK32,
        flags & _MASK32,
    ]
    m = list(block_words)
    _b3_round(s, m)
    for _ in range(6):
        m = [m[i] for i in _B3_MSG_PERM]
        _b3_round(s, m)
    for i in range(8):
        s[i] ^= s[i + 8]
        s[i + 8] ^= cv[i]
    return s


def _words16_from_bytes(buf: bytes) -> Tuple[int, ...]:
    padded = buf + b"\x00" * (64 - len(buf))
    return struct.unpack("<16I", padded)


def _b3_chunk_output(
    data: bytes,
    start: int,
    end: int,
    chunk_counter: int,
    key_words: Sequence[int],
    base_flags: int,
) -> Tuple[Tuple[int, ...], Tuple[int, ...], int, int, int]:
    cv = tuple(key_words)
    pos = start
    start_flag = _B3_CHUNK_START
    while end - pos > 64:
        block = struct.unpack_from("<16I", data, pos)
        res = _b3_compress(cv, block, chunk_counter, 64, base_flags | start_flag)
        cv = tuple(res[:8])
        pos += 64
        start_flag = 0
    rem = end - pos
    last_block = _words16_from_bytes(data[pos:end])
    return (cv, last_block, chunk_counter, rem, base_flags | start_flag | _B3_CHUNK_END)


def _b3_output_cv(out: Tuple[Tuple[int, ...], Tuple[int, ...], int, int, int]) -> Tuple[int, ...]:
    res = _b3_compress(out[0], out[1], out[2], out[3], out[4])
    return tuple(res[:8])


def _b3_parent_output(
    left: Sequence[int],
    right: Sequence[int],
    key_words: Sequence[int],
    base_flags: int,
) -> Tuple[Tuple[int, ...], Tuple[int, ...], int, int, int]:
    block = tuple(left) + tuple(right)
    return (tuple(key_words), block, 0, 64, base_flags | _B3_PARENT)


def blake3_hash(data: bytes) -> bytes:
    """Exact BLAKE3-256 hash matching Pure-Glorious `hash::b3_hash` bit-for-bit."""
    n = len(data)
    stack: List[Tuple[int, ...]] = []
    pos = 0
    chunk_counter = 0

    while n - pos > 1024:
        out = _b3_chunk_output(data, pos, pos + 1024, chunk_counter, _B3_IV, 0)
        new_cv = _b3_output_cv(out)
        chunk_counter += 1
        total = chunk_counter
        while (total & 1) == 0:
            left_cv = stack.pop()
            parent = _b3_parent_output(left_cv, new_cv, _B3_IV, 0)
            new_cv = _b3_output_cv(parent)
            total >>= 1
        stack.append(new_cv)
        pos += 1024

    cur = _b3_chunk_output(data, pos, n, chunk_counter, _B3_IV, 0)
    while stack:
        left_cv = stack.pop()
        right_cv = _b3_output_cv(cur)
        cur = _b3_parent_output(left_cv, right_cv, _B3_IV, 0)

    root_words = _b3_compress(cur[0], cur[1], 0, cur[3], cur[4] | _B3_ROOT)
    return struct.pack("<8I", *root_words[:8])


def blake3_hex(data: bytes) -> str:
    return blake3_hash(data).hex()


# ============================================================================
# Quod v0.33 Exact Protocol Derivation Primitives (Bit-Exact with `audit_rules.glorious`)
# ============================================================================

def f64_to_bits(x: float) -> int:
    return struct.unpack("<Q", struct.pack("<d", x))[0]


def bits_to_f64(bits: int) -> float:
    return struct.unpack("<d", struct.pack("<Q", bits & 0xFFFFFFFFFFFFFFFF))[0]


def is_valid_mode_a_temperature_bits(temp_bits: int) -> bool:
    t = bits_to_f64(temp_bits)
    if not math.isfinite(t):
        return False
    if t < SPOTZK_MIN_TEMP_F64 or t > SPOTZK_MAX_TEMP_F64:
        return False
    return math.isfinite(1.0 / t)


def _digest_u64_le(d: bytes, offset: int = 0) -> int:
    return struct.unpack_from("<Q", d, offset)[0]


def epoch_beacon_prefix_tokens(
    model_id: bytes,
    vocab_size: int,
    epoch_beacon: bytes,
) -> List[int]:
    """Exact 3-token epoch-beacon prefix matching `audit_rules::epoch_beacon_prefix_tokens`."""
    if len(model_id) != 32 or len(epoch_beacon) != 32:
        raise ValueError("model_id and epoch_beacon must be 32 bytes")
    v_u64 = min(max(int(vocab_size), 1), 0xFFFFFFFF)
    eb_u64 = _digest_u64_le(epoch_beacon, 0)
    out: List[int] = []
    for j in range(SPOTZK_EPOCH_PREFIX_TOKENS):
        buf = (
            b"SPOTZK-EPOCH-PREFIX-V33"
            + model_id
            + struct.pack("<QI", eb_u64, j)
        )
        d = blake3_hash(buf)
        out.append(_digest_u64_le(d, 0) % v_u64)
    return out


def derive_provider_nonce_tokens(
    provider_pk: bytes,
    epoch_id: int,
    req_salt: int,
    vocab_size: int,
) -> List[int]:
    """Exact 4-token provider-bound nonce matching `audit_rules::derive_provider_nonce_tokens`."""
    if len(provider_pk) != 32:
        raise ValueError("provider_pk must be 32 bytes")
    v_u64 = min(max(int(vocab_size), 1), 0xFFFFFFFF)
    out: List[int] = []
    for j in range(SPOTZK_NONCE_PREFIX_TOKENS):
        buf = (
            b"SPOTZK-REQ-NONCE-V33"
            + provider_pk
            + struct.pack("<IQI", epoch_id & 0xFFFFFFFF, req_salt & 0xFFFFFFFFFFFFFFFF, j)
        )
        d = blake3_hash(buf)
        out.append(_digest_u64_le(d, 0) % v_u64)
    return out


def derive_fresh_prng_seed_v33(
    epoch_beacon: bytes,
    provider_pk: bytes,
    client_salt: int,
    fresh_mode: int,
    temp_bits: int,
    active_vocab_cap: int,
    prefill_len: int,
) -> bytes:
    """Exact Mode A PRNG seed matching `audit_rules::derive_fresh_prng_seed_v33`."""
    buf = (
        b"QUOD-FRESH-PRNG-V33"
        + epoch_beacon
        + provider_pk
        + struct.pack(
            "<QIQQQ",
            client_salt & 0xFFFFFFFFFFFFFFFF,
            fresh_mode & 0xFFFFFFFF,
            temp_bits & 0xFFFFFFFFFFFFFFFF,
            active_vocab_cap & 0xFFFFFFFFFFFFFFFF,
            prefill_len & 0xFFFFFFFFFFFFFFFF,
        )
    )
    return blake3_hash(buf)


def prng_step_uniform_f64(prng_seed: bytes, step_k: int) -> float:
    """Exact uniform float in [0, 1) matching `audit_rules::prng_step_uniform_f64`."""
    buf = b"QUOD-PRNG-STEP-V33" + prng_seed + struct.pack("<I", step_k & 0xFFFFFFFF)
    d = blake3_hash(buf)
    u53 = _digest_u64_le(d, 0) // 2048
    return float(u53) / 9007199254740992.0


def sample_token_from_prng_v33(probs: Sequence[float], u: float) -> int:
    """
    Zero-probability-safe inverse-CDF PRNG token sampler matching
    `audit_rules::sample_token_from_prng_v33` bit-for-bit:
      - Uses strict `probs[v] > 0.0 and cdf > u`
      - Tracks `last_pos` fallback so zero-prob tokens are NEVER sampled at
        `u == 0.0` OR at floating-point rounding tails (`sum(probs) <= u`).
      - Raises ValueError if all probabilities are <= 0.0 or any prob is non-finite.
    """
    v_len = len(probs)
    if v_len == 0:
        raise ValueError("probs must be non-empty")
    cdf = 0.0
    last_pos = -1
    picked = -1
    found = False
    for v in range(v_len):
        p = float(probs[v])
        if not math.isfinite(p) or p < 0.0:
            raise ValueError(f"Invalid probability {p!r} at index {v}")
        if p > 0.0:
            last_pos = v
        if not found:
            cdf += p
            if p > 0.0 and cdf > u:
                picked = v
                found = True
    if found:
        return picked
    if last_pos < 0:
        raise ValueError("No positive-probability token available")
    return last_pos


def compute_salt_commit_v33(
    provider_pk: bytes,
    epoch_id: int,
    fresh_mode: int,
    client_salt: int,
) -> bytes:
    buf = (
        b"QUOD-SALT-COMMIT-V33"
        + provider_pk
        + struct.pack("<IIQ", epoch_id & 0xFFFFFFFF, fresh_mode & 0xFFFFFFFF, client_salt & 0xFFFFFFFFFFFFFFFF)
    )
    return blake3_hash(buf)


def compute_token_seq_root_v33(seq_len: int, tokens: Sequence[int]) -> bytes:
    parts = [b"QUOD-TOK-SEQ-V33", struct.pack("<Q", seq_len & 0xFFFFFFFFFFFFFFFF)]
    parts.extend(struct.pack("<I", int(t) & 0xFFFFFFFF) for t in tokens)
    return blake3_hash(b"".join(parts))


def compute_prompt_commit_v33(
    client_salt: int,
    prefill_len: int,
    tokens: Sequence[int],
) -> bytes:
    plen = min(max(0, int(prefill_len)), len(tokens))
    parts = [
        b"QUOD-PROMPT-SALTED-V33",
        struct.pack("<QQ", client_salt & 0xFFFFFFFFFFFFFFFF, plen & 0xFFFFFFFFFFFFFFFF),
    ]
    parts.extend(struct.pack("<I", int(tokens[i]) & 0xFFFFFFFF) for i in range(plen))
    return blake3_hash(b"".join(parts))


def compute_output_commit_v33(
    prefill_len: int,
    seq_len: int,
    tokens: Sequence[int],
) -> bytes:
    start = min(max(0, int(prefill_len)), len(tokens))
    end = min(max(start, int(seq_len)), len(tokens))
    out_len = end - start
    parts = [
        b"QUOD-OUTPUT-V33",
        struct.pack("<Q", out_len & 0xFFFFFFFFFFFFFFFF),
    ]
    parts.extend(struct.pack("<I", int(tokens[i]) & 0xFFFFFFFF) for i in range(start, end))
    return blake3_hash(b"".join(parts))


def compute_io_commit_v33(
    client_salt: int,
    prefill_len: int,
    seq_len: int,
    tokens: Sequence[int],
) -> bytes:
    p_commit = compute_prompt_commit_v33(client_salt, prefill_len, tokens)
    o_commit = compute_output_commit_v33(prefill_len, seq_len, tokens)
    return blake3_hash(
        b"QUOD-IO-V33"
        + struct.pack(
            "<QQQ",
            client_salt & 0xFFFFFFFFFFFFFFFF,
            prefill_len & 0xFFFFFFFFFFFFFFFF,
            seq_len & 0xFFFFFFFFFFFFFFFF,
        )
        + p_commit
        + o_commit
    )


def non_mode_a_prng_seed_tag(fresh_mode: int) -> bytes:
    return blake3_hash(b"QUOD-NO-PRNG-SEED-V33" + struct.pack("<I", fresh_mode & 0xFFFFFFFF))


def compute_input_u0_v33(
    model_id: bytes,
    epoch_id: int,
    provider_pk: bytes,
    prng_seed: bytes,
    fresh_mode: int,
    temp_bits: int,
    active_vocab_cap: int,
    prefill_len: int,
    seq_len: int,
    sid_pos: int,
    io_commit: bytes,
    token_seq_root: bytes,
) -> bytes:
    buf = (
        b"QUOD-INPUT-U0-V33"
        + model_id
        + struct.pack("<I", epoch_id & 0xFFFFFFFF)
        + provider_pk
        + prng_seed
        + struct.pack(
            "<IQQQQQ",
            fresh_mode & 0xFFFFFFFF,
            temp_bits & 0xFFFFFFFFFFFFFFFF,
            active_vocab_cap & 0xFFFFFFFFFFFFFFFF,
            prefill_len & 0xFFFFFFFFFFFFFFFF,
            seq_len & 0xFFFFFFFFFFFFFFFF,
            sid_pos & 0xFFFFFFFFFFFFFFFF,
        )
        + io_commit
        + token_seq_root
    )
    return blake3_hash(buf)


# ============================================================================
# 1. `QuodModeCHeader`: Exact 7-Token `[sid]` Prefill Header Builder
# ============================================================================

@dataclass
class QuodModeCHeader:
    """
    Builds exact Quod v0.33 Mode C 7-token `[sid]` prefill headers bound to
    `(arch_beacon(epoch_id), epoch_id, provider_pk, nonce)` matching
    `src/audit_rules.glorious` bit-for-bit.
    """
    model_id: bytes
    vocab_size: int
    epoch_id: int
    epoch_beacon: bytes
    provider_pk: bytes
    nonce: int

    def build_tokens(self) -> List[int]:
        ep_prefix = epoch_beacon_prefix_tokens(self.model_id, self.vocab_size, self.epoch_beacon)
        nonce_toks = derive_provider_nonce_tokens(self.provider_pk, self.epoch_id, self.nonce, self.vocab_size)
        return ep_prefix + nonce_toks

    def inject_into_prefill(self, prompt_tokens: Sequence[int], sid_pos: int = 0) -> List[int]:
        header = self.build_tokens()
        toks = [int(t) for t in prompt_tokens]
        if sid_pos < 0 or sid_pos > len(toks):
            raise ValueError(f"sid_pos={sid_pos} out of range for prompt length {len(toks)}")
        return toks[:sid_pos] + header + toks[sid_pos:]

    def verify_tokens(self, tokens: Sequence[int], sid_pos: int = 0) -> bool:
        if len(tokens) < SPOTZK_PREFIX_TOKENS or sid_pos < 0 or sid_pos > len(tokens) - SPOTZK_PREFIX_TOKENS:
            return False
        expected = self.build_tokens()
        return list(tokens[sid_pos : sid_pos + SPOTZK_PREFIX_TOKENS]) == expected


# ============================================================================
# 2. `QuodBeaconSampler`: Drop-In vLLM / SGLang LogitsProcessor & Sampler
# ============================================================================

def _logits_to_list(logits: Any) -> List[float]:
    if hasattr(logits, "detach"):  # PyTorch Tensor
        arr = logits.detach().cpu().tolist()
        return [float(x) for x in arr]
    if hasattr(logits, "tolist"):  # NumPy ndarray
        arr = logits.tolist()
        return [float(x) for x in arr]
    return [float(x) for x in logits]


def _validate_finite_logits(logits: Sequence[float]) -> None:
    if len(logits) == 0:
        raise ValueError("logits must be non-empty")
    for idx, x in enumerate(logits):
        if not math.isfinite(x):
            raise ValueError(f"Non-finite logit {x!r} at index {idx} (fail-closed)")


def _softmax_with_temperature(logits: Sequence[float], temperature: float) -> List[float]:
    _validate_finite_logits(logits)
    inv_t = 1.0 / temperature
    scaled = [float(x) * inv_t for x in logits]
    for idx, x in enumerate(scaled):
        if not math.isfinite(x):
            raise ValueError(f"Non-finite scaled logit {x!r} at index {idx} (fail-closed)")
    m = max(scaled)
    exps = [math.exp(x - m) for x in scaled]
    s = sum(exps)
    if not math.isfinite(s) or s <= 0.0:
        raise ValueError(f"Invalid softmax normalizer {s!r} (fail-closed)")
    return [e / s for e in exps]


def _argmax_deterministic(logits: Sequence[float]) -> int:
    _validate_finite_logits(logits)
    best_i = 0
    best_v = logits[0]
    for i in range(1, len(logits)):
        fv = logits[i]
        if fv > best_v:
            best_v = fv
            best_i = i
    return best_i


class QuodBeaconSampler:
    """
    Drop-in Quod v0.33 sampler and vLLM / SGLang `LogitsProcessor`.

    Supports:
      - ``mode="mode_a"``: Mode A temperature in ``[1e-6, 1e6]``, exact Quod v0.33
        BLAKE3 PRNG uniform draws, exact ``active_vocab_cap`` masking before
        softmax/sampling, zero-prob-safe ``cdf > u`` sampling, exact integer
        realized surprisal in millibits (``S_cum >= 64000`` for Mode A PoVI
        credit), automatic ``cone_start_t`` tracking, and strict fail-closed
        handling of ``NaN``/``Inf`` logits or ``p_tok <= 0.0``.
      - ``mode="unsub"``: Unsubsidized strict ``+0.0`` (``temp_bits == 0``)
        deterministic argmax (explicitly rejects ``-0.0``).
    """

    def __init__(
        self,
        *,
        mode: str,
        epoch_beacon: bytes,
        provider_pk: bytes,
        client_salt: int,
        prefill_len: int,
        temperature: float = 0.8,
        temp_bits_override: Optional[int] = None,
        active_vocab_cap: int = 0,
    ) -> None:
        if mode not in ("mode_a", "unsub"):
            raise ValueError(f"QuodBeaconSampler supports mode='mode_a' or 'unsub', got {mode!r}")
        if int(active_vocab_cap) < 0 or int(active_vocab_cap) > SPOTZK_MAX_ACTIVE_VOCAB_CAP:
            raise ValueError(f"Invalid active_vocab_cap={active_vocab_cap}")
        self.mode = mode
        self.fresh_mode = MODE_A_CONE if mode == "mode_a" else MODE_UNSUBSIDIZED
        self.epoch_beacon = epoch_beacon
        self.provider_pk = provider_pk
        self.client_salt = int(client_salt)
        self.prefill_len = int(prefill_len)
        self.active_vocab_cap = int(active_vocab_cap)
        self.temp_bits = f64_to_bits(temperature) if temp_bits_override is None else int(temp_bits_override)
        self.temperature = bits_to_f64(self.temp_bits)

        if self.fresh_mode == MODE_A_CONE:
            self.prng_seed = derive_fresh_prng_seed_v33(
                epoch_beacon,
                provider_pk,
                self.client_salt,
                MODE_A_CONE,
                self.temp_bits,
                self.active_vocab_cap,
                self.prefill_len,
            )
        else:
            self.prng_seed = non_mode_a_prng_seed_tag(MODE_UNSUBSIDIZED)

        self.step_count: int = 0
        self.surprisal_millibits: int = 0
        self.cone_start_t: int = 0
        self.zero_drift_ok: bool = True
        self.sampled_tokens: List[int] = []
        self.step_surprisals_millibits: List[int] = []

    def is_temperature_valid(self) -> bool:
        if self.fresh_mode == MODE_A_CONE:
            return is_valid_mode_a_temperature_bits(self.temp_bits)
        # Strict +0.0 (rejects -0.0 = 0x8000000000000000)
        return self.temp_bits == 0

    def sample_step(self, logits: Any, step_k: Optional[int] = None) -> Tuple[int, int]:
        """
        Sample one token from ``logits`` and return ``(token_id, step_surprisal_millibits)``.
        Applies exact ``active_vocab_cap`` masking before softmax/argmax, and fails closed
        (sets ``self.zero_drift_ok = False`` and raises ``ValueError``) on any non-finite
        logit or ``p_tok <= 0.0``.
        """
        if not self.is_temperature_valid():
            self.zero_drift_ok = False
            raise ValueError(
                f"Invalid temperature for {self.mode}: temp={self.temperature!r}, "
                f"temp_bits=0x{self.temp_bits:016x}"
            )
        k = self.step_count if step_k is None else int(step_k)
        vals = _logits_to_list(logits)
        if len(vals) == 0:
            self.zero_drift_ok = False
            raise ValueError("logits must be non-empty")

        # Apply exact active_vocab_cap masking before softmax/sampling:
        # restrict active distribution strictly to indices [0, active_vocab_cap).
        if self.active_vocab_cap > 0 and self.active_vocab_cap < len(vals):
            active_vals = vals[: self.active_vocab_cap]
        else:
            active_vals = vals

        try:
            if self.fresh_mode == MODE_UNSUBSIDIZED:
                tok = _argmax_deterministic(active_vals)
                step_mb = 0
            else:
                probs = _softmax_with_temperature(active_vals, self.temperature)
                u = prng_step_uniform_f64(self.prng_seed, k)
                tok = sample_token_from_prng_v33(probs, u)
                p_tok = probs[tok]
                if not math.isfinite(p_tok) or p_tok <= 0.0:
                    raise ValueError(f"Sampled token {tok} has non-positive probability p_tok={p_tok!r}")
                # Conservative lower-bound surprisal matching Lean `SpotSoundness.lean`
                step_mb = max(0, int(math.floor(-math.log2(p_tok) * 1000.0)))
        except ValueError:
            self.zero_drift_ok = False
            raise

        self.sampled_tokens.append(tok)
        self.step_surprisals_millibits.append(step_mb)
        self.surprisal_millibits += step_mb
        if self.fresh_mode == MODE_A_CONE and self.cone_start_t == 0 and self.surprisal_millibits >= SPOTZK_MIN_SURPRISAL_MILLIBITS:
            self.cone_start_t = self.prefill_len + k
        self.step_count = k + 1
        return tok, step_mb

    @property
    def meets_mode_a_credit(self) -> bool:
        return self.zero_drift_ok and self.fresh_mode == MODE_A_CONE and self.surprisal_millibits >= SPOTZK_MIN_SURPRISAL_MILLIBITS

    def __call__(self, past_tokens: Sequence[int], logits: Any) -> Any:
        """
        Drop-in vLLM / SGLang `LogitsProcessor` interface:
        deterministically selects the Quod beacon token and masks all other
        logits to ``-inf`` so the serving engine emits the exact committed token.
        """
        tok, _ = self.sample_step(logits)
        if hasattr(logits, "new_full"):  # PyTorch Tensor
            masked = logits.new_full(logits.shape, float("-inf"))
            masked[tok] = 0.0
            return masked
        if hasattr(logits, "copy") and hasattr(logits, "fill"):  # NumPy ndarray
            masked = logits.copy()
            masked.fill(float("-inf"))
            masked[tok] = 0.0
            return masked
        masked_list = [float("-inf")] * len(logits)
        masked_list[tok] = 0.0
        return masked_list


# ============================================================================
# 3. `QuodSidecarClient`: Hardened Live Bridge to `./target/quod-cpu sidecar-verify`
# ============================================================================

def _find_default_quod_binary() -> str:
    here = Path(__file__).resolve()
    repo_root = here.parent.parent
    for name in ("quod-cpu", "quod"):
        cand = repo_root / "target" / name
        if cand.exists() and os.access(cand, os.X_OK):
            return str(cand)
    return str(repo_root / "target" / "quod-cpu")


class QuodSidecarClient:
    """
    Hardened subprocess client bridging Python serving engines into the Pure-Glorious
    `quod-cpu sidecar-verify` consensus verifier & SLH-DSA receipt signer.

    Requires an encrypted 0600 wallet file (``wallet_file``) and persistent
    state directory (``state_dir``) for 2-epoch ``PrefixWindowRegistryV33``.
    Passes wallet passphrase strictly via ``QUOD_WALLET_PASS`` environment variable
    (NEVER via request files or CLI ``argv``!).
    """

    def __init__(
        self,
        quod_bin: Optional[str] = None,
        *,
        wallet_file: Optional[str] = None,
        wallet_pass: Optional[str] = None,
        state_dir: Optional[str] = None,
        trusted_epoch: Optional[int] = None,
        timeout: float = 30.0,
    ) -> None:
        if not state_dir:
            raise ValueError(
                "QuodSidecarClient requires an explicit private state_dir "
                "(world-writable /tmp default is forbidden)"
            )
        if trusted_epoch is not None and (int(trusted_epoch) < 0 or int(trusted_epoch) > 0xFFFFFFFF):
            raise ValueError(f"Invalid trusted_epoch={trusted_epoch!r}")
        self.quod_bin = quod_bin or _find_default_quod_binary()
        self.wallet_file = wallet_file
        self.wallet_pass = wallet_pass
        self.state_dir = str(state_dir)
        os.makedirs(self.state_dir, mode=0o700, exist_ok=True)
        os.chmod(self.state_dir, 0o700)
        self.trusted_epoch = None if trusted_epoch is None else int(trusted_epoch)
        self.timeout = float(timeout)

    def _build_env(self) -> Dict[str, str]:
        env = dict(os.environ)
        if self.wallet_pass is not None:
            env["QUOD_WALLET_PASS"] = self.wallet_pass
        return env

    def _require_wallet_file(self) -> str:
        if not self.wallet_file:
            raise ValueError("QuodSidecarClient requires wallet_file (no default/hardcoded signing key allowed)")
        return self.wallet_file

    def get_info(self) -> Dict[str, Any]:
        wallet_file = self._require_wallet_file()
        cmd = [self.quod_bin, "sidecar-verify", "--info", "--wallet-file", wallet_file]
        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                check=False,
                timeout=self.timeout,
                env=self._build_env(),
            )
        except subprocess.TimeoutExpired as exc:
            raise RuntimeError(f"quod sidecar-verify --info timed out after {self.timeout}s") from exc
        if proc.returncode != 0:
            raise RuntimeError(f"quod sidecar-verify --info failed (rc={proc.returncode}): {proc.stdout.strip()} {proc.stderr.strip()}")
        try:
            return json.loads(proc.stdout.strip())
        except json.JSONDecodeError as exc:
            raise RuntimeError(f"Invalid JSON from sidecar-verify --info: {proc.stdout!r}") from exc

    def blake3_via_cli(self, data: bytes) -> str:
        try:
            proc = subprocess.run(
                [self.quod_bin, "sidecar-verify", "--b3", data.hex()],
                capture_output=True,
                text=True,
                check=False,
                timeout=self.timeout,
            )
        except subprocess.TimeoutExpired as exc:
            raise RuntimeError(f"quod sidecar-verify --b3 timed out after {self.timeout}s") from exc
        if proc.returncode != 0:
            raise RuntimeError(f"quod sidecar-verify --b3 failed (rc={proc.returncode}): {proc.stdout.strip()}")
        try:
            return json.loads(proc.stdout.strip())["blake3"]
        except (json.JSONDecodeError, KeyError) as exc:
            raise RuntimeError(f"Invalid JSON from sidecar-verify --b3: {proc.stdout!r}") from exc

    def verify_request(
        self,
        request: Dict[str, Any],
        *,
        file_format: str = "json",
    ) -> Tuple[int, Dict[str, Any]]:
        """
        Serialize ``request`` into strict JSON (default) or safe ``key=value``,
        invoke ``quod-cpu sidecar-verify --wallet-file <w> --state-dir <d> <req>``,
        and return ``(exit_code, parsed_json)``.
          - exit_code == 0 -> accepted with verified 7,856-byte SLH-DSA receipt
          - exit_code == 2 -> rejected invalid / replayed / unauthorized request
        """
        wallet_file = self._require_wallet_file()
        if "provider_seed_hex" in request or "provider_seed" in request:
            raise ValueError("provider_seed_hex is forbidden in sidecar requests (use --wallet-file)")
        if file_format not in ("json", "kv"):
            raise ValueError(f"Unsupported file_format={file_format!r}; expected 'json' or 'kv'")

        suffix = ".json" if file_format == "json" else ".req"
        with tempfile.NamedTemporaryFile("w", suffix=suffix, delete=False, encoding="utf-8") as tf:
            req_path = tf.name
            if file_format == "json":
                json.dump(request, tf, indent=2)
            else:
                for k, v in request.items():
                    sk = str(k)
                    sval = ("true" if v else "false") if isinstance(v, bool) else str(v)
                    if "\r" in sk or "\n" in sk or "\r" in sval or "\n" in sval:
                        raise ValueError(f"CR/LF newline injection forbidden in KV field {sk!r}")
                    tf.write(f"{sk}={sval}\n")
        try:
            cmd = [
                self.quod_bin,
                "sidecar-verify",
                "--wallet-file",
                wallet_file,
                "--state-dir",
                self.state_dir,
            ]
            if self.trusted_epoch is not None:
                cmd.extend(["--trusted-epoch", str(self.trusted_epoch)])
            cmd.append(req_path)
            try:
                proc = subprocess.run(
                    cmd,
                    capture_output=True,
                    text=True,
                    check=False,
                    timeout=self.timeout,
                    env=self._build_env(),
                )
            except subprocess.TimeoutExpired:
                return 124, {"accepted": False, "reason": "sidecar_timeout"}

            out = proc.stdout.strip()
            if not out:
                return proc.returncode, {"accepted": False, "reason": f"empty_output_rc_{proc.returncode}"}
            try:
                parsed = json.loads(out)
            except json.JSONDecodeError:
                return 2, {"accepted": False, "reason": "invalid_sidecar_json", "raw": out[:256]}
            return proc.returncode, parsed
        finally:
            try:
                os.unlink(req_path)
            except OSError:
                pass


# ============================================================================
# 4. `QuodLayerCommitmentTap`: Engine-Agnostic Forward-Hook Wrapper
# ============================================================================

def _is_pure_numeric_seq(seq: Any) -> bool:
    for item in seq:
        if isinstance(item, (list, tuple)):
            if not _is_pure_numeric_seq(item):
                return False
        elif isinstance(item, (int, float)) and not isinstance(item, bool):
            continue
        else:
            return False
    return True


def _tensor_to_canonical_bytes(x: Any) -> bytes:
    """
    Convert a PyTorch Tensor, NumPy ndarray, bytes, tuple/list of tensors (e.g. KV cache
    ``(k_tensor, v_tensor)``), or Python numeric sequence to deterministic bytes.
    For PyTorch tensors (including ``bfloat16`` and ``float8_e4m3fn`` / ``float8_e5m2``),
    hashes the exact raw device/host memory bytes via ``view(torch.uint8)`` with ZERO float32 cast!
    """
    if x is None:
        return b"QUOD-NONE"
    if isinstance(x, (bytes, bytearray, memoryview)):
        return bytes(x)
    if hasattr(x, "detach"):  # PyTorch Tensor
        import torch  # type: ignore
        t = x.detach().contiguous()
        return t.reshape(-1).view(torch.uint8).cpu().numpy().tobytes()
    if hasattr(x, "tobytes"):  # NumPy ndarray
        return x.tobytes()
    if isinstance(x, (list, tuple)):
        if len(x) > 0 and _is_pure_numeric_seq(x):
            flat: List[float] = []
            def _flatten(seq: Any) -> None:
                for item in seq:
                    if isinstance(item, (list, tuple)):
                        _flatten(item)
                    else:
                        flat.append(float(item))
            _flatten(x)
            return struct.pack(f"<{len(flat)}f", *flat)
        parts = [b"QUOD-TUPLE-V1", struct.pack("<I", len(x))]
        for item in x:
            ib = _tensor_to_canonical_bytes(item)
            parts.append(struct.pack("<Q", len(ib)))
            parts.append(ib)
        return b"".join(parts)
    return str(x).encode("utf-8")


class QuodLayerCommitmentTap:
    """
    Engine-agnostic forward-hook wrapper compatible with vLLM, SGLang,
    HuggingFace Transformers, NumPy, or standalone logits.

    Computes rolling BLAKE3 commitments ``com_r_heads`` and ``com_kv`` across
    transformer layers and calls ``QuodSidecarClient`` -> ``quod-cpu sidecar-verify``
    to obtain a verified 7,856-byte SLH-DSA receipt.
    """

    def __init__(self, model_id_hex: str) -> None:
        self.model_id = bytes.fromhex(model_id_hex)
        if len(self.model_id) != 32:
            raise ValueError("model_id_hex must be 64 hex chars (32 bytes)")
        self._handles: List[Any] = []
        self.reset()

    def reset(self) -> None:
        self._com_r_heads = blake3_hash(b"QUOD-TAP-RHEADS-INIT-V33" + self.model_id)
        self._com_kv = blake3_hash(b"QUOD-TAP-KV-INIT-V33" + self.model_id)
        self.layers_tapped = 0

    @property
    def com_r_heads_hex(self) -> str:
        return self._com_r_heads.hex()

    @property
    def com_kv_hex(self) -> str:
        return self._com_kv.hex()

    def record_layer_step(
        self,
        layer_idx: int,
        hidden_or_logits: Any,
        kv_state: Optional[Any] = None,
    ) -> Tuple[str, str]:
        h_bytes = _tensor_to_canonical_bytes(hidden_or_logits)
        h_dig = blake3_hash(h_bytes)
        self._com_r_heads = blake3_hash(
            b"QUOD-TAP-RHEADS-STEP-V33"
            + self._com_r_heads
            + struct.pack("<I", layer_idx & 0xFFFFFFFF)
            + h_dig
        )
        kv_dig = blake3_hash(_tensor_to_canonical_bytes(kv_state)) if kv_state is not None else h_dig
        self._com_kv = blake3_hash(
            b"QUOD-TAP-KV-STEP-V33"
            + self._com_kv
            + struct.pack("<I", layer_idx & 0xFFFFFFFF)
            + kv_dig
        )
        self.layers_tapped += 1
        return self.com_r_heads_hex, self.com_kv_hex

    def register_torch_hooks(self, model: Any, layer_modules: Optional[Iterable[Any]] = None) -> int:
        """
        Attach PyTorch forward hooks to a vLLM/SGLang/Transformers model.
        Returns the number of hooks attached.
        """
        self.remove_hooks()
        if layer_modules is None:
            inner = getattr(model, "model", model)
            layer_modules = getattr(inner, "layers", None) or getattr(inner, "h", [])
        count = 0
        for idx, mod in enumerate(layer_modules):
            if hasattr(mod, "register_forward_hook"):
                def _make_hook(layer_i: int) -> Callable[..., None]:
                    def _hook(_module: Any, _inputs: Any, output: Any) -> None:
                        if isinstance(output, tuple):
                            if len(output) == 0:
                                return
                            hidden = output[0]
                            if len(output) == 2:
                                kv = output[1]
                            elif len(output) > 2:
                                kv = output[1:]
                            else:
                                kv = None
                            if isinstance(kv, tuple) and all(v is None for v in kv):
                                kv = None
                        else:
                            hidden, kv = output, None
                        self.record_layer_step(layer_i, hidden, kv)
                    return _hook
                self._handles.append(mod.register_forward_hook(_make_hook(idx)))
                count += 1
        return count

    def remove_hooks(self) -> None:
        for h in self._handles:
            try:
                h.remove()
            except Exception:
                pass
        self._handles.clear()

    def build_verify_request(
        self,
        *,
        mode: str,
        epoch_id: int,
        epoch_beacon_hex: str,
        vocab_size: int,
        prefill_len: int,
        tokens: Sequence[int],
        sid_pos: int = 0,
        temp_bits_hex: str = "0000000000000000",
        claimed_surprisal_millibits: int = 0,
        claimed_cone_start_t: int = 0,
        zero_drift_ok: bool = True,
        client_salt: int = 0,
        active_vocab_cap: int = 0,
    ) -> Dict[str, Any]:
        return {
            "mode": mode,
            "epoch_id": int(epoch_id),
            "epoch_beacon_hex": epoch_beacon_hex,
            "vocab_size": int(vocab_size),
            "prefill_len": int(prefill_len),
            "seq_len": len(tokens),
            "sid_pos": int(sid_pos),
            "temp_bits_hex": temp_bits_hex,
            "claimed_surprisal_millibits": int(claimed_surprisal_millibits),
            "claimed_cone_start_t": int(claimed_cone_start_t),
            "zero_drift_ok": bool(zero_drift_ok),
            "tokens_csv": ",".join(str(int(t)) for t in tokens),
            "com_r_heads_hex": self.com_r_heads_hex,
            "com_kv_hex": self.com_kv_hex,
            "model_id_hex": self.model_id.hex(),
            "client_salt": int(client_salt),
            "active_vocab_cap": int(active_vocab_cap),
        }

    def finalize_and_verify(
        self,
        client: QuodSidecarClient,
        *,
        file_format: str = "json",
        **kwargs: Any,
    ) -> Tuple[int, Dict[str, Any]]:
        req = self.build_verify_request(**kwargs)
        return client.verify_request(req, file_format=file_format)


# ============================================================================
# 5. Drop-In `vllm_openai_middleware` Helper (Per-Request Isolated Taps!)
# ============================================================================

@dataclass
class VllmOpenAIMiddleware:
    """
    Lightweight OpenAI-compatible serving middleware for vLLM / SGLang.
    Isolates a fresh `QuodLayerCommitmentTap` per `request_id` so concurrent
    or sequential requests NEVER share or corrupt mutable commitment state!
    """
    sidecar: QuodSidecarClient
    model_id_hex: str
    vocab_size: int
    epoch_id: int
    epoch_beacon_hex: str
    provider_pk_hex: str
    _request_taps: Dict[str, QuodLayerCommitmentTap] = field(default_factory=dict, init=False)

    def begin_request(self, request_id: str) -> QuodLayerCommitmentTap:
        """Create and register a fresh isolated `QuodLayerCommitmentTap` for `request_id`."""
        if not request_id:
            raise ValueError("request_id must be non-empty")
        if request_id in self._request_taps:
            raise ValueError(f"Request tap already active for request_id={request_id!r}")
        tap = QuodLayerCommitmentTap(self.model_id_hex)
        self._request_taps[request_id] = tap
        return tap

    def get_request_tap(self, request_id: str) -> QuodLayerCommitmentTap:
        """Retrieve the isolated `QuodLayerCommitmentTap` for an active `request_id`."""
        if request_id not in self._request_taps:
            raise KeyError(f"No active request tap for request_id={request_id!r}")
        return self._request_taps[request_id]

    def discard_request(self, request_id: str) -> None:
        """Cleanly remove hooks and drop state for an aborted `request_id`."""
        tap = self._request_taps.pop(request_id, None)
        if tap is not None:
            tap.remove_hooks()

    def make_sampler(
        self,
        *,
        mode: str = "mode_a",
        client_salt: int = 1,
        prefill_len: int = 16,
        temperature: float = 0.8,
        active_vocab_cap: int = 0,
    ) -> QuodBeaconSampler:
        return QuodBeaconSampler(
            mode=mode,
            epoch_beacon=bytes.fromhex(self.epoch_beacon_hex),
            provider_pk=bytes.fromhex(self.provider_pk_hex),
            client_salt=client_salt,
            prefill_len=prefill_len,
            temperature=temperature,
            active_vocab_cap=active_vocab_cap,
        )

    def make_mode_c_header(self, nonce: int) -> QuodModeCHeader:
        return QuodModeCHeader(
            model_id=bytes.fromhex(self.model_id_hex),
            vocab_size=self.vocab_size,
            epoch_id=self.epoch_id,
            epoch_beacon=bytes.fromhex(self.epoch_beacon_hex),
            provider_pk=bytes.fromhex(self.provider_pk_hex),
            nonce=nonce,
        )

    def finalize_request(
        self,
        *,
        mode: str,
        tokens: Sequence[int],
        prefill_len: int,
        request_id: Optional[str] = None,
        layer_tap: Optional[QuodLayerCommitmentTap] = None,
        sampler: Optional[QuodBeaconSampler] = None,
        sid_pos: int = 0,
        client_salt: int = 0,
        zero_drift_ok: bool = True,
        file_format: str = "json",
    ) -> Tuple[int, Dict[str, Any]]:
        if layer_tap is not None:
            tap = layer_tap
        elif request_id is not None:
            tap = self._request_taps.pop(request_id, None)
            if tap is None:
                raise KeyError(
                    f"No active request tap for request_id={request_id!r} (fail-closed; refusing fresh INIT tap)"
                )
        else:
            raise ValueError(
                "finalize_request requires an active request_id or explicit layer_tap (fail-closed)"
            )

        if tap.layers_tapped == 0:
            tap.remove_hooks()
            raise ValueError(
                "Cannot finalize_request with an untapped INIT QuodLayerCommitmentTap (layers_tapped == 0)"
            )

        if sampler is not None:
            temp_bits_hex = f"{sampler.temp_bits:016x}"
            surprisal_mb = sampler.surprisal_millibits
            cone_start = sampler.cone_start_t
            salt = sampler.client_salt
            vocab_cap = sampler.active_vocab_cap
            effective_zero_drift = bool(zero_drift_ok) and bool(sampler.zero_drift_ok)
        else:
            temp_bits_hex = "0000000000000000"
            surprisal_mb = 0
            cone_start = 0
            salt = client_salt
            vocab_cap = 0
            effective_zero_drift = bool(zero_drift_ok)

        try:
            return tap.finalize_and_verify(
                self.sidecar,
                file_format=file_format,
                mode=mode,
                epoch_id=self.epoch_id,
                epoch_beacon_hex=self.epoch_beacon_hex,
                vocab_size=self.vocab_size,
                prefill_len=prefill_len,
                tokens=tokens,
                sid_pos=sid_pos,
                temp_bits_hex=temp_bits_hex,
                claimed_surprisal_millibits=surprisal_mb,
                claimed_cone_start_t=cone_start,
                zero_drift_ok=effective_zero_drift,
                client_salt=salt,
                active_vocab_cap=vocab_cap,
            )
        finally:
            tap.remove_hooks()


def vllm_openai_middleware(
    sidecar: QuodSidecarClient,
    *,
    model_id_hex: str,
    vocab_size: int = 152064,
    epoch_id: int = 100,
    epoch_beacon_hex: Optional[str] = None,
) -> VllmOpenAIMiddleware:
    """Create a ready-to-use `VllmOpenAIMiddleware` bound to a live authenticated `QuodSidecarClient`."""
    if sidecar.trusted_epoch is None:
        sidecar.trusted_epoch = int(epoch_id)
    info = sidecar.get_info()
    beacon_hex = epoch_beacon_hex or blake3_hex(b"QUOD-EPOCH-BEACON-V33:" + str(epoch_id).encode("utf-8"))
    return VllmOpenAIMiddleware(
        sidecar=sidecar,
        model_id_hex=model_id_hex,
        vocab_size=vocab_size,
        epoch_id=epoch_id,
        epoch_beacon_hex=beacon_hex,
        provider_pk_hex=info["provider_pk"],
    )
