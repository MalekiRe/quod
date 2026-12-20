"""
Quod v0.33 Drop-In vLLM / SGLang / OpenAI-Compatible Serving-Engine Sidecar Hook.

Zero required third-party dependencies (pure Python 3 stdlib, with automatic
optional interop for ``numpy``, ``torch``, ``vllm``, and ``sglang``).

5-Line vLLM / SGLang Integration Example::

    from adapters.quod_vllm_hook import QuodSidecarClient, vllm_openai_middleware

    sidecar = QuodSidecarClient("./target/quod-cpu")
    hook = vllm_openai_middleware(sidecar, model_id_hex=MODEL_ID_HEX, vocab_size=152064)
    # 1) Pass `hook.logits_processor` into vLLM `SamplingParams(logits_processors=[...])`
    # 2) Attach `hook.layer_tap.register_torch_hooks(llm_model)` (optional for hidden/KV tap)
    # 3) Call `receipt = hook.finalize_request(prompt_tokens, output_tokens)` -> 7,856-byte SLH-DSA receipt!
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
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Tuple, Union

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
    """
    v_len = len(probs)
    if v_len == 0:
        return 0
    cdf = 0.0
    last_pos = 0
    picked = 0
    found = False
    for v in range(v_len):
        p = float(probs[v])
        if p > 0.0:
            last_pos = v
        if not found:
            cdf += p
            if p > 0.0 and cdf > u:
                picked = v
                found = True
    return picked if found else last_pos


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


def compute_io_commit_v33(
    client_salt: int,
    prefill_len: int,
    seq_len: int,
    tokens: Sequence[int],
) -> bytes:
    parts = [
        b"QUOD-IO-V33",
        struct.pack("<QQQ", client_salt & 0xFFFFFFFFFFFFFFFF, prefill_len & 0xFFFFFFFFFFFFFFFF, seq_len & 0xFFFFFFFFFFFFFFFF),
    ]
    parts.extend(struct.pack("<I", int(t) & 0xFFFFFFFF) for t in tokens)
    return blake3_hash(b"".join(parts))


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


def _softmax_with_temperature(logits: Sequence[float], temperature: float) -> List[float]:
    inv_t = 1.0 / temperature
    scaled = [float(x) * inv_t for x in logits]
    m = max(scaled)
    exps = [math.exp(x - m) if math.isfinite(x) else 0.0 for x in scaled]
    s = sum(exps)
    if not math.isfinite(s) or s <= 0.0:
        return [1.0 / len(logits)] * len(logits)
    return [e / s for e in exps]


def _argmax_deterministic(logits: Sequence[float]) -> int:
    best_i = 0
    best_v = float("-inf")
    for i, val in enumerate(logits):
        fv = float(val)
        if fv > best_v:
            best_v = fv
            best_i = i
    return best_i


class QuodBeaconSampler:
    """
    Drop-in Quod v0.33 sampler and vLLM / SGLang `LogitsProcessor`.

    Supports:
      - ``mode="mode_a"``: Mode A temperature in ``[1e-6, 1e6]``, exact Quod v0.33
        BLAKE3 PRNG uniform draws, zero-prob-safe ``cdf > u`` sampling, exact
        integer realized surprisal in millibits (``S_cum >= 64000`` for Mode A
        PoVI credit), and automatic ``cone_start_t`` tracking.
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
        Updates cumulative ``surprisal_millibits`` and ``cone_start_t``.
        """
        if not self.is_temperature_valid():
            raise ValueError(
                f"Invalid temperature for {self.mode}: temp={self.temperature!r}, "
                f"temp_bits=0x{self.temp_bits:016x}"
            )
        k = self.step_count if step_k is None else int(step_k)
        vals = _logits_to_list(logits)
        if len(vals) == 0:
            raise ValueError("logits must be non-empty")

        if self.fresh_mode == MODE_UNSUBSIDIZED:
            tok = _argmax_deterministic(vals)
            step_mb = 0
        else:
            probs = _softmax_with_temperature(vals, self.temperature)
            u = prng_step_uniform_f64(self.prng_seed, k)
            tok = sample_token_from_prng_v33(probs, u)
            p_tok = probs[tok]
            if p_tok <= 0.0:
                step_mb = 64000
            else:
                step_mb = max(0, int(round(-math.log2(p_tok) * 1000.0)))

        self.sampled_tokens.append(tok)
        self.step_surprisals_millibits.append(step_mb)
        self.surprisal_millibits += step_mb
        if self.fresh_mode == MODE_A_CONE and self.cone_start_t == 0 and self.surprisal_millibits >= SPOTZK_MIN_SURPRISAL_MILLIBITS:
            self.cone_start_t = self.prefill_len + k
        self.step_count = k + 1
        return tok, step_mb

    @property
    def meets_mode_a_credit(self) -> bool:
        return self.fresh_mode == MODE_A_CONE and self.surprisal_millibits >= SPOTZK_MIN_SURPRISAL_MILLIBITS

    def __call__(self, past_tokens: Sequence[int], logits: Any) -> Any:
        """
        Drop-in vLLM / SGLang `LogitsProcessor` interface:
        deterministically selects the Quod beacon token and masks all other
        logits to ``-inf`` so the serving engine emits the exact committed token.
        """
        tok, _ = self.sample_step(logits)
        # Support PyTorch Tensor, NumPy ndarray, or plain Python list cleanly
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
# 3. `QuodSidecarClient`: Live Bridge to `./target/quod-cpu sidecar-verify`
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
    Subprocess client bridging Python serving engines into the Pure-Glorious
    `quod-cpu sidecar-verify` consensus verifier & SLH-DSA receipt signer.
    """

    def __init__(self, quod_bin: Optional[str] = None) -> None:
        self.quod_bin = quod_bin or _find_default_quod_binary()

    def get_info(self, provider_seed_hex: Optional[str] = None) -> Dict[str, Any]:
        cmd = [self.quod_bin, "sidecar-verify", "--info"]
        if provider_seed_hex is not None:
            cmd.append(provider_seed_hex)
        proc = subprocess.run(cmd, capture_output=True, text=True, check=True)
        return json.loads(proc.stdout.strip())

    def blake3_via_cli(self, data: bytes) -> str:
        proc = subprocess.run(
            [self.quod_bin, "sidecar-verify", "--b3", data.hex()],
            capture_output=True,
            text=True,
            check=True,
        )
        return json.loads(proc.stdout.strip())["blake3"]

    def verify_request(
        self,
        request: Dict[str, Any],
        *,
        file_format: str = "kv",
    ) -> Tuple[int, Dict[str, Any]]:
        """
        Serialize ``request`` into a canonical ``key=value`` (or ``json``) file,
        invoke ``quod-cpu sidecar-verify <request_file>``, and return
        ``(exit_code, parsed_json)``.
          - exit_code == 0 -> accepted with verified 7,856-byte SLH-DSA receipt
          - exit_code == 2 -> rejected invalid request
        """
        suffix = ".json" if file_format == "json" else ".req"
        with tempfile.NamedTemporaryFile("w", suffix=suffix, delete=False, encoding="utf-8") as tf:
            req_path = tf.name
            if file_format == "json":
                json.dump(request, tf, indent=2)
            else:
                for k, v in request.items():
                    if isinstance(v, bool):
                        sval = "true" if v else "false"
                    else:
                        sval = str(v)
                    tf.write(f"{k}={sval}\n")
        try:
            proc = subprocess.run(
                [self.quod_bin, "sidecar-verify", req_path],
                capture_output=True,
                text=True,
                check=False,
            )
            out = proc.stdout.strip()
            parsed = json.loads(out) if out else {"accepted": False, "reason": f"empty_output_rc_{proc.returncode}"}
            return proc.returncode, parsed
        finally:
            try:
                os.unlink(req_path)
            except OSError:
                pass


# ============================================================================
# 4. `QuodLayerCommitmentTap`: Engine-Agnostic Forward-Hook Wrapper
# ============================================================================

def _tensor_to_canonical_bytes(x: Any) -> bytes:
    """Convert a PyTorch Tensor, NumPy ndarray, bytes, or Python sequence to deterministic bytes."""
    if isinstance(x, (bytes, bytearray, memoryview)):
        return bytes(x)
    if hasattr(x, "detach"):  # PyTorch Tensor
        t = x.detach().cpu().contiguous()
        try:
            return t.numpy().tobytes()
        except Exception:
            flat = t.reshape(-1).tolist()
            return struct.pack(f"<{len(flat)}f", *[float(v) for v in flat])
    if hasattr(x, "tobytes"):  # NumPy ndarray
        return x.tobytes()
    if isinstance(x, (list, tuple)):
        flat: List[float] = []
        def _flatten(seq: Any) -> None:
            for item in seq:
                if isinstance(item, (list, tuple)):
                    _flatten(item)
                else:
                    flat.append(float(item))
        _flatten(x)
        return struct.pack(f"<{len(flat)}f", *flat)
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
            # Auto-discover standard Llama/Qwen/Mistral `model.layers` or `transformer.h`
            inner = getattr(model, "model", model)
            layer_modules = getattr(inner, "layers", None) or getattr(inner, "h", [])
        count = 0
        for idx, mod in enumerate(layer_modules):
            if hasattr(mod, "register_forward_hook"):
                def _make_hook(layer_i: int) -> Callable[..., None]:
                    def _hook(_module: Any, _inputs: Any, output: Any) -> None:
                        if isinstance(output, tuple):
                            hidden = output[0]
                            kv = output[1] if len(output) > 1 else None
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
        provider_seed_hex: Optional[str] = None,
    ) -> Dict[str, Any]:
        req: Dict[str, Any] = {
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
        if provider_seed_hex is not None:
            req["provider_seed_hex"] = provider_seed_hex
        return req

    def finalize_and_verify(
        self,
        client: QuodSidecarClient,
        *,
        file_format: str = "kv",
        **kwargs: Any,
    ) -> Tuple[int, Dict[str, Any]]:
        req = self.build_verify_request(**kwargs)
        return client.verify_request(req, file_format=file_format)


# ============================================================================
# 5. Drop-In `vllm_openai_middleware` Helper
# ============================================================================

@dataclass
class VllmOpenAIMiddleware:
    """
    Lightweight OpenAI-compatible serving middleware for vLLM / SGLang.
    Wires `QuodBeaconSampler`, `QuodModeCHeader`, `QuodLayerCommitmentTap`,
    and `QuodSidecarClient` into a 5-line drop-in integration.
    """
    sidecar: QuodSidecarClient
    model_id_hex: str
    vocab_size: int
    epoch_id: int
    epoch_beacon_hex: str
    provider_pk_hex: str
    provider_seed_hex: Optional[str] = None
    layer_tap: QuodLayerCommitmentTap = field(init=False)

    def __post_init__(self) -> None:
        self.layer_tap = QuodLayerCommitmentTap(self.model_id_hex)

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
        sampler: Optional[QuodBeaconSampler] = None,
        sid_pos: int = 0,
        client_salt: int = 0,
        zero_drift_ok: bool = True,
        file_format: str = "kv",
    ) -> Tuple[int, Dict[str, Any]]:
        if sampler is not None:
            temp_bits_hex = f"{sampler.temp_bits:016x}"
            surprisal_mb = sampler.surprisal_millibits
            cone_start = sampler.cone_start_t
            salt = sampler.client_salt
            vocab_cap = sampler.active_vocab_cap
        else:
            temp_bits_hex = "0000000000000000"
            surprisal_mb = 0
            cone_start = 0
            salt = client_salt
            vocab_cap = 0

        return self.layer_tap.finalize_and_verify(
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
            zero_drift_ok=zero_drift_ok,
            client_salt=salt,
            active_vocab_cap=vocab_cap,
            provider_seed_hex=self.provider_seed_hex,
        )


def vllm_openai_middleware(
    sidecar: QuodSidecarClient,
    *,
    model_id_hex: str,
    vocab_size: int = 152064,
    epoch_id: int = 100,
    epoch_beacon_hex: Optional[str] = None,
    provider_seed_hex: Optional[str] = None,
) -> VllmOpenAIMiddleware:
    """Create a ready-to-use `VllmOpenAIMiddleware` bound to a live `QuodSidecarClient`."""
    info = sidecar.get_info(provider_seed_hex)
    beacon_hex = epoch_beacon_hex or blake3_hex(b"QUOD-EPOCH-BEACON-V33:" + str(epoch_id).encode("utf-8"))
    return VllmOpenAIMiddleware(
        sidecar=sidecar,
        model_id_hex=model_id_hex,
        vocab_size=vocab_size,
        epoch_id=epoch_id,
        epoch_beacon_hex=beacon_hex,
        provider_pk_hex=info["provider_pk"],
        provider_seed_hex=provider_seed_hex,
    )
