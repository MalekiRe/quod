#!/usr/bin/env python3
"""
Quod v1.0-dev Production `vLLM` / `SGLang` OpenAI Adapter Proxy (`quod_vllm_proxy.py`).

Wraps ANY live OpenAI-compatible serving engine (`vLLM`, `SGLang`, `llama.cpp`,
`Ollama`, etc.) to expose Quod-native consensus sampling metadata, exact real
Shannon surprisal from token `logprobs`, live SSE streaming passthrough with
final `quod_sampling` chunk, and `POST /v1/audit-trace` capture/lookup!

Zero third-party dependencies (pure Python 3 stdlib + `adapters/quod_vllm_hook.py`).

Quickstart (vLLM / SGLang + Quod Provider Node):
------------------------------------------------
1. Launch your serving engine (vLLM or SGLang) on loopback:
     vllm serve Qwen/Qwen2.5-7B-Instruct-FP8 --host 127.0.0.1 --port 8000
   OR:
     python3 -m sglang.launch_server --model-path Qwen/Qwen2.5-7B-Instruct-FP8 \
         --host 127.0.0.1 --port 8000

2. Start the Quod Adapter Proxy wrapping the upstream engine:
     python3 adapters/quod_vllm_proxy.py \
         --listen 127.0.0.1:8089 \
         --upstream http://127.0.0.1:8000 \
         --quod-node http://127.0.0.1:8545 \
         --n-layers 28 --hidden-dim 3584 --inter-dim 18944

3. Point your Quod Provider Node daemon at the proxy's OpenAI endpoint:
     ./target/bin/quod-cpu node \
         --rpc 127.0.0.1:8545 \
         --backend-url http://127.0.0.1:8089/v1/chat/completions

4. (Optional) Live Layer-Activation Hook Ingestion from PyTorch / vLLM worker:
   Inside your serving worker, attach `QuodLayerCommitmentTap` from
   `adapters/quod_vllm_hook.py` and POST captured layer commitments to
   `http://127.0.0.1:8089/v1/audit-trace/ingest` keyed by `session_id` so
   `POST /v1/audit-trace` serves real raw BF16/FP8 tensor hashes directly to
   `quod-cpu node` / Binius v4 Spot-ZK proving!

Endpoints:
  - GET  /health                  Proxy health, upstream URL, node status, trace count
  - POST /v1/chat/completions     OpenAI proxy + beacon seed + logprobs surprisal + SSE
  - POST /v1/audit-trace          Query captured per-session layer activation trace
  - POST /v1/audit-trace/ingest   Ingest live PyTorch/vLLM forward-hook activation traces
"""

from __future__ import annotations

import argparse
import collections
import hmac
import http.client
import json
import math
import os
import secrets
import struct
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Deque, Dict, List, Optional, Tuple

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from adapters.quod_vllm_hook import (  # noqa: E402
    SPOTZK_MIN_SURPRISAL_MILLIBITS,
    blake3_hash,
    blake3_hex,
)

LN2 = math.log(2.0)

MAX_TEMPERATURE = 2.0
MAX_UPSTREAM_JSON_BYTES = 16 * 1024 * 1024  # 16 MiB
MAX_UPSTREAM_SSE_LINE_BYTES = 64 * 1024     # 64 KiB
MAX_LAYER_TRACES_PER_ENTRY = 2048
ALLOWED_OPENAI_KEYS = frozenset(
    {
        "model",
        "messages",
        "max_tokens",
        "max_completion_tokens",
        "temperature",
        "stream",
        "stop",
        "n",
        "logprobs",
        "top_logprobs",
        "seed",
        "user",
    }
)


def _parse_int_field(
    val: Any,
    name: str,
    *,
    min_val: Optional[int] = None,
    max_val: Optional[int] = None,
) -> int:
    if isinstance(val, bool) or val is None:
        raise ValueError(f"Invalid integer field '{name}'")
    if isinstance(val, int):
        n = val
    elif isinstance(val, str):
        s = val.strip()
        if not s:
            raise ValueError(f"Invalid integer field '{name}'")
        try:
            n = int(s, 10)
        except ValueError as exc:
            raise ValueError(f"Invalid integer field '{name}'") from exc
    else:
        raise ValueError(f"Invalid integer field '{name}'")
    if min_val is not None and n < min_val:
        raise ValueError(f"Field '{name}' must be >= {min_val}")
    if max_val is not None and n > max_val:
        raise ValueError(f"Field '{name}' must be <= {max_val}")
    return n


def _parse_temperature(raw_temp: Any) -> float:
    if raw_temp is None:
        return 0.0
    if isinstance(raw_temp, bool):
        raise ValueError("Invalid temperature: boolean not allowed")
    try:
        temp = float(raw_temp)
    except (TypeError, ValueError) as exc:
        raise ValueError("Invalid temperature: must be a finite number") from exc
    if not math.isfinite(temp) or temp < 0.0 or temp > MAX_TEMPERATURE:
        raise ValueError(f"Invalid temperature: must be finite and in [0.0, {MAX_TEMPERATURE}]")
    return temp


def _is_loopback_host_header(host_hdr: Optional[str]) -> bool:
    if not host_hdr or not isinstance(host_hdr, str):
        return False
    h = host_hdr.strip().lower()
    if not h:
        return False
    if h.startswith("["):
        end = h.find("]")
        if end < 0:
            return False
        addr = h[1:end]
        rest = h[end + 1 :]
        if rest and (not rest.startswith(":") or not rest[1:].isdigit()):
            return False
        return addr == "::1"
    if ":" in h:
        host_part, port_part = h.rsplit(":", 1)
        if not port_part.isdigit():
            return False
        h = host_part
    return h in ("127.0.0.1", "localhost")


def _is_cross_origin(origin_hdr: Optional[str], host_hdr: Optional[str]) -> bool:
    if origin_hdr is None:
        return False
    origin = origin_hdr.strip()
    if not origin:
        return True
    parsed = urllib.parse.urlparse(origin)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        return True
    if host_hdr and parsed.netloc.lower() == host_hdr.strip().lower():
        return False
    return True


def _read_bounded(resp: Any, max_bytes: int) -> bytes:
    data = resp.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise ValueError(f"Upstream response exceeded {max_bytes} byte limit")
    return data


def _write_token_file_0600(token: str, path: Path) -> Optional[str]:
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.fchmod(fd, 0o600)
            os.write(fd, (token + "\n").encode("utf-8"))
        finally:
            os.close(fd)
        return str(path)
    except OSError:
        return None


def _decode_hex_32(val: Any) -> Optional[bytes]:
    if not isinstance(val, str):
        return None
    s = val.strip()
    if len(s) != 64:
        return None
    try:
        raw = bytes.fromhex(s)
    except ValueError:
        return None
    return raw if len(raw) == 32 else None


def _fetch_node_beacon(quod_node_url: Optional[str], timeout: float = 1.5) -> Optional[str]:
    """
    Fetch live consensus `epoch_beacon` from a loopback Quod node via `GET <quod_node_url>/api/status`.
    Enforces loopback host check, bounded response size, timeout, and strict 32-byte hex validation.
    """
    if not quod_node_url or not isinstance(quod_node_url, str):
        return None
    base = quod_node_url.strip().rstrip("/")
    if not base:
        return None
    parsed = urllib.parse.urlparse(base)
    if parsed.scheme not in ("http", "https") or not _is_loopback_host_header(parsed.netloc):
        return None
    status_url = base if base.endswith("/api/status") else (base + "/api/status")
    try:
        req = urllib.request.Request(
            status_url,
            headers={"Accept": "application/json"},
            method="GET",
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            if getattr(resp, "status", 200) != 200:
                return None
            data = json.loads(_read_bounded(resp, 64 * 1024).decode("utf-8"))
        if isinstance(data, dict):
            cand = _decode_hex_32(data.get("epoch_beacon"))
            if cand is not None:
                return cand.hex()
    except Exception:
        return None
    return None


def derive_beacon_seed_int(beacon_bytes: bytes, session_bytes: bytes, step: int = 0) -> int:
    """
    Deterministic 31-bit non-negative seed derived via BLAKE3("QUOD-SAMPLE-V1" || beacon || session || step).
    Passed to vLLM / SGLang `seed` parameter so identical (beacon_hex, session_id) produces reproducible sampling.
    """
    digest = blake3_hash(
        b"QUOD-SAMPLE-V1"
        + beacon_bytes
        + session_bytes
        + struct.pack("<I", step & 0xFFFFFFFF)
    )
    return struct.unpack_from("<I", digest, 0)[0] & 0x7FFFFFFF


def logprob_to_surprisal_millibits(logprob: float) -> int:
    """
    Conservative lower-bound Shannon surprisal in millibits from a natural log probability `ln(p)`:
      surprisal_bits = -ln(p) / ln(2) = -log2(p)
      millibits      = floor(surprisal_bits * 1000)
    Matches Lean `SpotSoundness.lean` lower-bound invariant rather than rounding up.
    Fails closed (raises ValueError) on NaN/Inf or positive logprob > 1e-6.
    """
    lp = float(logprob)
    if not math.isfinite(lp):
        raise ValueError(f"Non-finite logprob: {lp!r}")
    if lp > 1e-6:
        raise ValueError(f"Invalid positive logprob > 0: {lp!r}")
    if lp >= 0.0:
        return 0
    bits = (-lp) / LN2
    return max(0, int(math.floor(bits * 1000.0)))


def extract_surprisal_from_openai_choice(choice: Dict[str, Any]) -> Tuple[int, int, str, List[float]]:
    """
    Compute exact total Shannon surprisal (millibits) from an OpenAI / vLLM / SGLang
    `choice["logprobs"]` object.

    Returns `(surprisal_millibits, logprob_token_count, source_tag, raw_logprobs)`.
    Never fabricates fake surprisal if upstream omitted `logprobs`.
    """
    lp_obj = choice.get("logprobs")
    if not isinstance(lp_obj, dict):
        return 0, 0, "unavailable", []

    # Standard OpenAI Chat Completions format: {"content": [{"token": ..., "logprob": -0.42, ...}, ...]}
    content_items = lp_obj.get("content")
    if isinstance(content_items, list) and len(content_items) > 0:
        total_mb = 0
        raw_lps: List[float] = []
        for item in content_items:
            if isinstance(item, dict) and item.get("logprob") is not None:
                lp = float(item["logprob"])
                total_mb += logprob_to_surprisal_millibits(lp)
                raw_lps.append(lp)
        if raw_lps:
            return total_mb, len(raw_lps), "upstream_logprobs", raw_lps

    # Legacy Completions / SGLang fallback: {"token_logprobs": [-0.42, ...]}
    tok_lps = lp_obj.get("token_logprobs")
    if isinstance(tok_lps, list) and len(tok_lps) > 0:
        total_mb = 0
        raw_lps = []
        for val in tok_lps:
            if val is not None:
                lp = float(val)
                total_mb += logprob_to_surprisal_millibits(lp)
                raw_lps.append(lp)
        if raw_lps:
            return total_mb, len(raw_lps), "upstream_token_logprobs", raw_lps

    return 0, 0, "unavailable", []


def _normalize_upstream_chat_url(upstream: str) -> str:
    u = upstream.strip().rstrip("/")
    if u.endswith("/v1/chat/completions"):
        return u
    if u.endswith("/v1"):
        return u + "/chat/completions"
    return u + "/v1/chat/completions"


class TraceImmutableError(Exception):
    """Raised when attempting to overwrite an audit trace session after a response was already sent."""


class AuditTraceStore:
    """Thread-safe bounded 256-slot credited-only ring buffer for per-session audit traces."""

    def __init__(self, maxlen: int = 256) -> None:
        self._lock = threading.Lock()
        self._ring: Deque[Dict[str, Any]] = collections.deque(maxlen=max(1, int(maxlen)))
        self._ingested: Dict[str, Dict[str, Any]] = {}
        # Maps key -> (final_audit_trace_id, pre_merge_base_trace_id, final_com_r_heads, final_com_kv)
        self._finalized: "collections.OrderedDict[str, Tuple[str, str, str, str]]" = collections.OrderedDict()

    def count(self) -> int:
        with self._lock:
            return len(self._ring)

    def _mark_finalized_locked(
        self, key: str, trace_id: str, base_trace_id: str, com_r_heads: str, com_kv: str
    ) -> None:
        self._finalized[key] = (trace_id, base_trace_id, com_r_heads, com_kv)
        self._finalized.move_to_end(key)
        while len(self._finalized) > 4096:
            self._finalized.popitem(last=False)

    def ingest_external_trace(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        """
        Stage raw PyTorch/vLLM/SGLang forward-hook layer commitments pushed by a serving worker
        (e.g. `QuodLayerCommitmentTap`) BEFORE the response for `session_id` is finalized/sent.
        Once a response has already been sent for `session_id`, raises `TraceImmutableError` (HTTP 409).
        """
        raw_sid = payload.get("session_id") if "session_id" in payload else payload.get("session_id_hex")
        if not isinstance(raw_sid, str) or not raw_sid.strip():
            raise ValueError("Missing or invalid session_id")
        sid = raw_sid.strip()

        normalized: Dict[str, Any] = {"session_id": sid}
        if payload.get("com_r_heads") is not None:
            cr_bytes = _decode_hex_32(payload["com_r_heads"])
            if cr_bytes is None:
                raise ValueError("Invalid com_r_heads: must be 64-char hex (32 bytes)")
            normalized["com_r_heads"] = cr_bytes.hex()
        if payload.get("com_kv") is not None:
            ck_bytes = _decode_hex_32(payload["com_kv"])
            if ck_bytes is None:
                raise ValueError("Invalid com_kv: must be 64-char hex (32 bytes)")
            normalized["com_kv"] = ck_bytes.hex()

        if "layers" in payload and payload["layers"] is not None:
            raw_layers = payload["layers"]
            if not isinstance(raw_layers, list):
                raise ValueError("Field 'layers' must be a list")
            if len(raw_layers) > MAX_LAYER_TRACES_PER_ENTRY:
                raise ValueError(f"Too many layers (max {MAX_LAYER_TRACES_PER_ENTRY})")
            norm_layers: List[Dict[str, Any]] = []
            for idx, rec in enumerate(raw_layers):
                if not isinstance(rec, dict) or "layer" not in rec:
                    raise ValueError(f"Invalid layer record at index {idx}")
                nrec = dict(rec)
                nrec["layer"] = _parse_int_field(rec["layer"], "layer", min_val=0)
                if "token_pos" in rec and rec["token_pos"] is not None:
                    nrec["token_pos"] = _parse_int_field(rec["token_pos"], "token_pos", min_val=0)
                if "hidden_dim" in rec and rec["hidden_dim"] is not None:
                    nrec["hidden_dim"] = _parse_int_field(rec["hidden_dim"], "hidden_dim", min_val=1)
                if "inter_dim" in rec and rec["inter_dim"] is not None:
                    nrec["inter_dim"] = _parse_int_field(rec["inter_dim"], "inter_dim", min_val=1)
                norm_layers.append(nrec)
            normalized["layers"] = norm_layers
        elif "layer" in payload:
            normalized["layer"] = _parse_int_field(payload["layer"], "layer", min_val=0)
            if "token_pos" in payload and payload["token_pos"] is not None:
                normalized["token_pos"] = _parse_int_field(payload["token_pos"], "token_pos", min_val=0)
            if "hidden_dim" in payload and payload["hidden_dim"] is not None:
                normalized["hidden_dim"] = _parse_int_field(payload["hidden_dim"], "hidden_dim", min_val=1)
            if "inter_dim" in payload and payload["inter_dim"] is not None:
                normalized["inter_dim"] = _parse_int_field(payload["inter_dim"], "inter_dim", min_val=1)
            for hkey in ("hidden_in_hash", "qkv_hash", "ffn_hash", "hidden_out_hash", "layer_commit"):
                if payload.get(hkey) is not None:
                    if not isinstance(payload[hkey], str):
                        raise ValueError(f"Invalid string field '{hkey}'")
                    normalized[hkey] = payload[hkey]
            if payload.get("activation_summary") is not None:
                if not isinstance(payload["activation_summary"], dict):
                    raise ValueError("Invalid activation_summary")
                normalized["activation_summary"] = payload["activation_summary"]

        with self._lock:
            if sid in self._finalized:
                raise TraceImmutableError(
                    "Audit trace session already finalized; post-response ingest rejected"
                )
            for entry in reversed(self._ring):
                if entry["session_id"] == sid or entry["audit_trace_id"] == sid:
                    raise TraceImmutableError(
                        "Audit trace session already finalized; post-response ingest rejected"
                    )
            self._ingested[sid] = normalized
            if len(self._ingested) > max(128, (self._ring.maxlen or 256) * 2):
                oldest_key = next(iter(self._ingested))
                self._ingested.pop(oldest_key, None)
        return {"ok": True, "staged": True, "session_id": sid}

    @staticmethod
    def _merge_ingested_into_entry(entry: Dict[str, Any], ext: Dict[str, Any]) -> None:
        commits_changed = False
        if ext.get("com_r_heads"):
            entry["com_r_heads"] = str(ext["com_r_heads"])
            commits_changed = True
        if ext.get("com_kv"):
            entry["com_kv"] = str(ext["com_kv"])
            commits_changed = True
        if commits_changed:
            sb = _decode_hex_32(entry.get("session_id"))
            bb = _decode_hex_32(entry.get("beacon_hex"))
            cr = _decode_hex_32(entry.get("com_r_heads"))
            ck = _decode_hex_32(entry.get("com_kv"))
            if sb is not None and bb is not None and cr is not None and ck is not None:
                entry["audit_trace_id"] = blake3_hex(
                    b"QUOD-AUDIT-TRACE-ID-V1"
                    + sb
                    + bb
                    + cr
                    + ck
                    + struct.pack("<QQ", int(entry["token_count"]), int(entry["surprisal_millibits"]))
                )
        new_hook_recs: List[Dict[str, Any]] = []
        if isinstance(ext.get("layers"), list):
            for layer_rec in ext["layers"]:
                if isinstance(layer_rec, dict) and "layer" in layer_rec:
                    new_hook_recs.append(
                        {
                            "layer": _parse_int_field(layer_rec["layer"], "layer", min_val=0),
                            "token_pos": _parse_int_field(
                                layer_rec.get("token_pos", entry["target_token_pos"]),
                                "token_pos",
                                min_val=0,
                            ),
                            "hidden_dim": _parse_int_field(
                                layer_rec.get("hidden_dim", entry["hidden_dim"]),
                                "hidden_dim",
                                min_val=1,
                            ),
                            "inter_dim": _parse_int_field(
                                layer_rec.get("inter_dim", entry["inter_dim"]),
                                "inter_dim",
                                min_val=1,
                            ),
                            "hidden_in_hash": str(layer_rec.get("hidden_in_hash", entry["hidden_in_hash"])),
                            "qkv_hash": str(layer_rec.get("qkv_hash", entry["qkv_hash"])),
                            "ffn_hash": str(layer_rec.get("ffn_hash", entry["ffn_hash"])),
                            "hidden_out_hash": str(layer_rec.get("hidden_out_hash", entry["hidden_out_hash"])),
                            "layer_commit": str(layer_rec.get("layer_commit", entry["layer_commit"])),
                            "activation_summary": layer_rec.get("activation_summary") or entry["activation_summary"],
                            "source": "worker_forward_hook",
                        }
                    )
        elif "layer" in ext:
            new_hook_recs.append(
                {
                    "layer": _parse_int_field(ext["layer"], "layer", min_val=0),
                    "token_pos": _parse_int_field(
                        ext.get("token_pos", entry["target_token_pos"]), "token_pos", min_val=0
                    ),
                    "hidden_dim": _parse_int_field(
                        ext.get("hidden_dim", entry["hidden_dim"]), "hidden_dim", min_val=1
                    ),
                    "inter_dim": _parse_int_field(
                        ext.get("inter_dim", entry["inter_dim"]), "inter_dim", min_val=1
                    ),
                    "hidden_in_hash": str(ext.get("hidden_in_hash", entry["hidden_in_hash"])),
                    "qkv_hash": str(ext.get("qkv_hash", entry["qkv_hash"])),
                    "ffn_hash": str(ext.get("ffn_hash", entry["ffn_hash"])),
                    "hidden_out_hash": str(ext.get("hidden_out_hash", entry["hidden_out_hash"])),
                    "layer_commit": str(ext.get("layer_commit", entry["layer_commit"])),
                    "activation_summary": ext.get("activation_summary") or entry["activation_summary"],
                    "source": "worker_forward_hook",
                }
            )
        if new_hook_recs:
            # Replace any synthetic proxy_io_logprob_commit record for the same (layer, token_pos)
            # so real worker_forward_hook traces ALWAYS take precedence!
            hook_keys = {(int(r["layer"]), int(r["token_pos"])) for r in new_hook_recs}
            entry["layer_traces"] = [
                lt
                for lt in entry["layer_traces"]
                if not (
                    lt.get("source") == "proxy_io_logprob_commit"
                    and (int(lt.get("layer", -1)), int(lt.get("token_pos", -1))) in hook_keys
                )
            ]
            entry["layer_traces"].extend(new_hook_recs)
        if len(entry["layer_traces"]) > MAX_LAYER_TRACES_PER_ENTRY:
            entry["layer_traces"] = entry["layer_traces"][-MAX_LAYER_TRACES_PER_ENTRY:]
        entry["trace_source"] = "worker_forward_hook"
        entry["activation_attested"] = True
        entry["consensus_credit_eligible"] = True

    def record(self, entry: Dict[str, Any], *, credited: bool = True) -> Dict[str, Any]:
        sid = entry["session_id"]
        base_tid = entry["audit_trace_id"]
        with self._lock:
            # [Astra #23 & M19] Finalized-session immutability with pre-merge fingerprint tracking:
            # - If `session_id` already finalized and incoming `base_tid` matches EITHER the finalized
            #   `audit_trace_id` OR the pre-merge `base_trace_id` (identical retry after staged hook merge!),
            #   return the finalized entry idempotently without appending!
            # - Otherwise reject conflicting overwrites with TraceImmutableError (HTTP 409)!
            existing_entry: Optional[Dict[str, Any]] = None
            for cur in reversed(self._ring):
                if cur["session_id"] == sid:
                    existing_entry = cur
                    break
            fin_rec = self._finalized.get(sid)
            if fin_rec is not None:
                existing_tid, existing_base_tid, existing_cr, existing_ck = fin_rec
            elif existing_entry is not None:
                existing_tid = existing_entry["audit_trace_id"]
                existing_base_tid = existing_entry.get("_base_trace_id", existing_tid)
                existing_cr = existing_entry["com_r_heads"]
                existing_ck = existing_entry["com_kv"]
            else:
                existing_tid = None
                existing_base_tid = None
                existing_cr = ""
                existing_ck = ""

            if existing_tid is not None:
                self._ingested.pop(sid, None)
                self._ingested.pop(base_tid, None)
                if base_tid == existing_tid or base_tid == existing_base_tid:
                    if existing_entry is not None:
                        return existing_entry
                    ret = dict(entry)
                    ret["audit_trace_id"] = existing_tid
                    if existing_cr:
                        ret["com_r_heads"] = existing_cr
                    if existing_ck:
                        ret["com_kv"] = existing_ck
                    return ret
                raise TraceImmutableError(
                    "Audit trace session already finalized with a different audit_trace_id; conflicting overwrite rejected"
                )

            # Pop staged payload immediately so it can NEVER leak onto later requests!
            ext = self._ingested.pop(sid, None)
            if ext is not None:
                self._merge_ingested_into_entry(entry, ext)
            tid = entry["audit_trace_id"]
            entry["_base_trace_id"] = base_tid
            self._ingested.pop(tid, None)
            self._mark_finalized_locked(sid, tid, base_tid, entry["com_r_heads"], entry["com_kv"])
            self._mark_finalized_locked(tid, tid, base_tid, entry["com_r_heads"], entry["com_kv"])
            if credited:
                self._ring.append(entry)
            return entry

    def lookup(
        self,
        session_id: str,
        layer: Optional[int] = None,
        token_pos: Optional[int] = None,
        audit_trace_id: Optional[str] = None,
    ) -> Optional[Dict[str, Any]]:
        sid = session_id.strip()
        want_tid = audit_trace_id.strip() if isinstance(audit_trace_id, str) and audit_trace_id.strip() else None
        with self._lock:
            target_entry: Optional[Dict[str, Any]] = None
            for entry in reversed(self._ring):
                if entry["session_id"] == sid or entry["audit_trace_id"] == sid:
                    if want_tid is not None and entry["audit_trace_id"] != want_tid:
                        continue
                    target_entry = entry
                    break
            if target_entry is None:
                return None

            want_layer = (
                target_entry["target_layer"]
                if layer is None
                else _parse_int_field(layer, "layer", min_val=0)
            )
            want_pos = (
                target_entry["target_token_pos"]
                if token_pos is None
                else _parse_int_field(token_pos, "token_pos", min_val=0)
            )

            chosen: Optional[Dict[str, Any]] = None
            for lt in reversed(target_entry.get("layer_traces", [])):
                try:
                    lt_layer = int(lt.get("layer", -1))
                    lt_pos = int(lt.get("token_pos", -1))
                except (ValueError, TypeError):
                    continue
                if lt_layer == want_layer and lt_pos == want_pos:
                    chosen = lt
                    break

            if chosen is None:
                return {
                    "ok": False,
                    "exact_match": False,
                    "error": "exact_layer_pos_not_found",
                }

            resp = {
                "ok": True,
                "session_id": target_entry["session_id"],
                "audit_trace_id": target_entry["audit_trace_id"],
                "beacon_hex": target_entry["beacon_hex"],
                "model": target_entry["model"],
                "n_layers": target_entry["n_layers"],
                "hidden_dim": target_entry["hidden_dim"],
                "inter_dim": target_entry["inter_dim"],
                "prompt_tokens": target_entry["prompt_tokens"],
                "token_count": target_entry["token_count"],
                "surprisal_millibits": target_entry["surprisal_millibits"],
                "target_layer": target_entry["target_layer"],
                "target_token_pos": target_entry["target_token_pos"],
                "layer": int(chosen["layer"]),
                "token_pos": int(chosen["token_pos"]),
                "exact_match": True,
                "com_r_heads": target_entry["com_r_heads"],
                "com_kv": target_entry["com_kv"],
                "layer_commit": chosen["layer_commit"],
                "hidden_in_hash": chosen["hidden_in_hash"],
                "qkv_hash": chosen["qkv_hash"],
                "ffn_hash": chosen["ffn_hash"],
                "hidden_out_hash": chosen["hidden_out_hash"],
                "activation_summary": chosen.get("activation_summary", target_entry["activation_summary"]),
                "trace_source": chosen.get("source") or target_entry.get("trace_source", "proxy_io_logprob_commit"),
                "activation_attested": (chosen.get("source") == "worker_forward_hook"),
                "consensus_credit_eligible": (chosen.get("source") == "worker_forward_hook"),
            }
            return resp


class QuodVllmProxyConfig:
    def __init__(
        self,
        *,
        upstream: str,
        quod_node: Optional[str] = None,
        default_model: Optional[str] = None,
        n_layers: int = 28,
        hidden_dim: int = 3584,
        inter_dim: int = 18944,
        ring_size: int = 256,
        timeout: float = 120.0,
        ingest_token: Optional[str] = None,
        ingest_token_file: Optional[str] = None,
    ) -> None:
        self.upstream = upstream.rstrip("/")
        self.upstream_chat_url = _normalize_upstream_chat_url(upstream)
        self.quod_node = quod_node.rstrip("/") if quod_node else None
        self.default_model = default_model
        self.n_layers = max(1, int(n_layers))
        self.hidden_dim = max(1, int(hidden_dim))
        self.inter_dim = max(1, int(inter_dim))
        self.timeout = float(timeout)
        self.traces = AuditTraceStore(maxlen=ring_size)
        self._seq_lock = threading.Lock()
        self._req_seq = 0

        explicit = (ingest_token or "").strip()
        env_tok = os.environ.get("QUOD_INGEST_TOKEN", "").strip()
        self.ingest_token_path: Optional[str] = None
        if explicit:
            self.ingest_token = explicit
            self.ingest_token_auto = False
        elif env_tok:
            self.ingest_token = env_tok
            self.ingest_token_auto = False
        else:
            self.ingest_token = secrets.token_hex(32)
            self.ingest_token_auto = True
            tok_path = (
                Path(ingest_token_file)
                if ingest_token_file
                else Path.home() / ".local" / "share" / "quod" / "vllm_proxy_ingest.token"
            )
            self.ingest_token_path = _write_token_file_0600(self.ingest_token, tok_path)

    def next_seq(self) -> int:
        with self._seq_lock:
            self._req_seq += 1
            return self._req_seq

    def fetch_node_beacon_hex(self) -> Optional[str]:
        """Best-effort `GET /api/status` lookup against loopback `--quod-node` for live `epoch_beacon`."""
        return _fetch_node_beacon(self.quod_node)


def _build_proxy_trace_entry(
    *,
    cfg: QuodVllmProxyConfig,
    session_bytes: bytes,
    beacon_bytes: bytes,
    model_name: str,
    prompt_text: str,
    output_text: str,
    prompt_tokens: int,
    token_count: int,
    surprisal_mb: int,
    raw_logprobs: List[float],
    logprobs_source: str,
) -> Dict[str, Any]:
    target_layer = beacon_bytes[0] % cfg.n_layers
    target_pos = max(0, prompt_tokens - 1)

    h_in = blake3_hash(b"QUOD-PROXY-HIN-V1" + session_bytes + prompt_text.encode("utf-8"))
    lp_bytes = struct.pack(f"<{len(raw_logprobs)}f", *raw_logprobs) if raw_logprobs else b""
    h_qkv = blake3_hash(b"QUOD-PROXY-QKV-V1" + session_bytes + beacon_bytes + lp_bytes)
    h_ffn = blake3_hash(b"QUOD-PROXY-FFN-V1" + session_bytes + struct.pack("<II", target_layer, token_count))
    h_out = blake3_hash(b"QUOD-PROXY-HOUT-V1" + session_bytes + output_text.encode("utf-8") + lp_bytes)
    layer_commit = blake3_hash(
        b"QUOD-LAYER-TRACE-V1"
        + struct.pack("<II", target_layer, target_pos)
        + h_in
        + h_qkv
        + h_ffn
        + h_out
    )
    com_r_heads = blake3_hash(b"QUOD-RHEADS-PROXY-V1" + session_bytes + h_out + layer_commit)
    com_kv = blake3_hash(b"QUOD-KV-PROXY-V1" + session_bytes + h_qkv + layer_commit)
    audit_trace_id = blake3_hex(
        b"QUOD-AUDIT-TRACE-ID-V1"
        + session_bytes
        + beacon_bytes
        + com_r_heads
        + com_kv
        + struct.pack("<QQ", token_count, surprisal_mb)
    )

    l2_lp = math.sqrt(sum(x * x for x in raw_logprobs)) if raw_logprobs else 0.0
    summary = {
        "hidden_dim": cfg.hidden_dim,
        "inter_dim": cfg.inter_dim,
        "logprobs_source": logprobs_source,
        "logprob_count": len(raw_logprobs),
        "logprob_l2_norm": round(l2_lp, 5),
        "min_logprob": round(min(raw_logprobs), 5) if raw_logprobs else 0.0,
        "max_logprob": round(max(raw_logprobs), 5) if raw_logprobs else 0.0,
        "mean_logprob": round(sum(raw_logprobs) / len(raw_logprobs), 5) if raw_logprobs else 0.0,
        "logprob_preview": [round(x, 5) for x in raw_logprobs[:8]],
    }

    layer_rec = {
        "layer": target_layer,
        "token_pos": target_pos,
        "hidden_dim": cfg.hidden_dim,
        "inter_dim": cfg.inter_dim,
        "hidden_in_hash": h_in.hex(),
        "qkv_hash": h_qkv.hex(),
        "ffn_hash": h_ffn.hex(),
        "hidden_out_hash": h_out.hex(),
        "layer_commit": layer_commit.hex(),
        "activation_summary": summary,
        "source": "proxy_io_logprob_commit",
    }

    return {
        "session_id": session_bytes.hex(),
        "audit_trace_id": audit_trace_id,
        "beacon_hex": beacon_bytes.hex(),
        "model": model_name,
        "n_layers": cfg.n_layers,
        "hidden_dim": cfg.hidden_dim,
        "inter_dim": cfg.inter_dim,
        "prompt_tokens": prompt_tokens,
        "token_count": token_count,
        "surprisal_millibits": surprisal_mb,
        "target_layer": target_layer,
        "target_token_pos": target_pos,
        "com_r_heads": com_r_heads.hex(),
        "com_kv": com_kv.hex(),
        "layer_commit": layer_commit.hex(),
        "hidden_in_hash": h_in.hex(),
        "qkv_hash": h_qkv.hex(),
        "ffn_hash": h_ffn.hex(),
        "hidden_out_hash": h_out.hex(),
        "activation_summary": summary,
        "layer_traces": [layer_rec],
        "trace_source": "proxy_io_logprob_commit",
        # Text/logprob proxy hashes are NOT model hidden-state commitments; only traces
        # merged with real worker_forward_hook activation roots are attested & credit-eligible!
        "activation_attested": False,
        "consensus_credit_eligible": False,
    }


def _extract_prompt_text(body: Dict[str, Any]) -> str:
    msgs = body.get("messages")
    if isinstance(msgs, list):
        parts = []
        for m in msgs:
            if isinstance(m, dict) and isinstance(m.get("content"), str):
                parts.append(f"{m.get('role', 'user')}:{m['content']}")
        if parts:
            return "\n".join(parts)
    if isinstance(body.get("prompt"), str):
        return body["prompt"]
    return ""


def make_proxy_handler(cfg: QuodVllmProxyConfig):
    class QuodVllmProxyHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        timeout = 30.0

        def setup(self) -> None:
            super().setup()
            self._response_started = False

        def log_message(self, fmt: str, *args: Any) -> None:
            sys.stderr.write(f"[quod-vllm-proxy] {self.address_string()} - {fmt % args}\n")

        def _send_json(self, status: int, obj: Dict[str, Any]) -> None:
            raw = json.dumps(obj, separators=(",", ":")).encode("utf-8")
            self._response_started = True
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(raw)

        def _read_json_body(self) -> Optional[Dict[str, Any]]:
            cl_hdr = self.headers.get("Content-Length")
            if cl_hdr is None:
                return {}
            try:
                cl = int(cl_hdr)
            except ValueError:
                return None
            if cl < 0 or cl > 4 * 1024 * 1024:
                return None
            data = self.rfile.read(cl)
            try:
                parsed = json.loads(data.decode("utf-8"))
            except Exception:
                return None
            return parsed if isinstance(parsed, dict) else None

        def do_GET(self) -> None:
            if self.path == "/health":
                self._send_json(
                    200,
                    {
                        "ok": True,
                        "proxy": "quod-vllm-proxy",
                        "upstream": cfg.upstream,
                        "upstream_chat_url": cfg.upstream_chat_url,
                        "quod_node": cfg.quod_node,
                        "cached_traces": cfg.traces.count(),
                        "sampling": "beacon-drbg-v1",
                        "streaming": True,
                        "audit_trace": True,
                    },
                )
                return
            self._send_json(404, {"ok": False, "error": "Not found"})

        def _check_loopback_host_and_origin(self) -> bool:
            host_hdr = self.headers.get("Host")
            if not _is_loopback_host_header(host_hdr):
                self._send_json(403, {"ok": False, "error": "Forbidden: loopback Host header required"})
                return False
            origin_hdr = self.headers.get("Origin")
            if _is_cross_origin(origin_hdr, host_hdr):
                self._send_json(403, {"ok": False, "error": "Forbidden: cross-origin request rejected"})
                return False
            return True

        def _check_ingest_auth(self) -> bool:
            auth = (self.headers.get("Authorization") or "").strip()
            parts = auth.split(None, 1)
            if len(parts) != 2 or parts[0].lower() != "bearer":
                self._send_json(401, {"ok": False, "error": "Unauthorized: Bearer token required"})
                return False
            provided = parts[1].strip()
            if not hmac.compare_digest(provided, cfg.ingest_token):
                self._send_json(401, {"ok": False, "error": "Unauthorized: invalid Bearer token"})
                return False
            return True

        def do_POST(self) -> None:
            self._response_started = False
            if (
                self.path == "/v1/chat/completions"
                or self.path == "/v1/audit-trace"
                or self.path.startswith("/v1/audit-trace/")
            ):
                if not self._check_loopback_host_and_origin():
                    return
                if self.path == "/v1/audit-trace/ingest":
                    if not self._check_ingest_auth():
                        return

            body = self._read_json_body()
            if body is None:
                self._send_json(400, {"ok": False, "error": "Invalid JSON body"})
                return

            if self.path == "/v1/audit-trace":
                raw_sid = body.get("session_id") if "session_id" in body else body.get("session_id_hex")
                if not isinstance(raw_sid, str) or not raw_sid.strip():
                    self._send_json(400, {"ok": False, "error": "Missing or invalid session_id"})
                    return
                sid = raw_sid.strip()
                raw_layer = body.get("layer")
                raw_tpos = body.get("token_pos")
                raw_tid = body.get("audit_trace_id")
                if raw_tid is not None and (not isinstance(raw_tid, str) or not raw_tid.strip()):
                    self._send_json(400, {"ok": False, "error": "Invalid audit_trace_id"})
                    return
                try:
                    layer_val = (
                        _parse_int_field(raw_layer, "layer", min_val=0)
                        if raw_layer is not None
                        else None
                    )
                    tpos_val = (
                        _parse_int_field(raw_tpos, "token_pos", min_val=0)
                        if raw_tpos is not None
                        else None
                    )
                    res = cfg.traces.lookup(
                        sid,
                        layer=layer_val,
                        token_pos=tpos_val,
                        audit_trace_id=raw_tid.strip() if isinstance(raw_tid, str) else None,
                    )
                except (ValueError, TypeError) as exc:
                    self._send_json(400, {"ok": False, "error": str(exc)})
                    return
                if res is None:
                    self._send_json(404, {"ok": False, "error": "Audit trace session not found"})
                elif res.get("ok") is False:
                    self._send_json(404, res)
                else:
                    self._send_json(200, res)
                return

            if self.path == "/v1/audit-trace/ingest":
                try:
                    res = cfg.traces.ingest_external_trace(body)
                except TraceImmutableError as exc:
                    self._send_json(409, {"ok": False, "error": str(exc)})
                    return
                except (ValueError, TypeError) as exc:
                    self._send_json(400, {"ok": False, "error": str(exc)})
                    return
                self._send_json(200, {"ok": True, "ingested": True, "session_id": res.get("session_id")})
                return

            if self.path == "/v1/chat/completions":
                self._handle_chat_completions(body)
                return

            self._send_json(404, {"ok": False, "error": "Not found"})

        def _handle_chat_completions(self, body: Dict[str, Any]) -> None:
            req_seq = cfg.next_seq()
            prompt_text = _extract_prompt_text(body)
            stream = bool(body.get("stream", False))

            try:
                temperature = _parse_temperature(body.get("temperature", 0.0))
            except ValueError as exc:
                self._send_json(400, {"ok": False, "error": str(exc)})
                return

            raw_mode = body.get("inference_mode")
            if raw_mode is not None and not isinstance(raw_mode, str):
                self._send_json(400, {"ok": False, "error": "Invalid 'inference_mode': must be a string"})
                return
            inference_mode = str(raw_mode or "mode_a").strip().lower() or "mode_a"

            # Force n = 1 (reject n != 1 with HTTP 400 to prevent multi-choice surprisal inflation!)
            if "n" in body and body["n"] is not None:
                try:
                    _parse_int_field(body["n"], "n", min_val=1, max_val=1)
                except ValueError:
                    self._send_json(400, {"ok": False, "error": "Invalid 'n': must be 1"})
                    return

            if "top_logprobs" in body and body["top_logprobs"] is not None:
                try:
                    _parse_int_field(body["top_logprobs"], "top_logprobs", min_val=1, max_val=20)
                except ValueError as exc:
                    self._send_json(400, {"ok": False, "error": str(exc)})
                    return

            has_verified_beacon = False
            beacon_bytes: Optional[bytes] = None
            if body.get("beacon_hex") is not None:
                beacon_bytes = _decode_hex_32(body.get("beacon_hex"))
                if beacon_bytes is None:
                    self._send_json(400, {"ok": False, "error": "Invalid beacon_hex: must be 64-char hex (32 bytes)"})
                    return
                has_verified_beacon = True
            elif cfg.quod_node:
                node_beacon = cfg.fetch_node_beacon_hex()
                beacon_bytes = _decode_hex_32(node_beacon)
                if beacon_bytes is not None:
                    has_verified_beacon = True

            sid_raw = body.get("session_id_hex") or body.get("session_id")
            session_bytes = _decode_hex_32(sid_raw)
            if session_bytes is None:
                if isinstance(sid_raw, str) and sid_raw.strip():
                    session_bytes = blake3_hash(b"QUOD-SESSION-STR-V1" + sid_raw.strip().encode("utf-8"))
                else:
                    session_bytes = blake3_hash(
                        b"QUOD-AUTO-SESSION-V1"
                        + (beacon_bytes or b"")
                        + prompt_text.encode("utf-8")
                        + struct.pack("<Q", req_seq)
                    )

            if beacon_bytes is None:
                beacon_bytes = blake3_hash(b"QUOD-DEFAULT-BEACON-V1" + session_bytes)

            beacon_seeded = has_verified_beacon and (temperature >= 0.01) and (temperature <= MAX_TEMPERATURE)
            seed_val = derive_beacon_seed_int(beacon_bytes, session_bytes, 0)

            # Strict OpenAI key allowlist: strips Quod-only keys AND surprisal-gaming parameters
            # (logit_bias, top_k, top_p, presence_penalty, frequency_penalty, min_p, etc.)
            up_body = {k: v for k, v in body.items() if k in ALLOWED_OPENAI_KEYS}
            # [Fable B M4] Always apply explicit `--model` override so upstream vLLM/SGLang
            # receives its served model ID instead of Quod's canonical label!
            if cfg.default_model:
                up_body["model"] = cfg.default_model
            up_body["n"] = 1
            up_body["temperature"] = temperature
            up_body["seed"] = seed_val
            if beacon_seeded:
                up_body["logprobs"] = True
                up_body.setdefault("top_logprobs", 5)

            parsed_url = urllib.parse.urlparse(cfg.upstream_chat_url)
            conn_cls = (
                http.client.HTTPSConnection
                if parsed_url.scheme == "https"
                else http.client.HTTPConnection
            )
            host = parsed_url.hostname or "127.0.0.1"
            port = parsed_url.port or (443 if parsed_url.scheme == "https" else 80)
            path = parsed_url.path or "/v1/chat/completions"
            if parsed_url.query:
                path = f"{path}?{parsed_url.query}"

            up_headers = {
                "Content-Type": "application/json",
                "Accept": "text/event-stream" if stream else "application/json",
            }
            auth = self.headers.get("Authorization")
            if auth:
                up_headers["Authorization"] = auth

            payload_bytes = json.dumps(up_body).encode("utf-8")
            conn = conn_cls(host, port, timeout=cfg.timeout)
            try:
                conn.request("POST", path, body=payload_bytes, headers=up_headers)
                up_resp = conn.getresponse()
                if up_resp.status >= 400:
                    err_raw = _read_bounded(up_resp, MAX_UPSTREAM_JSON_BYTES)
                    self._response_started = True
                    self.send_response(up_resp.status)
                    self.send_header("Content-Type", up_resp.getheader("Content-Type", "application/json"))
                    self.send_header("Content-Length", str(len(err_raw)))
                    self.send_header("Connection", "close")
                    self.end_headers()
                    self.wfile.write(err_raw)
                    return

                if stream:
                    self._relay_sse_stream(
                        up_resp=up_resp,
                        prompt_text=prompt_text,
                        model_fallback=str(up_body.get("model") or "vllm-upstream"),
                        temperature=temperature,
                        beacon_seeded=beacon_seeded,
                        seed_val=seed_val,
                        beacon_bytes=beacon_bytes,
                        session_bytes=session_bytes,
                        inference_mode=inference_mode,
                    )
                else:
                    raw = _read_bounded(up_resp, MAX_UPSTREAM_JSON_BYTES)
                    self._relay_json_response(
                        raw=raw,
                        prompt_text=prompt_text,
                        model_fallback=str(up_body.get("model") or "vllm-upstream"),
                        temperature=temperature,
                        beacon_seeded=beacon_seeded,
                        seed_val=seed_val,
                        beacon_bytes=beacon_bytes,
                        session_bytes=session_bytes,
                        inference_mode=inference_mode,
                    )
            except TraceImmutableError as exc:
                if not self._response_started:
                    self._send_json(409, {"ok": False, "error": str(exc)})
            except Exception as exc:
                if not self._response_started:
                    self._send_json(502, {"ok": False, "error": f"Upstream error: {exc}"})
            finally:
                conn.close()

        def _relay_json_response(
            self,
            *,
            raw: bytes,
            prompt_text: str,
            model_fallback: str,
            temperature: float,
            beacon_seeded: bool,
            seed_val: int,
            beacon_bytes: bytes,
            session_bytes: bytes,
            inference_mode: str = "mode_a",
        ) -> None:
            data = json.loads(raw.decode("utf-8"))
            choices = data.get("choices") or []
            choice0 = choices[0] if choices and isinstance(choices[0], dict) else {}
            msg = choice0.get("message") or {}
            output_text = str(msg.get("content") or choice0.get("text") or "")
            model_name = str(data.get("model") or model_fallback)

            usage = data.get("usage") or {}
            prompt_tokens = int(usage.get("prompt_tokens") or max(1, len(prompt_text.split())))
            comp_tokens = int(usage.get("completion_tokens") or 0)

            if beacon_seeded:
                surprisal_mb, lp_count, lp_source, raw_lps = extract_surprisal_from_openai_choice(choice0)
                token_count = comp_tokens if comp_tokens > 0 else lp_count
            else:
                lp_tag = "unverified_beacon" if temperature >= 0.01 else "greedy_zero"
                surprisal_mb, lp_count, lp_source, raw_lps = 0, 0, lp_tag, []
                token_count = comp_tokens if comp_tokens > 0 else max(0, len(output_text.split()))

            trace_entry = _build_proxy_trace_entry(
                cfg=cfg,
                session_bytes=session_bytes,
                beacon_bytes=beacon_bytes,
                model_name=model_name,
                prompt_text=prompt_text,
                output_text=output_text,
                prompt_tokens=prompt_tokens,
                token_count=token_count,
                surprisal_mb=surprisal_mb,
                raw_logprobs=raw_lps,
                logprobs_source=lp_source,
            )
            # [Astra #15 & M18] Gate credited ring retention strictly on Mode A + beacon_seeded
            # AND >= 64,000 mbit surprisal so Mode-C / unsubsidized / sub-threshold sessions NEVER
            # evict qualifying Mode-A traces (finalized immutability still tracked)!
            is_credited = (
                (inference_mode == "mode_a")
                and beacon_seeded
                and (surprisal_mb >= SPOTZK_MIN_SURPRISAL_MILLIBITS)
            )
            trace_entry = cfg.traces.record(trace_entry, credited=is_credited)

            data["quod_sampling"] = {
                "surprisal_millibits": surprisal_mb,
                "token_count": token_count,
                "temperature": temperature,
                "inference_mode": inference_mode,
                "beacon_seeded": beacon_seeded,
                "session_id": session_bytes.hex(),
                "audit_trace_id": trace_entry["audit_trace_id"],
                "com_r_heads": trace_entry["com_r_heads"],
                "com_kv": trace_entry["com_kv"],
                "target_layer": trace_entry["target_layer"],
                "target_token_pos": trace_entry["target_token_pos"],
                "beacon_hex": beacon_bytes.hex(),
                "seed": seed_val,
                "meets_mode_a_64bit": is_credited,
                "logprobs_source": lp_source,
            }
            self._send_json(200, data)

        def _relay_sse_stream(
            self,
            *,
            up_resp: http.client.HTTPResponse,
            prompt_text: str,
            model_fallback: str,
            temperature: float,
            beacon_seeded: bool,
            seed_val: int,
            beacon_bytes: bytes,
            session_bytes: bytes,
            inference_mode: str = "mode_a",
        ) -> None:
            self._response_started = True
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream; charset=utf-8")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("X-Accel-Buffering", "no")
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.flush()

            model_name = model_fallback
            out_parts: List[str] = []
            raw_lps: List[float] = []
            surprisal_mb = 0
            lp_source = (
                "unavailable"
                if beacon_seeded
                else ("unverified_beacon" if temperature >= 0.01 else "greedy_zero")
            )
            chunk_tokens = 0
            prompt_tokens = max(1, len(prompt_text.split()))
            saw_done = False
            stream_error = False
            stream_error_msg: Optional[str] = None

            try:
                while True:
                    line_bytes = up_resp.readline(MAX_UPSTREAM_SSE_LINE_BYTES + 1)
                    if not line_bytes:
                        break
                    if len(line_bytes) > MAX_UPSTREAM_SSE_LINE_BYTES:
                        raise ValueError(
                            f"Upstream SSE line exceeded {MAX_UPSTREAM_SSE_LINE_BYTES} byte limit"
                        )
                    line = line_bytes.decode("utf-8", errors="replace").rstrip("\r\n")
                    if not line:
                        continue
                    if line.startswith("event:"):
                        if line[6:].strip().lower() == "error":
                            stream_error = True
                        continue
                    if not line.startswith("data:"):
                        continue
                    payload_str = line[5:].strip()
                    if payload_str == "[DONE]":
                        saw_done = True
                        break

                    try:
                        ev = json.loads(payload_str)
                    except Exception:
                        stream_error = True
                        stream_error_msg = "Upstream SSE stream emitted malformed JSON frame"
                        break

                    # Forward validated token frame IMMEDIATELY to client!
                    self.wfile.write(f"data: {payload_str}\n\n".encode("utf-8"))
                    self.wfile.flush()

                    if isinstance(ev, dict):
                        if ev.get("error") is not None:
                            stream_error = True
                            continue
                        if ev.get("model"):
                            model_name = str(ev["model"])
                        usage = ev.get("usage")
                        if isinstance(usage, dict):
                            if usage.get("prompt_tokens"):
                                prompt_tokens = int(usage["prompt_tokens"])
                            if usage.get("completion_tokens"):
                                chunk_tokens = max(chunk_tokens, int(usage["completion_tokens"]))
                        choices = ev.get("choices") or []
                        if choices and isinstance(choices[0], dict) and int(choices[0].get("index", 0)) == 0:
                            c0 = choices[0]
                            delta = c0.get("delta") or {}
                            piece = delta.get("content")
                            if isinstance(piece, str) and piece:
                                out_parts.append(piece)
                                chunk_tokens += 1
                            if beacon_seeded:
                                mb, cnt, src, lps = extract_surprisal_from_openai_choice(c0)
                                if cnt > 0:
                                    surprisal_mb += mb
                                    raw_lps.extend(lps)
                                    lp_source = src

                if saw_done and not stream_error:
                    output_text = "".join(out_parts)
                    token_count = len(raw_lps) if (beacon_seeded and raw_lps) else chunk_tokens
                    trace_entry = _build_proxy_trace_entry(
                        cfg=cfg,
                        session_bytes=session_bytes,
                        beacon_bytes=beacon_bytes,
                        model_name=model_name,
                        prompt_text=prompt_text,
                        output_text=output_text,
                        prompt_tokens=prompt_tokens,
                        token_count=token_count,
                        surprisal_mb=surprisal_mb,
                        raw_logprobs=raw_lps,
                        logprobs_source=lp_source,
                    )
                    # [Astra #15 & M18] Gate credited ring retention strictly on Mode A + beacon_seeded
                    # AND >= 64,000 mbit surprisal so Mode-C / unsubsidized / sub-threshold SSE sessions
                    # NEVER evict qualifying Mode-A traces!
                    is_credited = (
                        (inference_mode == "mode_a")
                        and beacon_seeded
                        and (surprisal_mb >= SPOTZK_MIN_SURPRISAL_MILLIBITS)
                    )
                    trace_entry = cfg.traces.record(trace_entry, credited=is_credited)

                    final_chunk = {
                        "id": f"chatcmpl-{session_bytes.hex()[:16]}",
                        "object": "chat.completion.chunk",
                        "model": model_name,
                        "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}],
                        "usage": {
                            "prompt_tokens": prompt_tokens,
                            "completion_tokens": token_count,
                            "total_tokens": prompt_tokens + token_count,
                        },
                        "quod_sampling": {
                            "surprisal_millibits": surprisal_mb,
                            "token_count": token_count,
                            "temperature": temperature,
                            "inference_mode": inference_mode,
                            "beacon_seeded": beacon_seeded,
                            "session_id": session_bytes.hex(),
                            "audit_trace_id": trace_entry["audit_trace_id"],
                            "com_r_heads": trace_entry["com_r_heads"],
                            "com_kv": trace_entry["com_kv"],
                            "target_layer": trace_entry["target_layer"],
                            "target_token_pos": trace_entry["target_token_pos"],
                            "beacon_hex": beacon_bytes.hex(),
                            "seed": seed_val,
                            "meets_mode_a_64bit": is_credited,
                            "logprobs_source": lp_source,
                        },
                    }
                    self.wfile.write(f"data: {json.dumps(final_chunk, separators=(',', ':'))}\n\n".encode("utf-8"))
                    self.wfile.write(b"data: [DONE]\n\n")
                    self.wfile.flush()
                else:
                    # Premature EOF (missing [DONE]), malformed JSON frame, or upstream error event:
                    # NEVER finalize synthetic [DONE], record traces, or claim verified surprisal!
                    err_msg = stream_error_msg or (
                        "Upstream SSE stream emitted error event"
                        if stream_error
                        else "Upstream SSE stream terminated prematurely without [DONE]"
                    )
                    err_ev = json.dumps(
                        {"error": {"message": err_msg, "type": "proxy_stream_error"}},
                        separators=(",", ":"),
                    )
                    self.wfile.write(f"data: {err_ev}\n\n".encode("utf-8"))
                    self.wfile.flush()
            except Exception as exc:
                # SSE headers are already sent; NEVER call _send_json(502, ...),
                # NEVER emit synthetic `data: [DONE]`, and NEVER record a trace!
                try:
                    err_ev = json.dumps(
                        {"error": {"message": f"Upstream stream error: {exc}", "type": "proxy_stream_error"}},
                        separators=(",", ":"),
                    )
                    self.wfile.write(f"data: {err_ev}\n\n".encode("utf-8"))
                    self.wfile.flush()
                except Exception:
                    pass

    return QuodVllmProxyHandler


def create_proxy_server(listen: str, cfg: QuodVllmProxyConfig) -> ThreadingHTTPServer:
    host, port_s = listen.rsplit(":", 1)
    server = ThreadingHTTPServer((host, int(port_s)), make_proxy_handler(cfg))
    server.daemon_threads = True
    return server


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Quod v1.0-dev Production vLLM / SGLang OpenAI Adapter Proxy",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Example (vLLM + Quod Node Registration):\n"
            "  1) vllm serve Qwen/Qwen2.5-7B-Instruct-FP8 --host 127.0.0.1 --port 8000\n"
            "  2) python3 adapters/quod_vllm_proxy.py \\\n"
            "       --listen 127.0.0.1:8089 \\\n"
            "       --upstream http://127.0.0.1:8000 \\\n"
            "       --quod-node http://127.0.0.1:8545\n"
            "  3) ./target/bin/quod-cpu node --rpc 127.0.0.1:8545 \\\n"
            "       --backend-url http://127.0.0.1:8089/v1/chat/completions\n"
        ),
    )
    parser.add_argument("--listen", default="127.0.0.1:8089", help="Loopback bind address (default: 127.0.0.1:8089)")
    parser.add_argument("--upstream", required=True, help="Upstream vLLM/SGLang OpenAI URL (e.g. http://127.0.0.1:8000)")
    parser.add_argument("--quod-node", default=None, help="Optional Quod node RPC URL (e.g. http://127.0.0.1:8545)")
    parser.add_argument("--model", default=None, help="Explicit upstream model name override (replaces incoming model when set)")
    parser.add_argument("--n-layers", type=int, default=28, help="Model layer count for audit traces (default: 28)")
    parser.add_argument("--hidden-dim", type=int, default=3584, help="Model hidden dim (default: 3584)")
    parser.add_argument("--inter-dim", type=int, default=18944, help="Model FFN intermediate dim (default: 18944)")
    parser.add_argument("--ring-size", type=int, default=256, help="Audit trace ring buffer capacity (default: 256)")
    parser.add_argument("--timeout", type=float, default=120.0, help="Upstream request timeout in seconds")
    parser.add_argument(
        "--ingest-token",
        default=None,
        help="Bearer token required for POST /v1/audit-trace/ingest (or QUOD_INGEST_TOKEN env; auto-generated 0600 if omitted)",
    )
    parser.add_argument("--allow-non-loopback", action="store_true", help="Allow binding non-loopback address")
    args = parser.parse_args(argv)

    if not args.allow_non_loopback and not (
        args.listen.startswith("127.0.0.1:") or args.listen.startswith("localhost:")
    ):
        sys.stderr.write("[quod-vllm-proxy] Refusing non-loopback --listen address (pass --allow-non-loopback to override)\n")
        return 1

    cfg = QuodVllmProxyConfig(
        upstream=args.upstream,
        quod_node=args.quod_node,
        default_model=args.model,
        n_layers=args.n_layers,
        hidden_dim=args.hidden_dim,
        inter_dim=args.inter_dim,
        ring_size=args.ring_size,
        timeout=args.timeout,
        ingest_token=args.ingest_token,
    )
    srv = create_proxy_server(args.listen, cfg)
    print("========================================================================")
    print("  QUOD PRODUCTION vLLM / SGLang ADAPTER PROXY")
    print("========================================================================")
    print(f"  Listen     : http://{args.listen}/v1/chat/completions")
    print(f"  Audit API  : http://{args.listen}/v1/audit-trace")
    print(f"  Hook Ingest: http://{args.listen}/v1/audit-trace/ingest (Bearer auth required)")
    if cfg.ingest_token_auto:
        if cfg.ingest_token_path:
            print(f"  Ingest Tok : written (0600) to {cfg.ingest_token_path}")
        else:
            print(f"  Ingest Tok : {cfg.ingest_token}")
    print(f"  Upstream   : {cfg.upstream_chat_url}")
    if cfg.quod_node:
        print(f"  Quod Node  : {cfg.quod_node}")
    print("========================================================================")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
