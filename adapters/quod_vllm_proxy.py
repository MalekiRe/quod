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
import http.client
import json
import math
import os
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


def _decode_hex_32(val: Any) -> Optional[bytes]:
    if not isinstance(val, str):
        return None
    s = val.strip()
    if len(s) != 64:
        return None
    try:
        return bytes.fromhex(s)
    except ValueError:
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
    Exact real Shannon surprisal in millibits from a natural log probability `ln(p)`:
      surprisal_bits = -ln(p) / ln(2) = -log2(p)
      millibits      = round(surprisal_bits * 1000)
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
    return max(0, int(round(bits * 1000.0)))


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


class AuditTraceStore:
    """Thread-safe bounded ring buffer for per-session activation & logprob audit traces."""

    def __init__(self, maxlen: int = 64) -> None:
        self._lock = threading.Lock()
        self._ring: Deque[Dict[str, Any]] = collections.deque(maxlen=max(1, int(maxlen)))
        self._ingested: Dict[str, Dict[str, Any]] = {}

    def count(self) -> int:
        with self._lock:
            return len(self._ring)

    def ingest_external_trace(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        """
        Store raw PyTorch/vLLM/SGLang forward-hook layer commitments pushed by a serving worker
        (e.g. `QuodLayerCommitmentTap`). If a trace entry already exists in the ring buffer for
        `session_id`, merge immediately; otherwise stage for the completing request.
        """
        sid = str(payload.get("session_id") or payload.get("session_id_hex") or "").strip()
        if not sid:
            raise ValueError("Missing session_id")
        with self._lock:
            self._ingested[sid] = dict(payload)
            if len(self._ingested) > max(128, (self._ring.maxlen or 64) * 2):
                oldest_key = next(iter(self._ingested))
                self._ingested.pop(oldest_key, None)
            for entry in reversed(self._ring):
                if entry["session_id"] == sid or entry["audit_trace_id"] == sid:
                    self._merge_ingested_into_entry(entry, payload)
                    return entry
        return {"ok": True, "staged": True, "session_id": sid}

    @staticmethod
    def _merge_ingested_into_entry(entry: Dict[str, Any], ext: Dict[str, Any]) -> None:
        if ext.get("com_r_heads"):
            entry["com_r_heads"] = str(ext["com_r_heads"])
        if ext.get("com_kv"):
            entry["com_kv"] = str(ext["com_kv"])
        if isinstance(ext.get("layers"), list):
            for layer_rec in ext["layers"]:
                if isinstance(layer_rec, dict) and "layer" in layer_rec:
                    entry["layer_traces"].append(layer_rec)
        elif "layer" in ext:
            entry["layer_traces"].append(
                {
                    "layer": int(ext["layer"]),
                    "token_pos": int(ext.get("token_pos", entry["target_token_pos"])),
                    "hidden_dim": int(ext.get("hidden_dim", entry["hidden_dim"])),
                    "inter_dim": int(ext.get("inter_dim", entry["inter_dim"])),
                    "hidden_in_hash": str(ext.get("hidden_in_hash", entry["hidden_in_hash"])),
                    "qkv_hash": str(ext.get("qkv_hash", entry["qkv_hash"])),
                    "ffn_hash": str(ext.get("ffn_hash", entry["ffn_hash"])),
                    "hidden_out_hash": str(ext.get("hidden_out_hash", entry["hidden_out_hash"])),
                    "layer_commit": str(ext.get("layer_commit", entry["layer_commit"])),
                    "activation_summary": ext.get("activation_summary") or entry["activation_summary"],
                    "source": "worker_forward_hook",
                }
            )
        entry["trace_source"] = "worker_forward_hook"

    def record(self, entry: Dict[str, Any]) -> None:
        sid = entry["session_id"]
        with self._lock:
            ext = self._ingested.pop(sid, None)
            if ext is not None:
                self._merge_ingested_into_entry(entry, ext)
            self._ring.append(entry)

    def lookup(
        self,
        session_id: str,
        layer: Optional[int] = None,
        token_pos: Optional[int] = None,
    ) -> Optional[Dict[str, Any]]:
        sid = session_id.strip()
        with self._lock:
            target_entry: Optional[Dict[str, Any]] = None
            for entry in reversed(self._ring):
                if entry["session_id"] == sid or entry["audit_trace_id"] == sid:
                    target_entry = entry
                    break
            if target_entry is None:
                return None

            want_layer = target_entry["target_layer"] if layer is None else int(layer)
            want_pos = target_entry["target_token_pos"] if token_pos is None else int(token_pos)

            chosen: Optional[Dict[str, Any]] = None
            exact_match = False
            for lt in target_entry.get("layer_traces", []):
                if int(lt.get("layer", -1)) == want_layer and int(lt.get("token_pos", -1)) == want_pos:
                    chosen = lt
                    exact_match = True
                    break
            if chosen is None:
                for lt in target_entry.get("layer_traces", []):
                    if int(lt.get("layer", -1)) == want_layer:
                        chosen = lt
                        break
            if chosen is None and target_entry.get("layer_traces"):
                chosen = target_entry["layer_traces"][0]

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
                "layer": int(chosen["layer"]) if chosen else want_layer,
                "token_pos": int(chosen["token_pos"]) if chosen else want_pos,
                "exact_match": exact_match,
                "com_r_heads": target_entry["com_r_heads"],
                "com_kv": target_entry["com_kv"],
                "layer_commit": chosen["layer_commit"] if chosen else target_entry["layer_commit"],
                "hidden_in_hash": chosen["hidden_in_hash"] if chosen else target_entry["hidden_in_hash"],
                "qkv_hash": chosen["qkv_hash"] if chosen else target_entry["qkv_hash"],
                "ffn_hash": chosen["ffn_hash"] if chosen else target_entry["ffn_hash"],
                "hidden_out_hash": chosen["hidden_out_hash"] if chosen else target_entry["hidden_out_hash"],
                "activation_summary": chosen.get("activation_summary", target_entry["activation_summary"])
                if chosen
                else target_entry["activation_summary"],
                "trace_source": target_entry.get("trace_source", "proxy_io_logprob_commit"),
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
        ring_size: int = 64,
        timeout: float = 120.0,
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

    def next_seq(self) -> int:
        with self._seq_lock:
            self._req_seq += 1
            return self._req_seq

    def fetch_node_beacon_hex(self) -> Optional[str]:
        """Best-effort JSON-RPC lookup against `--quod-node` for live chain tip / epoch beacon."""
        if not self.quod_node:
            return None
        try:
            payload = json.dumps(
                {"jsonrpc": "2.0", "id": 1, "method": "quod_getChainInfo", "params": []}
            ).encode("utf-8")
            req = urllib.request.Request(
                self.quod_node,
                data=payload,
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=1.5) as resp:
                data = json.loads(resp.read().decode("utf-8"))
            res = data.get("result")
            if isinstance(res, dict):
                for key in ("epoch_beacon", "beacon_hex", "tip_hash"):
                    cand = _decode_hex_32(res.get(key))
                    if cand is not None:
                        return cand.hex()
        except Exception:
            return None
        return None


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

        def log_message(self, fmt: str, *args: Any) -> None:
            sys.stderr.write(f"[quod-vllm-proxy] {self.address_string()} - {fmt % args}\n")

        def _send_json(self, status: int, obj: Dict[str, Any]) -> None:
            raw = json.dumps(obj, separators=(",", ":")).encode("utf-8")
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

        def do_POST(self) -> None:
            body = self._read_json_body()
            if body is None:
                self._send_json(400, {"ok": False, "error": "Invalid JSON body"})
                return

            if self.path == "/v1/audit-trace":
                sid = str(body.get("session_id") or body.get("session_id_hex") or "").strip()
                if not sid:
                    self._send_json(400, {"ok": False, "error": "Missing session_id"})
                    return
                layer = body.get("layer")
                tpos = body.get("token_pos")
                res = cfg.traces.lookup(
                    sid,
                    layer=int(layer) if layer is not None else None,
                    token_pos=int(tpos) if tpos is not None else None,
                )
                if res is None:
                    self._send_json(404, {"ok": False, "error": "Audit trace session not found"})
                else:
                    self._send_json(200, res)
                return

            if self.path == "/v1/audit-trace/ingest":
                try:
                    res = cfg.traces.ingest_external_trace(body)
                except ValueError as exc:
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

            raw_temp = body.get("temperature", 0.0)
            try:
                temperature = float(raw_temp) if raw_temp is not None else 0.0
            except (TypeError, ValueError):
                temperature = 0.0
            if not math.isfinite(temperature) or temperature < 0.0:
                temperature = 0.0

            beacon_bytes = _decode_hex_32(body.get("beacon_hex"))
            if beacon_bytes is None and cfg.quod_node:
                node_beacon = cfg.fetch_node_beacon_hex()
                beacon_bytes = _decode_hex_32(node_beacon)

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

            beacon_seeded = temperature > 1e-6
            seed_val = derive_beacon_seed_int(beacon_bytes, session_bytes, 0)

            # Build clean OpenAI upstream payload (strip Quod-only keys so strict servers don't reject them)
            up_body = {
                k: v
                for k, v in body.items()
                if k not in ("beacon_hex", "session_id_hex", "session_id")
            }
            if cfg.default_model and not up_body.get("model"):
                up_body["model"] = cfg.default_model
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
                    err_raw = up_resp.read()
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
                    )
                else:
                    raw = up_resp.read()
                    self._relay_json_response(
                        raw=raw,
                        prompt_text=prompt_text,
                        model_fallback=str(up_body.get("model") or "vllm-upstream"),
                        temperature=temperature,
                        beacon_seeded=beacon_seeded,
                        seed_val=seed_val,
                        beacon_bytes=beacon_bytes,
                        session_bytes=session_bytes,
                    )
            except Exception as exc:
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
                surprisal_mb, lp_count, lp_source, raw_lps = 0, 0, "greedy_zero", []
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
            cfg.traces.record(trace_entry)

            data["quod_sampling"] = {
                "surprisal_millibits": surprisal_mb,
                "token_count": token_count,
                "temperature": temperature,
                "beacon_seeded": beacon_seeded,
                "session_id": session_bytes.hex(),
                "audit_trace_id": trace_entry["audit_trace_id"],
                "beacon_hex": beacon_bytes.hex(),
                "seed": seed_val,
                "meets_mode_a_64bit": beacon_seeded and surprisal_mb >= SPOTZK_MIN_SURPRISAL_MILLIBITS,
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
        ) -> None:
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream; charset=utf-8")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("X-Accel-Buffering", "no")
            self.send_header("Connection", "close")
            self.end_headers()

            model_name = model_fallback
            out_parts: List[str] = []
            raw_lps: List[float] = []
            surprisal_mb = 0
            lp_source = "greedy_zero" if not beacon_seeded else "unavailable"
            chunk_tokens = 0
            prompt_tokens = max(1, len(prompt_text.split()))
            saw_done = False

            while True:
                line_bytes = up_resp.readline()
                if not line_bytes:
                    break
                line = line_bytes.decode("utf-8", errors="replace").rstrip("\r\n")
                if not line:
                    continue
                if not line.startswith("data:"):
                    continue
                payload_str = line[5:].strip()
                if payload_str == "[DONE]":
                    saw_done = True
                    break

                # Forward token frame IMMEDIATELY to client!
                self.wfile.write(f"data: {payload_str}\n\n".encode("utf-8"))
                self.wfile.flush()

                try:
                    ev = json.loads(payload_str)
                except Exception:
                    continue
                if isinstance(ev, dict):
                    if ev.get("model"):
                        model_name = str(ev["model"])
                    usage = ev.get("usage")
                    if isinstance(usage, dict):
                        if usage.get("prompt_tokens"):
                            prompt_tokens = int(usage["prompt_tokens"])
                        if usage.get("completion_tokens"):
                            chunk_tokens = max(chunk_tokens, int(usage["completion_tokens"]))
                    choices = ev.get("choices") or []
                    if choices and isinstance(choices[0], dict):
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
            cfg.traces.record(trace_entry)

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
                    "beacon_seeded": beacon_seeded,
                    "session_id": session_bytes.hex(),
                    "audit_trace_id": trace_entry["audit_trace_id"],
                    "beacon_hex": beacon_bytes.hex(),
                    "seed": seed_val,
                    "meets_mode_a_64bit": beacon_seeded and surprisal_mb >= SPOTZK_MIN_SURPRISAL_MILLIBITS,
                    "logprobs_source": lp_source,
                },
            }
            self.wfile.write(f"data: {json.dumps(final_chunk, separators=(',', ':'))}\n\n".encode("utf-8"))
            if saw_done or True:
                self.wfile.write(b"data: [DONE]\n\n")
            self.wfile.flush()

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
    parser.add_argument("--model", default=None, help="Optional default model name override")
    parser.add_argument("--n-layers", type=int, default=28, help="Model layer count for audit traces (default: 28)")
    parser.add_argument("--hidden-dim", type=int, default=3584, help="Model hidden dim (default: 3584)")
    parser.add_argument("--inter-dim", type=int, default=18944, help="Model FFN intermediate dim (default: 18944)")
    parser.add_argument("--ring-size", type=int, default=64, help="Audit trace ring buffer capacity (default: 64)")
    parser.add_argument("--timeout", type=float, default=120.0, help="Upstream request timeout in seconds")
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
    )
    srv = create_proxy_server(args.listen, cfg)
    print("========================================================================")
    print("  QUOD PRODUCTION vLLM / SGLang ADAPTER PROXY")
    print("========================================================================")
    print(f"  Listen     : http://{args.listen}/v1/chat/completions")
    print(f"  Audit API  : http://{args.listen}/v1/audit-trace")
    print(f"  Hook Ingest: http://{args.listen}/v1/audit-trace/ingest")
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
