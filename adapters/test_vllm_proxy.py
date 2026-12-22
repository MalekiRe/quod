#!/usr/bin/env python3
"""
Integration & Parity Test Suite for `adapters/quod_vllm_proxy.py`.

Spins up a real loopback mock vLLM/SGLang OpenAI server returning deterministic
token `logprobs` (both non-streaming JSON and incremental SSE `stream: true`)
plus a live `quod_vllm_proxy.py` instance, verifying:
  1. `GET /health` reports proxy + upstream status.
  2. `temperature = 0.0` -> deterministic greedy (`surprisal_millibits == 0`, `beacon_seeded == False`).
  3. `temperature = 0.8` + `beacon_hex` + `session_id_hex`:
     - Strips Quod-only fields before forwarding to upstream.
     - Injects exact deterministic BLAKE3-derived `seed` and `logprobs: true`.
     - Computes exact real Shannon surprisal in millibits (`round(-log2(p) * 1000)`)
       reaching >= 64,000 millibits (`meets_mode_a_64bit == True`).
     - Reproduces identical `seed`, `surprisal_millibits`, and `audit_trace_id` for identical `(beacon_hex, session_id_hex)`.
  4. `stream: true` -> streams incremental `chat.completion.chunk` SSE frames,
     computes live streaming logprob surprisal, emits final `quod_sampling` chunk + `data: [DONE]`.
  5. `POST /v1/audit-trace` & `POST /v1/audit-trace/ingest` -> retrieves real trace
     commitments and merges PyTorch/vLLM forward-hook activation traces seamlessly!
"""

from __future__ import annotations

import http.client
import json
import math
import os
import stat
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from adapters.quod_vllm_hook import blake3_hex  # noqa: E402
from adapters.quod_vllm_proxy import (  # noqa: E402
    AuditTraceStore,
    QuodVllmProxyConfig,
    TraceImmutableError,
    _decode_hex_32,
    _fetch_node_beacon,
    create_proxy_server,
    derive_beacon_seed_int,
    logprob_to_surprisal_millibits,
)


def assert_eq(got: Any, expected: Any, label: str) -> None:
    if got != expected:
        raise AssertionError(f"FAIL [{label}]: expected {expected!r}, got {got!r}")


def assert_true(cond: bool, label: str) -> None:
    if not cond:
        raise AssertionError(f"FAIL [{label}]")


def _make_mock_vllm_server():
    seen_requests: List[Dict[str, Any]] = []
    # 32 tokens each with p = 0.25 => -log2(0.25) = 2.0 bits => 2000 mbit/tok => 64,000 mbit total!
    lp_quarter = math.log(0.25)
    tokens = [f" tok{i}" for i in range(32)]

    class MockVllmHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt: str, *args: Any) -> None:
            pass

        def do_POST(self) -> None:
            cl = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(cl).decode("utf-8"))
            seen_requests.append(body)

            stream = bool(body.get("stream", False))
            want_lp = bool(body.get("logprobs", False))

            if not stream and body.get("user") == "trigger-bad-json":
                bad = b"{not valid json"
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(bad)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(bad)
                return

            if not stream and body.get("user") == "trigger-positive-logprob":
                bad_lp_resp = {
                    "id": "cmpl-badlp",
                    "object": "chat.completion",
                    "model": "Qwen2.5-7B-Instruct-FP8",
                    "choices": [
                        {
                            "index": 0,
                            "message": {"role": "assistant", "content": "bad"},
                            "finish_reason": "stop",
                            "logprobs": {"content": [{"token": "bad", "logprob": 1.5}]},
                        }
                    ],
                    "usage": {"prompt_tokens": 4, "completion_tokens": 1, "total_tokens": 5},
                }
                raw_b = json.dumps(bad_lp_resp).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw_b)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(raw_b)
                return

            if stream and body.get("user") == "trigger-truncated-sse":
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream; charset=utf-8")
                self.send_header("Connection", "close")
                self.end_headers()
                for tok in tokens[:8]:
                    chunk = {
                        "id": "cmpl-trunc",
                        "object": "chat.completion.chunk",
                        "model": "Qwen2.5-7B-Instruct-FP8",
                        "choices": [
                            {
                                "index": 0,
                                "delta": {"content": tok},
                                "finish_reason": None,
                                "logprobs": {"content": [{"token": tok, "logprob": lp_quarter}]},
                            }
                        ],
                    }
                    self.wfile.write(f"data: {json.dumps(chunk)}\n\n".encode("utf-8"))
                    self.wfile.flush()
                # Premature EOF: close stream WITHOUT sending `data: [DONE]`!
                return

            if stream and body.get("user") == "trigger-upstream-sse-error":
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream; charset=utf-8")
                self.send_header("Connection", "close")
                self.end_headers()
                err_chunk = {"error": {"message": "vLLM engine OOM", "type": "server_error"}}
                self.wfile.write(f"data: {json.dumps(err_chunk)}\n\n".encode("utf-8"))
                self.wfile.write(b"data: [DONE]\n\n")
                self.wfile.flush()
                return

            if stream and body.get("user") == "trigger-malformed-sse-json":
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream; charset=utf-8")
                self.send_header("Connection", "close")
                self.end_headers()
                first_chunk = {
                    "id": "cmpl-badjson",
                    "object": "chat.completion.chunk",
                    "model": "Qwen2.5-7B-Instruct-FP8",
                    "choices": [
                        {
                            "index": 0,
                            "delta": {"content": "ok"},
                            "finish_reason": None,
                            "logprobs": {"content": [{"token": "ok", "logprob": lp_quarter}]},
                        }
                    ],
                }
                self.wfile.write(f"data: {json.dumps(first_chunk)}\n\n".encode("utf-8"))
                self.wfile.flush()
                # Emit malformed JSON frame followed by [DONE] to verify proxy aborts immediately!
                self.wfile.write(b"data: {malformed-json-frame\n\n")
                self.wfile.write(b"data: [DONE]\n\n")
                self.wfile.flush()
                return

            if stream and body.get("user") == "trigger-sse-positive-logprob":
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream; charset=utf-8")
                self.send_header("Connection", "close")
                self.end_headers()
                bad_chunk = {
                    "id": "cmpl-badlp-sse",
                    "object": "chat.completion.chunk",
                    "model": "Qwen2.5-7B-Instruct-FP8",
                    "choices": [
                        {
                            "index": 0,
                            "delta": {"content": "bad"},
                            "finish_reason": None,
                            "logprobs": {"content": [{"token": "bad", "logprob": 1.5}]},
                        }
                    ],
                }
                self.wfile.write(f"data: {json.dumps(bad_chunk)}\n\n".encode("utf-8"))
                self.wfile.write(b"data: [DONE]\n\n")
                self.wfile.flush()
                return

            if stream and body.get("user") == "trigger-oversized-sse":
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream; charset=utf-8")
                self.send_header("Connection", "close")
                self.end_headers()
                first_chunk = {
                    "id": "cmpl-mock",
                    "object": "chat.completion.chunk",
                    "model": "Qwen2.5-7B-Instruct-FP8",
                    "choices": [{"index": 0, "delta": {"content": "hello"}, "finish_reason": None}],
                }
                self.wfile.write(f"data: {json.dumps(first_chunk)}\n\n".encode("utf-8"))
                self.wfile.flush()
                # Emit an oversized (> 64 KiB) SSE line to trigger bounded read error mid-stream
                self.wfile.write(b"data: " + (b"A" * 70000) + b"\n\n")
                self.wfile.flush()
                return

            if body.get("user") == "trigger-short-sub64k":
                # 4 tokens * 2000 mbit = 8,000 mbit (< 64,000 mbit Mode-A threshold!)
                short_toks = tokens[:4]
                if stream:
                    self.send_response(200)
                    self.send_header("Content-Type", "text/event-stream; charset=utf-8")
                    self.send_header("Connection", "close")
                    self.end_headers()
                    for tok in short_toks:
                        chunk_s: Dict[str, Any] = {
                            "id": "cmpl-short-sse",
                            "object": "chat.completion.chunk",
                            "model": "Qwen2.5-7B-Instruct-FP8",
                            "choices": [{"index": 0, "delta": {"content": tok}, "finish_reason": None}],
                        }
                        if want_lp:
                            chunk_s["choices"][0]["logprobs"] = {
                                "content": [{"token": tok, "logprob": lp_quarter}]
                            }
                        self.wfile.write(f"data: {json.dumps(chunk_s)}\n\n".encode("utf-8"))
                        self.wfile.flush()
                    self.wfile.write(b"data: [DONE]\n\n")
                    self.wfile.flush()
                    return
                resp_s: Dict[str, Any] = {
                    "id": "cmpl-short-json",
                    "object": "chat.completion",
                    "model": "Qwen2.5-7B-Instruct-FP8",
                    "choices": [
                        {
                            "index": 0,
                            "message": {"role": "assistant", "content": "".join(short_toks).strip()},
                            "finish_reason": "stop",
                        }
                    ],
                    "usage": {"prompt_tokens": 8, "completion_tokens": len(short_toks), "total_tokens": 8 + len(short_toks)},
                }
                if want_lp:
                    resp_s["choices"][0]["logprobs"] = {
                        "content": [{"token": t, "logprob": lp_quarter} for t in short_toks]
                    }
                raw_s = json.dumps(resp_s).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw_s)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(raw_s)
                return

            if stream:
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream; charset=utf-8")
                self.send_header("Connection", "close")
                self.end_headers()
                for tok in tokens:
                    chunk: Dict[str, Any] = {
                        "id": "cmpl-mock",
                        "object": "chat.completion.chunk",
                        "model": "Qwen2.5-7B-Instruct-FP8",
                        "choices": [
                            {
                                "index": 0,
                                "delta": {"content": tok},
                                "finish_reason": None,
                            }
                        ],
                    }
                    if want_lp:
                        chunk["choices"][0]["logprobs"] = {
                            "content": [{"token": tok, "logprob": lp_quarter}]
                        }
                    self.wfile.write(f"data: {json.dumps(chunk)}\n\n".encode("utf-8"))
                    self.wfile.flush()
                self.wfile.write(b"data: [DONE]\n\n")
                self.wfile.flush()
                return

            resp: Dict[str, Any] = {
                "id": "cmpl-mock",
                "object": "chat.completion",
                "model": "Qwen2.5-7B-Instruct-FP8",
                "choices": [
                    {
                        "index": 0,
                        "message": {"role": "assistant", "content": "".join(tokens).strip()},
                        "finish_reason": "stop",
                    }
                ],
                "usage": {"prompt_tokens": 8, "completion_tokens": len(tokens), "total_tokens": 8 + len(tokens)},
            }
            if want_lp:
                resp["choices"][0]["logprobs"] = {
                    "content": [{"token": t, "logprob": lp_quarter} for t in tokens]
                }
            raw = json.dumps(resp).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(raw)

    srv = ThreadingHTTPServer(("127.0.0.1", 0), MockVllmHandler)
    srv.daemon_threads = True
    return srv, seen_requests


def _post_json(
    url: str,
    payload: Dict[str, Any],
    headers: Optional[Dict[str, str]] = None,
) -> Dict[str, Any]:
    hdrs = {"Content-Type": "application/json"}
    if headers:
        hdrs.update(headers)
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers=hdrs,
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=10) as resp:
        return json.loads(resp.read().decode("utf-8"))


def _post_json_status(
    url: str,
    payload: Dict[str, Any],
    headers: Optional[Dict[str, str]] = None,
) -> Tuple[int, Dict[str, Any]]:
    hdrs = {"Content-Type": "application/json"}
    if headers:
        hdrs.update(headers)
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers=hdrs,
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as err:
        raw = err.read().decode("utf-8", errors="replace")
        try:
            body = json.loads(raw)
        except Exception:
            body = {"raw": raw}
        return err.code, body


def main() -> None:
    print("============================================================================")
    print("  QUOD vLLM / SGLang ADAPTER PROXY INTEGRATION TEST SUITE")
    print("============================================================================")

    # Unit check exact lower-bound floor logprob -> millibits (matching Lean SpotSoundness.lean)
    assert_eq(logprob_to_surprisal_millibits(math.log(0.5)), 1000, "p=0.5 -> 1000 mbit")
    assert_eq(logprob_to_surprisal_millibits(math.log(0.25)), 2000, "p=0.25 -> 2000 mbit")
    assert_eq(logprob_to_surprisal_millibits(math.log(1.0 / 3.0)), 1584, "p=1/3 -> floor(1584.9625) = 1584 mbit")
    assert_eq(logprob_to_surprisal_millibits(0.0), 0, "p=1.0 -> 0 mbit")

    mock_srv, seen = _make_mock_vllm_server()
    mock_port = mock_srv.server_address[1]
    t_mock = threading.Thread(target=mock_srv.serve_forever, daemon=True)
    t_mock.start()

    ingest_token = "quod-test-ingest-bearer-token-9f8e7d6c"
    cfg = QuodVllmProxyConfig(
        upstream=f"http://127.0.0.1:{mock_port}",
        quod_node="http://127.0.0.1:8545",
        n_layers=28,
        hidden_dim=3584,
        inter_dim=18944,
        ingest_token=ingest_token,
    )
    proxy_srv = create_proxy_server("127.0.0.1:0", cfg)
    proxy_port = proxy_srv.server_address[1]
    t_proxy = threading.Thread(target=proxy_srv.serve_forever, daemon=True)
    t_proxy.start()

    base = f"http://127.0.0.1:{proxy_port}"
    try:
        # 1. Health check
        with urllib.request.urlopen(f"{base}/health", timeout=5) as r:
            health = json.loads(r.read().decode("utf-8"))
        assert_true(health["ok"], "proxy health ok")
        assert_true(health["streaming"], "proxy streaming true")
        assert_true(health["audit_trace"], "proxy audit_trace true")
        print("  [PASS] 1. GET /health reports upstream + proxy capabilities")

        # 2. Greedy temperature=0.0
        beacon_hex = blake3_hex(b"QUOD-PROXY-TEST-BEACON-EPOCH-100")
        sid_greedy = blake3_hex(b"QUOD-PROXY-SESSION-GREEDY")
        res_g = _post_json(
            f"{base}/v1/chat/completions",
            {
                "messages": [{"role": "user", "content": "Once upon a time"}],
                "temperature": 0.0,
                "beacon_hex": beacon_hex,
                "session_id_hex": sid_greedy,
            },
        )
        qs_g = res_g["quod_sampling"]
        assert_eq(qs_g["surprisal_millibits"], 0, "greedy surprisal == 0")
        assert_eq(qs_g["beacon_seeded"], False, "greedy beacon_seeded == False")
        assert_eq(qs_g["session_id"], sid_greedy, "greedy session_id match")
        assert_true("beacon_hex" not in seen[-1], "Quod-only beacon_hex stripped before upstream")
        print("  [PASS] 2. temperature=0.0 deterministic greedy (surprisal=0, Quod headers stripped)")

        # 3. Beacon-seeded temperature=0.8 -> exact 64,000 mbit from logprobs + deterministic seed
        sid_a = blake3_hex(b"QUOD-PROXY-SESSION-MODE-A")
        res_a1 = _post_json(
            f"{base}/v1/chat/completions",
            {
                "messages": [{"role": "user", "content": "Tell me a story"}],
                "temperature": 0.8,
                "beacon_hex": beacon_hex,
                "session_id_hex": sid_a,
            },
        )
        res_a2 = _post_json(
            f"{base}/v1/chat/completions",
            {
                "messages": [{"role": "user", "content": "Tell me a story"}],
                "temperature": 0.8,
                "beacon_hex": beacon_hex,
                "session_id_hex": sid_a,
            },
        )
        qs_a1 = res_a1["quod_sampling"]
        qs_a2 = res_a2["quod_sampling"]
        expected_seed = derive_beacon_seed_int(bytes.fromhex(beacon_hex), bytes.fromhex(sid_a), 0)
        assert_eq(qs_a1["surprisal_millibits"], 64000, "exact 32*2000 = 64000 mbit surprisal")
        assert_eq(qs_a1["meets_mode_a_64bit"], True, "meets_mode_a_64bit == True")
        assert_eq(qs_a1["beacon_seeded"], True, "beacon_seeded == True")
        assert_eq(qs_a1["seed"], expected_seed, "deterministic BLAKE3 seed")
        assert_eq(qs_a1["audit_trace_id"], qs_a2["audit_trace_id"], "reproducible audit_trace_id")
        assert_eq(len(qs_a1["com_r_heads"]), 64, "JSON quod_sampling includes 64-hex com_r_heads")
        assert_eq(len(qs_a1["com_kv"]), 64, "JSON quod_sampling includes 64-hex com_kv")
        assert_true(isinstance(qs_a1["target_layer"], int), "JSON quod_sampling emits int target_layer")
        assert_true(isinstance(qs_a1["target_token_pos"], int), "JSON quod_sampling emits int target_token_pos")
        trace_a = _post_json(
            f"{base}/v1/audit-trace",
            {
                "session_id": sid_a,
                "layer": qs_a1["target_layer"],
                "token_pos": qs_a1["target_token_pos"],
            },
        )
        assert_true(trace_a["ok"], "JSON audit-trace lookup using quod_sampling (target_layer, target_token_pos) ok")
        assert_eq(qs_a1["target_layer"], trace_a["target_layer"], "JSON quod_sampling target_layer matches /v1/audit-trace")
        assert_eq(qs_a1["target_token_pos"], trace_a["target_token_pos"], "JSON quod_sampling target_token_pos matches /v1/audit-trace")
        assert_eq(seen[-1]["logprobs"], True, "proxy auto-enabled logprobs=True for upstream")
        assert_eq(seen[-1]["n"], 1, "proxy forces n=1 upstream")
        print("  [PASS] 3. temperature=0.8 beacon-seeded exact 64,000 mbit surprisal + commits + target_layer/pos + reproducible seed")

        # 4. Live SSE streaming (`stream: true`) with com_r_heads + com_kv on final chunk!
        sid_s = blake3_hex(b"QUOD-PROXY-SESSION-STREAM")
        req_s = urllib.request.Request(
            f"{base}/v1/chat/completions",
            data=json.dumps(
                {
                    "messages": [{"role": "user", "content": "Stream a story"}],
                    "temperature": 0.8,
                    "beacon_hex": beacon_hex,
                    "session_id_hex": sid_s,
                    "stream": True,
                }
            ).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        sse_events: List[Dict[str, Any]] = []
        saw_done = False
        with urllib.request.urlopen(req_s, timeout=10) as resp:
            assert_true("text/event-stream" in resp.headers.get("Content-Type", ""), "SSE content-type")
            for raw_line in resp:
                line = raw_line.decode("utf-8").strip()
                if not line.startswith("data:"):
                    continue
                body_s = line[5:].strip()
                if body_s == "[DONE]":
                    saw_done = True
                    break
                sse_events.append(json.loads(body_s))
        assert_true(saw_done, "SSE ended with data: [DONE]")
        assert_eq(len(sse_events), 33, "32 token chunks + 1 final quod_sampling chunk")
        final_qs = sse_events[-1]["quod_sampling"]
        assert_eq(final_qs["surprisal_millibits"], 64000, "streaming exact 64000 mbit surprisal")
        assert_eq(final_qs["token_count"], 32, "streaming token_count == 32")
        assert_eq(final_qs["session_id"], sid_s, "streaming session_id match")
        assert_eq(len(final_qs["com_r_heads"]), 64, "SSE final chunk emits 64-hex com_r_heads")
        assert_eq(len(final_qs["com_kv"]), 64, "SSE final chunk emits 64-hex com_kv")
        assert_true(isinstance(final_qs["target_layer"], int), "SSE final chunk emits int target_layer")
        assert_true(isinstance(final_qs["target_token_pos"], int), "SSE final chunk emits int target_token_pos")
        print("  [PASS] 4. stream=true live SSE passthrough + final quod_sampling (with com_r_heads/com_kv/target_layer/target_token_pos) + [DONE]")

        # 5. Exact (layer, pos) audit trace matching + pre-response staged ingest + immutable 409 post-response!
        target_layer = bytes.fromhex(beacon_hex)[0] % 28
        trace = _post_json(
            f"{base}/v1/audit-trace",
            {"session_id": sid_s, "layer": final_qs["target_layer"], "token_pos": final_qs["target_token_pos"]},
        )
        assert_true(trace["ok"], "audit-trace ok")
        assert_eq(trace["exact_match"], True, "audit-trace exact_match == True")
        assert_eq(trace["session_id"], sid_s, "audit-trace session_id")
        assert_eq(trace["target_layer"], target_layer, "audit-trace target_layer matches beacon[0] % n_layers")
        assert_eq(final_qs["target_layer"], trace["target_layer"], "SSE quod_sampling target_layer matches /v1/audit-trace")
        assert_eq(final_qs["target_token_pos"], trace["target_token_pos"], "SSE quod_sampling target_token_pos matches /v1/audit-trace")
        assert_eq(trace["com_r_heads"], final_qs["com_r_heads"], "SSE com_r_heads matches /v1/audit-trace")
        assert_eq(trace["com_kv"], final_qs["com_kv"], "SSE com_kv matches /v1/audit-trace")
        assert_eq(trace["surprisal_millibits"], 64000, "audit-trace surprisal")
        assert_eq(trace["hidden_dim"], 3584, "audit-trace hidden_dim")
        assert_eq(len(trace["hidden_in_hash"]), 64, "audit-trace hidden_in_hash 64-hex")
        assert_eq(len(trace["hidden_out_hash"]), 64, "audit-trace hidden_out_hash 64-hex")

        # Exact (layer, pos) miss MUST return HTTP 404 with exact_layer_pos_not_found (NEVER ok:true fallback!)
        st_miss, body_miss = _post_json_status(
            f"{base}/v1/audit-trace",
            {"session_id": sid_s, "layer": (target_layer + 1) % 28, "token_pos": 999},
        )
        assert_eq(st_miss, 404, "missing (layer, pos) returns HTTP 404")
        assert_eq(body_miss.get("ok"), False, "missing (layer, pos) ok == False")
        assert_eq(body_miss.get("exact_match"), False, "missing (layer, pos) exact_match == False")
        assert_eq(body_miss.get("error"), "exact_layer_pos_not_found", "missing (layer, pos) error tag")

        # Post-response /v1/audit-trace/ingest for already-sent session `sid_s` MUST fail with HTTP 409!
        auth_hdr = {"Authorization": f"Bearer {ingest_token}"}
        st_immut, _ = _post_json_status(
            f"{base}/v1/audit-trace/ingest",
            {"session_id": sid_s, "layer": 7, "token_pos": 3},
            headers=auth_hdr,
        )
        assert_eq(st_immut, 409, "post-response ingest overwrite rejected with HTTP 409")

        # Pre-response staged ingest for a NEW session `sid_hook` merges on completion and pops immediately!
        sid_hook = blake3_hex(b"QUOD-PROXY-SESSION-PRE-STAGED-HOOK")
        hook_hin = blake3_hex(b"RAW-BF16-LAYER7-IN")
        hook_hout = blake3_hex(b"RAW-BF16-LAYER7-OUT")
        hook_com_r = blake3_hex(b"RAW-HOOK-COM-R-HEADS")
        hook_com_kv = blake3_hex(b"RAW-HOOK-COM-KV")
        ing = _post_json(
            f"{base}/v1/audit-trace/ingest",
            {
                "session_id": sid_hook,
                "layer": 7,
                "token_pos": 3,
                "com_r_heads": hook_com_r,
                "com_kv": hook_com_kv,
                "hidden_in_hash": hook_hin,
                "hidden_out_hash": hook_hout,
                "layer_commit": blake3_hex(b"RAW-LAYER7-COMMIT"),
            },
            headers=auth_hdr,
        )
        assert_true(ing["ok"], "pre-response audit-trace ingest ok")
        res_hook = _post_json(
            f"{base}/v1/chat/completions",
            {
                "messages": [{"role": "user", "content": "Run with worker hook"}],
                "temperature": 0.8,
                "beacon_hex": beacon_hex,
                "session_id_hex": sid_hook,
            },
        )
        assert_eq(res_hook["quod_sampling"]["com_r_heads"], hook_com_r, "merged hook com_r_heads emitted in response")
        assert_eq(res_hook["quod_sampling"]["com_kv"], hook_com_kv, "merged hook com_kv emitted in response")
        trace_hook = _post_json(
            f"{base}/v1/audit-trace",
            {"session_id": sid_hook, "layer": 7, "token_pos": 3},
        )
        assert_eq(trace_hook["exact_match"], True, "ingested layer trace exact_match")
        assert_eq(trace_hook["hidden_in_hash"], hook_hin, "ingested hidden_in_hash matched")
        assert_eq(trace_hook["hidden_out_hash"], hook_hout, "ingested hidden_out_hash matched")
        assert_eq(trace_hook["trace_source"], "worker_forward_hook", "trace_source updated to worker_forward_hook")

        # Staged payload was popped immediately AND finalized session rejects conflicting overwrite (HTTP 409)
        assert_true(sid_hook not in cfg.traces._ingested, "staged hook payload popped immediately after merge")
        st_hook_2, _ = _post_json_status(
            f"{base}/v1/chat/completions",
            {
                "messages": [{"role": "user", "content": "Second request must not overwrite finalized hook session"}],
                "temperature": 0.8,
                "beacon_hex": beacon_hex,
                "session_id_hex": sid_hook,
            },
        )
        assert_eq(st_hook_2, 409, "conflicting prompt on already-finalized session_id rejected with HTTP 409")
        trace_hook_after = _post_json(
            f"{base}/v1/audit-trace",
            {"session_id": sid_hook, "layer": 7, "token_pos": 3},
        )
        assert_eq(trace_hook_after["com_r_heads"], hook_com_r, "original finalized hook com_r_heads preserved after conflicting replay")
        print("  [PASS] 5. Exact (layer, pos) 404 + pre-staged hook merge/pop + post-response 409 immutability verified")

        # 6. [H-8] Bearer auth enforcement on /v1/audit-trace/ingest + auto 0600 token file
        st_no_auth, _ = _post_json_status(
            f"{base}/v1/audit-trace/ingest",
            {"session_id": sid_s, "layer": 7, "token_pos": 3},
        )
        assert_eq(st_no_auth, 401, "ingest without Authorization rejected with 401")

        st_bad_auth, _ = _post_json_status(
            f"{base}/v1/audit-trace/ingest",
            {"session_id": sid_s, "layer": 7, "token_pos": 3},
            headers={"Authorization": "Bearer wrong-token"},
        )
        assert_eq(st_bad_auth, 401, "ingest with wrong Bearer token rejected with 401")

        # Verify auto-generated 0600 token when ingest_token is omitted
        with tempfile.TemporaryDirectory() as td:
            tok_file = Path(td) / "auto_ingest.token"
            old_env = os.environ.pop("QUOD_INGEST_TOKEN", None)
            try:
                cfg_auto = QuodVllmProxyConfig(
                    upstream=f"http://127.0.0.1:{mock_port}",
                    ingest_token_file=str(tok_file),
                )
            finally:
                if old_env is not None:
                    os.environ["QUOD_INGEST_TOKEN"] = old_env
            assert_eq(len(cfg_auto.ingest_token), 64, "auto-generated 32-byte hex token")
            assert_true(tok_file.exists(), "auto-generated token file created")
            mode = stat.S_IMODE(tok_file.stat().st_mode)
            assert_eq(mode, 0o600, "auto-generated token file has 0600 permissions")
            assert_eq(tok_file.read_text(encoding="utf-8").strip(), cfg_auto.ingest_token, "token file matches")
        print("  [PASS] 6. /v1/audit-trace/ingest Bearer auth + 0600 auto-token verified")

        # 7. [H-8] Loopback Host header enforcement + Cross-Origin Origin rejection on /v1/audit-trace*
        conn_host = http.client.HTTPConnection("127.0.0.1", proxy_port, timeout=5)
        try:
            body_bytes = json.dumps({"session_id": sid_s}).encode("utf-8")
            conn_host.putrequest("POST", "/v1/audit-trace", skip_host=True)
            conn_host.putheader("Host", "evil.example.com:8089")
            conn_host.putheader("Content-Type", "application/json")
            conn_host.putheader("Content-Length", str(len(body_bytes)))
            conn_host.endheaders(body_bytes)
            r_host = conn_host.getresponse()
            r_host.read()
            assert_eq(r_host.status, 403, "non-loopback Host header rejected with 403")
        finally:
            conn_host.close()

        st_origin_lookup, _ = _post_json_status(
            f"{base}/v1/audit-trace",
            {"session_id": sid_s},
            headers={"Origin": "https://evil.example.com"},
        )
        assert_eq(st_origin_lookup, 403, "cross-origin Origin on /v1/audit-trace rejected with 403")

        st_origin_ingest, _ = _post_json_status(
            f"{base}/v1/audit-trace/ingest",
            {"session_id": sid_s, "layer": 1},
            headers={"Origin": "http://localhost:3000", "Authorization": f"Bearer {ingest_token}"},
        )
        assert_eq(st_origin_ingest, 403, "cross-origin Origin on /v1/audit-trace/ingest rejected with 403")
        print("  [PASS] 7. Loopback Host + cross-origin Origin rejection on /v1/audit-trace* verified")

        # 8. [H-8] Surprisal gaming prevention: temperature > 2.0, logit_bias stripping, unverified beacon
        st_t_huge, _ = _post_json_status(
            f"{base}/v1/chat/completions",
            {
                "messages": [{"role": "user", "content": "Game surprisal"}],
                "temperature": 1e6,
                "beacon_hex": beacon_hex,
            },
        )
        assert_eq(st_t_huge, 400, "temperature=1e6 rejected with 400")

        st_t_over, _ = _post_json_status(
            f"{base}/v1/chat/completions",
            {
                "messages": [{"role": "user", "content": "Game surprisal"}],
                "temperature": 2.1,
                "beacon_hex": beacon_hex,
            },
        )
        assert_eq(st_t_over, 400, "temperature=2.1 rejected with 400")

        # Verify logit_bias & sampling-manipulation keys are stripped before upstream
        sid_strip = blake3_hex(b"QUOD-PROXY-SESSION-STRIP-KEYS")
        _post_json(
            f"{base}/v1/chat/completions",
            {
                "model": "Qwen2.5-7B-Instruct-FP8",
                "messages": [{"role": "user", "content": "Strip gaming params"}],
                "max_tokens": 32,
                "temperature": 0.8,
                "beacon_hex": beacon_hex,
                "session_id_hex": sid_strip,
                "logit_bias": {"123": 100.0},
                "top_k": 50000,
                "top_p": 0.99,
                "presence_penalty": 2.0,
                "frequency_penalty": 2.0,
                "min_p": 0.01,
            },
        )
        forwarded = seen[-1]
        for forbidden in ("logit_bias", "top_k", "top_p", "presence_penalty", "frequency_penalty", "min_p", "beacon_hex", "session_id_hex"):
            assert_true(forbidden not in forwarded, f"forbidden key '{forbidden}' stripped before upstream")
        assert_eq(forwarded.get("max_tokens"), 32, "allowed key 'max_tokens' forwarded")

        # Unverified beacon (no beacon_hex and no reachable --quod-node) => beacon_seeded=False, meets_mode_a_64bit=False
        cfg_nob = QuodVllmProxyConfig(
            upstream=f"http://127.0.0.1:{mock_port}",
            quod_node=None,
            ingest_token=ingest_token,
        )
        srv_nob = create_proxy_server("127.0.0.1:0", cfg_nob)
        port_nob = srv_nob.server_address[1]
        t_nob = threading.Thread(target=srv_nob.serve_forever, daemon=True)
        t_nob.start()
        try:
            res_unverified = _post_json(
                f"http://127.0.0.1:{port_nob}/v1/chat/completions",
                {
                    "messages": [{"role": "user", "content": "No beacon provided"}],
                    "temperature": 0.8,
                },
            )
            qs_uv = res_unverified["quod_sampling"]
            assert_eq(qs_uv["beacon_seeded"], False, "unverified beacon sets beacon_seeded=False")
            assert_eq(qs_uv["meets_mode_a_64bit"], False, "unverified beacon sets meets_mode_a_64bit=False")
        finally:
            srv_nob.shutdown()
            srv_nob.server_close()
        print("  [PASS] 8. Surprisal gaming blocked (temp>2.0=400, logit_bias stripped, unverified beacon=False)")

        # 9. [H-8] Strict field type validation returns HTTP 400 (never crashes)
        st_bad_layer, _ = _post_json_status(
            f"{base}/v1/audit-trace",
            {"session_id": sid_s, "layer": "not-a-number"},
        )
        assert_eq(st_bad_layer, 400, "invalid string layer on /v1/audit-trace returns 400")

        st_bool_layer, _ = _post_json_status(
            f"{base}/v1/audit-trace",
            {"session_id": sid_s, "layer": True},
        )
        assert_eq(st_bool_layer, 400, "boolean layer on /v1/audit-trace returns 400")

        st_bad_tpos, _ = _post_json_status(
            f"{base}/v1/audit-trace",
            {"session_id": sid_s, "layer": 0, "token_pos": {"bad": 1}},
        )
        assert_eq(st_bad_tpos, 400, "dict token_pos on /v1/audit-trace returns 400")

        st_bad_ing, _ = _post_json_status(
            f"{base}/v1/audit-trace/ingest",
            {"session_id": sid_s, "layer": "xyz", "token_pos": 0},
            headers=auth_hdr,
        )
        assert_eq(st_bad_ing, 400, "invalid layer on /v1/audit-trace/ingest returns 400")
        print("  [PASS] 9. Strict type validation returns HTTP 400 on invalid layer/token_pos")

        # 10. [H-8 + Astra R2 M17] Mid-stream SSE exception (>64 KiB line) emits proxy_stream_error WITHOUT [DONE], NEVER HTTP 502, NO trace!
        sid_oversized = blake3_hex(b"QUOD-PROXY-SESSION-OVERSIZED-SSE")
        req_err_sse = urllib.request.Request(
            f"{base}/v1/chat/completions",
            data=json.dumps(
                {
                    "messages": [{"role": "user", "content": "Trigger SSE cap"}],
                    "temperature": 0.8,
                    "beacon_hex": beacon_hex,
                    "session_id_hex": sid_oversized,
                    "stream": True,
                    "user": "trigger-oversized-sse",
                }
            ).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req_err_sse, timeout=10) as resp_err:
            assert_eq(resp_err.status, 200, "SSE stream starts with 200")
            raw_sse = resp_err.read().decode("utf-8", errors="replace")
        assert_true("HTTP/1.1 502" not in raw_sse, "NEVER emits HTTP 502 after SSE headers flushed")
        assert_true('"proxy_stream_error"' in raw_sse, "emits SSE error event on mid-stream failure")
        assert_true("data: [DONE]" not in raw_sse, "NEVER emits synthetic data: [DONE] after mid-stream SSE exception")
        assert_true('"quod_sampling"' not in raw_sse, "NEVER emits quod_sampling after mid-stream SSE exception")
        st_ovs_tr, _ = _post_json_status(f"{base}/v1/audit-trace", {"session_id": sid_oversized})
        assert_eq(st_ovs_tr, 404, "oversized SSE exception MUST NOT record a trace")
        print("  [PASS] 10. Oversized SSE line handled cleanly via proxy_stream_error WITHOUT [DONE]/quod_sampling/trace (no post-header 502)")

        # 11. [Wave 2] Force n=1 (reject n != 1 with 400), loopback Host/Origin on /v1/chat/completions,
        #     handler socket timeout, credited-only ring (uncredited T=0 not stored), and clean 502 on bad JSON/logprob!
        for bad_n in (0, 2, 8, True, "8"):
            st_n, _ = _post_json_status(
                f"{base}/v1/chat/completions",
                {
                    "messages": [{"role": "user", "content": "Try n!=1"}],
                    "temperature": 0.8,
                    "beacon_hex": beacon_hex,
                    "n": bad_n,
                },
            )
            assert_eq(st_n, 400, f"n={bad_n!r} rejected with HTTP 400")

        # Loopback Host & cross-origin Origin enforcement on /v1/chat/completions
        conn_chat_host = http.client.HTTPConnection("127.0.0.1", proxy_port, timeout=5)
        try:
            b_chat = json.dumps({"messages": [{"role": "user", "content": "hi"}]}).encode("utf-8")
            conn_chat_host.putrequest("POST", "/v1/chat/completions", skip_host=True)
            conn_chat_host.putheader("Host", "evil.example.com:8089")
            conn_chat_host.putheader("Content-Type", "application/json")
            conn_chat_host.putheader("Content-Length", str(len(b_chat)))
            conn_chat_host.endheaders(b_chat)
            r_ch = conn_chat_host.getresponse()
            r_ch.read()
            assert_eq(r_ch.status, 403, "non-loopback Host on /v1/chat/completions rejected with 403")
        finally:
            conn_chat_host.close()

        st_chat_origin, _ = _post_json_status(
            f"{base}/v1/chat/completions",
            {"messages": [{"role": "user", "content": "hi"}]},
            headers={"Origin": "https://evil.example.com"},
        )
        assert_eq(st_chat_origin, 403, "cross-origin Origin on /v1/chat/completions rejected with 403")

        # Uncredited greedy T=0 session MUST NOT be stored in credited-only audit trace ring!
        st_greedy_trace, _ = _post_json_status(
            f"{base}/v1/audit-trace",
            {"session_id": sid_greedy},
        )
        assert_eq(st_greedy_trace, 404, "uncredited T=0 trace not stored in credited-only ring")

        # Handler socket timeout configured to 30s
        assert_eq(proxy_srv.RequestHandlerClass.timeout, 30.0, "handler socket timeout == 30.0s")

        # Exceptions inside _relay_json_response cleanly return HTTP 502 JSON (not hang/empty!)
        st_badj, body_badj = _post_json_status(
            f"{base}/v1/chat/completions",
            {
                "messages": [{"role": "user", "content": "Bad upstream JSON"}],
                "temperature": 0.8,
                "beacon_hex": beacon_hex,
                "user": "trigger-bad-json",
            },
        )
        assert_eq(st_badj, 502, "malformed upstream JSON in _relay_json_response returns HTTP 502")
        assert_eq(body_badj.get("ok"), False, "502 response is valid JSON with ok=False")

        st_badlp, body_badlp = _post_json_status(
            f"{base}/v1/chat/completions",
            {
                "messages": [{"role": "user", "content": "Positive logprob fail-closed"}],
                "temperature": 0.8,
                "beacon_hex": beacon_hex,
                "user": "trigger-positive-logprob",
            },
        )
        assert_eq(st_badlp, 502, "positive logprob exception in _relay_json_response returns HTTP 502")
        assert_eq(body_badlp.get("ok"), False, "502 positive-logprob response is valid JSON")
        print("  [PASS] 11. Wave 2 hardening: n!=1->400, /v1/chat/completions Host/Origin->403, 30s timeout, credited-only ring, 502 ordering PASS")

        # 12. [Final Polish B] Real worker_forward_hook trace overrides synthetic proxy_io_logprob_commit
        #     at the EXACT (target_layer, target_pos) + malformed com_r_heads/com_kv rejected with 400!
        sid_override = blake3_hex(b"QUOD-PROXY-SESSION-HOOK-PRECEDENCE")
        target_pos = 7  # mock server returns prompt_tokens=8 -> target_pos = 8 - 1 = 7

        # Malformed com_r_heads and com_kv MUST be rejected with HTTP 400
        st_bad_cr, _ = _post_json_status(
            f"{base}/v1/audit-trace/ingest",
            {"session_id": sid_override, "layer": target_layer, "token_pos": target_pos, "com_r_heads": "not-64-hex"},
            headers=auth_hdr,
        )
        assert_eq(st_bad_cr, 400, "malformed com_r_heads rejected with HTTP 400")

        st_bad_ck, _ = _post_json_status(
            f"{base}/v1/audit-trace/ingest",
            {"session_id": sid_override, "layer": target_layer, "token_pos": target_pos, "com_kv": "z" * 64},
            headers=auth_hdr,
        )
        assert_eq(st_bad_ck, 400, "non-hex 64-char com_kv rejected with HTTP 400")

        # Ingest real worker_forward_hook trace at the EXACT (target_layer, target_pos)
        real_hin = blake3_hex(b"REAL-HOOK-TARGET-HIN")
        real_qkv = blake3_hex(b"REAL-HOOK-TARGET-QKV")
        real_ffn = blake3_hex(b"REAL-HOOK-TARGET-FFN")
        real_hout = blake3_hex(b"REAL-HOOK-TARGET-HOUT")
        real_lcommit = blake3_hex(b"REAL-HOOK-TARGET-LAYER-COMMIT")
        real_com_r = blake3_hex(b"REAL-HOOK-TARGET-COM-R")
        real_com_kv = blake3_hex(b"REAL-HOOK-TARGET-COM-KV")
        ing_ov = _post_json(
            f"{base}/v1/audit-trace/ingest",
            {
                "session_id": sid_override,
                "com_r_heads": real_com_r,
                "com_kv": real_com_kv,
                "layers": [
                    {
                        "layer": target_layer,
                        "token_pos": target_pos,
                        "hidden_in_hash": real_hin,
                        "qkv_hash": real_qkv,
                        "ffn_hash": real_ffn,
                        "hidden_out_hash": real_hout,
                        "layer_commit": real_lcommit,
                    }
                ],
            },
            headers=auth_hdr,
        )
        assert_true(ing_ov["ok"], "pre-staged target (layer, pos) hook ingest ok")

        res_ov = _post_json(
            f"{base}/v1/chat/completions",
            {
                "messages": [{"role": "user", "content": "Override synthetic target trace"}],
                "temperature": 0.8,
                "beacon_hex": beacon_hex,
                "session_id_hex": sid_override,
            },
        )
        qs_ov = res_ov["quod_sampling"]
        assert_eq(qs_ov["com_r_heads"], real_com_r, "override com_r_heads in quod_sampling")
        assert_eq(qs_ov["com_kv"], real_com_kv, "override com_kv in quod_sampling")

        # Querying /v1/audit-trace for (target_layer, target_pos) MUST return the real worker_forward_hook trace!
        tr_ov = _post_json(
            f"{base}/v1/audit-trace",
            {"session_id": sid_override, "layer": target_layer, "token_pos": target_pos},
        )
        assert_eq(tr_ov["ok"], True, "override lookup ok")
        assert_eq(tr_ov["exact_match"], True, "override lookup exact_match")
        assert_eq(tr_ov["trace_source"], "worker_forward_hook", "real worker_forward_hook overrides synthetic trace")
        assert_eq(tr_ov["hidden_in_hash"], real_hin, "override hidden_in_hash matches worker hook")
        assert_eq(tr_ov["qkv_hash"], real_qkv, "override qkv_hash matches worker hook")
        assert_eq(tr_ov["ffn_hash"], real_ffn, "override ffn_hash matches worker hook")
        assert_eq(tr_ov["hidden_out_hash"], real_hout, "override hidden_out_hash matches worker hook")
        assert_eq(tr_ov["layer_commit"], real_lcommit, "override layer_commit matches worker hook")
        assert_eq(tr_ov["audit_trace_id"], qs_ov["audit_trace_id"], "recomputed audit_trace_id matches quod_sampling")
        print("  [PASS] 12. Real worker_forward_hook overrides synthetic (target_layer, target_pos) trace + hex32 validation PASS")

        # 13. [FP2B] Whitespace-padded 64-char hex rejected with 400 (Cross-Mod MEDIUM-1)
        ws_hex = "aa" + (" " * 60) + "bb"
        assert_eq(len(ws_hex), 64, "whitespace-padded hex test vector has length 64")
        assert_eq(_decode_hex_32(ws_hex), None, "_decode_hex_32 rejects whitespace-padded 64-char hex")

        st_ws_cr, _ = _post_json_status(
            f"{base}/v1/audit-trace/ingest",
            {"session_id": blake3_hex(b"WS-HEX-INGEST"), "layer": 0, "token_pos": 0, "com_r_heads": ws_hex},
            headers=auth_hdr,
        )
        assert_eq(st_ws_cr, 400, "whitespace-padded 64-char com_r_heads rejected with HTTP 400")

        st_ws_ck, _ = _post_json_status(
            f"{base}/v1/audit-trace/ingest",
            {"session_id": blake3_hex(b"WS-HEX-INGEST-2"), "layer": 0, "token_pos": 0, "com_kv": ws_hex},
            headers=auth_hdr,
        )
        assert_eq(st_ws_ck, 400, "whitespace-padded 64-char com_kv rejected with HTTP 400")

        st_ws_beacon, _ = _post_json_status(
            f"{base}/v1/chat/completions",
            {
                "messages": [{"role": "user", "content": "Whitespace beacon"}],
                "temperature": 0.8,
                "beacon_hex": ws_hex,
            },
        )
        assert_eq(st_ws_beacon, 400, "whitespace-padded 64-char beacon_hex rejected with HTTP 400")
        print("  [PASS] 13. Whitespace-padded 64-char hex rejected with HTTP 400 (Cross-Mod M1)")

        # 14. [FP2B] _fetch_node_beacon queries GET /api/status & extracts top-level epoch_beacon (Astra M15)
        mock_beacon = blake3_hex(b"QUOD-DAEMON-LIVE-EPOCH-BEACON-42")
        status_paths_seen: List[str] = []

        class MockQuodStatusHandler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt: str, *args: Any) -> None:
                pass

            def do_GET(self) -> None:
                status_paths_seen.append(self.path)
                if self.path == "/api/status":
                    raw_s = json.dumps(
                        {
                            "network": "mainnet",
                            "height": 42,
                            "tip_hash": blake3_hex(b"TIP-NOT-BEACON"),
                            "epoch_beacon": mock_beacon,
                        }
                    ).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(raw_s)))
                    self.send_header("Connection", "close")
                    self.end_headers()
                    self.wfile.write(raw_s)
                    return
                self.send_response(404)
                self.send_header("Content-Length", "0")
                self.send_header("Connection", "close")
                self.end_headers()

        node_srv = ThreadingHTTPServer(("127.0.0.1", 0), MockQuodStatusHandler)
        node_srv.daemon_threads = True
        node_port = node_srv.server_address[1]
        t_node = threading.Thread(target=node_srv.serve_forever, daemon=True)
        t_node.start()
        try:
            got_beacon = _fetch_node_beacon(f"http://127.0.0.1:{node_port}")
            assert_eq(got_beacon, mock_beacon, "_fetch_node_beacon extracts top-level epoch_beacon from GET /api/status")
            assert_eq(status_paths_seen[-1], "/api/status", "_fetch_node_beacon called GET /api/status")
            assert_eq(_fetch_node_beacon("http://evil.example.com:8545"), None, "_fetch_node_beacon rejects non-loopback URL")

            # End-to-end check: proxy without client beacon_hex fetches live epoch_beacon from mock daemon
            cfg_live_b = QuodVllmProxyConfig(
                upstream=f"http://127.0.0.1:{mock_port}",
                quod_node=f"http://127.0.0.1:{node_port}",
                ingest_token=ingest_token,
            )
            srv_live_b = create_proxy_server("127.0.0.1:0", cfg_live_b)
            port_live_b = srv_live_b.server_address[1]
            t_live_b = threading.Thread(target=srv_live_b.serve_forever, daemon=True)
            t_live_b.start()
            try:
                res_lb = _post_json(
                    f"http://127.0.0.1:{port_live_b}/v1/chat/completions",
                    {
                        "messages": [{"role": "user", "content": "Fetch live daemon beacon"}],
                        "temperature": 0.8,
                    },
                )
                qs_lb = res_lb["quod_sampling"]
                assert_eq(qs_lb["beacon_seeded"], True, "daemon GET /api/status beacon enables beacon_seeded=True")
                assert_eq(qs_lb["beacon_hex"], mock_beacon, "daemon GET /api/status epoch_beacon propagated")
                assert_eq(qs_lb["meets_mode_a_64bit"], True, "daemon beacon request meets Mode A 64-bit threshold")
            finally:
                srv_live_b.shutdown()
                srv_live_b.server_close()
        finally:
            node_srv.shutdown()
            node_srv.server_close()
        print("  [PASS] 14. _fetch_node_beacon queries loopback GET /api/status & extracts epoch_beacon (Astra M15)")

        # 15. [FP2B] Truncated SSE stream (missing [DONE]) & upstream SSE error NEVER finalize [DONE] or record trace (Astra M16)
        sid_trunc = blake3_hex(b"QUOD-PROXY-SESSION-TRUNCATED-SSE")
        req_trunc = urllib.request.Request(
            f"{base}/v1/chat/completions",
            data=json.dumps(
                {
                    "messages": [{"role": "user", "content": "Truncated stream"}],
                    "temperature": 0.8,
                    "beacon_hex": beacon_hex,
                    "session_id_hex": sid_trunc,
                    "stream": True,
                    "user": "trigger-truncated-sse",
                }
            ).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req_trunc, timeout=10) as resp_trunc:
            assert_eq(resp_trunc.status, 200, "truncated SSE starts with 200")
            raw_trunc = resp_trunc.read().decode("utf-8", errors="replace")
        assert_true("data: [DONE]" not in raw_trunc, "truncated SSE MUST NOT emit synthetic data: [DONE]")
        assert_true('"quod_sampling"' not in raw_trunc, "truncated SSE MUST NOT emit verified quod_sampling chunk")
        assert_true('"proxy_stream_error"' in raw_trunc, "truncated SSE emits proxy_stream_error event")
        st_trunc_tr, _ = _post_json_status(f"{base}/v1/audit-trace", {"session_id": sid_trunc})
        assert_eq(st_trunc_tr, 404, "truncated SSE session MUST NOT be recorded in AuditTraceStore")

        sid_up_err = blake3_hex(b"QUOD-PROXY-SESSION-UPSTREAM-ERR-SSE")
        req_up_err = urllib.request.Request(
            f"{base}/v1/chat/completions",
            data=json.dumps(
                {
                    "messages": [{"role": "user", "content": "Upstream SSE error"}],
                    "temperature": 0.8,
                    "beacon_hex": beacon_hex,
                    "session_id_hex": sid_up_err,
                    "stream": True,
                    "user": "trigger-upstream-sse-error",
                }
            ).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req_up_err, timeout=10) as resp_up_err:
            raw_up_err = resp_up_err.read().decode("utf-8", errors="replace")
        assert_true("data: [DONE]" not in raw_up_err, "upstream SSE error MUST NOT finalize data: [DONE]")
        assert_true('"quod_sampling"' not in raw_up_err, "upstream SSE error MUST NOT emit quod_sampling")
        st_uperr_tr, _ = _post_json_status(f"{base}/v1/audit-trace", {"session_id": sid_up_err})
        assert_eq(st_uperr_tr, 404, "upstream SSE error session MUST NOT be recorded in AuditTraceStore")
        print("  [PASS] 15. Truncated SSE & upstream SSE error emit NO [DONE]/quod_sampling and record NO trace (Astra M16)")

        # 16. [FP3B / Astra R2 M17] Malformed SSE JSON & mid-stream upstream exception emit NO [DONE], NO quod_sampling, NO trace!
        sid_badjson_sse = blake3_hex(b"QUOD-PROXY-SESSION-MALFORMED-SSE-JSON")
        req_badjson_sse = urllib.request.Request(
            f"{base}/v1/chat/completions",
            data=json.dumps(
                {
                    "messages": [{"role": "user", "content": "Malformed SSE JSON"}],
                    "temperature": 0.8,
                    "beacon_hex": beacon_hex,
                    "session_id_hex": sid_badjson_sse,
                    "stream": True,
                    "user": "trigger-malformed-sse-json",
                }
            ).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req_badjson_sse, timeout=10) as resp_badjson:
            assert_eq(resp_badjson.status, 200, "malformed SSE starts with 200")
            raw_badjson = resp_badjson.read().decode("utf-8", errors="replace")
        assert_true("{malformed-json-frame" not in raw_badjson, "malformed SSE JSON frame MUST NOT be forwarded")
        assert_true("data: [DONE]" not in raw_badjson, "malformed SSE JSON MUST NOT emit data: [DONE]")
        assert_true('"quod_sampling"' not in raw_badjson, "malformed SSE JSON MUST NOT emit quod_sampling")
        assert_true('"proxy_stream_error"' in raw_badjson, "malformed SSE JSON emits proxy_stream_error")
        st_bj_tr, _ = _post_json_status(f"{base}/v1/audit-trace", {"session_id": sid_badjson_sse})
        assert_eq(st_bj_tr, 404, "malformed SSE JSON MUST NOT record a trace")

        sid_poslp_sse = blake3_hex(b"QUOD-PROXY-SESSION-POS-LOGPROB-SSE")
        req_poslp_sse = urllib.request.Request(
            f"{base}/v1/chat/completions",
            data=json.dumps(
                {
                    "messages": [{"role": "user", "content": "Positive logprob mid-stream"}],
                    "temperature": 0.8,
                    "beacon_hex": beacon_hex,
                    "session_id_hex": sid_poslp_sse,
                    "stream": True,
                    "user": "trigger-sse-positive-logprob",
                }
            ).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req_poslp_sse, timeout=10) as resp_poslp:
            assert_eq(resp_poslp.status, 200, "positive-logprob SSE starts with 200")
            raw_poslp = resp_poslp.read().decode("utf-8", errors="replace")
        assert_true("data: [DONE]" not in raw_poslp, "mid-stream exception MUST NOT emit synthetic data: [DONE]")
        assert_true('"quod_sampling"' not in raw_poslp, "mid-stream exception MUST NOT emit quod_sampling")
        assert_true('"proxy_stream_error"' in raw_poslp, "mid-stream exception emits proxy_stream_error")
        st_plp_tr, _ = _post_json_status(f"{base}/v1/audit-trace", {"session_id": sid_poslp_sse})
        assert_eq(st_plp_tr, 404, "mid-stream exception MUST NOT record a trace")
        print("  [PASS] 16. Malformed SSE JSON & mid-stream exception emit NO [DONE]/quod_sampling and record NO trace (Astra R2 M17)")

        # 17. [Fable B M4] Explicit `--model` (`cfg.default_model`) ALWAYS overrides incoming `model` field!
        cfg_override_model = QuodVllmProxyConfig(
            upstream=f"http://127.0.0.1:{mock_port}",
            default_model="Qwen/Qwen2.5-7B-Instruct-FP8",
            ingest_token=ingest_token,
        )
        srv_ovm = create_proxy_server("127.0.0.1:0", cfg_override_model)
        port_ovm = srv_ovm.server_address[1]
        t_ovm = threading.Thread(target=srv_ovm.serve_forever, daemon=True)
        t_ovm.start()
        try:
            _post_json(
                f"http://127.0.0.1:{port_ovm}/v1/chat/completions",
                {
                    "model": "Qwen2.5-7B-Instruct-FP8-dynamic",
                    "messages": [{"role": "user", "content": "Override model label test"}],
                    "temperature": 0.8,
                    "beacon_hex": beacon_hex,
                },
            )
            assert_eq(
                seen[-1].get("model"),
                "Qwen/Qwen2.5-7B-Instruct-FP8",
                "explicit --model overrides incoming Quod canonical model label before upstream",
            )
        finally:
            srv_ovm.shutdown()
            srv_ovm.server_close()
        print("  [PASS] 17. Explicit --model ALWAYS overrides incoming model field before upstream (Fable B M4)")

        # 18. [Astra #23] Finalized-session immutability in AuditTraceStore.record() + audit_trace_id exact lookup!
        store18 = AuditTraceStore(maxlen=16)
        sid18 = blake3_hex(b"ASTRA-23-SESSION")
        tid18_a = blake3_hex(b"ASTRA-23-TRACE-A")
        tid18_b = blake3_hex(b"ASTRA-23-TRACE-B")
        entry18_a = {
            "session_id": sid18,
            "audit_trace_id": tid18_a,
            "beacon_hex": beacon_hex,
            "model": "Qwen2.5-7B-Instruct-FP8",
            "n_layers": 28,
            "hidden_dim": 3584,
            "inter_dim": 18944,
            "prompt_tokens": 8,
            "token_count": 32,
            "surprisal_millibits": 64000,
            "target_layer": 3,
            "target_token_pos": 7,
            "com_r_heads": blake3_hex(b"ASTRA-23-CR-A"),
            "com_kv": blake3_hex(b"ASTRA-23-CK-A"),
            "layer_commit": blake3_hex(b"ASTRA-23-LC-A"),
            "hidden_in_hash": blake3_hex(b"ASTRA-23-HI-A"),
            "qkv_hash": blake3_hex(b"ASTRA-23-HQ-A"),
            "ffn_hash": blake3_hex(b"ASTRA-23-HF-A"),
            "hidden_out_hash": blake3_hex(b"ASTRA-23-HO-A"),
            "activation_summary": {},
            "layer_traces": [
                {
                    "layer": 3,
                    "token_pos": 7,
                    "layer_commit": blake3_hex(b"ASTRA-23-LC-A"),
                    "hidden_in_hash": blake3_hex(b"ASTRA-23-HI-A"),
                    "qkv_hash": blake3_hex(b"ASTRA-23-HQ-A"),
                    "ffn_hash": blake3_hex(b"ASTRA-23-HF-A"),
                    "hidden_out_hash": blake3_hex(b"ASTRA-23-HO-A"),
                    "source": "proxy_io_logprob_commit",
                }
            ],
            "trace_source": "proxy_io_logprob_commit",
        }
        ret1 = store18.record(entry18_a, credited=True)
        assert_eq(store18.count(), 1, "first record stores 1 entry")
        assert_eq(ret1["audit_trace_id"], tid18_a, "first record returns stored entry")

        # Idempotent replay with matching audit_trace_id returns existing entry WITHOUT appending a second entry
        entry18_dup = dict(entry18_a)
        entry18_dup["com_r_heads"] = blake3_hex(b"ASTRA-23-SHOULD-NOT-REPLACE")
        ret2 = store18.record(entry18_dup, credited=True)
        assert_eq(store18.count(), 1, "idempotent replay does NOT append a second entry")
        assert_eq(ret2["com_r_heads"], entry18_a["com_r_heads"], "idempotent replay returns original existing entry")

        # Conflicting audit_trace_id for same session_id raises TraceImmutableError without appending
        entry18_conflict = dict(entry18_a)
        entry18_conflict["audit_trace_id"] = tid18_b
        conflict_rejected = False
        try:
            store18.record(entry18_conflict, credited=True)
        except TraceImmutableError:
            conflict_rejected = True
        assert_true(conflict_rejected, "conflicting overwrite on finalized session_id raises TraceImmutableError")
        assert_eq(store18.count(), 1, "conflicting overwrite does NOT append to ring")

        # Optional audit_trace_id exact matching in AuditTraceStore.lookup()
        lk_ok = store18.lookup(sid18, layer=3, token_pos=7, audit_trace_id=tid18_a)
        assert_true(lk_ok is not None and lk_ok.get("ok") is True, "lookup with matching audit_trace_id succeeds")
        lk_bad = store18.lookup(sid18, layer=3, token_pos=7, audit_trace_id=tid18_b)
        assert_eq(lk_bad, None, "lookup with mismatched audit_trace_id returns None")

        # HTTP E2E check: identical replay does not grow cached_traces; conflicting replay -> 409; audit_trace_id filter works
        sid18_http = blake3_hex(b"ASTRA-23-HTTP-SESSION")
        with urllib.request.urlopen(f"{base}/health", timeout=5) as r_h0:
            cnt_before = json.loads(r_h0.read().decode("utf-8"))["cached_traces"]
        res18_1 = _post_json(
            f"{base}/v1/chat/completions",
            {
                "messages": [{"role": "user", "content": "Astra 23 immutable prompt"}],
                "temperature": 0.8,
                "beacon_hex": beacon_hex,
                "session_id_hex": sid18_http,
            },
        )
        tid18_http = res18_1["quod_sampling"]["audit_trace_id"]
        with urllib.request.urlopen(f"{base}/health", timeout=5) as r_h1:
            cnt_after_1 = json.loads(r_h1.read().decode("utf-8"))["cached_traces"]
        assert_eq(cnt_after_1, cnt_before + 1, "first HTTP request increments cached_traces by 1")

        res18_2 = _post_json(
            f"{base}/v1/chat/completions",
            {
                "messages": [{"role": "user", "content": "Astra 23 immutable prompt"}],
                "temperature": 0.8,
                "beacon_hex": beacon_hex,
                "session_id_hex": sid18_http,
            },
        )
        assert_eq(res18_2["quod_sampling"]["audit_trace_id"], tid18_http, "idempotent HTTP replay returns same audit_trace_id")
        with urllib.request.urlopen(f"{base}/health", timeout=5) as r_h2:
            cnt_after_2 = json.loads(r_h2.read().decode("utf-8"))["cached_traces"]
        assert_eq(cnt_after_2, cnt_after_1, "idempotent HTTP replay does NOT duplicate ring entry")

        st18_conf, _ = _post_json_status(
            f"{base}/v1/chat/completions",
            {
                "messages": [{"role": "user", "content": "Astra 23 DIFFERENT conflicting prompt"}],
                "temperature": 0.8,
                "beacon_hex": beacon_hex,
                "session_id_hex": sid18_http,
            },
        )
        assert_eq(st18_conf, 409, "conflicting HTTP prompt for finalized session_id returns 409")
        with urllib.request.urlopen(f"{base}/health", timeout=5) as r_h3:
            cnt_after_3 = json.loads(r_h3.read().decode("utf-8"))["cached_traces"]
        assert_eq(cnt_after_3, cnt_after_1, "conflicting HTTP replay does NOT append to ring")

        st18_lk_ok, body18_lk_ok = _post_json_status(
            f"{base}/v1/audit-trace",
            {"session_id": sid18_http, "audit_trace_id": tid18_http},
        )
        assert_eq(st18_lk_ok, 200, "POST /v1/audit-trace with matching audit_trace_id returns 200")
        assert_eq(body18_lk_ok.get("audit_trace_id"), tid18_http, "matched audit_trace_id returned")

        st18_lk_bad, _ = _post_json_status(
            f"{base}/v1/audit-trace",
            {"session_id": sid18_http, "audit_trace_id": blake3_hex(b"WRONG-TRACE-ID")},
        )
        assert_eq(st18_lk_bad, 404, "POST /v1/audit-trace with mismatched audit_trace_id returns 404")
        print("  [PASS] 18. Finalized-session immutability in AuditTraceStore.record() + optional audit_trace_id exact lookup (Astra #23)")

        # 19. [Astra M18 & M19] Sub-64k Mode-A sessions (JSON & SSE) MUST NOT evict credited ring traces,
        #     AND identical retries after staged worker-hook merge return 200 idempotently with merged trace!
        cfg19 = QuodVllmProxyConfig(
            upstream=f"http://127.0.0.1:{mock_port}",
            n_layers=28,
            hidden_dim=3584,
            inter_dim=18944,
            ring_size=2,
            ingest_token=ingest_token,
        )
        srv19 = create_proxy_server("127.0.0.1:0", cfg19)
        port19 = srv19.server_address[1]
        t19 = threading.Thread(target=srv19.serve_forever, daemon=True)
        t19.start()
        base19 = f"http://127.0.0.1:{port19}"
        try:
            # Fill the 2-slot credited ring with 1 qualifying JSON (>=64k) + 1 qualifying SSE (>=64k) session
            sid19_q1 = blake3_hex(b"ASTRA-M18-QUAL-JSON")
            sid19_q2 = blake3_hex(b"ASTRA-M18-QUAL-SSE")
            res19_q1 = _post_json(
                f"{base19}/v1/chat/completions",
                {
                    "messages": [{"role": "user", "content": "Qualifying Mode-A JSON"}],
                    "temperature": 0.8,
                    "beacon_hex": beacon_hex,
                    "session_id_hex": sid19_q1,
                },
            )
            assert_eq(res19_q1["quod_sampling"]["meets_mode_a_64bit"], True, "M18 qualifying JSON meets 64k")
            req19_q2 = urllib.request.Request(
                f"{base19}/v1/chat/completions",
                data=json.dumps(
                    {
                        "messages": [{"role": "user", "content": "Qualifying Mode-A SSE"}],
                        "temperature": 0.8,
                        "beacon_hex": beacon_hex,
                        "session_id_hex": sid19_q2,
                        "stream": True,
                    }
                ).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req19_q2, timeout=10) as r_q2:
                r_q2.read()
            assert_eq(cfg19.traces.count(), 2, "M18 ring filled with 2 qualifying traces")

            # Flood 4 sub-64k Mode-A sessions (2 JSON + 2 SSE, 8000 mbit each < 64000 mbit):
            # MUST NOT evict either qualifying trace from the 2-slot ring!
            for idx_sub in range(2):
                sid_sub_j = blake3_hex(f"ASTRA-M18-SUB-JSON-{idx_sub}".encode("utf-8"))
                res_sub_j = _post_json(
                    f"{base19}/v1/chat/completions",
                    {
                        "messages": [{"role": "user", "content": f"Short sub-64k JSON {idx_sub}"}],
                        "temperature": 0.8,
                        "beacon_hex": beacon_hex,
                        "session_id_hex": sid_sub_j,
                        "user": "trigger-short-sub64k",
                    },
                )
                assert_eq(res_sub_j["quod_sampling"]["beacon_seeded"], True, "M18 sub-64k JSON beacon_seeded=True")
                assert_eq(res_sub_j["quod_sampling"]["surprisal_millibits"], 8000, "M18 sub-64k JSON surprisal=8000")
                assert_eq(res_sub_j["quod_sampling"]["meets_mode_a_64bit"], False, "M18 sub-64k JSON meets_mode_a_64bit=False")

                # Sub-64k session is NOT in credited ring, yet still enforces finalized immutability!
                st_sub_lk, _ = _post_json_status(f"{base19}/v1/audit-trace", {"session_id": sid_sub_j})
                assert_eq(st_sub_lk, 404, "M18 sub-64k JSON session not stored in credited ring")
                st_sub_conf, _ = _post_json_status(
                    f"{base19}/v1/chat/completions",
                    {
                        "messages": [{"role": "user", "content": "Conflicting overwrite on sub-64k session"}],
                        "temperature": 0.8,
                        "beacon_hex": beacon_hex,
                        "session_id_hex": sid_sub_j,
                        "user": "trigger-short-sub64k",
                    },
                )
                assert_eq(st_sub_conf, 409, "M18 sub-64k finalized session still rejects conflicting overwrite (409)")

                sid_sub_s = blake3_hex(f"ASTRA-M18-SUB-SSE-{idx_sub}".encode("utf-8"))
                req_sub_s = urllib.request.Request(
                    f"{base19}/v1/chat/completions",
                    data=json.dumps(
                        {
                            "messages": [{"role": "user", "content": f"Short sub-64k SSE {idx_sub}"}],
                            "temperature": 0.8,
                            "beacon_hex": beacon_hex,
                            "session_id_hex": sid_sub_s,
                            "stream": True,
                            "user": "trigger-short-sub64k",
                        }
                    ).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with urllib.request.urlopen(req_sub_s, timeout=10) as r_ss:
                    raw_ss = r_ss.read().decode("utf-8")
                assert_true("data: [DONE]" in raw_ss, "M18 sub-64k SSE completes cleanly")
                st_subs_lk, _ = _post_json_status(f"{base19}/v1/audit-trace", {"session_id": sid_sub_s})
                assert_eq(st_subs_lk, 404, "M18 sub-64k SSE session not stored in credited ring")

            # Verify BOTH qualifying 64k traces survived in the 2-slot ring!
            assert_eq(cfg19.traces.count(), 2, "M18 credited ring size remained 2 after sub-64k flood")
            st_q1_still, _ = _post_json_status(f"{base19}/v1/audit-trace", {"session_id": sid19_q1})
            st_q2_still, _ = _post_json_status(f"{base19}/v1/audit-trace", {"session_id": sid19_q2})
            assert_eq(st_q1_still, 200, "M18 qualifying JSON trace NOT evicted by sub-64k Mode-A flood")
            assert_eq(st_q2_still, 200, "M18 qualifying SSE trace NOT evicted by sub-64k Mode-A flood")

            # [Astra M19] Identical retry of a session finalized with staged worker-hook commitments
            # MUST return HTTP 200 idempotently with the finalized merged trace (NOT 409 TraceImmutableError)!
            sid19_hook = blake3_hex(b"ASTRA-M19-STAGED-HOOK-RETRY")
            m19_com_r = blake3_hex(b"M19-HOOK-COM-R")
            m19_com_kv = blake3_hex(b"M19-HOOK-COM-KV")
            ing19 = _post_json(
                f"{base19}/v1/audit-trace/ingest",
                {
                    "session_id": sid19_hook,
                    "layer": 7,
                    "token_pos": 3,
                    "com_r_heads": m19_com_r,
                    "com_kv": m19_com_kv,
                    "hidden_in_hash": blake3_hex(b"M19-HIN"),
                    "hidden_out_hash": blake3_hex(b"M19-HOUT"),
                    "layer_commit": blake3_hex(b"M19-LC"),
                },
                headers=auth_hdr,
            )
            assert_true(ing19["ok"], "M19 pre-staged worker hook ingest ok")
            hook_req_payload = {
                "messages": [{"role": "user", "content": "M19 idempotent retry after hook merge"}],
                "temperature": 0.8,
                "beacon_hex": beacon_hex,
                "session_id_hex": sid19_hook,
            }
            st19_1, res19_1 = _post_json_status(f"{base19}/v1/chat/completions", hook_req_payload)
            assert_eq(st19_1, 200, "M19 initial request with staged hook returns 200")
            qs19_1 = res19_1["quod_sampling"]
            assert_eq(qs19_1["com_r_heads"], m19_com_r, "M19 initial response has merged hook com_r_heads")
            assert_eq(qs19_1["com_kv"], m19_com_kv, "M19 initial response has merged hook com_kv")

            # Identical retry AFTER staged payload was popped MUST return HTTP 200 idempotently!
            st19_2, res19_2 = _post_json_status(f"{base19}/v1/chat/completions", hook_req_payload)
            assert_eq(st19_2, 200, "M19 identical retry after staged hook merge returns HTTP 200 (not 409!)")
            qs19_2 = res19_2["quod_sampling"]
            assert_eq(qs19_2["audit_trace_id"], qs19_1["audit_trace_id"], "M19 retry returns exact finalized merged audit_trace_id")
            assert_eq(qs19_2["com_r_heads"], m19_com_r, "M19 retry returns exact finalized merged com_r_heads")
            assert_eq(qs19_2["com_kv"], m19_com_kv, "M19 retry returns exact finalized merged com_kv")

            # Conflicting prompt on the same hook-merged session MUST still be rejected with 409!
            st19_conf, _ = _post_json_status(
                f"{base19}/v1/chat/completions",
                {
                    "messages": [{"role": "user", "content": "M19 DIFFERENT conflicting prompt"}],
                    "temperature": 0.8,
                    "beacon_hex": beacon_hex,
                    "session_id_hex": sid19_hook,
                },
            )
            assert_eq(st19_conf, 409, "M19 conflicting prompt on hook-merged session still rejected with 409")
        finally:
            srv19.shutdown()
            srv19.server_close()
        print("  [PASS] 19. Sub-64k Mode-A does not evict credited ring + identical retry after staged hook merge returns 200 idempotently (Astra M18 & M19)")

        # 20. [Astra #15] `inference_mode="mode_c"` with T=0.8 + 64,000 mbit surprisal (JSON & SSE)
        #     MUST NOT evict credited Mode-A traces from the bounded ring, and `inference_mode` is stripped upstream!
        cfg20 = QuodVllmProxyConfig(
            upstream=f"http://127.0.0.1:{mock_port}",
            n_layers=28,
            hidden_dim=3584,
            inter_dim=18944,
            ring_size=2,
            ingest_token=ingest_token,
        )
        srv20 = create_proxy_server("127.0.0.1:0", cfg20)
        port20 = srv20.server_address[1]
        t20 = threading.Thread(target=srv20.serve_forever, daemon=True)
        t20.start()
        base20 = f"http://127.0.0.1:{port20}"
        try:
            # Fill 2-slot credited ring with 2 credited Mode-A traces (1 explicit "mode_a", 1 default omitted)
            sid20_a1 = blake3_hex(b"ASTRA-15-MODE-A-1")
            sid20_a2 = blake3_hex(b"ASTRA-15-MODE-A-2")
            res20_a1 = _post_json(
                f"{base20}/v1/chat/completions",
                {
                    "messages": [{"role": "user", "content": "Credited Mode A 1"}],
                    "temperature": 0.8,
                    "beacon_hex": beacon_hex,
                    "session_id_hex": sid20_a1,
                    "inference_mode": "mode_a",
                },
            )
            assert_eq(res20_a1["quod_sampling"]["meets_mode_a_64bit"], True, "Astra #15 Mode-A JSON credited")
            assert_true("inference_mode" not in seen[-1], "Astra #15 inference_mode stripped before upstream")

            res20_a2 = _post_json(
                f"{base20}/v1/chat/completions",
                {
                    "messages": [{"role": "user", "content": "Credited Mode A 2"}],
                    "temperature": 0.8,
                    "beacon_hex": beacon_hex,
                    "session_id_hex": sid20_a2,
                },
            )
            assert_eq(res20_a2["quod_sampling"]["meets_mode_a_64bit"], True, "Astra #15 default mode_a credited")
            assert_eq(cfg20.traces.count(), 2, "Astra #15 2-slot credited ring filled")

            # Flood Mode-C (JSON + SSE) and unsubsidized requests with T=0.8 and full 64,000 mbit surprisal
            for idx_mc in range(2):
                sid_mc_j = blake3_hex(f"ASTRA-15-MODE-C-JSON-{idx_mc}".encode("utf-8"))
                res_mc_j = _post_json(
                    f"{base20}/v1/chat/completions",
                    {
                        "messages": [{"role": "user", "content": f"Mode C high-temp JSON {idx_mc}"}],
                        "temperature": 0.8,
                        "beacon_hex": beacon_hex,
                        "session_id_hex": sid_mc_j,
                        "inference_mode": "mode_c",
                    },
                )
                qs_mc_j = res_mc_j["quod_sampling"]
                assert_eq(qs_mc_j["surprisal_millibits"], 64000, "Astra #15 Mode-C JSON still reports 64k surprisal")
                assert_eq(qs_mc_j["beacon_seeded"], True, "Astra #15 Mode-C JSON beacon_seeded=True")
                assert_eq(qs_mc_j["meets_mode_a_64bit"], False, "Astra #15 Mode-C JSON meets_mode_a_64bit=False")
                assert_true("inference_mode" not in seen[-1], "Astra #15 Mode-C inference_mode stripped upstream")
                st_mc_j_lk, _ = _post_json_status(f"{base20}/v1/audit-trace", {"session_id": sid_mc_j})
                assert_eq(st_mc_j_lk, 404, "Astra #15 Mode-C JSON trace NOT stored in credited ring")

                sid_mc_s = blake3_hex(f"ASTRA-15-MODE-C-SSE-{idx_mc}".encode("utf-8"))
                req_mc_s = urllib.request.Request(
                    f"{base20}/v1/chat/completions",
                    data=json.dumps(
                        {
                            "messages": [{"role": "user", "content": f"Mode C high-temp SSE {idx_mc}"}],
                            "temperature": 0.8,
                            "beacon_hex": beacon_hex,
                            "session_id_hex": sid_mc_s,
                            "inference_mode": "MODE_C",
                            "stream": True,
                        }
                    ).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with urllib.request.urlopen(req_mc_s, timeout=10) as r_mcs:
                    raw_mcs = r_mcs.read().decode("utf-8")
                assert_true("data: [DONE]" in raw_mcs, "Astra #15 Mode-C SSE completes cleanly")
                assert_true('"meets_mode_a_64bit":false' in raw_mcs, "Astra #15 Mode-C SSE meets_mode_a_64bit=false")
                st_mc_s_lk, _ = _post_json_status(f"{base20}/v1/audit-trace", {"session_id": sid_mc_s})
                assert_eq(st_mc_s_lk, 404, "Astra #15 Mode-C SSE trace NOT stored in credited ring")

            # Invalid non-string inference_mode rejected with HTTP 400
            st_bad_mode, _ = _post_json_status(
                f"{base20}/v1/chat/completions",
                {
                    "messages": [{"role": "user", "content": "Bad mode type"}],
                    "temperature": 0.8,
                    "beacon_hex": beacon_hex,
                    "inference_mode": 123,
                },
            )
            assert_eq(st_bad_mode, 400, "Astra #15 non-string inference_mode rejected with HTTP 400")

            # Verify BOTH credited Mode-A traces survived un-evicted in the 2-slot ring!
            assert_eq(cfg20.traces.count(), 2, "Astra #15 credited ring size remained 2 after Mode-C flood")
            st_a1_still, _ = _post_json_status(f"{base20}/v1/audit-trace", {"session_id": sid20_a1})
            st_a2_still, _ = _post_json_status(f"{base20}/v1/audit-trace", {"session_id": sid20_a2})
            assert_eq(st_a1_still, 200, "Astra #15 Mode-A trace 1 NOT evicted by Mode-C T=0.8 + 64k mbit flood")
            assert_eq(st_a2_still, 200, "Astra #15 Mode-A trace 2 NOT evicted by Mode-C T=0.8 + 64k mbit flood")
        finally:
            srv20.shutdown()
            srv20.server_close()
        print("  [PASS] 20. inference_mode='mode_c' with T=0.8 + 64k mbit (JSON & SSE) does NOT evict credited Mode-A ring (Astra #15)")

        # 21. Honest activation attestation flags: pure text/logprob proxy trace has activation_attested=False,
        #     while worker_forward_hook ingested trace has activation_attested=True & consensus_credit_eligible=True!
        assert_eq(trace_a.get("activation_attested"), False, "pure proxy trace honestly sets activation_attested=False")
        assert_eq(trace_a.get("consensus_credit_eligible"), False, "pure proxy trace honestly sets consensus_credit_eligible=False")
        assert_eq(trace_hook.get("activation_attested"), True, "worker_forward_hook trace sets activation_attested=True")
        assert_eq(trace_hook.get("consensus_credit_eligible"), True, "worker_forward_hook trace sets consensus_credit_eligible=True")
        print("  [PASS] 21. Honest activation_attested & consensus_credit_eligible flags verified (pure proxy vs worker_forward_hook)")

        print("============================================================================")
        print("  ALL 21 PROXY INTEGRATION & SECURITY TESTS PASSED 100%!")
        print("============================================================================")
    finally:
        proxy_srv.shutdown()
        proxy_srv.server_close()
        mock_srv.shutdown()
        mock_srv.server_close()


if __name__ == "__main__":
    main()
