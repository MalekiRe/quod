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

import json
import math
import sys
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from adapters.quod_vllm_hook import blake3_hex  # noqa: E402
from adapters.quod_vllm_proxy import (  # noqa: E402
    QuodVllmProxyConfig,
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


def _post_json(url: str, payload: Dict[str, Any]) -> Dict[str, Any]:
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=10) as resp:
        return json.loads(resp.read().decode("utf-8"))


def main() -> None:
    print("============================================================================")
    print("  QUOD vLLM / SGLang ADAPTER PROXY INTEGRATION TEST SUITE")
    print("============================================================================")

    # Unit check exact logprob -> millibits
    assert_eq(logprob_to_surprisal_millibits(math.log(0.5)), 1000, "p=0.5 -> 1000 mbit")
    assert_eq(logprob_to_surprisal_millibits(math.log(0.25)), 2000, "p=0.25 -> 2000 mbit")
    assert_eq(logprob_to_surprisal_millibits(0.0), 0, "p=1.0 -> 0 mbit")

    mock_srv, seen = _make_mock_vllm_server()
    mock_port = mock_srv.server_address[1]
    t_mock = threading.Thread(target=mock_srv.serve_forever, daemon=True)
    t_mock.start()

    cfg = QuodVllmProxyConfig(
        upstream=f"http://127.0.0.1:{mock_port}",
        quod_node="http://127.0.0.1:8545",
        n_layers=28,
        hidden_dim=3584,
        inter_dim=18944,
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
        assert_eq(seen[-1]["logprobs"], True, "proxy auto-enabled logprobs=True for upstream")
        print("  [PASS] 3. temperature=0.8 beacon-seeded exact 64,000 mbit surprisal + reproducible seed")

        # 4. Live SSE streaming (`stream: true`)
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
        print("  [PASS] 4. stream=true live SSE passthrough + final quod_sampling + [DONE]")

        # 5. Audit trace lookup + worker forward-hook ingestion
        target_layer = bytes.fromhex(beacon_hex)[0] % 28
        trace = _post_json(
            f"{base}/v1/audit-trace",
            {"session_id": sid_s, "layer": target_layer},
        )
        assert_true(trace["ok"], "audit-trace ok")
        assert_eq(trace["session_id"], sid_s, "audit-trace session_id")
        assert_eq(trace["surprisal_millibits"], 64000, "audit-trace surprisal")
        assert_eq(trace["hidden_dim"], 3584, "audit-trace hidden_dim")
        assert_eq(len(trace["hidden_in_hash"]), 64, "audit-trace hidden_in_hash 64-hex")
        assert_eq(len(trace["hidden_out_hash"]), 64, "audit-trace hidden_out_hash 64-hex")

        # Ingest raw forward-hook trace for layer 7, token_pos 3
        hook_hin = blake3_hex(b"RAW-BF16-LAYER7-IN")
        hook_hout = blake3_hex(b"RAW-BF16-LAYER7-OUT")
        ing = _post_json(
            f"{base}/v1/audit-trace/ingest",
            {
                "session_id": sid_s,
                "layer": 7,
                "token_pos": 3,
                "hidden_in_hash": hook_hin,
                "hidden_out_hash": hook_hout,
                "layer_commit": blake3_hex(b"RAW-LAYER7-COMMIT"),
            },
        )
        assert_true(ing["ok"], "audit-trace ingest ok")
        trace_hook = _post_json(
            f"{base}/v1/audit-trace",
            {"session_id": sid_s, "layer": 7, "token_pos": 3},
        )
        assert_eq(trace_hook["exact_match"], True, "ingested layer trace exact_match")
        assert_eq(trace_hook["hidden_in_hash"], hook_hin, "ingested hidden_in_hash matched")
        assert_eq(trace_hook["hidden_out_hash"], hook_hout, "ingested hidden_out_hash matched")
        assert_eq(trace_hook["trace_source"], "worker_forward_hook", "trace_source updated to worker_forward_hook")
        print("  [PASS] 5. POST /v1/audit-trace + /v1/audit-trace/ingest hook merge verified")
        print("============================================================================")
        print("  ALL 5 PROXY INTEGRATION TESTS PASSED 100%!")
        print("============================================================================")
    finally:
        proxy_srv.shutdown()
        proxy_srv.server_close()
        mock_srv.shutdown()
        mock_srv.server_close()


if __name__ == "__main__":
    main()
