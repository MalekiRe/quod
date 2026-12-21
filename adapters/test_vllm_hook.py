#!/usr/bin/env python3
"""
Live Cross-Language Python <-> Pure-Glorious (`quod-cpu sidecar-verify`) Parity &
Milestone 5C Security Hardening Test Suite.

Tests:
  1. Encrypted 0600 wallet keygen + bit-exact BLAKE3 parity against Pure-Glorious `hash::b3_hash`.
  2. Mode A (`S_cum >= 64` bits) accepted with 7,856-byte SLH-DSA receipt &
     exact cross-language digest parity (`token_seq_root`, `io_commit`, `salt_commit`,
     `prng_seed`, `u0_prefix_digest`) in JSON and KV formats.
  3. Cross-invocation Mode A & Mode C replay across separate `quod-cpu` subprocesses
     sharing `--state-dir` -> 2nd invocation 100% BLOCKED (CRITICAL-5)!
  4. Mode A `S_cum < 64` bits rejected (exit code 2).
  5. Mode A subnormal `temp = 1e-320` rejected (exit code 2).
  6. Mode C (`[sid]` 7-token header from `QuodModeCHeader`) accepted with 7,856-byte SLH-DSA receipt.
  7. Mode C tampered `[sid]` AND stale-epoch `[sid]` rejected (exit code 2).
  8. Unsubsidized (`+0.0`) accepted with 7,856-byte SLH-DSA receipt (`prefix_registered=False`).
  9. Unsubsidized (`-0.0`, `0x8000000000000000`) rejected (exit code 2).
 10. Out-of-vocab prompt token (`>= vocab_size`) rejected (exit code 2).
 11. `seq_len = 24` (`< 48`) rejected (exit code 2).
 12. `zero_drift_ok = false` rejected (exit code 2).
 13. Hardening (CRITICAL-6 / HIGH-8 / HIGH-9):
       - Missing `--wallet-file` -> REJECTED (exit 2)
       - Wrong wallet passphrase -> REJECTED (exit 2)
       - `provider_seed_hex` in request file AND CLI `argv` -> REJECTED (exit 2)
       - KV `\r` injection, duplicate JSON keys, trailing garbage after `}`, trailing comma in `tokens_csv` -> REJECTED (exit 2)
       - `QuodBeaconSampler` `active_vocab_cap` masking -> strictly samples `< cap`
       - `QuodBeaconSampler` `NaN`/`+Inf`/`-Inf` fail-closed -> raises `ValueError` + `zero_drift_ok = False`
       - Isolated per-request `VllmOpenAIMiddleware` taps -> zero cross-request leakage!
"""

from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

# Allow running directly as `python3 adapters/test_vllm_hook.py` from repo root or adapters/
REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from adapters.quod_vllm_hook import (  # noqa: E402
    MODE_A_CONE,
    MODE_C_PREFILL,
    MODE_UNSUBSIDIZED,
    QuodBeaconSampler,
    QuodLayerCommitmentTap,
    QuodModeCHeader,
    QuodSidecarClient,
    blake3_hash,
    blake3_hex,
    compute_input_u0_v33,
    compute_io_commit_v33,
    compute_salt_commit_v33,
    compute_token_seq_root_v33,
    derive_fresh_prng_seed_v33,
    f64_to_bits,
    non_mode_a_prng_seed_tag,
    sample_token_from_prng_v33,
    vllm_openai_middleware,
)


def assert_eq(got, expected, label: str) -> None:
    if got != expected:
        raise AssertionError(f"FAIL [{label}]: expected {expected!r}, got {got!r}")


def assert_true(cond: bool, label: str) -> None:
    if not cond:
        raise AssertionError(f"FAIL [{label}]")


def main() -> None:
    default_bin = REPO_ROOT / "target" / "bin" / "quod-cpu"
    if not default_bin.exists():
        legacy_bin = REPO_ROOT / "target" / "quod-cpu"
        if legacy_bin.exists():
            default_bin = legacy_bin
    quod_bin = os.environ.get("QUOD_BIN", str(default_bin))
    assert_true(Path(quod_bin).exists(), f"quod-cpu binary exists at {quod_bin}")

    print("============================================================================")
    print("  QUOD v0.33 vLLM/SGLang SIDECAR HOOK <-> PURE-GLORIOUS PARITY + 5C SUITE")
    print(f"  Binary: {quod_bin}")
    print("============================================================================")

    with tempfile.TemporaryDirectory(prefix="quod-vllm-hook-5c-") as tmpdir:
        wallet_path = os.path.join(tmpdir, "provider.wallet")
        state_dir = os.path.join(tmpdir, "state")
        wallet_pass = "test-vllm-hook-passphrase-5c!"

        # --------------------------------------------------------------------
        # Test 0: Generate real encrypted 0600 wallet via `quod-cpu keygen`
        # --------------------------------------------------------------------
        env = dict(os.environ)
        env["QUOD_WALLET_PASS"] = wallet_pass
        kg = subprocess.run(
            [quod_bin, "keygen", wallet_path],
            capture_output=True,
            text=True,
            check=True,
            timeout=30,
            env=env,
        )
        assert_true(Path(wallet_path).exists(), "keygen created encrypted wallet file")
        mode_bits = stat.S_IMODE(os.stat(wallet_path).st_mode)
        assert_eq(mode_bits, 0o600, "wallet file permissions are strictly 0600")

        client = QuodSidecarClient(
            quod_bin,
            wallet_file=wallet_path,
            wallet_pass=wallet_pass,
            state_dir=state_dir,
            trusted_epoch=100,
            timeout=30.0,
        )

        # --------------------------------------------------------------------
        # Test 1: Bit-Exact BLAKE3 Parity (Python <-> Pure-Glorious `hash::b3_hash`)
        # --------------------------------------------------------------------
        info = client.get_info()
        assert_true("provider_seed" not in info, "--info never leaks provider_seed")
        provider_pk = bytes.fromhex(info["provider_pk"])
        assert_eq(len(provider_pk), 32, "provider_pk length == 32B")

        assert_eq(blake3_hex(b""), info["b3_empty"], "BLAKE3('') parity")
        assert_eq(
            blake3_hex(b"quod-v0.33-sidecar-blake3-parity"),
            info["b3_quod"],
            "BLAKE3(short) parity",
        )
        pat_1025 = bytes([i % 251 for i in range(1025)])
        assert_eq(blake3_hex(pat_1025), info["b3_1025"], "BLAKE3(1025B multi-chunk) parity")

        for length in (1, 63, 64, 65, 1023, 1024, 2049, 4097):
            payload = bytes([(i * 37 + 11) & 0xFF for i in range(length)])
            glorious_h = client.blake3_via_cli(payload)
            assert_eq(blake3_hex(payload), glorious_h, f"BLAKE3({length}B) live CLI parity")
        print("  [PASS] 1. Encrypted 0600 wallet + bit-exact BLAKE3 parity (0B..4097B)")

        # Shared test parameters (Qwen2.5-7B-Instruct-FP8-dynamic canonical vocab = 152064)
        vocab_size = 152064
        epoch_id = 100
        model_id = blake3_hash(b"QUOD-TEST-QWEN25-7B-FP8-MODEL-ID")
        epoch_beacon = blake3_hash(b"QUOD-TEST-EPOCH-100-BEACON")
        stale_beacon = blake3_hash(b"QUOD-TEST-EPOCH-099-BEACON")

        mw = vllm_openai_middleware(
            client,
            model_id_hex=model_id.hex(),
            vocab_size=vocab_size,
            epoch_id=epoch_id,
            epoch_beacon_hex=epoch_beacon.hex(),
        )
        assert_eq(mw.provider_pk_hex, provider_pk.hex(), "middleware provider_pk")

        # --------------------------------------------------------------------
        # Test 2: Zero-prob-safe QuodBeaconSampler + Mode A (S_cum >= 64 bits) ACCEPTED
        #         + Per-request isolated taps + Cross-invocation replay BLOCKED!
        # --------------------------------------------------------------------
        zp_probs = [0.0, 0.0, 0.25, 0.75, 0.0]
        assert_eq(sample_token_from_prng_v33(zp_probs, 0.0), 2, "u==0.0 skips leading zero-prob tokens")
        assert_eq(sample_token_from_prng_v33(zp_probs, 0.25), 3, "exact cdf boundary picks next positive token")
        assert_eq(sample_token_from_prng_v33(zp_probs, 1.0), 3, "u==1.0 tail falls back to last_pos (never trailing 0.0)")

        prefill_len = 20
        prompt_tokens = [100 + i * 7 for i in range(prefill_len)]
        sampler_a = mw.make_sampler(mode="mode_a", client_salt=4242, prefill_len=prefill_len, temperature=0.8)

        # Interleave TWO concurrent isolated request taps inside VllmOpenAIMiddleware!
        tap_req1 = mw.begin_request("req-a-1")
        tap_req2 = mw.begin_request("req-a-2")

        try:
            import numpy as np  # type: ignore
            flat_logits = np.zeros(64, dtype=np.float32)
            layer_act_1 = np.arange(64, dtype=np.float32) * 0.01
            layer_act_2 = np.arange(64, dtype=np.float32) * 0.09
        except ImportError:
            flat_logits = [0.0] * 64
            layer_act_1 = [i * 0.01 for i in range(64)]
            layer_act_2 = [i * 0.09 for i in range(64)]

        tap_req1.record_layer_step(0, layer_act_1)
        tap_req2.record_layer_step(0, layer_act_2)
        tap_req1.record_layer_step(27, layer_act_1)
        assert_true(tap_req1.com_r_heads_hex != tap_req2.com_r_heads_hex, "Isolated per-request taps have distinct commitments")
        assert_eq(tap_req1.layers_tapped, 2, "req-1 layers_tapped unaffected by req-2")
        assert_eq(tap_req2.layers_tapped, 1, "req-2 layers_tapped unaffected by req-1")
        mw.discard_request("req-a-2")

        out_tokens_a = []
        past = list(prompt_tokens)
        for _ in range(32):
            masked = sampler_a(past, flat_logits)
            chosen = sampler_a.sampled_tokens[-1]
            assert_eq(masked[chosen], 0.0, "LogitsProcessor keeps chosen token at 0.0")
            out_tokens_a.append(chosen)
            past.append(chosen)

        assert_true(sampler_a.meets_mode_a_credit, "Mode A sampler meets >= 64000 millibits")
        assert_true(sampler_a.surprisal_millibits >= 64000, "Mode A S_cum >= 64000 millibits")
        assert_true(prefill_len <= sampler_a.cone_start_t < prefill_len + len(out_tokens_a), "cone_start_t in decode window")

        tokens_a = prompt_tokens + out_tokens_a
        rc_a, res_a = mw.finalize_request(
            mode="mode_a",
            tokens=tokens_a,
            prefill_len=prefill_len,
            request_id="req-a-1",
            sampler=sampler_a,
            file_format="json",
        )
        assert_eq(rc_a, 0, f"Mode A accepted exit code 0 (got {res_a})")
        assert_eq(res_a["accepted"], True, "Mode A accepted == True")
        assert_eq(res_a["slh_sig_bytes"], 7856, "Mode A SLH-DSA signature == 7856 bytes")
        assert_eq(res_a["prefix_registered"], True, "Mode A registered in persistent PrefixWindowRegistryV33")
        assert_eq(res_a["surprisal_millibits"], sampler_a.surprisal_millibits, "Mode A surprisal matches")

        # Verify exact cross-language digest parity for ALL v0.33 commitment hashes!
        py_tok_root = compute_token_seq_root_v33(len(tokens_a), tokens_a).hex()
        py_io_comm = compute_io_commit_v33(4242, prefill_len, len(tokens_a), tokens_a).hex()
        py_salt_comm = compute_salt_commit_v33(provider_pk, epoch_id, MODE_A_CONE, 4242).hex()
        py_prng_seed = derive_fresh_prng_seed_v33(
            epoch_beacon, provider_pk, 4242, MODE_A_CONE, f64_to_bits(0.8), 0, prefill_len
        ).hex()
        py_u0 = compute_input_u0_v33(
            model_id, epoch_id, provider_pk, bytes.fromhex(py_prng_seed),
            MODE_A_CONE, f64_to_bits(0.8), 0, prefill_len, len(tokens_a), 0,
            bytes.fromhex(py_io_comm), bytes.fromhex(py_tok_root),
        ).hex()
        assert_eq(res_a["token_seq_root"], py_tok_root, "Cross-lang token_seq_root parity")
        assert_eq(res_a["io_commit"], py_io_comm, "Cross-lang io_commit parity")
        assert_eq(res_a["salt_commit"], py_salt_comm, "Cross-lang salt_commit parity")
        assert_eq(res_a["prng_seed"], py_prng_seed, "Cross-lang prng_seed parity")
        assert_eq(res_a["u0_prefix_digest"], py_u0, "Cross-lang u0_prefix_digest parity")

        # [CRITICAL-5] Cross-invocation Mode A replay across a separate `quod-cpu` process -> 100% BLOCKED!
        tap_a_rep = mw.begin_request("req-a-replay")
        tap_a_rep.record_layer_step(0, layer_act_1)
        rc_a_rep, res_a_rep = mw.finalize_request(
            mode="mode_a",
            tokens=tokens_a,
            prefill_len=prefill_len,
            request_id="req-a-replay",
            sampler=sampler_a,
            file_format="kv",
        )
        assert_eq(rc_a_rep, 2, "Cross-invocation Mode A replay rejected with exit code 2")
        assert_eq(res_a_rep["accepted"], False, "Cross-invocation Mode A replay accepted == False")
        assert_eq(res_a_rep["reason"], "prefix_replay_detected", "Mode A replay reason")
        print(
            f"  [PASS] 2. Mode A (S_cum={sampler_a.surprisal_millibits} mb) ACCEPTED | SLH-DSA=7856B | "
            f"5/5 v0.33 hashes bit-exact | cross-invocation replay BLOCKED!"
        )

        # --------------------------------------------------------------------
        # Test 3: Mode A S_cum < 64000 millibits REJECTED
        # --------------------------------------------------------------------
        fresh_tap = QuodLayerCommitmentTap(model_id.hex())
        req_low_surp = fresh_tap.build_verify_request(
            mode="mode_a",
            epoch_id=epoch_id,
            epoch_beacon_hex=epoch_beacon.hex(),
            vocab_size=vocab_size,
            prefill_len=prefill_len,
            tokens=tokens_a,
            temp_bits_hex=f"{f64_to_bits(0.8):016x}",
            claimed_surprisal_millibits=63999,
            claimed_cone_start_t=sampler_a.cone_start_t,
            zero_drift_ok=True,
            client_salt=4243,
        )
        rc_ls, res_ls = client.verify_request(req_low_surp)
        assert_eq(rc_ls, 2, "Mode A S_cum < 64000 rejected with exit code 2")
        assert_eq(res_ls["accepted"], False, "Mode A S_cum < 64000 accepted == False")
        print(f"  [PASS] 3. Mode A S_cum=63999 (< 64 bits) REJECTED (reason={res_ls['reason']})")

        # --------------------------------------------------------------------
        # Test 4: Mode A subnormal temp = 1e-320 REJECTED
        # --------------------------------------------------------------------
        subnormal_bits = f64_to_bits(1e-320)
        req_sub = dict(req_low_surp)
        req_sub["claimed_surprisal_millibits"] = 70000
        req_sub["temp_bits_hex"] = f"{subnormal_bits:016x}"
        rc_sub, res_sub = client.verify_request(req_sub)
        assert_eq(rc_sub, 2, "Mode A subnormal temp=1e-320 rejected with exit code 2")
        assert_eq(res_sub["accepted"], False, "Mode A subnormal temp accepted == False")
        print(f"  [PASS] 4. Mode A subnormal temp=1e-320 (0x{subnormal_bits:016x}) REJECTED (reason={res_sub['reason']})")

        # --------------------------------------------------------------------
        # Test 5: Mode C ([sid] 7-token header) ACCEPTED + Cross-Invocation Replay BLOCKED!
        # --------------------------------------------------------------------
        mode_c_nonce = 777001
        hdr_c = mw.make_mode_c_header(nonce=mode_c_nonce)
        base_prefill = [500 + i * 13 for i in range(45)]
        tokens_c = hdr_c.inject_into_prefill(base_prefill, sid_pos=4)
        assert_true(hdr_c.verify_tokens(tokens_c, sid_pos=4), "Local QuodModeCHeader verify")

        tap_c = mw.begin_request("req-c-1")
        tap_c.record_layer_step(0, layer_act_1)
        rc_c, res_c = mw.finalize_request(
            mode="mode_c",
            tokens=tokens_c,
            prefill_len=len(tokens_c),
            request_id="req-c-1",
            sid_pos=4,
            client_salt=mode_c_nonce,
            file_format="kv",
        )
        assert_eq(rc_c, 0, f"Mode C accepted exit code 0 (got {res_c})")
        assert_eq(res_c["accepted"], True, "Mode C accepted == True")
        assert_eq(res_c["slh_sig_bytes"], 7856, "Mode C SLH-DSA signature == 7856 bytes")
        assert_eq(res_c["prefix_registered"], True, "Mode C registered in persistent PrefixWindowRegistryV33")
        assert_eq(res_c["prng_seed"], non_mode_a_prng_seed_tag(MODE_C_PREFILL).hex(), "Mode C prng_seed tag parity")

        # [CRITICAL-5] Cross-invocation Mode C replay -> 100% BLOCKED!
        tap_c_rep = mw.begin_request("req-c-replay")
        tap_c_rep.record_layer_step(0, layer_act_1)
        rc_c_rep, res_c_rep = mw.finalize_request(
            mode="mode_c",
            tokens=tokens_c,
            prefill_len=len(tokens_c),
            request_id="req-c-replay",
            sid_pos=4,
            client_salt=mode_c_nonce,
            file_format="json",
        )
        assert_eq(rc_c_rep, 2, "Cross-invocation Mode C replay rejected with exit code 2")
        assert_eq(res_c_rep["reason"], "prefix_replay_detected", "Mode C replay reason")
        print(f"  [PASS] 5. Mode C ([sid]@4) ACCEPTED (SLH-DSA=7856B) | cross-invocation replay BLOCKED!")

        # --------------------------------------------------------------------
        # Test 6: Mode C tampered [sid] AND stale-epoch [sid] REJECTED
        # --------------------------------------------------------------------
        tampered_c = list(tokens_c)
        tampered_c[4 + 3] = (tampered_c[4 + 3] + 1) % vocab_size
        tap_ct = mw.begin_request("req-c-tampered")
        tap_ct.record_layer_step(0, layer_act_1)
        rc_ct, res_ct = mw.finalize_request(
            mode="mode_c",
            tokens=tampered_c,
            prefill_len=len(tampered_c),
            request_id="req-c-tampered",
            sid_pos=4,
            client_salt=mode_c_nonce,
        )
        assert_eq(rc_ct, 2, "Mode C tampered [sid] rejected with exit code 2")
        assert_eq(res_ct["accepted"], False, "Mode C tampered [sid] accepted == False")

        stale_hdr = QuodModeCHeader(
            model_id=model_id,
            vocab_size=vocab_size,
            epoch_id=epoch_id,
            epoch_beacon=stale_beacon,
            provider_pk=provider_pk,
            nonce=mode_c_nonce,
        )
        stale_tokens_c = stale_hdr.inject_into_prefill(base_prefill, sid_pos=4)
        tap_cs = mw.begin_request("req-c-stale")
        tap_cs.record_layer_step(0, layer_act_1)
        rc_cs, res_cs = mw.finalize_request(
            mode="mode_c",
            tokens=stale_tokens_c,
            prefill_len=len(stale_tokens_c),
            request_id="req-c-stale",
            sid_pos=4,
            client_salt=mode_c_nonce,
        )
        assert_eq(rc_cs, 2, "Mode C stale-epoch [sid] rejected with exit code 2")
        assert_eq(res_cs["accepted"], False, "Mode C stale-epoch [sid] accepted == False")
        print(f"  [PASS] 6. Mode C tampered [sid] REJECTED ({res_ct['reason']}) & stale [sid] REJECTED ({res_cs['reason']})")

        # --------------------------------------------------------------------
        # Test 7: Unsubsidized (+0.0) ACCEPTED
        # --------------------------------------------------------------------
        sampler_u = mw.make_sampler(mode="unsub", client_salt=9001, prefill_len=prefill_len, temperature=0.0)
        out_tokens_u = []
        for step in range(32):
            logits_u = [0.0] * 64
            logits_u[step + 5] = 10.0
            tok, mb = sampler_u.sample_step(logits_u)
            assert_eq(tok, step + 5, "Unsubsidized +0.0 picks exact argmax")
            assert_eq(mb, 0, "Unsubsidized surprisal == 0")
            out_tokens_u.append(tok)
        tokens_u = prompt_tokens + out_tokens_u
        tap_u = mw.begin_request("req-unsub-1")
        tap_u.record_layer_step(0, layer_act_1)
        rc_u, res_u = mw.finalize_request(
            mode="unsub",
            tokens=tokens_u,
            prefill_len=prefill_len,
            request_id="req-unsub-1",
            sampler=sampler_u,
        )
        assert_eq(rc_u, 0, f"Unsubsidized +0.0 accepted exit code 0 (got {res_u})")
        assert_eq(res_u["accepted"], True, "Unsubsidized +0.0 accepted == True")
        assert_eq(res_u["slh_sig_bytes"], 7856, "Unsubsidized SLH-DSA signature == 7856 bytes")
        assert_eq(res_u["prefix_registered"], False, "Unsubsidized earns 0 PoVI credit (prefix_registered=False)")
        assert_eq(res_u["prng_seed"], non_mode_a_prng_seed_tag(MODE_UNSUBSIDIZED).hex(), "Unsub prng_seed tag parity")
        print("  [PASS] 7. Unsubsidized (+0.0) ACCEPTED | SLH-DSA=7856B | prefix_registered=False")

        # --------------------------------------------------------------------
        # Test 8: Unsubsidized (-0.0 = 0x8000000000000000) REJECTED
        # --------------------------------------------------------------------
        req_neg0 = fresh_tap.build_verify_request(
            mode="unsub",
            epoch_id=epoch_id,
            epoch_beacon_hex=epoch_beacon.hex(),
            vocab_size=vocab_size,
            prefill_len=prefill_len,
            tokens=tokens_u,
            temp_bits_hex="8000000000000000",
            zero_drift_ok=True,
            client_salt=9001,
        )
        rc_n0, res_n0 = client.verify_request(req_neg0)
        assert_eq(rc_n0, 2, "Unsubsidized -0.0 rejected with exit code 2")
        assert_eq(res_n0["accepted"], False, "Unsubsidized -0.0 accepted == False")
        print(f"  [PASS] 8. Unsubsidized (-0.0 = 0x8000000000000000) REJECTED (reason={res_n0['reason']})")

        # --------------------------------------------------------------------
        # Test 9-11: OOV token, seq_len=24, zero_drift_ok=false REJECTED
        # --------------------------------------------------------------------
        oov_tokens = list(tokens_a)
        oov_tokens[3] = vocab_size
        tap_oov = mw.begin_request("req-oov")
        tap_oov.record_layer_step(0, layer_act_1)
        rc_oov, res_oov = mw.finalize_request(mode="mode_a", tokens=oov_tokens, prefill_len=prefill_len, request_id="req-oov", sampler=sampler_a)
        assert_eq(rc_oov, 2, "OOV prompt token rejected with exit code 2")

        tap_s24 = mw.begin_request("req-s24")
        tap_s24.record_layer_step(0, layer_act_1)
        rc_s24, res_s24 = mw.finalize_request(mode="mode_a", tokens=tokens_a[:24], prefill_len=12, request_id="req-s24", sampler=sampler_a)
        assert_eq(rc_s24, 2, "seq_len=24 rejected with exit code 2")

        tap_zd = mw.begin_request("req-zd")
        tap_zd.record_layer_step(0, layer_act_1)
        rc_zd, res_zd = mw.finalize_request(mode="mode_a", tokens=tokens_a, prefill_len=prefill_len, request_id="req-zd", sampler=sampler_a, zero_drift_ok=False)
        assert_eq(rc_zd, 2, "zero_drift_ok=false rejected with exit code 2")
        print(f"  [PASS] 9. OOV ({res_oov['reason']}), seq_len=24 ({res_s24['reason']}), zero_drift=false ({res_zd['reason']}) REJECTED")

        # --------------------------------------------------------------------
        # Test 12: [HIGH-8 + Wave 2] `active_vocab_cap`, floor surprisal, tuple KV hook,
        #          fail-closed finalize_request, & NaN/Inf fail-closed!
        # --------------------------------------------------------------------
        cap_sampler = mw.make_sampler(mode="mode_a", client_salt=5555, prefill_len=prefill_len, temperature=1.0, active_vocab_cap=16)
        capped_logits = [0.0] * 64
        for idx in range(16, 64):
            capped_logits[idx] = 1000.0  # massive logit outside active_vocab_cap!
        for _ in range(16):
            tok_c, _ = cap_sampler.sample_step(capped_logits)
            assert_true(0 <= tok_c < 16, f"active_vocab_cap=16 masks tokens >= 16 (got {tok_c})")

        # Wave 2: Conservative lower-bound math.floor(-math.log2(p) * 1000.0) matching Lean!
        # 3 equal logits -> p = 1/3 -> -log2(1/3)*1000 = 1584.9625... -> floor = 1584 (NOT 1585!)
        floor_sampler = mw.make_sampler(mode="mode_a", client_salt=5556, prefill_len=prefill_len, temperature=1.0)
        _, floor_mb = floor_sampler.sample_step([0.0, 0.0, 0.0])
        assert_eq(floor_mb, 1584, "p=1/3 uses conservative floor(-log2(p)*1000) == 1584")

        # Wave 2: Tuple KV `(k_tensor, v_tensor)` handling inside PyTorch forward hook!
        class _FakeLayerMod:
            def __init__(self) -> None:
                self._hooks = []

            def register_forward_hook(self, fn):
                self._hooks.append(fn)
                class _Handle:
                    def remove(_self):
                        pass
                return _Handle()

            def fire(self, out):
                for fn in self._hooks:
                    fn(self, (), out)

        fake_mod = _FakeLayerMod()
        tap_kv = QuodLayerCommitmentTap(model_id.hex())
        tap_nokv = QuodLayerCommitmentTap(model_id.hex())
        assert_eq(tap_kv.register_torch_hooks(None, [fake_mod]), 1, "register_torch_hooks attached 1 hook")
        k_buf = b"\x01\x02\x03\x04" * 8
        v_buf = b"\x05\x06\x07\x08" * 8
        fake_mod.fire((layer_act_1, (k_buf, v_buf)))
        tap_nokv.record_layer_step(0, layer_act_1, None)
        assert_eq(tap_kv.layers_tapped, 1, "tuple kv forward hook recorded layer")
        assert_true(tap_kv.com_kv_hex != tap_nokv.com_kv_hex, "tuple kv commits (k, v) bytes distinctly from kv=None")
        assert_eq(tap_kv.com_r_heads_hex, tap_nokv.com_r_heads_hex, "tuple kv preserves identical com_r_heads")

        # Wave 2: finalize_request fails closed instead of substituting fresh INIT tap!
        unknown_raised = False
        try:
            mw.finalize_request(mode="unsub", tokens=tokens_u, prefill_len=prefill_len, request_id="never-begun", sampler=sampler_u)
        except KeyError:
            unknown_raised = True
        assert_true(unknown_raised, "finalize_request raises KeyError on unknown request_id (no INIT fallback)")

        missing_raised = False
        try:
            mw.finalize_request(mode="unsub", tokens=tokens_u, prefill_len=prefill_len, sampler=sampler_u)
        except ValueError:
            missing_raised = True
        assert_true(missing_raised, "finalize_request raises ValueError when both request_id and layer_tap omitted")

        untapped_raised = False
        try:
            mw.begin_request("req-untapped")
            mw.finalize_request(mode="unsub", tokens=tokens_u, prefill_len=prefill_len, request_id="req-untapped", sampler=sampler_u)
        except ValueError:
            untapped_raised = True
        assert_true(untapped_raised, "finalize_request raises ValueError on untapped INIT tap (layers_tapped == 0)")

        # NaN / +Inf / -Inf fail closed: raise ValueError AND mark zero_drift_ok = False!
        for bad_val, label in ((float("nan"), "NaN"), (float("inf"), "+Inf"), (float("-inf"), "-Inf")):
            bad_sampler = mw.make_sampler(mode="mode_a", client_salt=6666, prefill_len=prefill_len, temperature=0.8)
            bad_logits = [0.0] * 16
            bad_logits[5] = bad_val
            raised = False
            try:
                bad_sampler.sample_step(bad_logits)
            except ValueError:
                raised = True
            assert_true(raised, f"Sampler raises ValueError on {label} logit")
            assert_eq(bad_sampler.zero_drift_ok, False, f"Sampler sets zero_drift_ok=False on {label} logit")
        print("  [PASS] 10. QuodBeaconSampler active_vocab_cap + floor surprisal + tuple KV hook + fail-closed finalize_request + NaN/Inf PASS")

        # --------------------------------------------------------------------
        # Test 13: [CRITICAL-6 + HIGH-9] CLI & Parser Security Regression Suite!
        # --------------------------------------------------------------------
        valid_req = fresh_tap.build_verify_request(
            mode="unsub",
            epoch_id=epoch_id,
            epoch_beacon_hex=epoch_beacon.hex(),
            vocab_size=vocab_size,
            prefill_len=prefill_len,
            tokens=tokens_u,
            temp_bits_hex="0000000000000000",
            zero_drift_ok=True,
            client_salt=9002,
        )
        req_file_ok = os.path.join(tmpdir, "valid.json")
        with open(req_file_ok, "w", encoding="utf-8") as f:
            json.dump(valid_req, f)

        # 13a. Missing `--wallet-file` -> MUST fail closed (exit 2)!
        p_now = subprocess.run([quod_bin, "sidecar-verify", req_file_ok], capture_output=True, text=True, timeout=30)
        assert_eq(p_now.returncode, 2, "Missing --wallet-file rejected with exit 2")
        assert_eq(json.loads(p_now.stdout)["reason"], "missing_wallet_file", "Missing wallet reason")

        # 13b. Wrong passphrase -> MUST fail closed (exit 2)!
        bad_env = dict(os.environ)
        bad_env["QUOD_WALLET_PASS"] = "wrong-passphrase"
        p_badp = subprocess.run(
            [quod_bin, "sidecar-verify", "--wallet-file", wallet_path, "--state-dir", state_dir, "--trusted-epoch", str(epoch_id), req_file_ok],
            capture_output=True, text=True, timeout=30, env=bad_env,
        )
        assert_eq(p_badp.returncode, 2, "Wrong wallet passphrase rejected with exit 2")

        # 13b2. [A-MED-2] Omitted `--trusted-epoch` -> MUST fail closed (exit 2, reason='missing_trusted_epoch')!
        p_note = subprocess.run(
            [quod_bin, "sidecar-verify", "--wallet-file", wallet_path, "--state-dir", state_dir, req_file_ok],
            capture_output=True, text=True, timeout=30, env=env,
        )
        assert_eq(p_note.returncode, 2, "Omitted --trusted-epoch rejected with exit 2")
        assert_eq(json.loads(p_note.stdout)["reason"], "missing_trusted_epoch", "Omitted --trusted-epoch reason")

        # 13c. `provider_seed_hex` in CLI argv -> MUST fail closed (exit 2)!
        p_seed_cli = subprocess.run(
            [quod_bin, "sidecar-verify", "--info", "00" * 32],
            capture_output=True, text=True, timeout=30, env=env,
        )
        assert_eq(p_seed_cli.returncode, 2, "provider_seed_hex in CLI argv rejected with exit 2")

        # 13d. `provider_seed_hex` in request file -> MUST fail closed (exit 2)!
        seed_req = dict(valid_req)
        seed_req["provider_seed_hex"] = "11" * 32
        req_file_seed = os.path.join(tmpdir, "seed_in_req.json")
        with open(req_file_seed, "w", encoding="utf-8") as f:
            json.dump(seed_req, f)
        p_seed_req = subprocess.run(
            [quod_bin, "sidecar-verify", "--wallet-file", wallet_path, "--state-dir", state_dir, "--trusted-epoch", str(epoch_id), req_file_seed],
            capture_output=True, text=True, timeout=30, env=env,
        )
        assert_eq(p_seed_req.returncode, 2, "provider_seed_hex in request file rejected with exit 2")
        # Python client also refuses provider_seed_hex before invoking subprocess!
        seed_raised = False
        try:
            client.verify_request(seed_req)
        except ValueError:
            seed_raised = True
        assert_true(seed_raised, "Python QuodSidecarClient rejects provider_seed_hex")

        # 13e. Duplicate JSON key -> MUST fail closed (exit 2)!
        dup_json_path = os.path.join(tmpdir, "dup.json")
        raw_ok = json.dumps(valid_req)
        dup_raw = '{"mode": "unsub", ' + raw_ok[1:]
        with open(dup_json_path, "w", encoding="utf-8") as f:
            f.write(dup_raw)
        p_dup = subprocess.run(
            [quod_bin, "sidecar-verify", "--wallet-file", wallet_path, "--state-dir", state_dir, "--trusted-epoch", str(epoch_id), dup_json_path],
            capture_output=True, text=True, timeout=30, env=env,
        )
        assert_eq(p_dup.returncode, 2, "Duplicate JSON keys rejected with exit 2")

        # 13f. Trailing garbage after `}` -> MUST fail closed (exit 2)!
        trail_json_path = os.path.join(tmpdir, "trail.json")
        with open(trail_json_path, "w", encoding="utf-8") as f:
            f.write(raw_ok + " trailing_garbage")
        p_trail = subprocess.run(
            [quod_bin, "sidecar-verify", "--wallet-file", wallet_path, "--state-dir", state_dir, "--trusted-epoch", str(epoch_id), trail_json_path],
            capture_output=True, text=True, timeout=30, env=env,
        )
        assert_eq(p_trail.returncode, 2, "Trailing garbage after JSON '}' rejected with exit 2")

        # 13g. Trailing comma in `tokens_csv` -> MUST fail closed (exit 2)!
        tcomma_req = dict(valid_req)
        tcomma_req["tokens_csv"] = tcomma_req["tokens_csv"] + ","
        rc_tc, res_tc = client.verify_request(tcomma_req)
        assert_eq(rc_tc, 2, "Trailing comma in tokens_csv rejected with exit 2")

        # 13h. KV `\r` injection (direct file AND Python client guard) -> MUST fail closed!
        kv_cr_path = os.path.join(tmpdir, "cr_inject.req")
        with open(kv_cr_path, "wb") as f:
            for k, v in valid_req.items():
                sv = ("true" if v else "false") if isinstance(v, bool) else str(v)
                f.write(f"{k}={sv}\r\n".encode("utf-8"))
        p_cr = subprocess.run(
            [quod_bin, "sidecar-verify", "--wallet-file", wallet_path, "--state-dir", state_dir, "--trusted-epoch", str(epoch_id), kv_cr_path],
            capture_output=True, text=True, timeout=30, env=env,
        )
        assert_eq(p_cr.returncode, 2, "KV CR injection rejected with exit 2")
        kv_nl_raised = False
        try:
            bad_kv = dict(valid_req)
            bad_kv["mode"] = "unsub\nepoch_id=999"
            client.verify_request(bad_kv, file_format="kv")
        except ValueError:
            kv_nl_raised = True
        assert_true(kv_nl_raised, "Python QuodSidecarClient rejects KV newline injection")

        print(
            "  [PASS] 11. CLI & parser hardening: missing-wallet, bad-pass, provider_seed_hex(CLI+file), "
            "dup-JSON-key, trailing-JSON, trailing-comma, KV-CR/LF ALL 100% REJECTED!"
        )

        # --------------------------------------------------------------------
        # Test 12: [FINAL-MED-5] Private 0700 state_dir + Concurrent 2-Process
        #          flock Race + `--trusted-epoch` Future-Epoch Jump Guard!
        # --------------------------------------------------------------------
        # 12a. Omitting state_dir MUST fail closed (no world-writable /tmp default!)
        missing_sd_raised = False
        try:
            QuodSidecarClient(quod_bin, wallet_file=wallet_path, wallet_pass=wallet_pass)
        except ValueError:
            missing_sd_raised = True
        assert_true(missing_sd_raised, "QuodSidecarClient rejects omitted state_dir")
        sd_mode = stat.S_IMODE(os.stat(state_dir).st_mode)
        assert_eq(sd_mode, 0o700, "state_dir permissions are strictly 0700")

        # 12b. Concurrent 2-process `sidecar-verify` race on IDENTICAL Mode A request ->
        #      strictly 1 accepted (rc=0), 1 rejected (rc=2, reason='prefix_replay_detected')!
        race_state_dir = os.path.join(tmpdir, "race-state")
        race_client = QuodSidecarClient(
            quod_bin,
            wallet_file=wallet_path,
            wallet_pass=wallet_pass,
            state_dir=race_state_dir,
            trusted_epoch=epoch_id,
            timeout=30.0,
        )
        assert_eq(stat.S_IMODE(os.stat(race_state_dir).st_mode), 0o700, "race state_dir mode == 0700")

        for race_round in range(3):
            r_salt = 88000 + race_round
            r_sampler = QuodBeaconSampler(
                mode="mode_a",
                epoch_beacon=epoch_beacon,
                provider_pk=provider_pk,
                client_salt=r_salt,
                prefill_len=prefill_len,
                temperature=0.8,
            )
            r_out = []
            for _ in range(32):
                tok_r, _ = r_sampler.sample_step([0.0] * 64)
                r_out.append(tok_r)
            assert_true(r_sampler.meets_mode_a_credit, f"race round {race_round} meets 64 bits")
            r_tap = QuodLayerCommitmentTap(model_id.hex())
            r_req = r_tap.build_verify_request(
                mode="mode_a",
                epoch_id=epoch_id,
                epoch_beacon_hex=epoch_beacon.hex(),
                vocab_size=vocab_size,
                prefill_len=prefill_len,
                tokens=prompt_tokens + r_out,
                temp_bits_hex=f"{r_sampler.temp_bits:016x}",
                claimed_surprisal_millibits=r_sampler.surprisal_millibits,
                claimed_cone_start_t=r_sampler.cone_start_t,
                zero_drift_ok=True,
                client_salt=r_salt,
            )
            r_req_path = os.path.join(tmpdir, f"race_{race_round}.json")
            with open(r_req_path, "w", encoding="utf-8") as f:
                json.dump(r_req, f)

            def _run_one(_idx: int) -> Tuple[int, Dict[str, Any]]:
                proc = subprocess.run(
                    [
                        quod_bin,
                        "sidecar-verify",
                        "--wallet-file",
                        wallet_path,
                        "--state-dir",
                        race_state_dir,
                        "--trusted-epoch",
                        str(epoch_id),
                        r_req_path,
                    ],
                    capture_output=True,
                    text=True,
                    check=False,
                    timeout=30,
                    env=env,
                )
                return proc.returncode, json.loads(proc.stdout.strip())

            with ThreadPoolExecutor(max_workers=2) as pool:
                futs = [pool.submit(_run_one, 0), pool.submit(_run_one, 1)]
                results = [f.result() for f in futs]

            accepted_list = [r for r in results if r[0] == 0 and r[1].get("accepted") is True]
            rejected_list = [r for r in results if r[0] == 2 and r[1].get("reason") == "prefix_replay_detected"]
            assert_eq(len(accepted_list), 1, f"race round {race_round}: strictly 1 accepted (got {results})")
            assert_eq(len(rejected_list), 1, f"race round {race_round}: strictly 1 replay_blocked (got {results})")

        # 12c. Future-epoch jump (`req.epoch_id = trusted_epoch + 2`) -> REJECTED & buckets NOT wiped!
        future_epoch = epoch_id + 2
        fut_sampler = QuodBeaconSampler(
            mode="mode_a",
            epoch_beacon=epoch_beacon,
            provider_pk=provider_pk,
            client_salt=99100,
            prefill_len=prefill_len,
            temperature=0.8,
        )
        fut_out = [fut_sampler.sample_step([0.0] * 64)[0] for _ in range(32)]
        fut_tap = QuodLayerCommitmentTap(model_id.hex())
        fut_req = fut_tap.build_verify_request(
            mode="mode_a",
            epoch_id=future_epoch,
            epoch_beacon_hex=epoch_beacon.hex(),
            vocab_size=vocab_size,
            prefill_len=prefill_len,
            tokens=prompt_tokens + fut_out,
            temp_bits_hex=f"{fut_sampler.temp_bits:016x}",
            claimed_surprisal_millibits=fut_sampler.surprisal_millibits,
            claimed_cone_start_t=fut_sampler.cone_start_t,
            zero_drift_ok=True,
            client_salt=99100,
        )
        rc_fut, res_fut = race_client.verify_request(fut_req)
        assert_eq(rc_fut, 2, "Future-epoch jump rejected with exit code 2")
        assert_eq(res_fut["reason"], "untrusted_epoch_out_of_window", "Future-epoch jump reason")

        # Verify original epoch=100 request from race_0 is STILL replay-blocked (buckets NOT wiped!)
        with open(os.path.join(tmpdir, "race_0.json"), "r", encoding="utf-8") as f:
            orig_race0_req = json.load(f)
        rc_still, res_still = race_client.verify_request(orig_race0_req)
        assert_eq(rc_still, 2, "Original epoch-100 request STILL blocked after future-epoch jump attempt")
        assert_eq(res_still["reason"], "prefix_replay_detected", "Buckets remained intact!")
        print(
            "  [PASS] 12. [FINAL-MED-5] Private 0700 state_dir + 3x concurrent 2-process flock race "
            "(strictly 1 accepted / 1 replay_blocked) + --trusted-epoch future-jump REJECTED (buckets intact)!"
        )

    print("============================================================================")
    print("  ALL 12 CROSS-LANGUAGE PARITY + MILESTONE 5C/5D SECURITY HARDENING TESTS PASS!")
    print("============================================================================")


if __name__ == "__main__":
    main()
