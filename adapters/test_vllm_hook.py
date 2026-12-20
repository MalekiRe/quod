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
    quod_bin = os.environ.get("QUOD_BIN", str(REPO_ROOT / "target" / "quod-cpu"))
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
        rc_a_rep, res_a_rep = mw.finalize_request(
            mode="mode_a",
            tokens=tokens_a,
            prefill_len=prefill_len,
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

        rc_c, res_c = mw.finalize_request(
            mode="mode_c",
            tokens=tokens_c,
            prefill_len=len(tokens_c),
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
        rc_c_rep, res_c_rep = mw.finalize_request(
            mode="mode_c",
            tokens=tokens_c,
            prefill_len=len(tokens_c),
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
        rc_ct, res_ct = mw.finalize_request(
            mode="mode_c",
            tokens=tampered_c,
            prefill_len=len(tampered_c),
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
        rc_cs, res_cs = mw.finalize_request(
            mode="mode_c",
            tokens=stale_tokens_c,
            prefill_len=len(stale_tokens_c),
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
        rc_u, res_u = mw.finalize_request(
            mode="unsub",
            tokens=tokens_u,
            prefill_len=prefill_len,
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
        rc_oov, res_oov = mw.finalize_request(mode="mode_a", tokens=oov_tokens, prefill_len=prefill_len, sampler=sampler_a)
        assert_eq(rc_oov, 2, "OOV prompt token rejected with exit code 2")

        rc_s24, res_s24 = mw.finalize_request(mode="mode_a", tokens=tokens_a[:24], prefill_len=12, sampler=sampler_a)
        assert_eq(rc_s24, 2, "seq_len=24 rejected with exit code 2")

        rc_zd, res_zd = mw.finalize_request(mode="mode_a", tokens=tokens_a, prefill_len=prefill_len, sampler=sampler_a, zero_drift_ok=False)
        assert_eq(rc_zd, 2, "zero_drift_ok=false rejected with exit code 2")
        print(f"  [PASS] 9. OOV ({res_oov['reason']}), seq_len=24 ({res_s24['reason']}), zero_drift=false ({res_zd['reason']}) REJECTED")

        # --------------------------------------------------------------------
        # Test 12: [HIGH-8] `active_vocab_cap` masking & NaN/Inf fail-closed!
        # --------------------------------------------------------------------
        cap_sampler = mw.make_sampler(mode="mode_a", client_salt=5555, prefill_len=prefill_len, temperature=1.0, active_vocab_cap=16)
        capped_logits = [0.0] * 64
        for idx in range(16, 64):
            capped_logits[idx] = 1000.0  # massive logit outside active_vocab_cap!
        for _ in range(16):
            tok_c, _ = cap_sampler.sample_step(capped_logits)
            assert_true(0 <= tok_c < 16, f"active_vocab_cap=16 masks tokens >= 16 (got {tok_c})")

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
        print("  [PASS] 10. QuodBeaconSampler active_vocab_cap masking + NaN/+Inf/-Inf fail-closed PASS")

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
            [quod_bin, "sidecar-verify", "--wallet-file", wallet_path, "--state-dir", state_dir, req_file_ok],
            capture_output=True, text=True, timeout=30, env=bad_env,
        )
        assert_eq(p_badp.returncode, 2, "Wrong wallet passphrase rejected with exit 2")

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
            [quod_bin, "sidecar-verify", "--wallet-file", wallet_path, "--state-dir", state_dir, req_file_seed],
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
            [quod_bin, "sidecar-verify", "--wallet-file", wallet_path, "--state-dir", state_dir, dup_json_path],
            capture_output=True, text=True, timeout=30, env=env,
        )
        assert_eq(p_dup.returncode, 2, "Duplicate JSON keys rejected with exit 2")

        # 13f. Trailing garbage after `}` -> MUST fail closed (exit 2)!
        trail_json_path = os.path.join(tmpdir, "trail.json")
        with open(trail_json_path, "w", encoding="utf-8") as f:
            f.write(raw_ok + " trailing_garbage")
        p_trail = subprocess.run(
            [quod_bin, "sidecar-verify", "--wallet-file", wallet_path, "--state-dir", state_dir, trail_json_path],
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
            [quod_bin, "sidecar-verify", "--wallet-file", wallet_path, "--state-dir", state_dir, kv_cr_path],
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

    print("============================================================================")
    print("  ALL 11 CROSS-LANGUAGE PARITY + MILESTONE 5C SECURITY HARDENING TESTS PASS!")
    print("============================================================================")


if __name__ == "__main__":
    main()
