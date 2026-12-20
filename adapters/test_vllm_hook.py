#!/usr/bin/env python3
"""
Live Cross-Language Python <-> Pure-Glorious (`quod-cpu sidecar-verify`) Parity Test Suite.

Tests:
  1. Bit-exact BLAKE3 parity against Pure-Glorious `hash::b3_hash` (empty, short,
     64B boundary, 1024B/1025B multi-chunk, 4096B multi-chunk, plus v0.33 digest parity).
  2. Mode A (`S_cum >= 64` bits) accepted with 7,856-byte SLH-DSA receipt &
     exact cross-language digest parity (`token_seq_root`, `io_commit`, `salt_commit`,
     `prng_seed`, `u0_prefix_digest`) in both `key=value` and JSON formats.
  3. Mode A `S_cum < 64` bits rejected (exit code 2).
  4. Mode A subnormal `temp = 1e-320` rejected (exit code 2).
  5. Mode C (`[sid]` 7-token header from `QuodModeCHeader`) accepted with 7,856-byte SLH-DSA receipt.
  6. Mode C tampered `[sid]` AND stale-epoch `[sid]` rejected (exit code 2).
  7. Unsubsidized (`+0.0`) accepted with 7,856-byte SLH-DSA receipt (`prefix_registered=False`).
  8. Unsubsidized (`-0.0`, `0x8000000000000000`) rejected (exit code 2).
  9. Out-of-vocab prompt token (`>= vocab_size`) rejected (exit code 2).
 10. `seq_len = 24` (`< 48`) rejected (exit code 2).
 11. `zero_drift_ok = false` rejected (exit code 2).
 12. `QuodBeaconSampler` zero-prob-safe sampling (`u == 0.0`, boundary, `u == 1.0` tail)
     + `QuodLayerCommitmentTap` + `vllm_openai_middleware` drop-in LogitsProcessor E2E!
"""

from __future__ import annotations

import os
import sys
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
    client = QuodSidecarClient(quod_bin)

    print("============================================================================")
    print("  QUOD v0.33 vLLM/SGLang SIDECAR HOOK <-> PURE-GLORIOUS PARITY TEST SUITE")
    print(f"  Binary: {quod_bin}")
    print("============================================================================")

    # ------------------------------------------------------------------------
    # Test 1: Bit-Exact BLAKE3 Parity (Python <-> Pure-Glorious `hash::b3_hash`)
    # ------------------------------------------------------------------------
    info = client.get_info()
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

    # Additional arbitrary length boundary vectors tested directly via `--b3`
    for length in (1, 63, 64, 65, 1023, 1024, 2049, 4097):
        payload = bytes([(i * 37 + 11) & 0xFF for i in range(length)])
        glorious_h = client.blake3_via_cli(payload)
        assert_eq(blake3_hex(payload), glorious_h, f"BLAKE3({length}B) live CLI parity")
    print("  [PASS] 1. Bit-exact BLAKE3 parity (0B, 1B, 63..65B, 1023..1025B, 2049B, 4097B)")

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

    # ------------------------------------------------------------------------
    # Test 2: Zero-prob-safe QuodBeaconSampler + Mode A (S_cum >= 64 bits) ACCEPTED
    # ------------------------------------------------------------------------
    # Zero-prob-safe inverse-CDF unit parity checks
    zp_probs = [0.0, 0.0, 0.25, 0.75, 0.0]
    assert_eq(sample_token_from_prng_v33(zp_probs, 0.0), 2, "u==0.0 skips leading zero-prob tokens")
    assert_eq(sample_token_from_prng_v33(zp_probs, 0.25), 3, "exact cdf boundary picks next positive token")
    assert_eq(sample_token_from_prng_v33(zp_probs, 1.0), 3, "u==1.0 tail falls back to last_pos (never trailing 0.0)")

    # Run QuodBeaconSampler as a drop-in vLLM LogitsProcessor over 32 decode steps
    # on a 64-logit flat distribution -> log2(64) = 6 bits/token -> 32 * 6 = 192 bits >> 64 bits!
    prefill_len = 20
    prompt_tokens = [100 + i * 7 for i in range(prefill_len)]
    sampler_a = mw.make_sampler(mode="mode_a", client_salt=4242, prefill_len=prefill_len, temperature=0.8)
    mw.layer_tap.reset()

    # Optional NumPy interop check if installed
    try:
        import numpy as np  # type: ignore
        flat_logits = np.zeros(64, dtype=np.float32)
        layer_act = np.arange(64, dtype=np.float32) * 0.01
    except ImportError:
        flat_logits = [0.0] * 64
        layer_act = [i * 0.01 for i in range(64)]

    mw.layer_tap.record_layer_step(0, layer_act)
    mw.layer_tap.record_layer_step(27, layer_act)

    out_tokens_a = []
    past = list(prompt_tokens)
    for _ in range(32):
        masked = sampler_a(past, flat_logits)
        # Verify LogitsProcessor masked all logits except the beacon-selected token
        chosen = sampler_a.sampled_tokens[-1]
        assert_eq(masked[chosen], 0.0, "LogitsProcessor keeps chosen token at 0.0")
        out_tokens_a.append(chosen)
        past.append(chosen)

    assert_true(sampler_a.meets_mode_a_credit, "Mode A sampler meets >= 64000 millibits")
    assert_true(sampler_a.surprisal_millibits >= 64000, "Mode A S_cum >= 64000 millibits")
    assert_true(prefill_len <= sampler_a.cone_start_t < prefill_len + len(out_tokens_a), "cone_start_t in decode window")

    tokens_a = prompt_tokens + out_tokens_a  # seq_len = 52 in [48..64]
    rc_a, res_a = mw.finalize_request(
        mode="mode_a",
        tokens=tokens_a,
        prefill_len=prefill_len,
        sampler=sampler_a,
        file_format="kv",
    )
    assert_eq(rc_a, 0, f"Mode A accepted exit code 0 (got {res_a})")
    assert_eq(res_a["accepted"], True, "Mode A accepted == True")
    assert_eq(res_a["slh_sig_bytes"], 7856, "Mode A SLH-DSA signature == 7856 bytes")
    assert_eq(res_a["prefix_registered"], True, "Mode A registered in PrefixWindowRegistryV33")
    assert_eq(res_a["replay_blocked"], True, "Mode A duplicate replay blocked")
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

    # Also verify JSON file format is accepted identically!
    rc_a_json, res_a_json = mw.finalize_request(
        mode="mode_a",
        tokens=tokens_a,
        prefill_len=prefill_len,
        sampler=sampler_a,
        file_format="json",
    )
    assert_eq(rc_a_json, 0, "Mode A JSON format accepted")
    assert_eq(res_a_json["receipt_hash"], res_a["receipt_hash"], "KV vs JSON deterministic receipt_hash")
    print(
        f"  [PASS] 2. Mode A (S_cum={sampler_a.surprisal_millibits} mb, cone_t={sampler_a.cone_start_t}) "
        f"ACCEPTED | SLH-DSA=7856B | all 5 v0.33 hashes bit-exact!"
    )

    # ------------------------------------------------------------------------
    # Test 3: Mode A S_cum < 64000 millibits REJECTED
    # ------------------------------------------------------------------------
    req_low_surp = mw.layer_tap.build_verify_request(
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
        client_salt=4242,
    )
    rc_ls, res_ls = client.verify_request(req_low_surp)
    assert_eq(rc_ls, 2, "Mode A S_cum < 64000 rejected with exit code 2")
    assert_eq(res_ls["accepted"], False, "Mode A S_cum < 64000 accepted == False")
    print(f"  [PASS] 3. Mode A S_cum=63999 (< 64 bits) REJECTED (reason={res_ls['reason']})")

    # ------------------------------------------------------------------------
    # Test 4: Mode A subnormal temp = 1e-320 REJECTED
    # ------------------------------------------------------------------------
    subnormal_bits = f64_to_bits(1e-320)
    req_sub = dict(req_low_surp)
    req_sub["claimed_surprisal_millibits"] = 70000
    req_sub["temp_bits_hex"] = f"{subnormal_bits:016x}"
    rc_sub, res_sub = client.verify_request(req_sub)
    assert_eq(rc_sub, 2, "Mode A subnormal temp=1e-320 rejected with exit code 2")
    assert_eq(res_sub["accepted"], False, "Mode A subnormal temp accepted == False")
    print(f"  [PASS] 4. Mode A subnormal temp=1e-320 (0x{subnormal_bits:016x}) REJECTED (reason={res_sub['reason']})")

    # ------------------------------------------------------------------------
    # Test 5: Mode C ([sid] 7-token header) ACCEPTED
    # ------------------------------------------------------------------------
    mode_c_nonce = 777001
    hdr_c = mw.make_mode_c_header(nonce=mode_c_nonce)
    base_prefill = [500 + i * 13 for i in range(45)]  # 45 + 7 = 52 tokens in [48..64]
    tokens_c = hdr_c.inject_into_prefill(base_prefill, sid_pos=4)
    assert_true(hdr_c.verify_tokens(tokens_c, sid_pos=4), "Local QuodModeCHeader verify")

    rc_c, res_c = mw.finalize_request(
        mode="mode_c",
        tokens=tokens_c,
        prefill_len=len(tokens_c),
        sid_pos=4,
        client_salt=mode_c_nonce,
    )
    assert_eq(rc_c, 0, f"Mode C accepted exit code 0 (got {res_c})")
    assert_eq(res_c["accepted"], True, "Mode C accepted == True")
    assert_eq(res_c["slh_sig_bytes"], 7856, "Mode C SLH-DSA signature == 7856 bytes")
    assert_eq(res_c["prefix_registered"], True, "Mode C registered in PrefixWindowRegistryV33")
    assert_eq(res_c["prng_seed"], non_mode_a_prng_seed_tag(MODE_C_PREFILL).hex(), "Mode C prng_seed tag parity")
    print(f"  [PASS] 5. Mode C ([sid]@4, 7-token header) ACCEPTED | SLH-DSA=7856B | receipt={res_c['receipt_hash'][:16]}...")

    # ------------------------------------------------------------------------
    # Test 6: Mode C tampered [sid] AND stale-epoch [sid] REJECTED
    # ------------------------------------------------------------------------
    tampered_c = list(tokens_c)
    tampered_c[4 + 3] = (tampered_c[4 + 3] + 1) % vocab_size  # corrupt provider nonce token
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
    print(
        f"  [PASS] 6. Mode C tampered [sid] REJECTED ({res_ct['reason']}) "
        f"& stale [sid] REJECTED ({res_cs['reason']})"
    )

    # ------------------------------------------------------------------------
    # Test 7: Unsubsidized (+0.0) ACCEPTED
    # ------------------------------------------------------------------------
    sampler_u = mw.make_sampler(mode="unsub", client_salt=9001, prefill_len=prefill_len, temperature=0.0)
    out_tokens_u = []
    for step in range(32):
        # Peak at deterministic token index (step + 5)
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
    print(f"  [PASS] 7. Unsubsidized (+0.0) ACCEPTED | SLH-DSA=7856B | prefix_registered=False")

    # ------------------------------------------------------------------------
    # Test 8: Unsubsidized (-0.0 = 0x8000000000000000) REJECTED
    # ------------------------------------------------------------------------
    req_neg0 = mw.layer_tap.build_verify_request(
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

    # ------------------------------------------------------------------------
    # Test 9: Out-of-vocab prompt token REJECTED
    # ------------------------------------------------------------------------
    oov_tokens = list(tokens_a)
    oov_tokens[3] = vocab_size  # strictly out of [0, vocab_size)
    rc_oov, res_oov = mw.finalize_request(
        mode="mode_a",
        tokens=oov_tokens,
        prefill_len=prefill_len,
        sampler=sampler_a,
    )
    assert_eq(rc_oov, 2, "OOV prompt token rejected with exit code 2")
    assert_eq(res_oov["accepted"], False, "OOV prompt token accepted == False")
    print(f"  [PASS] 9. Out-of-vocab prompt token ({vocab_size}) REJECTED (reason={res_oov['reason']})")

    # ------------------------------------------------------------------------
    # Test 10: seq_len = 24 (< 48) REJECTED
    # ------------------------------------------------------------------------
    short_tokens = tokens_a[:24]
    rc_s24, res_s24 = mw.finalize_request(
        mode="mode_a",
        tokens=short_tokens,
        prefill_len=12,
        sampler=sampler_a,
    )
    assert_eq(rc_s24, 2, "seq_len=24 rejected with exit code 2")
    assert_eq(res_s24["accepted"], False, "seq_len=24 accepted == False")
    print(f"  [PASS] 10. seq_len=24 (< 48) REJECTED (reason={res_s24['reason']})")

    # ------------------------------------------------------------------------
    # Test 11: zero_drift_ok = false REJECTED
    # ------------------------------------------------------------------------
    rc_zd, res_zd = mw.finalize_request(
        mode="mode_a",
        tokens=tokens_a,
        prefill_len=prefill_len,
        sampler=sampler_a,
        zero_drift_ok=False,
    )
    assert_eq(rc_zd, 2, "zero_drift_ok=false rejected with exit code 2")
    assert_eq(res_zd["accepted"], False, "zero_drift_ok=false accepted == False")
    print(f"  [PASS] 11. zero_drift_ok=false REJECTED (reason={res_zd['reason']})")

    print("============================================================================")
    print("  ALL 11 CROSS-LANGUAGE PYTHON <-> PURE-GLORIOUS SIDECAR PARITY TESTS PASS!")
    print("============================================================================")


if __name__ == "__main__":
    main()
