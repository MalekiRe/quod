#!/usr/bin/env python3
"""
Deterministic seed-based boundary & mutation fuzz corpus generator and
ready-to-wire `quod-cpu fuzz-parse` harness for every Quod parser family:

  1. p2p_frame      - SZKW framed P2P/PoR messages (src/por_wire.glorious, src/p2p.glorious)
  2. quic_frame     - RFC 9000 QUIC headers, varints, frames (src/iroh_wire.glorious)
  3. tls13_record   - RFC 8446 TLS 1.3 handshake records & extensions (src/iroh_tls.glorious)
  4. http_jsonrpc   - HTTP/1.1 + JSON-RPC requests & CSRF/smuggling cases (src/wallet_rpc.glorious)
  5. proof_codec    - QFP8V4/V5/V6 & BaseFold proof codecs (src/binius_cpu_verify.glorious)
  6. safetensors    - Safetensors binary headers & tensor-offset overflow attacks (src/safetensors.glorious)
  7. bpe_tokenizer  - Qwen2.5 UTF-8/BPE chunk boundaries, vocab.json, merges.txt (src/qwen_tok.glorious)

Zero external pip dependencies (Python 3 stdlib only).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import random
import struct
import subprocess
import sys
from pathlib import Path
from typing import Callable, Dict, List, Optional, Sequence, Tuple

from verify_vectors import blake3_hash


TARGETS: Tuple[str, ...] = (
    "p2p_frame",
    "quic_frame",
    "tls13_record",
    "http_jsonrpc",
    "proof_codec",
    "safetensors",
    "bpe_tokenizer",
)


def _szkw_wrap(msg_type: int, payload: bytes, version: int = 1, bad_mac: bool = False) -> bytes:
    hdr = b"SZKW" + bytes([version & 0xFF, msg_type & 0xFF]) + struct.pack("<I", len(payload))
    body = hdr + payload
    mac = bytearray(blake3_hash(b"SPOTZK-WIRE-MAC-V1" + body)[:8])
    if bad_mac:
        mac[0] ^= 0x01
    return body + bytes(mac)


def _quic_varint(v: int) -> bytes:
    if v < 64:
        return bytes([v])
    if v < 16384:
        return struct.pack(">H", 0x4000 | v)
    if v < (1 << 30):
        return struct.pack(">I", 0x80000000 | v)
    return struct.pack(">Q", 0xC000000000000000 | (v & ((1 << 62) - 1)))


def _tls_wrap_hs(mtype: int, body: bytes) -> bytes:
    n = len(body)
    return bytes([mtype, (n >> 16) & 0xFF, (n >> 8) & 0xFF, n & 0xFF]) + body


def _tls_ext(etype: int, body: bytes) -> bytes:
    return struct.pack(">HH", etype, len(body)) + body


# -----------------------------------------------------------------------------
# Deterministic Boundary Seed Banks (per parser target)
# -----------------------------------------------------------------------------

def _seeds_p2p_frame() -> List[Tuple[str, bytes]]:
    return [
        ("empty", b""),
        ("short_17b", b"SZKW\x01\x0a" + b"\x00" * 11),
        ("valid_empty_hello", _szkw_wrap(16, b"")),
        ("valid_chunk_req_40b", _szkw_wrap(1, b"\x11" * 32 + struct.pack("<Q", 0))),
        ("bad_mac_bitflip", _szkw_wrap(10, b"\x01\x02\x03\x04", bad_mac=True)),
        ("bad_magic", b"BAD!" + _szkw_wrap(10, b"abc")[4:]),
        ("bad_version_99", _szkw_wrap(10, b"abc", version=99)),
        ("unknown_msg_type_255", _szkw_wrap(255, b"\x00" * 16)),
        ("plen_u32_max", b"SZKW\x01\x0a" + struct.pack("<I", 0xFFFFFFFF) + b"\x00" * 8),
        ("plen_exceeds_1mib", b"SZKW\x01\x0a" + struct.pack("<I", 1048577) + b"\x00" * 16),
        ("plen_mismatch_short", b"SZKW\x01\x0a" + struct.pack("<I", 64) + b"\xaa" * 16),
        ("chunk_resp_nested_overflow", _szkw_wrap(2, b"\x22" * 48 + struct.pack("<I", 0xFFFFFFFF))),
        ("p2p_inv_huge_count", _szkw_wrap(10, b"\x01" + struct.pack("<I", 0x7FFFFFFF))),
    ]


def _seeds_quic_frame() -> List[Tuple[str, bytes]]:
    # Long header Initial packet skeleton + varint/frame edge cases
    dcid = b"\x01\x02\x03\x04\x05\x06\x07\x08"
    scid = b"\x09\x0a\x0b\x0c"
    long_init = (
        bytes([0xC0])
        + struct.pack(">I", 1)
        + bytes([len(dcid)]) + dcid
        + bytes([len(scid)]) + scid
        + _quic_varint(0)  # token len
        + _quic_varint(24)  # rem len
        + b"\x00" * 24
    )
    return [
        ("empty", b""),
        ("single_byte_long", b"\xc0"),
        ("single_byte_short", b"\x40"),
        ("valid_long_init_skeleton", long_init),
        ("long_dcid_overflow_255", bytes([0xC0]) + struct.pack(">I", 1) + bytes([255]) + b"\xaa" * 10),
        ("long_token_varint_huge", bytes([0xC0]) + struct.pack(">I", 1) + b"\x00\x00" + _quic_varint((1 << 62) - 1)),
        ("varint_trunc_2b", b"\x40"),
        ("varint_trunc_4b", b"\x80\x01\x02"),
        ("varint_trunc_8b", b"\xc0\x01\x02\x03\x04\x05\x06"),
        ("frame_ack_huge_ranges", bytes([0x02]) + _quic_varint(10) + _quic_varint(0) + _quic_varint(1000000) + _quic_varint(0)),
        ("frame_crypto_len_overflow", bytes([0x06]) + _quic_varint(0) + _quic_varint(0xFFFFFFFF) + b"abc"),
        ("frame_stream_fin_len_overflow", bytes([0x0F]) + _quic_varint(4) + _quic_varint(0) + _quic_varint(65536) + b"hi"),
        ("frame_new_cid_short", bytes([0x18]) + _quic_varint(1) + _quic_varint(0) + bytes([20]) + b"\x11" * 5),
        ("frame_conn_close_overflow", bytes([0x1C]) + _quic_varint(0) + _quic_varint(0) + _quic_varint(99999) + b"err"),
        ("frame_datagram_len_overflow", bytes([0x31]) + _quic_varint(10000) + b"\x00" * 8),
        ("short_pkt_too_short_for_sample", bytes([0x40]) + dcid + b"\x00" * 19),
    ]


def _seeds_tls13_record() -> List[Tuple[str, bytes]]:
    # Minimal ClientHello skeleton
    ks_ext = _tls_ext(0x0033, struct.pack(">HHH", 36, 0x001D, 32) + b"\x00" * 32)  # low-order all-zero X25519!
    alpn_ext = _tls_ext(0x0010, struct.pack(">H", 15) + bytes([14]) + b"/quod/gossip/1")
    tp_ext = _tls_ext(0x0039, _quic_varint(0x01) + _quic_varint(2) + _quic_varint(30000))
    exts = ks_ext + alpn_ext + tp_ext
    ch_body = (
        struct.pack(">H", 0x0303)
        + b"\x42" * 32
        + b"\x00"  # sid_len = 0
        + struct.pack(">HHH", 4, 0x1301, 0x1303)
        + b"\x01\x00"
        + struct.pack(">H", len(exts))
        + exts
    )
    spki = bytes.fromhex("302a300506032b6570032100") + b"\x01" + b"\x00" * 31  # identity Ed25519 pk
    cert_entry = bytes([0, 0, len(spki)]) + spki + b"\x00\x00"
    cert_body = b"\x00" + bytes([0, 0, len(cert_entry)]) + cert_entry
    return [
        ("empty", b""),
        ("truncated_hs_hdr", b"\x01\x00\x00"),
        ("client_hello_zero_x25519", _tls_wrap_hs(1, ch_body)),
        ("client_hello_len_overflow_24bit", b"\x01\xff\xff\xff" + ch_body[:16]),
        ("client_hello_odd_cipher_suites", _tls_wrap_hs(1, b"\x03\x03" + b"\x00" * 32 + b"\x00" + struct.pack(">H", 3) + b"\x13\x01\x13")),
        ("client_hello_ext_trunc", _tls_wrap_hs(1, b"\x03\x03" + b"\x00" * 32 + b"\x00\x00\x02\x13\x01\x01\x00\x00\x40\x00\x33\x00\x20")),
        ("server_hello_bad_cipher", _tls_wrap_hs(2, b"\x03\x03" + b"\x11" * 32 + b"\x00" + struct.pack(">H", 0x0000) + b"\x00\x00\x00")),
        ("encrypted_exts_overflow", _tls_wrap_hs(8, struct.pack(">H", 4096) + b"\x00" * 4)),
        ("certificate_identity_spki", _tls_wrap_hs(11, cert_body)),
        ("certificate_verify_bad_alg", _tls_wrap_hs(15, struct.pack(">HH", 0x0403, 64) + b"\x00" * 64)),
        ("finished_truncated", _tls_wrap_hs(20, b"\xaa" * 16)),
        ("quic_tp_varint_overflow", _tls_wrap_hs(8, struct.pack(">H", 16) + _tls_ext(0x0039, b"\x01\x40\x00\xff\xff\xff\xff\xff"))),
        ("oversized_crypto_buf_65537", _tls_wrap_hs(1, b"\x00" * 65537)),
    ]


def _seeds_http_jsonrpc() -> List[Tuple[str, bytes]]:
    return [
        ("empty", b""),
        ("valid_rpc_status", (
            b"POST /rpc HTTP/1.1\r\nHost: 127.0.0.1:8787\r\n"
            b"X-Quod-Token: " + b"a" * 64 + b"\r\n"
            b"Content-Type: application/json\r\nContent-Length: 42\r\n\r\n"
            b'{"jsonrpc":"2.0","id":1,"method":"status"}'
        )),
        ("csrf_evil_origin", (
            b"POST /rpc HTTP/1.1\r\nHost: 127.0.0.1:8787\r\n"
            b"Origin: https://attacker.example\r\nContent-Length: 2\r\n\r\n{}"
        )),
        ("missing_token", b"POST /rpc HTTP/1.1\r\nHost: 127.0.0.1:8787\r\nContent-Length: 2\r\n\r\n{}"),
        ("cl_u64_overflow", b"POST /rpc HTTP/1.1\r\nContent-Length: 18446744073709551616\r\n\r\n{}"),
        ("cl_negative", b"POST /rpc HTTP/1.1\r\nContent-Length: -1\r\n\r\n{}"),
        ("cl_te_smuggling", (
            b"POST /rpc HTTP/1.1\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n"
            b"0\r\n\r\nGET /admin HTTP/1.1\r\n\r\n"
        )),
        ("path_traversal_static", b"GET /../../etc/passwd HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"),
        ("deep_json_nesting", b"POST /rpc HTTP/1.1\r\nContent-Length: 1024\r\n\r\n" + b"[" * 512 + b"]" * 512),
        ("invalid_utf8_json", b"POST /rpc HTTP/1.1\r\nContent-Length: 12\r\n\r\n{\"a\":\"\xff\xfe\x80\"}"),
        ("huge_u128_amount", (
            b"POST /rpc HTTP/1.1\r\nContent-Length: 75\r\n\r\n"
            b'{"method":"send","params":{"amount":"99999999999999999999999999999999999"}}'
        )),
        ("unterminated_headers", b"POST /rpc HTTP/1.1\r\nX-A: " + b"B" * 4096),
    ]


def _seeds_proof_codec() -> List[Tuple[str, bytes]]:
    bb_p = 2013265921
    hdr_v4 = b"QFP8V4\x00\x01"
    hdr_v5 = b"QFP8V5\x00\x01"
    hdr_v6 = b"QFP8V6\x00\x01"
    # Minimal header + 4 roots + non-canonical BabyBear field element
    noncanon_body = (
        struct.pack("<II", 4, 4)
        + b"\x00" * 128  # 4 roots (v5/v6)
        + struct.pack("<I", 1)  # 1 round
        + struct.pack("<4I", bb_p, bb_p + 1, 0xFFFFFFFF, 0)  # non-canonical BB4!
    )
    return [
        ("empty", b""),
        ("short_7b", b"QFP8V6\x00"),
        ("bad_magic", b"QFP8V9\x00\x01" + b"\x00" * 64),
        ("v4_log_dim_overflow", hdr_v4 + struct.pack("<II", 22, 22) + b"\x00" * 128),
        ("v5_log_dim_overflow", hdr_v5 + struct.pack("<II", 25, 0) + b"\x00" * 128),
        ("v6_log_dim_21_edge", hdr_v6 + struct.pack("<II", 21, 21) + b"\x00" * 128),
        ("v6_u32_max_dims", hdr_v6 + struct.pack("<II", 0xFFFFFFFF, 0xFFFFFFFF) + b"\x00" * 128),
        ("v6_noncanonical_bb31", hdr_v6 + noncanon_body),
        ("v4_truncated_roots", hdr_v4 + struct.pack("<II", 2, 2) + b"\xaa" * 50),
        ("v5_huge_queries_count", hdr_v5 + struct.pack("<II", 4, 4) + b"\x00" * 128 + struct.pack("<I", 0xFFFFFFFF)),
        ("v6_trailing_garbage", hdr_v6 + struct.pack("<II", 1, 1) + b"\x00" * 256 + b"\xde\xad\xbe\xef"),
    ]


def _st_pack(hdr_json: bytes, data: bytes = b"") -> bytes:
    return struct.pack("<Q", len(hdr_json)) + hdr_json + data


def _seeds_safetensors() -> List[Tuple[str, bytes]]:
    valid_hdr = b'{"w":{"dtype":"F8_E4M3","shape":[4,4],"data_offsets":[0,16]}}'
    return [
        ("empty", b""),
        ("short_7b", b"\x01\x02\x03\x04\x05\x06\x07"),
        ("valid_minimal", _st_pack(valid_hdr, b"\x00" * 16)),
        ("hdr_len_zero", struct.pack("<Q", 0) + b"{}"),
        ("hdr_len_gt_16mib", struct.pack("<Q", 16777217) + b"{}"),
        ("hdr_len_u64_max", struct.pack("<Q", 0xFFFFFFFFFFFFFFFF) + b"{}"),
        ("hdr_len_exceeds_file", struct.pack("<Q", 1024) + valid_hdr),
        ("offsets_inverted", _st_pack(b'{"w":{"dtype":"F8_E4M3","shape":[4,4],"data_offsets":[16,0]}}', b"\x00" * 16)),
        ("offsets_past_eof", _st_pack(b'{"w":{"dtype":"F8_E4M3","shape":[4,4],"data_offsets":[0,17]}}', b"\x00" * 16)),
        ("offsets_u64_overflow", _st_pack(b'{"w":{"dtype":"F8_E4M3","shape":[4,4],"data_offsets":[0,18446744073709551616]}}', b"\x00" * 16)),
        ("offsets_negative", _st_pack(b'{"w":{"dtype":"F8_E4M3","shape":[4,4],"data_offsets":[-1,16]}}', b"\x00" * 16)),
        ("missing_offsets", _st_pack(b'{"w":{"dtype":"BF16","shape":[2,2]}}', b"\x00" * 8)),
        ("unterminated_shape", _st_pack(b'{"w":{"dtype":"BF16","shape":[2,2', b"\x00" * 8)),
        ("metadata_deep_nesting", _st_pack(b'{"__metadata__":' + b"{" * 256 + b"}" * 256 + b',"w":{"dtype":"F32","shape":[1],"data_offsets":[0,4]}}', b"\x00" * 4)),
        ("not_json_object", _st_pack(b'[1,2,3]', b"")),
        ("unterminated_string", _st_pack(b'{"w":{"dtype":"F8_E4M3', b"")),
    ]


def _seeds_bpe_tokenizer() -> List[Tuple[str, bytes]]:
    return [
        ("empty", b""),
        ("nul_bytes", b"\x00" * 64),
        ("ascii_boundary_256", b"a" * 256),
        ("ascii_boundary_257", b"a" * 257),
        ("encode_cap_16384", b"a" * 16384),
        ("encode_cap_16385", b"a" * 16385),
        ("utf8_overlong_2b", b"\xc0\xaf\xc1\xbf"),
        ("utf8_surrogate_half", b"\xed\xa0\x80\xed\xbf\xbf"),
        ("utf8_truncated_multibyte", b"\xf0\x9f\x98"),
        ("utf8_4byte_emoji_mix", "Hello 🚀🔥 世界 \u0000\uffff".encode("utf-8")),
        ("pathological_alternating_merges", b"ab" * 256),
        ("vocab_json_trunc_escape", b'{"\\u00": 0, "\\u123": 1, "bad": 999999999999}'),
        ("vocab_json_oob_tid", b'{"a": 152064, "b": 4294967295}'),
        ("merges_version_vs_hash", b"#version: 0.2\r\n# #\r\nno_space_line\n\x80 \xff\n"),
    ]


_SEED_BUILDERS: Dict[str, Callable[[], List[Tuple[str, bytes]]]] = {
    "p2p_frame": _seeds_p2p_frame,
    "quic_frame": _seeds_quic_frame,
    "tls13_record": _seeds_tls13_record,
    "http_jsonrpc": _seeds_http_jsonrpc,
    "proof_codec": _seeds_proof_codec,
    "safetensors": _seeds_safetensors,
    "bpe_tokenizer": _seeds_bpe_tokenizer,
}

_INTERESTING_BYTES = (0x00, 0x01, 0x7F, 0x80, 0xFE, 0xFF)
_INTERESTING_U32 = (0, 1, 16, 32, 64, 255, 256, 65535, 65536, 1048576, 2013265921, 0x7FFFFFFF, 0xFFFFFFFF)


def mutate_bytes(data: bytes, rng: random.Random, max_len: int = 131072) -> bytes:
    """Apply 1..4 deterministic AFL-style byte/splice/boundary mutations."""
    buf = bytearray(data)
    ops = rng.randint(1, 4)
    for _ in range(ops):
        choice = rng.randint(0, 7)
        if not buf:
            buf.extend(rng.randbytes(rng.randint(1, 32)))
            continue
        if choice == 0:  # bit flip
            idx = rng.randrange(len(buf))
            buf[idx] ^= 1 << rng.randrange(8)
        elif choice == 1:  # interesting byte overwrite
            idx = rng.randrange(len(buf))
            buf[idx] = rng.choice(_INTERESTING_BYTES)
        elif choice == 2 and len(buf) >= 4:  # interesting u32 overwrite (LE or BE)
            idx = rng.randrange(len(buf) - 3)
            val = rng.choice(_INTERESTING_U32)
            packed = struct.pack("<I" if rng.random() < 0.5 else ">I", val)
            buf[idx : idx + 4] = packed
        elif choice == 3:  # truncate
            cut = rng.randrange(len(buf))
            del buf[cut:]
        elif choice == 4:  # delete slice
            a = rng.randrange(len(buf))
            b = min(len(buf), a + rng.randint(1, max(1, min(32, len(buf) - a))))
            del buf[a:b]
        elif choice == 5:  # insert random bytes
            idx = rng.randrange(len(buf) + 1)
            ins = rng.randbytes(rng.randint(1, 32))
            if len(buf) + len(ins) <= max_len:
                buf[idx:idx] = ins
        elif choice == 6:  # duplicate chunk
            a = rng.randrange(len(buf))
            b = min(len(buf), a + rng.randint(1, min(64, len(buf) - a)))
            chunk = bytes(buf[a:b])
            idx = rng.randrange(len(buf) + 1)
            if len(buf) + len(chunk) <= max_len:
                buf[idx:idx] = chunk
        else:  # arithmetic delta on single byte
            idx = rng.randrange(len(buf))
            buf[idx] = (buf[idx] + rng.choice((-16, -1, 1, 16))) & 0xFF
    return bytes(buf)


def generate_target_corpus(
    target: str, *, seed: int = 0x51554F44, count: int = 32
) -> List[Tuple[str, bytes]]:
    """
    Deterministically generate `count` fuzz cases for `target`.
    Always includes all structured boundary seeds first (up to `count`),
    then deterministic mutations seeded strictly by `(seed, target)`.
    """
    if target not in _SEED_BUILDERS:
        raise ValueError(f"Unknown fuzz target: {target}. Valid: {', '.join(TARGETS)}")

    # Derive target-independent deterministic seed via SHA-256
    seed_digest = hashlib.sha256(f"QUOD-FUZZ-V1:{seed}:{target}".encode("utf-8")).digest()
    rng = random.Random(int.from_bytes(seed_digest[:8], "little"))

    seeds = _SEED_BUILDERS[target]()
    cases: List[Tuple[str, bytes]] = []
    for idx, (label, payload) in enumerate(seeds):
        if len(cases) >= count:
            break
        cases.append((f"{idx:04d}_seed_{label}.bin", payload))

    mut_idx = len(cases)
    while len(cases) < count:
        base_label, base_bytes = rng.choice(seeds)
        # Occasionally splice two seeds together
        if rng.random() < 0.25 and len(seeds) >= 2:
            _, other_bytes = rng.choice(seeds)
            cut1 = rng.randrange(len(base_bytes) + 1)
            cut2 = rng.randrange(len(other_bytes) + 1)
            mutated = mutate_bytes(base_bytes[:cut1] + other_bytes[cut2:], rng)
        else:
            mutated = mutate_bytes(base_bytes, rng)
        cases.append((f"{mut_idx:04d}_mut_{base_label}.bin", mutated))
        mut_idx += 1

    return cases


def materialize_corpus(
    out_dir: Path,
    *,
    seed: int = 0x51554F44,
    count_per_target: int = 32,
    targets: Sequence[str] = TARGETS,
) -> Dict[str, object]:
    """Write deterministic fuzz corpus files and `manifest.json` to `out_dir`."""
    out_dir.mkdir(parents=True, exist_ok=True)
    manifest: Dict[str, object] = {
        "schema_version": 1,
        "seed": seed,
        "count_per_target": count_per_target,
        "targets": {},
    }
    target_map: Dict[str, List[Dict[str, object]]] = {}
    for target in targets:
        tdir = out_dir / target
        tdir.mkdir(parents=True, exist_ok=True)
        entries: List[Dict[str, object]] = []
        for fname, payload in generate_target_corpus(target, seed=seed, count=count_per_target):
            fpath = tdir / fname
            fpath.write_bytes(payload)
            entries.append({
                "file": f"{target}/{fname}",
                "size": len(payload),
                "sha256": hashlib.sha256(payload).hexdigest(),
            })
        target_map[target] = entries
    manifest["targets"] = target_map
    (out_dir / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return manifest


def run_fuzz_hook(
    corpus_dir: Path,
    cmd_template: str,
    *,
    targets: Sequence[str] = TARGETS,
    timeout_secs: float = 5.0,
) -> Dict[str, object]:
    """
    Drive an external parser hook such as `target/bin/quod-cpu fuzz-parse {target} {file}`.
    Exit code 0 = accepted/parsed cleanly or cleanly rejected; negative exit code (signal)
    or exit code >= 128 or timeout = crash/hang!
    """
    total = 0
    crashes: List[Dict[str, object]] = []
    for target in targets:
        tdir = corpus_dir / target
        if not tdir.is_dir():
            continue
        for fpath in sorted(tdir.glob("*.bin")):
            total += 1
            cmd = [
                part.format(target=target, file=str(fpath))
                for part in cmd_template.split()
            ]
            try:
                proc = subprocess.run(cmd, capture_output=True, timeout=timeout_secs)
                # Signal kill (rc < 0) or panic/abort/OOB (rc >= 128 or rc == 101) counts as crash
                if proc.returncode < 0 or proc.returncode >= 128 or proc.returncode == 101:
                    crashes.append({
                        "target": target,
                        "file": str(fpath),
                        "returncode": proc.returncode,
                        "stderr": proc.stderr.decode("utf-8", errors="replace")[:512],
                    })
            except subprocess.TimeoutExpired:
                crashes.append({
                    "target": target,
                    "file": str(fpath),
                    "returncode": "TIMEOUT",
                    "stderr": f"exceeded {timeout_secs}s",
                })
    return {
        "executed": total,
        "crash_count": len(crashes),
        "crashes": crashes,
    }


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Deterministic fuzz corpus generator & harness for Quod parsers")
    parser.add_argument("--out-dir", type=Path, default=None, help="Directory to write fuzz corpus")
    parser.add_argument("--seed", type=lambda s: int(s, 0), default=0x51554F44, help="Deterministic PRNG seed")
    parser.add_argument("--count-per-target", type=int, default=32, help="Cases per parser target")
    parser.add_argument(
        "--target",
        action="append",
        choices=TARGETS,
        default=None,
        help="Specific target(s) to generate/run (default: all 7 targets)",
    )
    parser.add_argument(
        "--target-cmd",
        type=str,
        default=None,
        help='Optional external parser hook command template, e.g. "target/bin/quod-cpu fuzz-parse {target} {file}"',
    )
    parser.add_argument("--timeout", type=float, default=5.0, help="Per-input timeout seconds for --target-cmd")
    args = parser.parse_args(argv)

    selected = tuple(args.target) if args.target else TARGETS
    if args.out_dir is not None:
        manifest = materialize_corpus(
            args.out_dir,
            seed=args.seed,
            count_per_target=args.count_per_target,
            targets=selected,
        )
        total = sum(len(v) for v in manifest["targets"].values())
        print(f"Generated {total} deterministic fuzz inputs across {len(selected)} targets in {args.out_dir}")
        if args.target_cmd:
            res = run_fuzz_hook(args.out_dir, args.target_cmd, targets=selected, timeout_secs=args.timeout)
            print(json.dumps(res, indent=2))
            return 0 if res["crash_count"] == 0 else 1
    else:
        summary = {}
        for t in selected:
            cases = generate_target_corpus(t, seed=args.seed, count=args.count_per_target)
            digest = hashlib.sha256(b"".join(b for _, b in cases)).hexdigest()
            summary[t] = {"count": len(cases), "corpus_sha256": digest}
        print(json.dumps({"seed": args.seed, "targets": summary}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
