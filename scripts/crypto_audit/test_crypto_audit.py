#!/usr/bin/env python3
"""
Automated unittest suite for Quod's cryptographic audit & fuzzing toolkit:
  - vectors.json & verify_vectors.py (BLAKE3, X25519, Ed25519, ChaCha20/XChaCha20-Poly1305,
    NIST FIPS 203 ML-KEM-768, Quod SLH-DSA-BLAKE3-128s)
  - audit_constant_time.py (positive & negative detection on synthetic Glorious source & ELF disasm)
  - fuzz_corpus.py (determinism, seed sensitivity, manifest integrity, hook crash detection)
"""

from __future__ import annotations

import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path

AUDIT_DIR = Path(__file__).resolve().parent
if str(AUDIT_DIR) not in sys.path:
    sys.path.insert(0, str(AUDIT_DIR))

import audit_constant_time as act  # noqa: E402
import fuzz_corpus as fc  # noqa: E402
import verify_vectors as vv  # noqa: E402


class TestStandardVectors(unittest.TestCase):
    VECTORS_PATH = AUDIT_DIR / "vectors.json"

    def test_all_vectors_json_pass(self) -> None:
        res = vv.verify_all_vectors(self.VECTORS_PATH)
        self.assertEqual(res["failed_count"], 0, f"Failed vectors: {res['failed']}")
        self.assertGreaterEqual(res["passed"], 140)

    def test_blake3_xof_prefix_consistency(self) -> None:
        inp = vv.blake3_official_input(1025)
        h32 = vv.blake3_hash(inp, 32)
        h96 = vv.blake3_hash(inp, 96)
        self.assertEqual(h96[:32], h32)
        self.assertEqual(len(h96), 96)

    def test_x25519_wycheproof_low_order_and_noncanonical(self) -> None:
        sk = bytes.fromhex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
        # Low-order points MUST yield all-zero raw output and None from checked DH
        for bad_u_hex in (
            "00" * 32,
            "01" + "00" * 31,
            "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
            "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
            "ec" + "ff" * 30 + "7f",
            "ed" + "ff" * 30 + "7f",
        ):
            bad_u = bytes.fromhex(bad_u_hex)
            self.assertEqual(vv.x25519_raw(sk, bad_u), b"\x00" * 32)
            self.assertIsNone(vv.x25519_dh_checked(sk, bad_u))

        # High bit set and u = 9 + p MUST match basepoint 9
        base = bytes([9]) + b"\x00" * 31
        pub = vv.x25519_raw(sk, base)
        u_hi = bytearray(base)
        u_hi[31] |= 0x80
        self.assertEqual(vv.x25519_raw(sk, bytes(u_hi)), pub)
        u_ge_p = (9 + vv.CURVE25519_P).to_bytes(32, "little")
        self.assertEqual(vv.x25519_raw(sk, u_ge_p), pub)

    def test_ed25519_malleability_and_small_order(self) -> None:
        seed = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
        pk = vv.ed25519_public(seed)
        sig = vv.ed25519_sign(seed, b"")
        self.assertTrue(vv.ed25519_verify(pk, b"", sig, reject_small_order=True))

        # Malleated S = S + L MUST be rejected
        s_int = int.from_bytes(sig[32:], "little")
        malleated = sig[:32] + (s_int + vv.ED_L).to_bytes(32, "little")
        self.assertFalse(vv.ed25519_verify(pk, b"", malleated, reject_small_order=True))

        # Small-order A=identity, R=identity, S=0: strict rejects, lax accepts (proves why small-order check matters!)
        id_pt = b"\x01" + b"\x00" * 31
        forged_small_order = id_pt + b"\x00" * 32
        self.assertFalse(vv.ed25519_verify(id_pt, b"", forged_small_order, reject_small_order=True))
        self.assertTrue(vv.ed25519_verify(id_pt, b"", forged_small_order, reject_small_order=False))

    def test_aead_negative_vectors(self) -> None:
        k = bytes(range(32))
        n12 = bytes(range(12))
        n24 = bytes(range(24))
        aad = b"quod-aad"
        pt = b"confidential prompt"

        ct, tag = vv.chacha20_poly1305_seal(k, n12, aad, pt)
        self.assertEqual(vv.chacha20_poly1305_open(k, n12, aad, ct, tag), pt)
        self.assertIsNone(vv.chacha20_poly1305_open(k, n12, b"wrong-aad", ct, tag))
        self.assertIsNone(vv.chacha20_poly1305_open(k, n12, aad, ct, bytes([tag[0] ^ 1]) + tag[1:]))

        xct, xtag = vv.xchacha20_poly1305_seal(k, n24, aad, pt)
        self.assertEqual(vv.xchacha20_poly1305_open(k, n24, aad, xct, xtag), pt)
        self.assertIsNone(vv.xchacha20_poly1305_open(k, n24, b"wrong-aad", xct, xtag))
        self.assertIsNone(vv.xchacha20_poly1305_open(k, n24, aad, xct, bytes([xtag[0] ^ 1]) + xtag[1:]))

    def test_mlkem768_implicit_rejection_and_bad_ek(self) -> None:
        d = hashlib.sha3_256(b"test-d").digest()
        z = hashlib.sha3_256(b"test-z").digest()
        m = hashlib.sha3_256(b"test-m").digest()
        ek, dk = vv.mlkem768_keygen_internal(d, z)
        self.assertEqual(len(ek), 1184)
        self.assertEqual(len(dk), 2400)
        self.assertTrue(vv.mlkem768_validate_ek(ek))
        self.assertTrue(vv.mlkem768_validate_dk(dk))

        enc = vv.mlkem768_encaps_internal(ek, m)
        self.assertIsNotNone(enc)
        assert enc is not None
        ss, ct = enc
        self.assertEqual(len(ct), 1088)
        self.assertEqual(vv.mlkem768_decaps_internal(dk, ct), ss)

        # Flip 1 bit in ct -> MUST return J(z || ct_bad) != ss
        bad_ct = bytes([ct[0] ^ 0x40]) + ct[1:]
        k_bar = vv.mlkem768_decaps_internal(dk, bad_ct)
        self.assertEqual(k_bar, hashlib.shake_256(z + bad_ct).digest(32))
        self.assertNotEqual(k_bar, ss)

        # Corrupt ek with coeff 3329 -> MUST reject
        bad_ek = bytearray(ek)
        bad_ek[0] = 0x01
        bad_ek[1] = (bad_ek[1] & 0xF0) | 0x0D
        self.assertFalse(vv.mlkem768_validate_ek(bytes(bad_ek)))
        self.assertIsNone(vv.mlkem768_encaps_internal(bytes(bad_ek), m))


class TestConstantTimeAnalyzer(unittest.TestCase):
    def test_detects_leaky_glorious_snippets(self) -> None:
        leaky_src = """
        pub fn ml_kem_leaky_reduce(x: i32) -> i32 {
            let r = x % 3329i32;
            r
        }

        pub fn x25519(scalar_in: &Vec<u8>, u_in: &Vec<u8>) -> Vec<u8> {
            let mut k = slice_bytes(scalar_in, 0, 32);
            let mut swap = false;
            if(kt != swap) {
                swap = true
            } else { () };
            k
        }

        pub fn ed_scalar_mul(pt: ExtPt, scalar32: &Vec<u8>) -> ExtPt {
            let bit = 1u8;
            if(bit != 0u8) { pt } else { pt }
        }

        pub fn aes_encrypt_block(s: &mut [u8; 16], sb: &[u8; 256]) {
            for(0..16) { i => s[i] = sb[s[i] as usize] }
        }

        pub fn poly1305_verify_bad(got_tag: &[u8; 16], exp_tag: &[u8; 16]) -> Bool {
            if(got_tag == exp_tag) { true } else { false }
        }

        pub fn wallet_zeroize_bad(sk: &mut [u8; 64]) {
            for(0..64) { i => sk[i] = 0u8 }
        }

        pub fn compute_aead_tag(key: &[u8; 32]) -> [u8; 16] {
            let otk = [0u8; 32];
            [0u8; 16]
        }

        pub fn ed25519_verify(pub_key: &Vec<u8>, msg: &Vec<u8>, sig: &Vec<u8>) -> Bool {
            ct_eq(pub_key, pub_key)
        }
        """
        findings = act.analyze_glorious_source("synthetic_leaky.glorious", leaky_src)
        rules = {f.rule_id for f in findings}
        self.assertIn("CT-DIV-SOURCE", rules)
        self.assertIn("CT-SECRET-BRANCH", rules)
        self.assertIn("CT-CACHE-TABLE", rules)
        self.assertIn("CT-NONCT-CMP", rules)
        self.assertIn("CT-ZEROIZE-ELIDABLE", rules)
        self.assertIn("CT-ZEROIZE-MISSING", rules)
        self.assertIn("CRYPTO-EDGE-CHECK", rules)

    def test_clean_constant_time_snippet_has_zero_findings(self) -> None:
        clean_src = """
        const BARRETT_MU_FLOOR_36: u64 = 20642678u64;

        pub fn mul_q(a: i32, b: i32) -> i32 {
            // Comments mentioning x % 3329 or got_tag == exp_tag must be ignored!
            let prod = (a as u64) * (b as u64);
            let q_hat = int_shr(prod * BARRETT_MU_FLOOR_36, 36u64);
            let rem = (prod - q_hat * 3329u64) as u32;
            rem as i32
        }

        pub fn ct_eq_16(a: &[u8; 16], b: &[u8; 16]) -> Bool {
            let mut diff = 0u32;
            for(0..16) { i =>
                diff = int_or(diff, int_xor(a[i] as u32, b[i] as u32))
            };
            diff == 0u32
        }

        pub fn compute_aead_tag_clean(key: &[u8; 32]) -> [u8; 16] {
            let mut otk = [0u8; 32];
            let tag = [0u8; 16];
            zeroize_32(&mut otk);
            tag
        }

        pub fn ed25519_verify(pub_key: &Vec<u8>, msg: &Vec<u8>, sig: &Vec<u8>) -> Bool {
            let small_order = false;
            if(small_order) { false } else { ct_eq(pub_key, pub_key) }
        }
        """
        findings = act.analyze_glorious_source("synthetic_clean.glorious", clean_src)
        self.assertEqual(findings, [], f"Unexpected findings on clean CT snippet: {findings}")

    def test_elf_disassembly_div_detection(self) -> None:
        disasm = """
0000000000401000 <ml_kem_decaps_internal>:
  401000: 48 89 f8              mov    %rdi,%rax
  401003: 48 f7 f6              divq   %rsi
  401006: c3                    ret

0000000000401100 <mul_q>:
  401100: 48 0f af fe           imul   %rsi,%rdi
  401104: 48 c1 ef 24           shr    $0x24,%rdi
  401108: c3                    ret

0000000000401200 <format_decimal_u64>:
  401200: 48 f7 f1              divq   %rcx
  401203: c3                    ret
        """
        findings = act.analyze_elf_disassembly(disasm, binary_label="synthetic.elf")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].rule_id, "CT-DIV-ELF")
        self.assertEqual(findings[0].function, "ml_kem_decaps_internal")

    def test_live_quod_src_scan_runs_cleanly(self) -> None:
        src_dir = AUDIT_DIR.parents[1] / "src"
        findings = act.analyze_directory(src_dir)
        self.assertGreater(len(findings), 0)
        # Confirm key real hazards are caught
        keys = {(f.file, f.function, f.rule_id) for f in findings}
        self.assertIn(("iroh_crypto.glorious", "x25519", "CT-SECRET-BRANCH"), keys)
        self.assertIn(("iroh_crypto.glorious", "ed_scalar_mul", "CT-SECRET-BRANCH"), keys)
        self.assertIn(("iroh_crypto.glorious", "ed25519_verify", "CRYPTO-EDGE-CHECK"), keys)
        self.assertIn(("ml_kem.glorious", "ml_kem_decaps_internal", "CT-ZEROIZE-ELIDABLE"), keys)
        self.assertIn(("wallet.glorious", "wallet_zeroize", "CT-ZEROIZE-ELIDABLE"), keys)


class TestFuzzCorpus(unittest.TestCase):
    def test_all_seven_targets_deterministic(self) -> None:
        self.assertEqual(len(fc.TARGETS), 7)
        for target in fc.TARGETS:
            c1 = fc.generate_target_corpus(target, seed=1337, count=24)
            c2 = fc.generate_target_corpus(target, seed=1337, count=24)
            c3 = fc.generate_target_corpus(target, seed=9999, count=24)
            self.assertEqual(len(c1), 24)
            self.assertEqual(c1, c2, f"Non-deterministic corpus for {target}")
            # Mutated tail must differ across seeds
            self.assertNotEqual([b for _, b in c1], [b for _, b in c3], f"Seed had no effect on {target}")

    def test_materialize_and_manifest_integrity(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "corpus"
            manifest = fc.materialize_corpus(out, seed=42, count_per_target=16)
            mfile = out / "manifest.json"
            self.assertTrue(mfile.is_file())
            loaded = json.loads(mfile.read_text(encoding="utf-8"))
            self.assertEqual(loaded["seed"], 42)
            for target in fc.TARGETS:
                entries = loaded["targets"][target]
                self.assertEqual(len(entries), 16)
                for e in entries:
                    p = out / e["file"]
                    self.assertTrue(p.is_file())
                    raw = p.read_bytes()
                    self.assertEqual(len(raw), e["size"])
                    self.assertEqual(hashlib.sha256(raw).hexdigest(), e["sha256"])

            # Verify run_fuzz_hook detects 0 crashes on clean parser exit and catches crash exit 139
            ok_res = fc.run_fuzz_hook(
                out,
                f"{sys.executable} -c pass {{target}} {{file}}",
                targets=("p2p_frame",),
            )
            self.assertEqual(ok_res["executed"], 16)
            self.assertEqual(ok_res["crash_count"], 0)

            crash_res = fc.run_fuzz_hook(
                out,
                f"{sys.executable} -c raise(SystemExit(139)) {{target}} {{file}}",
                targets=("p2p_frame",),
            )
            self.assertEqual(crash_res["executed"], 16)
            self.assertEqual(crash_res["crash_count"], 16)


if __name__ == "__main__":
    unittest.main()
