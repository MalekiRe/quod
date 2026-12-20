#!/usr/bin/env python3
"""
Comprehensive automated test suite for the Quod GUI Wallet, 24-Word Mnemonic,
BIP-350 Bech32m Address Engine, Encrypted Keystore, and Local Node RPC Server.

Run with:
    python3 /home/malek/Projects/quod/wallet-app/test_wallet_app.py
"""

from __future__ import annotations

import json
import os
import re
import stat
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

_WALLET_APP_DIR = Path(__file__).resolve().parent
if str(_WALLET_APP_DIR) not in sys.path:
    sys.path.insert(0, str(_WALLET_APP_DIR))

import bech32m
import mnemonic
import node_rpc
import wordlist_en


# ============================================================================
# Official BIP-350 Test Vectors
# ============================================================================

BIP350_VALID_BECH32M = (
    "A1LQFN3A",
    "a1lqfn3a",
    "an83characterlonghumanreadablepartthatcontainsthetheexcludedcharactersbioandnumber11sg7hg6",
    "abcdef1l7aum6echk45nj3s0wdvt2fg8x9yrzpqzd3ryx",
    "11llllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllludsr8",
    "split1checkupstagehandshakeupstreamerranterredcaperredlc445v",
    "?1v759aa",
)

BIP350_INVALID_BECH32M = (
    "\x201xj0phk",
    "\x7f1g6xzxy",
    "\x801vctc34",
    "an84characterslonghumanreadablepartthatcontainsthetheexcludedcharactersbioandnumber11d6pts4",
    "qyrz8wqd2c9m",
    "1qyrz8wqd2c9m",
    "y1b0jsk6g",
    "lt1igcx5c0",
    "in1muywd",
    "mm1crxm3i",
    "au1s5cgom",
    "M1VUXWEZ",
    "16plkw9",
    "1p2gdwpf",
)

BIP350_VALID_SEGWIT = (
    ("bc", 1, "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0"),
    ("tb", 1, "tb1pqqqqp399et2xygdj5xreqhjjvcmzhxw4aywxecjdzew6hylgvsesf3hn0c"),
    ("bc", 1, "BC1P0XLXVLHEMJA6C4DQV22UAPCTQUPFHLXM9H8Z3K2E72Q4K9HCZ7VQZK5JJ0"),
    ("bc", 1, "bc1pw508d6qejxtdg4y5r3zarvary0c5xw7kw508d6qejxtdg4y5r3zarvary0c5xw7kt5nd6y"),
    ("bc", 16, "BC1SW50QGDZ25J"),
    ("bc", 2, "bc1zw508d6qejxtdg4y5r3zarvaryvaxxpcs"),
    ("bc", 1, "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0"),
)

BIP350_INVALID_SEGWIT = (
    ("bc", "bc10d3s60"),  # v0 with Bech32m checksum in SegWit
    ("bc", "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqh2y7hd"),  # v1 with Bech32 checksum
    ("tb", "tb1z0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqglt7rf"),  # v2 with Bech32 checksum
    ("bc", "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vq5zuyxb"),  # bad checksum
    ("bc", "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7v07qwwzcrf"),  # invalid length
    ("bc", "bc1gmk9yu"),  # invalid witness version 17
)


class TestBech32m(unittest.TestCase):
    def test_bip350_valid_strings(self) -> None:
        for s in BIP350_VALID_BECH32M:
            hrp, data, spec = bech32m.bech32_decode(s)
            self.assertIsNotNone(hrp, f"Expected valid Bech32m: {s!r}")
            self.assertEqual(spec, bech32m.Encoding.BECH32M, f"Expected BECH32M spec for {s!r}")
            assert hrp is not None and data is not None
            reencoded = bech32m.bech32_encode(hrp, data, bech32m.Encoding.BECH32M)
            self.assertEqual(reencoded, s.lower())

    def test_bip350_invalid_strings(self) -> None:
        for s in BIP350_INVALID_BECH32M:
            hrp, data, spec = bech32m.bech32_decode(s)
            self.assertIsNone(hrp, f"Expected invalid Bech32m to fail: {s!r}")
            self.assertIsNone(data)
            self.assertIsNone(spec)

    def test_bip350_segwit_vectors(self) -> None:
        for hrp, expected_ver, addr in BIP350_VALID_SEGWIT:
            ver, prog = bech32m.decode_segwit_address(hrp, addr)
            self.assertEqual(ver, expected_ver, f"Version mismatch for {addr}")
            self.assertIsNotNone(prog)
            assert ver is not None and prog is not None
            reenc = bech32m.encode_segwit_address(hrp, ver, prog)
            self.assertEqual(reenc, addr.lower())

        for hrp, addr in BIP350_INVALID_SEGWIT:
            ver, prog = bech32m.decode_segwit_address(hrp, addr)
            self.assertIsNone(ver, f"Expected invalid BIP-350 vector to fail: {addr}")
            self.assertIsNone(prog)

    def test_quod_address_roundtrip_and_strict_rejection(self) -> None:
        pk = bytes(range(32))
        main_addr = bech32m.encode_quod_address(pk, network="mainnet")
        test_addr = bech32m.encode_quod_address(pk, network="testnet")

        self.assertTrue(main_addr.startswith("qod1"))
        self.assertTrue(test_addr.startswith("tqod1"))

        net_m, ver_m, pk_m = bech32m.decode_quod_address(main_addr)
        self.assertEqual((net_m, ver_m, pk_m), ("mainnet", 0, pk))

        net_t, ver_t, pk_t = bech32m.decode_quod_address(test_addr)
        self.assertEqual((net_t, ver_t, pk_t), ("testnet", 0, pk))

        # All-uppercase canonical form is allowed by BIP-350, mixed-case MUST fail
        self.assertEqual(bech32m.decode_quod_address(main_addr.upper()), ("mainnet", 0, pk))
        mixed = main_addr[:4].upper() + main_addr[4:]
        with self.assertRaises(ValueError):
            bech32m.decode_quod_address(mixed)

        # Every single-character mutation in payload/checksum MUST fail cleanly
        for pos in range(4, len(main_addr)):
            orig = main_addr[pos]
            alt = "q" if orig != "q" else "p"
            tampered = main_addr[:pos] + alt + main_addr[pos + 1 :]
            with self.assertRaises(ValueError, msg=f"1-char typo at pos {pos} was not rejected"):
                bech32m.decode_quod_address(tampered)

        # Wrong HRP rejected
        data5 = [0] + (bech32m.convertbits(pk, 8, 5, pad=True) or [])
        bad_hrp_addr = bech32m.bech32_encode("bc", data5, bech32m.Encoding.BECH32M)
        with self.assertRaises(ValueError):
            bech32m.decode_quod_address(bad_hrp_addr)

        # Legacy Bech32 v1 checksum MUST be rejected for Quod addresses
        legacy_bech32 = bech32m.bech32_encode("qod", data5, bech32m.Encoding.BECH32)
        with self.assertRaises(ValueError):
            bech32m.decode_quod_address(legacy_bech32)

        # Wrong key length MUST be rejected
        with self.assertRaises(ValueError):
            bech32m.encode_quod_address(b"\x00" * 20, network="mainnet")
        short_data5 = [0] + (bech32m.convertbits(b"\x00" * 20, 8, 5, pad=True) or [])
        short_addr = bech32m.bech32_encode("qod", short_data5, bech32m.Encoding.BECH32M)
        with self.assertRaises(ValueError):
            bech32m.decode_quod_address(short_addr)


class TestMnemonicAndKeystore(unittest.TestCase):
    def test_wordlist_properties(self) -> None:
        self.assertEqual(len(wordlist_en.WORDLIST), 2048)
        self.assertEqual(len(set(wordlist_en.WORDLIST)), 2048)
        self.assertEqual(list(wordlist_en.WORDLIST), sorted(wordlist_en.WORDLIST))
        self.assertEqual(len(set(w[:4] for w in wordlist_en.WORDLIST)), 2048)
        self.assertEqual(wordlist_en.verify_wordlist_integrity(), wordlist_en.WORDLIST_SHA256)

    def test_24_word_mnemonic_checksum_and_tamper_rejection(self) -> None:
        phrase = mnemonic.generate_mnemonic(256)
        words = phrase.split(" ")
        self.assertEqual(len(words), 24)
        self.assertTrue(mnemonic.validate_mnemonic(phrase, require_24_words=True))

        # Round-trip entropy
        ent = mnemonic.mnemonic_to_entropy(phrase, require_24_words=True)
        self.assertEqual(len(ent), 32)
        self.assertEqual(mnemonic.entropy_to_mnemonic(ent), phrase)

        # Unknown word rejected
        bad_words = list(words)
        bad_words[3] = "notarealwordxyz"
        self.assertFalse(mnemonic.validate_mnemonic(" ".join(bad_words)))

        # 1-word swap to another valid wordlist word MUST fail 8-bit checksum
        # (Try up to 5 words to guarantee non-colliding 1/256 checksum flip)
        rejected = 0
        for alt_idx in range(5):
            cand = wordlist_en.WORDLIST[alt_idx]
            if cand == words[-1]:
                continue
            tampered = list(words)
            tampered[-1] = cand
            if not mnemonic.validate_mnemonic(" ".join(tampered)):
                rejected += 1
        self.assertGreaterEqual(rejected, 3)

        # Wrong word count rejected when require_24_words=True
        with self.assertRaises(ValueError):
            mnemonic.mnemonic_to_entropy(" ".join(words[:12]), require_24_words=True)

    def test_passphrase_and_account_determinism(self) -> None:
        phrase = mnemonic.generate_mnemonic(256)

        id1 = mnemonic.derive_quod_identity(phrase, passphrase="quod-sovereign-passphrase", account=0, network="mainnet")
        id2 = mnemonic.derive_quod_identity(phrase, passphrase="quod-sovereign-passphrase", account=0, network="mainnet")
        id_diff_pass = mnemonic.derive_quod_identity(phrase, passphrase="different-passphrase", account=0, network="mainnet")
        id_no_pass = mnemonic.derive_quod_identity(phrase, passphrase="", account=0, network="mainnet")
        id_acct1 = mnemonic.derive_quod_identity(phrase, passphrase="quod-sovereign-passphrase", account=1, network="mainnet")
        id_testnet = mnemonic.derive_quod_identity(phrase, passphrase="quod-sovereign-passphrase", account=0, network="testnet")

        # Exact determinism
        self.assertEqual(id1.address, id2.address)
        self.assertEqual(id1.slh_dsa_pk, id2.slh_dsa_pk)
        self.assertEqual(id1.ml_kem_pk_fp, id2.ml_kem_pk_fp)
        self.assertEqual(id1.iroh_node_id, id2.iroh_node_id)
        self.assertEqual(id1.derivation_path, "m/44'/9001'/0'")

        # Passphrase changes all keys & address
        self.assertNotEqual(id1.address, id_diff_pass.address)
        self.assertNotEqual(id1.address, id_no_pass.address)
        self.assertNotEqual(id1.ml_kem_pk_fp, id_diff_pass.ml_kem_pk_fp)
        self.assertNotEqual(id1.iroh_node_id, id_diff_pass.iroh_node_id)

        # Account index changes all keys & address
        self.assertNotEqual(id1.address, id_acct1.address)
        self.assertEqual(id_acct1.derivation_path, "m/44'/9001'/1'")

        # Testnet shares same underlying SLH-DSA pubkey hash with tqod1... HRP
        self.assertEqual(id1.slh_dsa_pk, id_testnet.slh_dsa_pk)
        self.assertTrue(id_testnet.address.startswith("tqod1"))

        # Wipe zeroes private buffers
        id1.wipe()
        self.assertEqual(id1.slh_dsa_seed, b"\x00" * 32)
        self.assertEqual(id1.ml_kem_seed, b"\x00" * 32)
        self.assertEqual(id1.iroh_ed25519_seed, b"\x00" * 32)

    def test_encrypted_keystore_permissions_and_tamper_detection(self) -> None:
        phrase = mnemonic.generate_mnemonic(256)
        passphrase = "my-25th-word"
        password = "correct-horse-battery-staple"
        expected = mnemonic.derive_quod_identity(phrase, passphrase=passphrase, network="mainnet")

        with tempfile.TemporaryDirectory() as tmpdir:
            ks_path = Path(tmpdir) / "wallet.qodkey.json"
            mnemonic.save_encrypted_keystore(
                ks_path,
                mnemonic=phrase,
                passphrase=passphrase,
                password=password,
                network="mainnet",
                label="Vault Zero",
            )

            # Strict 0o600 permissions
            mode = stat.S_IMODE(os.stat(ks_path).st_mode)
            self.assertEqual(mode, 0o600, f"Expected 0o600 keystore permissions, got {oct(mode)}")

            # Raw mnemonic and raw private seed MUST NOT appear on disk
            raw_text = ks_path.read_text(encoding="utf-8")
            self.assertNotIn(phrase, raw_text)
            self.assertNotIn(passphrase, raw_text)
            self.assertNotIn(expected.slh_dsa_seed.hex(), raw_text)
            self.assertNotIn(expected.ml_kem_seed.hex(), raw_text)

            # Correct password unlocks exact identity
            loaded, meta = mnemonic.load_encrypted_keystore(ks_path, password)
            self.assertEqual(loaded.address, expected.address)
            self.assertEqual(loaded.slh_dsa_pk, expected.slh_dsa_pk)
            self.assertEqual(loaded.ml_kem_pk_fp, expected.ml_kem_pk_fp)
            self.assertEqual(loaded.iroh_node_id, expected.iroh_node_id)
            self.assertEqual(meta["label"], "Vault Zero")
            loaded.wipe()

            # Wrong password rejected
            with self.assertRaises(ValueError):
                mnemonic.load_encrypted_keystore(ks_path, "wrong-password-123")

            # 1-byte ciphertext tamper rejected via EtM MAC
            doc = json.loads(raw_text)
            ct = bytearray.fromhex(doc["crypto"]["ciphertext"])
            ct[0] ^= 0x01
            doc["crypto"]["ciphertext"] = ct.hex()
            tampered_path = Path(tmpdir) / "tampered_ct.qodkey.json"
            tampered_path.write_text(json.dumps(doc), encoding="utf-8")
            with self.assertRaises(ValueError):
                mnemonic.load_encrypted_keystore(tampered_path, password)

            # Metadata (AAD) tamper rejected via EtM MAC
            doc2 = json.loads(raw_text)
            doc2["label"] = "Evil Tampered Label"
            tampered_aad_path = Path(tmpdir) / "tampered_aad.qodkey.json"
            tampered_aad_path.write_text(json.dumps(doc2), encoding="utf-8")
            with self.assertRaises(ValueError):
                mnemonic.load_encrypted_keystore(tampered_aad_path, password)

        expected.wipe()


class TestLiveNodeRPCServer(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.datadir = Path(self._tmp.name) / "datadir"
        self.server = node_rpc.create_server(port=0, datadir=str(self.datadir), network="mainnet")
        self.port = self.server.server_address[1]
        self.base_url = f"http://127.0.0.1:{self.port}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2.0)
        self._tmp.cleanup()

    def _http(
        self,
        method: str,
        path: str,
        body: Optional[Dict[str, Any]] = None,
        headers: Optional[Dict[str, str]] = None,
    ) -> Tuple[int, Dict[str, str], bytes]:
        url = self.base_url + path
        req_headers = dict(headers or {})
        data = None
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            req_headers.setdefault("Content-Type", "application/json")
        req = urllib.request.Request(url, data=data, headers=req_headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=10.0) as resp:
                return resp.status, dict(resp.headers.items()), resp.read()
        except urllib.error.HTTPError as err:
            try:
                return err.code, dict(err.headers.items()), err.read()
            finally:
                err.close()

    def test_full_end_to_end_wallet_rpc_and_security(self) -> None:
        # 1. Static UI served cleanly with injected session token & zero external CDNs
        code, hdrs, html_bytes = self._http("GET", "/")
        self.assertEqual(code, 200)
        html = html_bytes.decode("utf-8")
        self.assertIn("quod erat demonstrandum", html)
        self.assertNotIn("https://", html)
        self.assertNotIn("http://", html)
        m = re.search(r'<meta name="quod-token" content="([0-9a-f]{64})">', html)
        self.assertIsNotNone(m, "Session X-Quod-Token was not injected into index.html")
        assert m is not None
        token = m.group(1)
        self.assertEqual(token, self.server.session_token)

        code_css, _, css_bytes = self._http("GET", "/styles.css")
        self.assertEqual(code_css, 200)
        self.assertIn(b"#F6F4EF", css_bytes)

        code_js, _, js_bytes = self._http("GET", "/app.js")
        self.assertEqual(code_js, 200)
        self.assertIn(b"X-Quod-Token", js_bytes)

        # 2. CSRF / Origin security enforcement
        code_no_tok, _, _ = self._http("POST", "/api/wallet/generate", {"network": "mainnet"})
        self.assertEqual(code_no_tok, 403, "POST without X-Quod-Token must be rejected with 403")

        code_bad_tok, _, _ = self._http(
            "POST", "/api/wallet/generate", {"network": "mainnet"}, headers={"X-Quod-Token": "0" * 64}
        )
        self.assertEqual(code_bad_tok, 403)

        code_bad_origin, _, _ = self._http(
            "POST",
            "/api/wallet/generate",
            {"network": "mainnet"},
            headers={"X-Quod-Token": token, "Origin": "https://attacker.example"},
        )
        self.assertEqual(code_bad_origin, 403)

        code_bal_notok, _, _ = self._http("GET", "/api/wallet/balances")
        self.assertEqual(code_bal_notok, 403)

        auth = {"X-Quod-Token": token}

        # 3. Generate 24-word seed phrase & preview address
        code, _, raw = self._http(
            "POST",
            "/api/wallet/generate",
            {"network": "mainnet", "passphrase": "monograph-passphrase"},
            headers=auth,
        )
        self.assertEqual(code, 200)
        gen = json.loads(raw)
        self.assertEqual(len(gen["words"]), 24)
        self.assertTrue(gen["preview_address"].startswith("qod1"))

        # 4. Create encrypted wallet
        code, _, raw = self._http(
            "POST",
            "/api/wallet/create",
            {
                "mnemonic": gen["mnemonic"],
                "passphrase": "monograph-passphrase",
                "password": "test-keystore-password",
                "network": "mainnet",
                "label": "Test Vault",
            },
            headers=auth,
        )
        self.assertEqual(code, 200)
        created = json.loads(raw)
        self.assertEqual(created["wallet"]["address"], gen["preview_address"])
        self.assertEqual(created["balances"]["liquid_unlocked"], node_rpc.DEVNET_INITIAL_LIQUID_QOD)
        self.assertEqual(created["balances"]["locked_nonbond"], node_rpc.DEVNET_INITIAL_TIMELOCK_QOD)

        # Verify 0o600 keystore file
        ks_file = self.datadir / "wallet.qodkey.json"
        self.assertEqual(stat.S_IMODE(os.stat(ks_file).st_mode), 0o600)

        # 5. Lock & verify balances blocked while locked, then unlock
        code, _, _ = self._http("POST", "/api/wallet/lock", {}, headers=auth)
        self.assertEqual(code, 200)
        code, _, _ = self._http("GET", "/api/wallet/balances", headers=auth)
        self.assertEqual(code, 401)

        code, _, _ = self._http("POST", "/api/wallet/unlock", {"password": "wrong-password"}, headers=auth)
        self.assertEqual(code, 400)

        code, _, raw = self._http("POST", "/api/wallet/unlock", {"password": "test-keystore-password"}, headers=auth)
        self.assertEqual(code, 200)
        unlocked = json.loads(raw)
        self.assertEqual(unlocked["wallet"]["address"], gen["preview_address"])

        # 6. Restore exact same mnemonic + passphrase via live HTTP POST /api/wallet/restore on a fresh server!
        fresh_dir = Path(self._tmp.name) / "restore_datadir"
        restore_srv = node_rpc.create_server(port=0, datadir=str(fresh_dir), network="mainnet")
        restore_port = restore_srv.server_address[1]
        restore_thr = threading.Thread(target=restore_srv.serve_forever, daemon=True)
        restore_thr.start()
        try:
            r_url = f"http://127.0.0.1:{restore_port}/api/wallet/restore"
            r_req = urllib.request.Request(
                r_url,
                data=json.dumps(
                    {
                        "mnemonic": gen["mnemonic"],
                        "passphrase": "monograph-passphrase",
                        "password": "new-restore-password",
                        "network": "mainnet",
                        "label": "Restored Vault",
                    }
                ).encode("utf-8"),
                headers={
                    "Content-Type": "application/json",
                    "X-Quod-Token": restore_srv.session_token,
                },
                method="POST",
            )
            with urllib.request.urlopen(r_req, timeout=10.0) as r_resp:
                self.assertEqual(r_resp.status, 200)
                restored = json.loads(r_resp.read())
            self.assertTrue(restored["restored"])
            self.assertEqual(restored["wallet"]["address"], created["wallet"]["address"])
            self.assertEqual(restored["wallet"]["slh_dsa_pk_hex"], created["wallet"]["slh_dsa_pk_hex"])
            self.assertEqual(restored["wallet"]["ml_kem_pk_fp_hex"], created["wallet"]["ml_kem_pk_fp_hex"])
            self.assertEqual(restored["wallet"]["iroh_node_id_hex"], created["wallet"]["iroh_node_id_hex"])
        finally:
            restore_srv.shutdown()
            restore_srv.server_close()
            restore_thr.join(timeout=2.0)

        # 7. Live Bech32m address validation endpoint
        recipient_pk = bytes([0x42] * 32)
        recipient_addr = bech32m.encode_quod_address(recipient_pk, network="mainnet")
        code, _, raw = self._http("GET", f"/api/address/validate?addr={urllib.parse.quote(recipient_addr)}")
        self.assertEqual(code, 200)
        val_ok = json.loads(raw)
        self.assertTrue(val_ok["valid"])
        self.assertEqual(val_ok["network"], "mainnet")

        bad_recipient = recipient_addr[:-1] + ("q" if recipient_addr[-1] != "q" else "p")
        code, _, raw = self._http("GET", f"/api/address/validate?addr={urllib.parse.quote(bad_recipient)}")
        self.assertEqual(code, 200)
        self.assertFalse(json.loads(raw)["valid"])

        # 8. Send QOD transaction (invalid address rejected, valid transfer succeeds)
        code, _, _ = self._http(
            "POST",
            "/api/tx/send",
            {"to_address": bad_recipient, "amount": 500, "fee": 2},
            headers=auth,
        )
        self.assertEqual(code, 400)

        code, _, raw = self._http(
            "POST",
            "/api/tx/send",
            {"to_address": recipient_addr, "amount": 1200, "fee": 4, "memo": "Test transfer"},
            headers=auth,
        )
        self.assertEqual(code, 200)
        sent = json.loads(raw)
        self.assertEqual(sent["tx"]["amount"], 1200)
        self.assertEqual(sent["tx"]["burn"], 2)
        self.assertEqual(
            sent["balances"]["liquid_unlocked"],
            node_rpc.DEVNET_INITIAL_LIQUID_QOD - 1204,
        )

        # 9. Post provider bond: lock_blocks < 16 MUST fail, >= 16 MUST succeed
        code, _, raw = self._http(
            "POST",
            "/api/tx/bond",
            {"amount": 5000, "lock_blocks": 15, "model": "Qwen2.5-7B-Instruct-FP8-dynamic"},
            headers=auth,
        )
        self.assertEqual(code, 400, "Provider bond with lock_blocks < 16 must be rejected")
        self.assertIn("16", json.loads(raw)["error"])

        code, _, raw = self._http(
            "POST",
            "/api/tx/bond",
            {
                "amount": 5000,
                "lock_blocks": 16,
                "model": "Qwen2.5-7B-Instruct-FP8-dynamic",
                "provider_name": "Sovereign Test Node",
            },
            headers=auth,
        )
        self.assertEqual(code, 200)
        bonded = json.loads(raw)
        self.assertEqual(bonded["balances"]["bonded_active"], 5000)
        self.assertEqual(bonded["tx"]["unlock_height"], bonded["block"]["height"] + 16)

        # 10. Explorer reflects new blocks, UTXOs, and newly bonded provider
        code, _, raw = self._http("GET", "/api/explorer")
        self.assertEqual(code, 200)
        explorer = json.loads(raw)
        self.assertGreaterEqual(explorer["status"]["height"], 3)
        self.assertTrue(
            any(p["address"] == created["wallet"]["address"] and p["bond_amount"] == 5000 for p in explorer["providers"])
        )

        # 11. Private AI Chat across all 3 modes with 0 plaintext wire leaks!
        secret_prompt = "SuperSecretProprietaryAlphaQuery2026 about Spot-ZK bond slashing"
        code, _, raw = self._http(
            "POST",
            "/api/ai/chat",
            {"prompt": secret_prompt, "mode": "mode_a", "temperature": 0.85},
            headers=auth,
        )
        self.assertEqual(code, 200)
        chat_a = json.loads(raw)
        self.assertEqual(chat_a["mode"], "mode_a")
        self.assertGreaterEqual(chat_a["surprisal_bits"], 64.0)
        self.assertEqual(chat_a["plaintext_leaks"], 0)
        self.assertGreater(chat_a["wire_bytes"], 100)
        self.assertTrue(chat_a["spot_zk_eligible"])
        self.assertEqual(len(chat_a["receipt_hash"]), 64)

        # Mode A with invalid temperature (0.0) rejected
        code, _, _ = self._http(
            "POST",
            "/api/ai/chat",
            {"prompt": "hello", "mode": "mode_a", "temperature": 0.0},
            headers=auth,
        )
        self.assertEqual(code, 400)

        # Mode C Prefill [sid] header
        code, _, raw = self._http(
            "POST",
            "/api/ai/chat",
            {"prompt": "Explain Quod Mode C prefill header", "mode": "mode_c"},
            headers=auth,
        )
        self.assertEqual(code, 200)
        chat_c = json.loads(raw)
        self.assertEqual(chat_c["mode"], "mode_c")
        self.assertTrue(chat_c["sid_header_hex"])
        self.assertEqual(chat_c["plaintext_leaks"], 0)

        # Unsubsidized T = 0
        code, _, raw = self._http(
            "POST",
            "/api/ai/chat",
            {"prompt": "Deterministic greedy query", "mode": "unsubsidized", "temperature": 0.0},
            headers=auth,
        )
        self.assertEqual(code, 200)
        chat_u = json.loads(raw)
        self.assertEqual(chat_u["mode"], "unsubsidized")
        self.assertEqual(chat_u["temperature"], 0.0)
        self.assertEqual(chat_u["surprisal_bits"], 0.0)
        self.assertFalse(chat_u["spot_zk_eligible"])
        self.assertEqual(chat_u["plaintext_leaks"], 0)

        # 12. Disk persistence check: fresh QuodLocalNode on same datadir preserves state
        reloaded = node_rpc.QuodLocalNode(datadir=self.datadir, network="mainnet")
        reloaded.unlock_wallet("test-keystore-password")
        re_bal = reloaded.get_balances()
        self.assertEqual(re_bal["address"], created["wallet"]["address"])
        self.assertEqual(re_bal["bonded_active"], 5000)
        self.assertEqual(re_bal["liquid_unlocked"], bonded["balances"]["liquid_unlocked"])
        reloaded.lock_wallet()


if __name__ == "__main__":
    unittest.main(verbosity=2)
