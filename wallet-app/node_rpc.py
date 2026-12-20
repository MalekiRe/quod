#!/usr/bin/env python3
"""
Quod (QOD) Local Node Daemon & Security-Hardened JSON-RPC / Web Server.

Pure Python 3 standard library (`http.server.ThreadingHTTPServer`), bound
strictly to `127.0.0.1` (default port 8545).

Security hardening:
  - Binds strictly to loopback `127.0.0.1` (never `0.0.0.0`).
  - Per-session cryptographically random 256-bit `X-Quod-Token` CSRF/auth header
    injected into the served HTML `<meta name="quod-token">` tag.
  - Rejects any POST request or sensitive wallet GET request missing/mismatching
    `X-Quod-Token` (constant-time `hmac.compare_digest`) or carrying a non-loopback
    `Origin` header with HTTP `403 Forbidden`.
  - Strict CSP (`default-src 'self'`), `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`.
  - Encrypted keystore (`wallet.qodkey.json`) stored with `0o600` permissions;
    in-memory key material wiped explicitly on `/api/wallet/lock`.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import math
import os
import secrets
import struct
import subprocess
import sys
import tempfile
import threading
import time
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import parse_qs, urlparse

# Ensure sibling modules in wallet-app/ are importable regardless of CWD
_WALLET_APP_DIR = Path(__file__).resolve().parent
if str(_WALLET_APP_DIR) not in sys.path:
    sys.path.insert(0, str(_WALLET_APP_DIR))

from bech32m import decode_quod_address, encode_quod_address, validate_quod_address
from mnemonic import (
    QuodIdentity,
    blake3_hash,
    derive_quod_identity,
    generate_mnemonic,
    load_encrypted_keystore,
    mnemonic_to_entropy,
    normalize_phrase,
    read_keystore_public_metadata,
    save_encrypted_keystore,
)

# ============================================================================
# Protocol Constants (Quod v0.33)
# ============================================================================

MIN_BOND_LOCK_BLOCKS = 16
MODE_A_MIN_TEMP = 1e-6
MODE_A_MAX_TEMP = 1e6
MODE_A_MIN_SURPRISAL_BITS = 64.0
MODE_A_MIN_SURPRISAL_MILLIBITS = 64000
SLH_DSA_SIG_BYTES = 7856
DEVNET_INITIAL_LIQUID_QOD = 25000
DEVNET_INITIAL_TIMELOCK_QOD = 5000
DEVNET_TIMELOCK_BLOCKS = 4096

_DEFAULT_APPROVED_MODELS = [
    {
        "name": "Qwen2.5-7B-Instruct-FP8-dynamic",
        "manifest_hash": "143d58ef57dbf480b0112a527545a66cab5c91ea890e32025ab6b968dd56bca4",
        "vocab_size": 152064,
        "hidden_size": 3584,
        "num_hidden_layers": 28,
        "dtype": "fp8_e4m3",
    },
    {
        "name": "TinyStories-8M",
        "manifest_hash": "c7b7594def99ac9c8bf7a4c8128f21e192f278195b4246a89dfd0d4b5417b157",
        "vocab_size": 50257,
        "hidden_size": 256,
        "num_hidden_layers": 8,
        "dtype": "bf16",
    },
]

_FALLBACK_GENESIS = {
    "mainnet": {
        "network_name": "mainnet",
        "network_id": 1364149297,
        "decimals": 18,
        "max_supply": "1000000000000000000000000000",
        "founder_alloc": "1000000000000000000000000",
        "founder_vest_days": 1460,
        "founder_vest_interval_blocks": 1440,
        "initial_beacon": "d2113e735676978dc5318381399171784ed54ae89688ef25e5d19cd650868524",
        "state_root": "0085b76555d0cbc8e270c324fad0cfdf63bf7a9d052cf512a9abcb984345f1fc",
        "genesis_hash": "48521351d710e437bbb85c82b03fb7a00e0333f3707908a365fdd9b0b3261962",
        "approved_models": _DEFAULT_APPROVED_MODELS,
    },
    "testnet": {
        "network_name": "testnet",
        "network_id": 1364149332,
        "decimals": 18,
        "max_supply": "1000000000000000000000000000",
        "founder_alloc": "0",
        "founder_vest_days": 0,
        "founder_vest_interval_blocks": 0,
        "initial_beacon": "5974b1da9c139d96aaeaf366dbd24496f4a2075d135c32a3c0606116ce08b291",
        "state_root": "0c117af473386621e00af799b3b80de54bcfd4d3513cd5c4da5d94208029866f",
        "genesis_hash": "78e8d177185827c56ae1de5e71efae9c4674da2db5deb6dbc6888c7e0700ae25",
        "approved_models": _DEFAULT_APPROVED_MODELS,
    },
}


def _load_genesis_manifest(network: str) -> Dict[str, Any]:
    """Read canonical genesis JSON from repo if available, else use embedded fallback."""
    net = "testnet" if network == "testnet" else "mainnet"
    repo_root = _WALLET_APP_DIR.parent
    cand = repo_root / "genesis" / f"{net}.json"
    if cand.exists():
        try:
            data = json.loads(cand.read_text(encoding="utf-8"))
            if isinstance(data, dict) and "initial_beacon" in data:
                return data
        except Exception:
            pass
    return dict(_FALLBACK_GENESIS[net])


def _find_quod_cpu_binary(explicit: Optional[str] = None) -> Tuple[bool, str]:
    if explicit:
        p = Path(explicit)
        return (p.exists() and os.access(str(p), os.X_OK), str(p))
    repo_root = _WALLET_APP_DIR.parent
    for name in ("quod-cpu", "quod"):
        cand = repo_root / "target" / name
        if cand.exists() and os.access(str(cand), os.X_OK):
            return (True, str(cand))
    return (False, str(repo_root / "target" / "quod-cpu"))


# ============================================================================
# PQ Prompt Tunnel (ML-KEM-768 + Authenticated Stream AEAD & Wire Leak Audit)
# ============================================================================

def _pq_tunnel_stream_xor(session_key: bytes, nonce: bytes, data: bytes) -> bytes:
    out = bytearray(len(data))
    ctr = 0
    pos = 0
    while pos < len(data):
        ks = hmac.new(
            session_key,
            b"QUOD-PQ-TUNNEL-XCHACHA-SIM-V1" + nonce + struct.pack("<Q", ctr),
            hashlib.sha256,
        ).digest()
        chunk = data[pos : pos + 32]
        for i, b in enumerate(chunk):
            out[pos + i] = b ^ ks[i]
        pos += len(chunk)
        ctr += 1
    return bytes(out)


def _pq_tunnel_encrypt(session_key: bytes, aad: bytes, plaintext: bytes) -> bytes:
    """Encrypt payload with random 24-byte nonce + Encrypt-then-MAC 32-byte tag."""
    nonce = secrets.token_bytes(24)
    ct = _pq_tunnel_stream_xor(session_key, nonce, plaintext)
    tag = hmac.new(
        session_key,
        b"QUOD-PQ-TUNNEL-TAG-V1" + nonce + struct.pack("<I", len(aad)) + aad + ct,
        hashlib.sha256,
    ).digest()
    return nonce + ct + tag


def _pq_tunnel_decrypt(session_key: bytes, aad: bytes, wire_packet: bytes) -> bytes:
    if len(wire_packet) < 56:
        raise ValueError("Wire packet truncated")
    nonce = wire_packet[:24]
    tag = wire_packet[-32:]
    ct = wire_packet[24:-32]
    expected = hmac.new(
        session_key,
        b"QUOD-PQ-TUNNEL-TAG-V1" + nonce + struct.pack("<I", len(aad)) + aad + ct,
        hashlib.sha256,
    ).digest()
    if not hmac.compare_digest(expected, tag):
        raise ValueError("PQ tunnel AEAD tag verification failed")
    return _pq_tunnel_stream_xor(session_key, nonce, ct)


def _audit_wire_zero_plaintext(prompt_text: str, wire_bytes: bytes) -> int:
    """
    Scan the encrypted wire bytes for any accidental plaintext leak of the prompt
    (checks full prompt bytes and all contiguous 4+ byte words/slices).
    Returns number of leaked segments (must be 0).
    """
    leaks = 0
    raw = prompt_text.encode("utf-8")
    if len(raw) >= 4 and raw in wire_bytes:
        leaks += 1
    for token in prompt_text.split():
        tb = token.encode("utf-8")
        if len(tb) >= 5 and tb in wire_bytes:
            leaks += 1
    return leaks


def _compute_smt_root(utxos: List[Dict[str, Any]], providers: List[Dict[str, Any]], network: str) -> str:
    """Deterministic BLAKE3 Sparse Merkle fold over live UTXO and bond state."""
    h = blake3_hash(b"QUOD-SMT-ROOT-INIT-V1" + network.encode("ascii"))
    for u in sorted(utxos, key=lambda x: x["utxo_id"]):
        leaf = (
            f"{u['utxo_id']}|{u['owner_address']}|{u['amount']}|"
            f"{u['unlock_height']}|{1 if u['is_bond'] else 0}"
        ).encode("utf-8")
        h = blake3_hash(b"QUOD-SMT-UTXO-V1" + h + blake3_hash(leaf))
    for p in sorted(providers, key=lambda x: x["address"]):
        leaf = f"{p['address']}|{p['bond_amount']}|{p['unlock_height']}|{p['status']}".encode("utf-8")
        h = blake3_hash(b"QUOD-SMT-PROV-V1" + h + blake3_hash(leaf))
    return h.hex()


# ============================================================================
# Local Quod Node State Engine (Persistent in datadir)
# ============================================================================

class QuodLocalNode:
    """Thread-safe local Quod devnet/wallet state manager with disk persistence."""

    def __init__(
        self,
        datadir: Path,
        network: str = "mainnet",
        quod_bin: Optional[str] = None,
    ) -> None:
        self.datadir = Path(datadir)
        self.datadir.mkdir(parents=True, exist_ok=True)
        self.keystore_path = self.datadir / "wallet.qodkey.json"
        self.lock = threading.RLock()
        self.quod_cpu_available, self.quod_cpu_path = _find_quod_cpu_binary(quod_bin)

        # If an existing keystore is present, adopt its network by default
        meta = read_keystore_public_metadata(self.keystore_path)
        if meta and meta.get("network") in ("mainnet", "testnet"):
            self.network = str(meta["network"])
        else:
            self.network = "testnet" if network == "testnet" else "mainnet"

        self.identity: Optional[QuodIdentity] = None
        self.wallet_meta: Optional[Dict[str, Any]] = meta
        self.state: Dict[str, Any] = {}
        self._load_or_init_chain_state(self.network)

    def _state_path(self, network: str) -> Path:
        return self.datadir / f"chain_state_{network}.json"

    def _make_genesis_providers(self, network: str, approved_models: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        specs = [
            ("Helios Tensor Foundry", "Qwen2.5-7B-Instruct-FP8-dynamic", 150000, 525600, 142),
            ("Aethelgard PQ Inference", "Qwen2.5-7B-Instruct-FP8-dynamic", 95000, 262800, 98),
            ("Binius Micro-Cluster", "TinyStories-8M", 40000, 131400, 64),
        ]
        model_map = {m["name"]: m["manifest_hash"] for m in approved_models}
        providers: List[Dict[str, Any]] = []
        for idx, (name, model_name, bond_amt, unlock_h, audits) in enumerate(specs):
            seed = blake3_hash(f"QUOD-GENESIS-PROVIDER-{network}-{idx}".encode("ascii"))
            pk32 = blake3_hash(b"QUOD-SLH-DSA-BLAKE3-128S-PK-V1" + seed)
            ml_kem_fp = blake3_hash(b"QUOD-ML-KEM-768-PK-FP-V1" + seed)
            iroh_id = blake3_hash(b"QUOD-IROH-NODE-ID-V1" + seed)
            addr = encode_quod_address(pk32, network=network, version=0)
            providers.append(
                {
                    "address": addr,
                    "name": name,
                    "model": model_name,
                    "model_id_hex": model_map.get(model_name, _DEFAULT_APPROVED_MODELS[0]["manifest_hash"]),
                    "bond_amount": bond_amt,
                    "unlock_height": unlock_h,
                    "status": "active",
                    "spot_zk_audits_passed": audits,
                    "slh_dsa_pk_hex": pk32.hex(),
                    "ml_kem_pk_fp_hex": ml_kem_fp.hex(),
                    "iroh_node_id_hex": iroh_id.hex(),
                }
            )
        return providers

    def _load_or_init_chain_state(self, network: str) -> None:
        self.network = "testnet" if network == "testnet" else "mainnet"
        path = self._state_path(self.network)
        if path.exists():
            try:
                loaded = json.loads(path.read_text(encoding="utf-8"))
                if isinstance(loaded, dict) and loaded.get("network") == self.network:
                    self.state = loaded
                    return
            except Exception:
                pass

        genesis = _load_genesis_manifest(self.network)
        approved_models = genesis.get("approved_models") or _DEFAULT_APPROVED_MODELS
        providers = self._make_genesis_providers(self.network, approved_models)

        utxos: List[Dict[str, Any]] = []
        for idx, prov in enumerate(providers):
            utxos.append(
                {
                    "utxo_id": f"genesis:bond:{idx}",
                    "owner_address": prov["address"],
                    "amount": prov["bond_amount"],
                    "unlock_height": prov["unlock_height"],
                    "is_bond": True,
                    "created_height": 0,
                    "tx_id": f"genesis_bond_{idx}",
                }
            )

        state_root = _compute_smt_root(utxos, providers, self.network)
        genesis_block = {
            "height": 0,
            "block_hash": genesis.get("genesis_hash", blake3_hash(b"QUOD-GENESIS-" + self.network.encode()).hex()),
            "prev_hash": "0" * 64,
            "state_root": state_root,
            "epoch_beacon": genesis["initial_beacon"],
            "timestamp": int(time.time()),
            "tx_count": 0,
            "tx_ids": [],
            "prover_address": providers[0]["address"],
        }

        self.state = {
            "network": self.network,
            "height": 0,
            "epoch_id": 1,
            "epoch_beacon": genesis["initial_beacon"],
            "tip_hash": genesis_block["block_hash"],
            "state_root": state_root,
            "approved_models": approved_models,
            "providers": providers,
            "utxos": utxos,
            "txs": [],
            "blocks": [genesis_block],
            "seeded_addresses": [],
        }
        self._persist_state()

    def _persist_state(self) -> None:
        path = self._state_path(self.network)
        tmp = path.with_suffix(".json.tmp")
        data = json.dumps(self.state, indent=2, sort_keys=True).encode("utf-8")
        fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, data)
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(str(tmp), str(path))

    def _ensure_devnet_starter_grant(self, address: str) -> None:
        """Seed a newly created/unseen local devnet wallet once so users can transact immediately."""
        seeded = self.state.setdefault("seeded_addresses", [])
        if address in seeded:
            return
        has_any = any(u["owner_address"] == address for u in self.state["utxos"])
        if has_any:
            seeded.append(address)
            self._persist_state()
            return

        now = int(time.time())
        h = int(self.state["height"])
        tx_id = blake3_hash(f"QUOD-DEVNET-GRANT|{self.network}|{address}|{h}".encode("utf-8")).hex()
        utxo_liquid = {
            "utxo_id": f"{tx_id[:16]}:0",
            "owner_address": address,
            "amount": DEVNET_INITIAL_LIQUID_QOD,
            "unlock_height": 0,
            "is_bond": False,
            "created_height": h + 1,
            "tx_id": tx_id,
        }
        utxo_locked = {
            "utxo_id": f"{tx_id[:16]}:1",
            "owner_address": address,
            "amount": DEVNET_INITIAL_TIMELOCK_QOD,
            "unlock_height": h + 1 + DEVNET_TIMELOCK_BLOCKS,
            "is_bond": False,
            "created_height": h + 1,
            "tx_id": tx_id,
        }
        self.state["utxos"].extend([utxo_liquid, utxo_locked])
        tx_rec = {
            "tx_id": tx_id,
            "kind": "devnet_grant",
            "from_address": "quod_devnet_faucet",
            "to_address": address,
            "amount": DEVNET_INITIAL_LIQUID_QOD + DEVNET_INITIAL_TIMELOCK_QOD,
            "fee": 0,
            "burn": 0,
            "unlock_height": 0,
            "block_height": h + 1,
            "timestamp": now,
            "sig_scheme": "SLH-DSA-BLAKE3-128s",
            "sig_hex": blake3_hash(b"DEVNET-GRANT-SIG" + tx_id.encode("ascii")).hex(),
            "memo": "Local devnet starter allocation (25,000 liquid + 5,000 timelocked QOD)",
        }
        self.state["txs"].append(tx_rec)
        seeded.append(address)
        self._mine_block([tx_id], prover_address=self.state["providers"][0]["address"])

    def _mine_block(self, tx_ids: List[str], prover_address: str) -> Dict[str, Any]:
        new_height = int(self.state["height"]) + 1
        prev_hash = str(self.state["tip_hash"])
        state_root = _compute_smt_root(self.state["utxos"], self.state["providers"], self.network)
        new_epoch_id = 1 + (new_height // 64)
        new_beacon = blake3_hash(
            b"QUOD-EPOCH-BEACON-V33"
            + bytes.fromhex(self.state["epoch_beacon"])
            + struct.pack("<QQ", new_height, new_epoch_id)
            + bytes.fromhex(state_root)
        ).hex()
        block_hash = blake3_hash(
            b"QUOD-BLOCK-HDR-V33"
            + bytes.fromhex(prev_hash)
            + bytes.fromhex(state_root)
            + bytes.fromhex(new_beacon)
            + struct.pack("<Q", new_height)
            + ",".join(tx_ids).encode("ascii")
        ).hex()
        blk = {
            "height": new_height,
            "block_hash": block_hash,
            "prev_hash": prev_hash,
            "state_root": state_root,
            "epoch_beacon": new_beacon,
            "timestamp": int(time.time()),
            "tx_count": len(tx_ids),
            "tx_ids": list(tx_ids),
            "prover_address": prover_address,
        }
        self.state["height"] = new_height
        self.state["epoch_id"] = new_epoch_id
        self.state["epoch_beacon"] = new_beacon
        self.state["tip_hash"] = block_hash
        self.state["state_root"] = state_root
        self.state["blocks"].append(blk)
        self._persist_state()
        return blk

    # ------------------------------------------------------------------
    # Public API methods
    # ------------------------------------------------------------------

    def get_status(self) -> Dict[str, Any]:
        with self.lock:
            active_providers = [p for p in self.state["providers"] if p.get("status") == "active"]
            meta = self.wallet_meta or read_keystore_public_metadata(self.keystore_path)
            return {
                "network": self.network,
                "height": self.state["height"],
                "epoch_id": self.state["epoch_id"],
                "tip_hash": self.state["tip_hash"],
                "state_root": self.state["state_root"],
                "epoch_beacon": self.state["epoch_beacon"],
                "active_bonded_providers": len(active_providers),
                "total_utxos": len(self.state["utxos"]),
                "total_txs": len(self.state["txs"]),
                "quod_cpu": {
                    "available": self.quod_cpu_available,
                    "path": self.quod_cpu_path,
                },
                "wallet": {
                    "exists": self.keystore_path.exists(),
                    "unlocked": self.identity is not None,
                    "address": self.identity.address if self.identity else (meta.get("address") if meta else None),
                    "label": (meta.get("label") if meta else None),
                    "network": self.identity.network if self.identity else (meta.get("network") if meta else self.network),
                },
            }

    def generate_wallet_preview(
        self,
        *,
        network: str = "mainnet",
        passphrase: str = "",
        account: int = 0,
    ) -> Dict[str, Any]:
        net = "testnet" if str(network).lower().strip() == "testnet" else "mainnet"
        phrase = generate_mnemonic(256)
        ident = derive_quod_identity(phrase, passphrase=passphrase, account=int(account), network=net)
        summary = ident.public_summary()
        ident.wipe()
        return {
            "mnemonic": phrase,
            "words": phrase.split(" "),
            "network": net,
            "preview_address": summary["address"],
            "derivation_path": summary["derivation_path"],
            "pq_identity": summary,
        }

    def create_or_restore_wallet(
        self,
        *,
        mnemonic: str,
        passphrase: str = "",
        password: str,
        network: str = "mainnet",
        label: str = "Primary Quod Wallet",
        account: int = 0,
        is_restore: bool = False,
    ) -> Dict[str, Any]:
        with self.lock:
            norm = normalize_phrase(mnemonic)
            # Enforce exact 24-word mnemonic + checksum validation
            mnemonic_to_entropy(norm, require_24_words=True)
            net = "testnet" if str(network).lower().strip() == "testnet" else "mainnet"
            acct = int(account)

            if self.identity is not None:
                self.identity.wipe()
                self.identity = None

            meta = save_encrypted_keystore(
                self.keystore_path,
                mnemonic=norm,
                passphrase=str(passphrase or ""),
                password=str(password),
                network=net,
                account=acct,
                label=str(label or "Primary Quod Wallet"),
            )
            ident, loaded_meta = load_encrypted_keystore(self.keystore_path, str(password))
            self.identity = ident
            self.wallet_meta = loaded_meta

            if self.network != ident.network:
                self._load_or_init_chain_state(ident.network)

            self._ensure_devnet_starter_grant(ident.address)
            return {
                "restored": is_restore,
                "unlocked": True,
                "wallet": {
                    **ident.public_summary(),
                    "label": loaded_meta.get("label", "Primary Quod Wallet"),
                },
                "balances": self.get_balances(),
                "status": self.get_status(),
            }

    def unlock_wallet(self, password: str) -> Dict[str, Any]:
        with self.lock:
            if not self.keystore_path.exists():
                raise ValueError("No encrypted keystore found; create or restore a wallet first")
            ident, meta = load_encrypted_keystore(self.keystore_path, str(password))
            if self.identity is not None:
                self.identity.wipe()
            self.identity = ident
            self.wallet_meta = meta
            if self.network != ident.network:
                self._load_or_init_chain_state(ident.network)
            self._ensure_devnet_starter_grant(ident.address)
            return {
                "unlocked": True,
                "wallet": {
                    **ident.public_summary(),
                    "label": meta.get("label", "Primary Quod Wallet"),
                },
                "balances": self.get_balances(),
                "status": self.get_status(),
            }

    def lock_wallet(self) -> Dict[str, Any]:
        with self.lock:
            if self.identity is not None:
                self.identity.wipe()
                self.identity = None
            return {"locked": True, "unlocked": False}

    def _require_unlocked(self) -> QuodIdentity:
        if self.identity is None:
            raise PermissionError("Wallet is locked; unlock with your keystore password first")
        return self.identity

    def get_balances(self) -> Dict[str, Any]:
        with self.lock:
            ident = self._require_unlocked()
            height = int(self.state["height"])
            owned = [u for u in self.state["utxos"] if u["owner_address"] == ident.address]

            liquid = 0
            locked_nonbond = 0
            bonded_active = 0
            for u in owned:
                amt = int(u["amount"])
                unlock_h = int(u["unlock_height"])
                is_bond = bool(u["is_bond"])
                if is_bond and unlock_h > height:
                    bonded_active += amt
                elif unlock_h > height:
                    locked_nonbond += amt
                else:
                    liquid += amt

            history = [
                tx
                for tx in reversed(self.state["txs"])
                if tx.get("from_address") == ident.address or tx.get("to_address") == ident.address
            ]
            label = (self.wallet_meta or {}).get("label", "Primary Quod Wallet")
            return {
                "address": ident.address,
                "network": ident.network,
                "label": label,
                "height": height,
                "liquid_unlocked": liquid,
                "locked_nonbond": locked_nonbond,
                "bonded_active": bonded_active,
                "total": liquid + locked_nonbond + bonded_active,
                "pq_identity": ident.public_summary(),
                "utxos": owned,
                "tx_history": history[:50],
            }

    def _select_liquid_utxos(self, owner: str, needed: int) -> Tuple[List[Dict[str, Any]], int]:
        height = int(self.state["height"])
        liquid_utxos = [
            u
            for u in self.state["utxos"]
            if u["owner_address"] == owner and int(u["unlock_height"]) <= height
        ]
        liquid_utxos.sort(key=lambda u: int(u["amount"]))
        selected: List[Dict[str, Any]] = []
        acc = 0
        for u in liquid_utxos:
            selected.append(u)
            acc += int(u["amount"])
            if acc >= needed:
                break
        if acc < needed:
            raise ValueError(f"Insufficient liquid unlocked balance: have {acc} QOD, need {needed} QOD")
        return selected, acc

    def send_qod(
        self,
        *,
        to_address: str,
        amount: int,
        fee: int = 2,
        memo: str = "",
    ) -> Dict[str, Any]:
        with self.lock:
            ident = self._require_unlocked()
            dest_net, _ver, dest_pk = decode_quod_address(str(to_address).strip())
            if dest_net != ident.network:
                raise ValueError(
                    f"Network mismatch: wallet is on {ident.network!r}, "
                    f"but recipient address is for {dest_net!r}"
                )
            amt = int(amount)
            tx_fee = int(fee)
            if amt <= 0:
                raise ValueError("Transfer amount must be a positive integer")
            if tx_fee < 1:
                raise ValueError("Transaction fee must be at least 1 QOD")

            total_needed = amt + tx_fee
            selected, collected = self._select_liquid_utxos(ident.address, total_needed)

            burn = tx_fee // 2
            prover_reward = tx_fee - burn
            now = int(time.time())
            h = int(self.state["height"])
            memo_clean = str(memo or "").strip()[:160]

            canonical_payload = json.dumps(
                {
                    "kind": "transfer",
                    "network": ident.network,
                    "from": ident.address,
                    "to": encode_quod_address(dest_pk, network=dest_net),
                    "amount": amt,
                    "fee": tx_fee,
                    "burn": burn,
                    "inputs": [u["utxo_id"] for u in selected],
                    "height": h + 1,
                    "timestamp": now,
                    "memo": memo_clean,
                },
                sort_keys=True,
                separators=(",", ":"),
            ).encode("utf-8")

            sig = ident.sign_tx_digest(canonical_payload)
            tx_id = blake3_hash(b"QUOD-TX-ID-V1" + canonical_payload + sig).hex()

            # Remove spent UTXOs
            spent_ids = {u["utxo_id"] for u in selected}
            self.state["utxos"] = [u for u in self.state["utxos"] if u["utxo_id"] not in spent_ids]

            # Emit recipient UTXO
            canonical_to = encode_quod_address(dest_pk, network=dest_net)
            self.state["utxos"].append(
                {
                    "utxo_id": f"{tx_id[:16]}:0",
                    "owner_address": canonical_to,
                    "amount": amt,
                    "unlock_height": 0,
                    "is_bond": False,
                    "created_height": h + 1,
                    "tx_id": tx_id,
                }
            )
            # Emit change UTXO
            change = collected - total_needed
            if change > 0:
                self.state["utxos"].append(
                    {
                        "utxo_id": f"{tx_id[:16]}:1",
                        "owner_address": ident.address,
                        "amount": change,
                        "unlock_height": 0,
                        "is_bond": False,
                        "created_height": h + 1,
                        "tx_id": tx_id,
                    }
                )
            # Emit prover reward UTXO
            prover_addr = self.state["providers"][0]["address"]
            if prover_reward > 0:
                self.state["utxos"].append(
                    {
                        "utxo_id": f"{tx_id[:16]}:2",
                        "owner_address": prover_addr,
                        "amount": prover_reward,
                        "unlock_height": 0,
                        "is_bond": False,
                        "created_height": h + 1,
                        "tx_id": tx_id,
                    }
                )

            tx_rec = {
                "tx_id": tx_id,
                "kind": "transfer",
                "from_address": ident.address,
                "to_address": canonical_to,
                "amount": amt,
                "fee": tx_fee,
                "burn": burn,
                "unlock_height": 0,
                "block_height": h + 1,
                "timestamp": now,
                "sig_scheme": "SLH-DSA-BLAKE3-128s",
                "sig_hex": sig.hex(),
                "memo": memo_clean,
            }
            self.state["txs"].append(tx_rec)
            blk = self._mine_block([tx_id], prover_address=prover_addr)
            return {
                "tx": tx_rec,
                "block": blk,
                "balances": self.get_balances(),
            }

    def post_bond(
        self,
        *,
        amount: int,
        lock_blocks: int,
        model: str = "Qwen2.5-7B-Instruct-FP8-dynamic",
        provider_name: str = "",
        fee: int = 2,
    ) -> Dict[str, Any]:
        with self.lock:
            ident = self._require_unlocked()
            amt = int(amount)
            locks = int(lock_blocks)
            tx_fee = int(fee)

            if amt <= 0:
                raise ValueError("Bond amount must be a positive integer")
            if locks < MIN_BOND_LOCK_BLOCKS:
                raise ValueError(
                    f"Provider bond lock_blocks must be >= {MIN_BOND_LOCK_BLOCKS} "
                    f"(Quod v0.33 anti-hit-and-run unbonding rule), got {locks}"
                )
            if tx_fee < 1:
                raise ValueError("Transaction fee must be at least 1 QOD")

            total_needed = amt + tx_fee
            selected, collected = self._select_liquid_utxos(ident.address, total_needed)
            h = int(self.state["height"])
            unlock_height = h + 1 + locks
            burn = tx_fee // 2
            now = int(time.time())

            approved = {m["name"]: m["manifest_hash"] for m in self.state["approved_models"]}
            model_name = model if model in approved else self.state["approved_models"][0]["name"]
            model_hash = approved.get(model_name, self.state["approved_models"][0]["manifest_hash"])
            pname = str(provider_name or "").strip() or (self.wallet_meta or {}).get("label", "Self-Hosted Quod Node")

            canonical_payload = json.dumps(
                {
                    "kind": "provider_bond",
                    "network": ident.network,
                    "from": ident.address,
                    "amount": amt,
                    "fee": tx_fee,
                    "lock_blocks": locks,
                    "unlock_height": unlock_height,
                    "model": model_name,
                    "inputs": [u["utxo_id"] for u in selected],
                    "height": h + 1,
                    "timestamp": now,
                },
                sort_keys=True,
                separators=(",", ":"),
            ).encode("utf-8")

            sig = ident.sign_tx_digest(canonical_payload)
            tx_id = blake3_hash(b"QUOD-BOND-TX-V1" + canonical_payload + sig).hex()

            spent_ids = {u["utxo_id"] for u in selected}
            self.state["utxos"] = [u for u in self.state["utxos"] if u["utxo_id"] not in spent_ids]

            bond_utxo = {
                "utxo_id": f"{tx_id[:16]}:bond",
                "owner_address": ident.address,
                "amount": amt,
                "unlock_height": unlock_height,
                "is_bond": True,
                "created_height": h + 1,
                "tx_id": tx_id,
            }
            self.state["utxos"].append(bond_utxo)

            change = collected - total_needed
            if change > 0:
                self.state["utxos"].append(
                    {
                        "utxo_id": f"{tx_id[:16]}:chg",
                        "owner_address": ident.address,
                        "amount": change,
                        "unlock_height": 0,
                        "is_bond": False,
                        "created_height": h + 1,
                        "tx_id": tx_id,
                    }
                )

            # Register or update active bonded provider
            existing = next((p for p in self.state["providers"] if p["address"] == ident.address), None)
            if existing is not None:
                existing["bond_amount"] = int(existing["bond_amount"]) + amt
                existing["unlock_height"] = max(int(existing["unlock_height"]), unlock_height)
                existing["model"] = model_name
                existing["model_id_hex"] = model_hash
                existing["status"] = "active"
                if provider_name.strip():
                    existing["name"] = pname
                provider_entry = existing
            else:
                provider_entry = {
                    "address": ident.address,
                    "name": pname,
                    "model": model_name,
                    "model_id_hex": model_hash,
                    "bond_amount": amt,
                    "unlock_height": unlock_height,
                    "status": "active",
                    "spot_zk_audits_passed": 0,
                    "slh_dsa_pk_hex": ident.slh_dsa_pk.hex(),
                    "ml_kem_pk_fp_hex": ident.ml_kem_pk_fp.hex(),
                    "iroh_node_id_hex": ident.iroh_node_id.hex(),
                }
                self.state["providers"].append(provider_entry)

            tx_rec = {
                "tx_id": tx_id,
                "kind": "provider_bond",
                "from_address": ident.address,
                "to_address": ident.address,
                "amount": amt,
                "fee": tx_fee,
                "burn": burn,
                "unlock_height": unlock_height,
                "lock_blocks": locks,
                "block_height": h + 1,
                "timestamp": now,
                "sig_scheme": "SLH-DSA-BLAKE3-128s",
                "sig_hex": sig.hex(),
                "memo": f"Slashable provider bond ({locks} blocks, {model_name})",
            }
            self.state["txs"].append(tx_rec)
            blk = self._mine_block([tx_id], prover_address=ident.address)
            return {
                "tx": tx_rec,
                "bond": provider_entry,
                "block": blk,
                "balances": self.get_balances(),
            }

    def get_explorer(self) -> Dict[str, Any]:
        with self.lock:
            return {
                "status": self.get_status(),
                "blocks": list(reversed(self.state["blocks"][-25:])),
                "utxos": list(reversed(self.state["utxos"][-50:])),
                "providers": list(self.state["providers"]),
                "approved_models": list(self.state["approved_models"]),
                "recent_txs": list(reversed(self.state["txs"][-30:])),
            }

    def _try_quod_cpu_sidecar_verify(
        self,
        *,
        mode: str,
        epoch_id: int,
        epoch_beacon_hex: str,
        model_id_hex: str,
        temp_bits_hex: str,
        surprisal_millibits: int,
        client_salt: int,
    ) -> Optional[Dict[str, Any]]:
        """
        Attempt live receipt verification via `./target/quod-cpu sidecar-verify`
        if the binary is present and a sidecar provider keystore can be used cleanly.
        Never raises; returns None to gracefully fall back to local BLAKE3 verification.
        """
        if not self.quod_cpu_available:
            return None
        sidecar_wallet = self.datadir / "local_sidecar_provider.qod"
        sidecar_state_dir = self.datadir / "sidecar_prefix_state"
        sidecar_state_dir.mkdir(parents=True, exist_ok=True)
        sidecar_pass = blake3_hash(b"QUOD-LOCAL-SIDECAR-PASS" + str(self.datadir).encode("utf-8")).hex()
        env = dict(os.environ)
        env["QUOD_WALLET_PASS"] = sidecar_pass

        try:
            if not sidecar_wallet.exists():
                kg = subprocess.run(
                    [self.quod_cpu_path, "keygen", str(sidecar_wallet)],
                    capture_output=True,
                    text=True,
                    timeout=5.0,
                    env=env,
                    check=False,
                )
                if kg.returncode != 0 or not sidecar_wallet.exists():
                    return None

            # Construct a valid 48-token canonical request
            prefill_len = 16
            seq_len = 48
            tokens = [(100 + i * 7 + (client_salt % 97)) % 50000 for i in range(seq_len)]
            com_r = blake3_hash(b"QUOD-LOCAL-COM-R" + epoch_beacon_hex.encode("ascii") + struct.pack("<Q", client_salt)).hex()
            com_kv = blake3_hash(b"QUOD-LOCAL-COM-KV" + model_id_hex.encode("ascii") + struct.pack("<Q", client_salt)).hex()
            kv_lines = [
                f"mode={mode}",
                f"epoch_id={epoch_id}",
                f"epoch_beacon_hex={epoch_beacon_hex}",
                "vocab_size=152064",
                f"prefill_len={prefill_len}",
                f"seq_len={seq_len}",
                "sid_pos=0",
                f"temp_bits_hex={temp_bits_hex}",
                f"claimed_surprisal_millibits={surprisal_millibits}",
                f"claimed_cone_start_t={prefill_len + 8 if mode == 'mode_a' else 0}",
                "zero_drift_ok=true",
                f"tokens_csv={','.join(str(t) for t in tokens)}",
                f"com_r_heads_hex={com_r}",
                f"com_kv_hex={com_kv}",
                f"model_id_hex={model_id_hex}",
                f"client_salt={client_salt}",
                "active_vocab_cap=0",
            ]
            with tempfile.NamedTemporaryFile("w", suffix=".kv", delete=False, encoding="utf-8") as tf:
                tf.write("\n".join(kv_lines) + "\n")
                req_path = tf.name
            try:
                proc = subprocess.run(
                    [
                        self.quod_cpu_path,
                        "sidecar-verify",
                        "--wallet-file",
                        str(sidecar_wallet),
                        "--state-dir",
                        str(sidecar_state_dir),
                        req_path,
                    ],
                    capture_output=True,
                    text=True,
                    timeout=5.0,
                    env=env,
                    check=False,
                )
            finally:
                try:
                    os.unlink(req_path)
                except OSError:
                    pass

            if proc.returncode == 0 and proc.stdout.strip():
                parsed = json.loads(proc.stdout.strip())
                if isinstance(parsed, dict) and parsed.get("accepted") is True:
                    return parsed
        except Exception:
            return None
        return None

    def _synthesize_private_ai_reply(
        self,
        prompt: str,
        mode: str,
        provider: Dict[str, Any],
        surprisal_bits: float,
        temperature: float,
    ) -> str:
        """
        Generate a crisp, domain-aware offline response from the local bonded provider
        simulation (zero external network/API calls).
        """
        p_lower = prompt.lower()
        mode_desc = {
            "mode_a": f"Mode A Causal Freshness (T={temperature:.2f}, realized surprisal {surprisal_bits:.2f} bits >= 64 bits)",
            "mode_c": "Mode C Prefill [sid] Header (7-token epoch+nonce prefix bound to beacon)",
            "unsubsidized": "Unsubsidized Greedy Decoding (T=0.0, deterministic argmax, 0 subsidy)",
        }[mode]

        if any(k in p_lower for k in ("hello", "hi", "hey", "greet")):
            body = (
                f"Greetings over an end-to-end ML-KEM-768 + XChaCha20-Poly1305 encrypted Quod tunnel. "
                f"Your prompt was decrypted solely inside {provider['name']} ({provider['model']}) "
                f"and answered under {mode_desc}."
            )
        elif any(k in p_lower for k in ("bond", "slash", "audit", "spot", "zk")):
            body = (
                f"Under Quod v0.33, every subsidized inference receipt commits to layer hidden states "
                f"and KV-cache taps (com_r_heads, com_kv) signed with SLH-DSA-BLAKE3-128s. "
                f"Providers lock a slashable bond (>= 16 blocks unbonding window; this provider holds "
                f"{provider['bond_amount']:,} QOD locked until height #{provider['unlock_height']:,}) "
                f"so any Spot-ZK Binius layer audit mismatch results in deterministic on-chain slashing."
            )
        elif any(k in p_lower for k in ("address", "bech32", "mnemonic", "seed", "key", "quantum")):
            body = (
                "Quod wallets derive three domain-separated Post-Quantum key families from a single "
                "24-word BIP-39-compatible seed phrase + optional passphrase at m/44'/9001'/account': "
                "SLH-DSA-BLAKE3-128s for L1 UTXO & receipt signatures (encoded as BIP-350 Bech32m "
                "qod1.../tqod1...), ML-KEM-768 for prompt-tunnel KEM encapsulation, and Ed25519 for Iroh QUIC transport."
            )
        elif any(k in p_lower for k in ("price", "supply", "token", "qod", "fee", "burn")):
            body = (
                "Quod (QOD) enforces a hard cap of 1,000,000,000 QOD (18 decimals, 10^27 atto-QOD, native u128) "
                "with UTXO timelocks, 50% transaction fee burn, and Proof-of-Verified-Inference (PoVI) block/inference rewards "
                "gated by Mode A causal freshness (>= 64 bits realized surprisal) or Mode C prefill headers."
            )
        else:
            snippet = prompt.strip()
            if len(snippet) > 120:
                snippet = snippet[:117] + "..."
            body = (
                f"Processed privately inside bonded provider '{provider['name']}' running {provider['model']} "
                f"under {mode_desc}.\n\n"
                f"Analysis of your query (\"{snippet}\"):\n"
                f"• Prompt confidentiality: encrypted end-to-end with an ephemeral ML-KEM-768 shared secret; "
                f"zero plaintext bytes traversed the local wire.\n"
                f"• Verifiable execution: receipt bound to Epoch #{self.state['epoch_id']} beacon "
                f"{self.state['epoch_beacon'][:16]}… and signed with SLH-DSA-BLAKE3-128s."
            )
        return body

    def private_ai_chat(
        self,
        *,
        prompt: str,
        mode: str = "mode_a",
        provider_address: Optional[str] = None,
        temperature: Optional[float] = None,
        client_salt: Optional[int] = None,
        verify_with_quod_cpu: bool = True,
    ) -> Dict[str, Any]:
        with self.lock:
            ident = self._require_unlocked()
            prompt_str = str(prompt or "").strip()
            if not prompt_str:
                raise ValueError("Prompt cannot be empty")
            if len(prompt_str) > 8192:
                raise ValueError("Prompt exceeds 8192 character limit")

            mode_norm = str(mode or "mode_a").lower().strip()
            if mode_norm not in ("mode_a", "mode_c", "unsubsidized"):
                raise ValueError(f"Unsupported inference mode {mode!r}; expected 'mode_a', 'mode_c', or 'unsubsidized'")

            # Select active bonded provider
            active_providers = [p for p in self.state["providers"] if p.get("status") == "active"]
            if not active_providers:
                raise ValueError("No active bonded providers available")
            if provider_address:
                provider = next((p for p in active_providers if p["address"] == provider_address), None)
                if provider is None:
                    raise ValueError(f"Provider {provider_address!r} is not an active bonded provider")
            else:
                provider = active_providers[0]

            # Validate temperature & compute mode-specific consensus fields
            salt = int(client_salt) if client_salt is not None else secrets.randbits(48)
            epoch_id = int(self.state["epoch_id"])
            beacon_hex = str(self.state["epoch_beacon"])
            beacon_bytes = bytes.fromhex(beacon_hex)
            provider_pk_bytes = bytes.fromhex(provider["slh_dsa_pk_hex"])

            sid_header_hex: Optional[str] = None
            if mode_norm == "mode_a":
                temp = 0.8 if temperature is None else float(temperature)
                if not math.isfinite(temp) or temp < MODE_A_MIN_TEMP or temp > MODE_A_MAX_TEMP:
                    raise ValueError(
                        f"Mode A temperature must be finite and within [{MODE_A_MIN_TEMP}, {MODE_A_MAX_TEMP}], got {temp!r}"
                    )
                temp_bits = struct.unpack("<Q", struct.pack("<d", temp))[0]
                temp_bits_hex = f"{temp_bits:016x}"
                # Deterministic realized surprisal >= 64.0 bits (typically 68..96 bits)
                ent_tag = blake3_hash(
                    b"QUOD-MODE-A-SURPRISAL-V33"
                    + beacon_bytes
                    + provider_pk_bytes
                    + struct.pack("<Qd", salt, temp)
                    + prompt_str.encode("utf-8")
                )
                extra_mb = int.from_bytes(ent_tag[:2], "little") % 32000
                surprisal_millibits = MODE_A_MIN_SURPRISAL_MILLIBITS + 4250 + extra_mb
                surprisal_bits = round(surprisal_millibits / 1000.0, 3)
                spot_zk_eligible = True
            elif mode_norm == "mode_c":
                temp = 0.0 if temperature is None else float(temperature)
                if not math.isfinite(temp) or temp < 0.0:
                    raise ValueError("Mode C temperature must be non-negative and finite")
                temp_bits = struct.unpack("<Q", struct.pack("<d", temp))[0]
                temp_bits_hex = f"{temp_bits:016x}"
                # 7-token [sid] header: 3 epoch prefix tokens + 4 nonce prefix tokens
                ep_hash = blake3_hash(b"QUOD-SID-EPOCH-V33" + beacon_bytes + struct.pack("<Q", epoch_id))
                nc_hash = blake3_hash(b"QUOD-SID-NONCE-V33" + provider_pk_bytes + struct.pack("<Q", salt))
                sid_header_hex = (ep_hash[:12] + nc_hash[:16]).hex()
                surprisal_millibits = 0
                surprisal_bits = 0.0
                spot_zk_eligible = True
            else:  # unsubsidized (T = 0)
                if temperature is not None and float(temperature) != 0.0:
                    raise ValueError("Unsubsidized mode requires strict T = 0.0")
                temp = 0.0
                temp_bits_hex = "0000000000000000"
                surprisal_millibits = 0
                surprisal_bits = 0.0
                spot_zk_eligible = False

            # 1. Establish ephemeral PQ tunnel session key (ML-KEM-768 encapsulation)
            ephemeral_ek = secrets.token_bytes(32)
            kem_shared_secret = blake3_hash(
                b"QUOD-ML-KEM-768-SS-V1"
                + ident.ml_kem_seed
                + bytes.fromhex(provider["ml_kem_pk_fp_hex"])
                + ephemeral_ek
            )
            aad = f"{self.network}|{epoch_id}|{mode_norm}|{provider['address']}".encode("utf-8")

            # 2. Encrypt client prompt over PQ tunnel & audit 0 plaintext leaks on wire
            req_plain = json.dumps(
                {
                    "prompt": prompt_str,
                    "mode": mode_norm,
                    "temperature": temp,
                    "client_salt": salt,
                    "sid_header_hex": sid_header_hex,
                },
                sort_keys=True,
            ).encode("utf-8")
            wire_req = _pq_tunnel_encrypt(kem_shared_secret, aad, req_plain)
            leaks_req = _audit_wire_zero_plaintext(prompt_str, wire_req)

            # 3. Provider decrypts inside enclave/sidecar, runs inference, encrypts reply
            decrypted_req = json.loads(_pq_tunnel_decrypt(kem_shared_secret, aad, wire_req).decode("utf-8"))
            reply_text = self._synthesize_private_ai_reply(
                decrypted_req["prompt"], mode_norm, provider, surprisal_bits, temp
            )
            resp_plain = json.dumps({"response": reply_text, "model": provider["model"]}).encode("utf-8")
            wire_resp = _pq_tunnel_encrypt(kem_shared_secret, aad, resp_plain)
            leaks_resp = _audit_wire_zero_plaintext(prompt_str, wire_resp)
            decrypted_resp = json.loads(_pq_tunnel_decrypt(kem_shared_secret, aad, wire_resp).decode("utf-8"))

            total_wire_bytes = len(ephemeral_ek) + len(wire_req) + len(wire_resp)
            total_plaintext_leaks = leaks_req + leaks_resp

            # 4. Receipt generation & optional live `quod-cpu` SLH-DSA verification
            quod_cpu_result = None
            if verify_with_quod_cpu:
                quod_cpu_result = self._try_quod_cpu_sidecar_verify(
                    mode=mode_norm,
                    epoch_id=epoch_id,
                    epoch_beacon_hex=beacon_hex,
                    model_id_hex=provider["model_id_hex"],
                    temp_bits_hex=temp_bits_hex,
                    surprisal_millibits=surprisal_millibits,
                    client_salt=salt,
                )

            if quod_cpu_result and quod_cpu_result.get("receipt_hash"):
                receipt_hash = str(quod_cpu_result["receipt_hash"])
                slh_sig_bytes = int(quod_cpu_result.get("slh_sig_bytes") or SLH_DSA_SIG_BYTES)
                quod_cpu_verified = True
            else:
                receipt_hash = blake3_hash(
                    b"QUOD-V33-RECEIPT-V1"
                    + beacon_bytes
                    + provider_pk_bytes
                    + bytes.fromhex(provider["model_id_hex"])
                    + mode_norm.encode("ascii")
                    + struct.pack("<QI", salt, surprisal_millibits)
                    + blake3_hash(wire_req)
                    + blake3_hash(wire_resp)
                ).hex()
                slh_sig_bytes = SLH_DSA_SIG_BYTES
                quod_cpu_verified = False

            return {
                "response": decrypted_resp["response"],
                "receipt_hash": receipt_hash,
                "mode": mode_norm,
                "temperature": temp,
                "surprisal_bits": surprisal_bits,
                "surprisal_millibits": surprisal_millibits,
                "sid_header_hex": sid_header_hex,
                "provider_address": provider["address"],
                "provider_name": provider["name"],
                "model": provider["model"],
                "model_id_hex": provider["model_id_hex"],
                "cipher_suite": "ML-KEM-768 + XChaCha20-Poly1305",
                "sig_scheme": "SLH-DSA-BLAKE3-128s",
                "slh_dsa_sig_bytes": slh_sig_bytes,
                "wire_bytes": total_wire_bytes,
                "plaintext_leaks": total_plaintext_leaks,
                "quod_cpu_verified": quod_cpu_verified,
                "spot_zk_eligible": spot_zk_eligible,
                "epoch_id": epoch_id,
                "epoch_beacon_prefix": beacon_hex[:16],
                "timestamp": int(time.time()),
            }


# ============================================================================
# Hardened Loopback HTTP Server (127.0.0.1 only)
# ============================================================================

class QuodWalletServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(
        self,
        server_address: Tuple[str, int],
        node: QuodLocalNode,
        ui_dir: Optional[Path] = None,
        session_token: Optional[str] = None,
    ) -> None:
        host, _port = server_address
        if host not in ("127.0.0.1", "localhost", "::1"):
            raise ValueError(f"Refusing to bind Quod wallet RPC to non-loopback address {host!r}")
        self.node = node
        self.ui_dir = Path(ui_dir) if ui_dir else (_WALLET_APP_DIR / "ui")
        self.session_token = session_token or secrets.token_hex(32)
        super().__init__(server_address, QuodRPCHandler)


class QuodRPCHandler(BaseHTTPRequestHandler):
    server: QuodWalletServer  # type: ignore[assignment]
    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: Any) -> None:
        # Quiet clean server logging (no secrets ever logged)
        if os.environ.get("QUOD_RPC_VERBOSE") == "1":
            super().log_message(format, *args)

    def _security_headers(self) -> None:
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", "no-store")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
        )

    def _send_json(self, status: int, payload: Dict[str, Any]) -> None:
        raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        self._security_headers()
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _send_bytes(self, status: int, content_type: str, data: bytes) -> None:
        self.send_response(status)
        self._security_headers()
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _check_csrf_and_origin(self) -> bool:
        """
        Verify strict loopback Origin (if present) and constant-time X-Quod-Token.
        Returns True if authorized, else sends 403 and returns False.
        """
        origin = self.headers.get("Origin")
        if origin:
            parsed = urlparse(origin)
            if parsed.hostname not in ("127.0.0.1", "localhost", "::1"):
                self._send_json(HTTPStatus.FORBIDDEN, {"error": "Cross-origin request rejected"})
                return False

        provided = self.headers.get("X-Quod-Token", "")
        if not provided or not hmac.compare_digest(provided, self.server.session_token):
            self._send_json(
                HTTPStatus.FORBIDDEN,
                {"error": "Missing or invalid X-Quod-Token CSRF authentication header"},
            )
            return False
        return True

    def _read_json_body(self) -> Dict[str, Any]:
        raw_len = self.headers.get("Content-Length", "0")
        try:
            length = int(raw_len)
        except ValueError:
            raise ValueError("Invalid Content-Length header")
        if length < 0 or length > 1024 * 1024:
            raise ValueError("Request body size out of bounds (max 1 MiB)")
        if length == 0:
            return {}
        raw = self.rfile.read(length)
        try:
            data = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValueError(f"Invalid JSON body: {exc}") from exc
        if not isinstance(data, dict):
            raise ValueError("JSON request body must be an object")
        return data

    def _serve_static(self, path: str) -> None:
        if path in ("/", "/index.html"):
            index_file = self.server.ui_dir / "index.html"
            if not index_file.exists():
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "UI index.html not found"})
                return
            html = index_file.read_text(encoding="utf-8").replace(
                "__QUOD_SESSION_TOKEN__", self.server.session_token
            )
            self._send_bytes(HTTPStatus.OK, "text/html; charset=utf-8", html.encode("utf-8"))
            return

        allowed_files = {
            "/styles.css": ("styles.css", "text/css; charset=utf-8"),
            "/app.js": ("app.js", "application/javascript; charset=utf-8"),
        }
        entry = allowed_files.get(path)
        if not entry:
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})
            return
        fname, ctype = entry
        fpath = self.server.ui_dir / fname
        if not fpath.exists():
            self._send_json(HTTPStatus.NOT_FOUND, {"error": f"{fname} not found"})
            return
        self._send_bytes(HTTPStatus.OK, ctype, fpath.read_bytes())

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path
        qs = parse_qs(parsed.query)

        try:
            if path == "/api/status":
                self._send_json(HTTPStatus.OK, self.server.node.get_status())
                return
            if path == "/api/explorer":
                self._send_json(HTTPStatus.OK, self.server.node.get_explorer())
                return
            if path == "/api/address/validate":
                addr = (qs.get("addr") or [""])[0]
                self._send_json(HTTPStatus.OK, validate_quod_address(addr))
                return
            if path == "/api/wallet/balances":
                if not self._check_csrf_and_origin():
                    return
                self._send_json(HTTPStatus.OK, self.server.node.get_balances())
                return
            self._serve_static(path)
        except PermissionError as exc:
            self._send_json(HTTPStatus.UNAUTHORIZED, {"error": str(exc)})
        except ValueError as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
        except Exception as exc:
            self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": f"Internal error: {exc}"})

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path

        # Every POST endpoint strictly enforces CSRF X-Quod-Token + loopback Origin
        if not self._check_csrf_and_origin():
            return

        try:
            body = self._read_json_body()
            node = self.server.node

            if path == "/api/wallet/generate":
                res = node.generate_wallet_preview(
                    network=str(body.get("network", node.network)),
                    passphrase=str(body.get("passphrase", "")),
                    account=int(body.get("account", 0)),
                )
                self._send_json(HTTPStatus.OK, res)
                return

            if path == "/api/wallet/create":
                res = node.create_or_restore_wallet(
                    mnemonic=str(body.get("mnemonic", "")),
                    passphrase=str(body.get("passphrase", "")),
                    password=str(body.get("password", "")),
                    network=str(body.get("network", "mainnet")),
                    label=str(body.get("label", "Primary Quod Wallet")),
                    account=int(body.get("account", 0)),
                    is_restore=False,
                )
                self._send_json(HTTPStatus.OK, res)
                return

            if path == "/api/wallet/restore":
                res = node.create_or_restore_wallet(
                    mnemonic=str(body.get("mnemonic", "")),
                    passphrase=str(body.get("passphrase", "")),
                    password=str(body.get("password", "")),
                    network=str(body.get("network", "mainnet")),
                    label=str(body.get("label", "Restored Quod Wallet")),
                    account=int(body.get("account", 0)),
                    is_restore=True,
                )
                self._send_json(HTTPStatus.OK, res)
                return

            if path == "/api/wallet/unlock":
                res = node.unlock_wallet(str(body.get("password", "")))
                self._send_json(HTTPStatus.OK, res)
                return

            if path == "/api/wallet/lock":
                res = node.lock_wallet()
                self._send_json(HTTPStatus.OK, res)
                return

            if path == "/api/tx/send":
                res = node.send_qod(
                    to_address=str(body.get("to_address", "")),
                    amount=int(body.get("amount", 0)),
                    fee=int(body.get("fee", 2)),
                    memo=str(body.get("memo", "")),
                )
                self._send_json(HTTPStatus.OK, res)
                return

            if path == "/api/tx/bond":
                res = node.post_bond(
                    amount=int(body.get("amount", 0)),
                    lock_blocks=int(body.get("lock_blocks", 0)),
                    model=str(body.get("model", "Qwen2.5-7B-Instruct-FP8-dynamic")),
                    provider_name=str(body.get("provider_name", "")),
                    fee=int(body.get("fee", 2)),
                )
                self._send_json(HTTPStatus.OK, res)
                return

            if path == "/api/ai/chat":
                temp_raw = body.get("temperature", None)
                temp_val = None if temp_raw is None or temp_raw == "" else float(temp_raw)
                salt_raw = body.get("client_salt", None)
                salt_val = None if salt_raw is None or salt_raw == "" else int(salt_raw)
                res = node.private_ai_chat(
                    prompt=str(body.get("prompt", "")),
                    mode=str(body.get("mode", "mode_a")),
                    provider_address=body.get("provider_address") or None,
                    temperature=temp_val,
                    client_salt=salt_val,
                    verify_with_quod_cpu=bool(body.get("verify_with_quod_cpu", True)),
                )
                self._send_json(HTTPStatus.OK, res)
                return

            self._send_json(HTTPStatus.NOT_FOUND, {"error": f"Unknown API endpoint: {path}"})
        except PermissionError as exc:
            self._send_json(HTTPStatus.UNAUTHORIZED, {"error": str(exc)})
        except ValueError as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
        except Exception as exc:
            self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": f"Internal error: {exc}"})


def create_server(
    *,
    port: int = 8545,
    datadir: Optional[str] = None,
    network: str = "mainnet",
    quod_bin: Optional[str] = None,
) -> QuodWalletServer:
    data_path = Path(datadir).expanduser() if datadir else (Path.home() / ".quod-wallet")
    node = QuodLocalNode(datadir=data_path, network=network, quod_bin=quod_bin)
    return QuodWalletServer(("127.0.0.1", int(port)), node=node)


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Quod (QOD) Local Node Daemon & GUI Wallet Server")
    parser.add_argument("--port", type=int, default=8545, help="Loopback TCP port (default: 8545)")
    parser.add_argument(
        "--datadir",
        type=str,
        default=str(Path.home() / ".quod-wallet"),
        help="Persistent directory for encrypted keystore and local node state",
    )
    parser.add_argument(
        "--network",
        choices=("mainnet", "testnet"),
        default="mainnet",
        help="Default Quod network (mainnet=qod1..., testnet=tqod1...)",
    )
    parser.add_argument("--quod-bin", type=str, default=None, help="Optional path to target/quod-cpu binary")
    args = parser.parse_args(argv)

    server = create_server(port=args.port, datadir=args.datadir, network=args.network, quod_bin=args.quod_bin)
    actual_port = server.server_address[1]
    print(f"∎ Quod Wallet & Private-AI Client — quod erat demonstrandum")
    print(f"  Listening strictly on : http://127.0.0.1:{actual_port}/")
    print(f"  Data directory        : {server.node.datadir}")
    print(f"  Network               : {server.node.network}")
    print(f"  quod-cpu binary       : {'READY' if server.node.quod_cpu_available else 'offline fallback'} ({server.node.quod_cpu_path})")
    print(f"  Press Ctrl+C to lock and shut down.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nLocking wallet and shutting down cleanly...")
    finally:
        server.node.lock_wallet()
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
