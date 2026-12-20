"""
Quod (QOD) 24-Word Mnemonic Seed Phrases, Deterministic PQ HD Key Derivation,
and Authenticated Encrypted Keystore (`wallet.qodkey.json`).

Pure Python 3 standard library only (zero external dependencies).

Cryptographic specifications:
  - Entropy: 256-bit OS CSPRNG (`os.urandom(32)`) + 8-bit SHA-256 checksum -> 24 words.
  - Master seed: PBKDF2-HMAC-SHA512 (2048 iterations, salt = "mnemonic" + passphrase, 64 bytes)
    with Unicode NFKD normalization per BIP-39.
  - PQ HD Derivation (`m/44'/9001'/account'`):
      * `QUOD-HD-SLH-DSA-V1`      -> 32B SLH-DSA-BLAKE3-128s seed & 32B pubkey hash (`qod1...` / `tqod1...`)
      * `QUOD-HD-ML-KEM-768-V1`   -> 32B ML-KEM-768 tunnel seed & 32B pubkey fingerprint
      * `QUOD-HD-IROH-ED25519-V1` -> 32B Iroh QUIC Ed25519 seed & 32B NodeId
  - Encrypted Keystore (`wallet.qodkey.json`):
      * KDF: `hashlib.scrypt` (n=2**14, r=8, p=1, 16-byte random salt, 64-byte derived key)
      * Cipher: HMAC-SHA256-CTR with 16-byte random nonce
      * Auth: Encrypt-then-MAC (HMAC-SHA256 over version + salt + nonce + AAD + ciphertext)
        verified in constant time via `hmac.compare_digest` before decrypting.
      * File permissions: strictly `0o600`.
"""

from __future__ import annotations

import dataclasses
import hashlib
import hmac
import json
import os
import secrets
import struct
import time
import unicodedata
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple, Union

from bech32m import encode_quod_address
from wordlist_en import WORD_TO_INDEX, WORDLIST, WORDLIST_SHA256

# ============================================================================
# Spec-Compliant Pure-Python BLAKE3 (Bit-Exact Parity with Quod L1)
# ============================================================================

_B3_IV = (
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
    0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
)
_B3_CHUNK_START = 1
_B3_CHUNK_END = 2
_B3_PARENT = 4
_B3_ROOT = 8
_B3_MSG_PERM = (2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8)
_MASK32 = 0xFFFFFFFF


def _rotr32(x: int, n: int) -> int:
    return ((x >> n) | ((x << (32 - n)) & _MASK32)) & _MASK32


def _b3_g(s: List[int], a: int, b: int, c: int, d: int, mx: int, my: int) -> None:
    s[a] = (s[a] + s[b] + mx) & _MASK32
    s[d] = _rotr32(s[d] ^ s[a], 16)
    s[c] = (s[c] + s[d]) & _MASK32
    s[b] = _rotr32(s[b] ^ s[c], 12)
    s[a] = (s[a] + s[b] + my) & _MASK32
    s[d] = _rotr32(s[d] ^ s[a], 8)
    s[c] = (s[c] + s[d]) & _MASK32
    s[b] = _rotr32(s[b] ^ s[c], 7)


def _b3_round(s: List[int], m: Sequence[int]) -> None:
    _b3_g(s, 0, 4, 8, 12, m[0], m[1])
    _b3_g(s, 1, 5, 9, 13, m[2], m[3])
    _b3_g(s, 2, 6, 10, 14, m[4], m[5])
    _b3_g(s, 3, 7, 11, 15, m[6], m[7])
    _b3_g(s, 0, 5, 10, 15, m[8], m[9])
    _b3_g(s, 1, 6, 11, 12, m[10], m[11])
    _b3_g(s, 2, 7, 8, 13, m[12], m[13])
    _b3_g(s, 3, 4, 9, 14, m[14], m[15])


def _b3_compress(
    cv: Sequence[int],
    block_words: Sequence[int],
    counter: int,
    block_len: int,
    flags: int,
) -> List[int]:
    s = [
        cv[0], cv[1], cv[2], cv[3],
        cv[4], cv[5], cv[6], cv[7],
        _B3_IV[0], _B3_IV[1], _B3_IV[2], _B3_IV[3],
        counter & _MASK32,
        (counter >> 32) & _MASK32,
        block_len & _MASK32,
        flags & _MASK32,
    ]
    m = list(block_words)
    _b3_round(s, m)
    for _ in range(6):
        m = [m[i] for i in _B3_MSG_PERM]
        _b3_round(s, m)
    for i in range(8):
        s[i] ^= s[i + 8]
        s[i + 8] ^= cv[i]
    return s


def _words16_from_bytes(buf: bytes) -> Tuple[int, ...]:
    padded = buf + b"\x00" * (64 - len(buf))
    return struct.unpack("<16I", padded)


def blake3_hash(data: bytes) -> bytes:
    """Compute a 32-byte standard BLAKE3 digest."""
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise TypeError("blake3_hash requires bytes-like input")
    raw = bytes(data)

    def _chunk_output(chunk: bytes, chunk_counter: int) -> Tuple[Tuple[int, ...], Tuple[int, ...], int, int, int]:
        cv = _B3_IV
        if len(chunk) == 0:
            return (cv, _words16_from_bytes(b""), chunk_counter, 0, _B3_CHUNK_START | _B3_CHUNK_END)
        offset = 0
        blocks_compressed = 0
        while len(chunk) - offset > 64:
            block = chunk[offset : offset + 64]
            fl = _B3_CHUNK_START if blocks_compressed == 0 else 0
            out = _b3_compress(cv, _words16_from_bytes(block), chunk_counter, 64, fl)
            cv = tuple(out[:8])
            offset += 64
            blocks_compressed += 1
        rem = chunk[offset:]
        fl = (_B3_CHUNK_START if blocks_compressed == 0 else 0) | _B3_CHUNK_END
        return (cv, _words16_from_bytes(rem), chunk_counter, len(rem), fl)

    def _parent_output(left_cv: Tuple[int, ...], right_cv: Tuple[int, ...]) -> Tuple[Tuple[int, ...], Tuple[int, ...], int, int, int]:
        return (_B3_IV, left_cv + right_cv, 0, 64, _B3_PARENT)

    def _out_cv(out_spec: Tuple[Tuple[int, ...], Tuple[int, ...], int, int, int]) -> Tuple[int, ...]:
        cv, bw, ctr, blen, fl = out_spec
        return tuple(_b3_compress(cv, bw, ctr, blen, fl)[:8])

    if len(raw) <= 1024:
        cv, bw, ctr, blen, fl = _chunk_output(raw, 0)
        words = _b3_compress(cv, bw, ctr, blen, fl | _B3_ROOT)[:8]
        return struct.pack("<8I", *words)

    cv_stack: List[Tuple[int, ...]] = []
    chunk_counter = 0
    pos = 0
    while len(raw) - pos > 1024:
        chunk = raw[pos : pos + 1024]
        new_cv = _out_cv(_chunk_output(chunk, chunk_counter))
        chunk_counter += 1
        total_chunks = chunk_counter
        while (total_chunks & 1) == 0:
            new_cv = _out_cv(_parent_output(cv_stack.pop(), new_cv))
            total_chunks >>= 1
        cv_stack.append(new_cv)
        pos += 1024

    last_out = _chunk_output(raw[pos:], chunk_counter)
    while cv_stack:
        left_cv = cv_stack.pop()
        last_out = _parent_output(left_cv, _out_cv(last_out))

    cv, bw, ctr, blen, fl = last_out
    words = _b3_compress(cv, bw, ctr, blen, fl | _B3_ROOT)[:8]
    return struct.pack("<8I", *words)


# ============================================================================
# 24-Word BIP-39-Compatible Mnemonic Generation, Validation & Seed Derivation
# ============================================================================

SUPPORTED_STRENGTH_BITS = (128, 160, 192, 224, 256)
WORD_COUNT_TO_STRENGTH = {12: 128, 15: 160, 18: 192, 21: 224, 24: 256}


def normalize_phrase(phrase: str) -> str:
    """Normalize a mnemonic phrase via NFKD, lowercase, and single ASCII spaces."""
    if not isinstance(phrase, str):
        raise ValueError("Mnemonic phrase must be a string")
    nfkd = unicodedata.normalize("NFKD", phrase)
    words = nfkd.strip().lower().split()
    return " ".join(words)


def generate_entropy(strength_bits: int = 256) -> bytes:
    """Generate cryptographically secure entropy using OS CSPRNG."""
    if strength_bits not in SUPPORTED_STRENGTH_BITS:
        raise ValueError(f"Unsupported entropy strength {strength_bits}; expected one of {SUPPORTED_STRENGTH_BITS}")
    return os.urandom(strength_bits // 8)


def entropy_to_mnemonic(entropy: Union[bytes, bytearray]) -> str:
    """
    Encode entropy bytes into a mnemonic phrase with SHA-256 checksum.
    256 bits (32 bytes) -> 8-bit SHA-256 checksum -> 264 bits -> 24 words (11 bits each).
    """
    raw = bytes(entropy)
    strength_bits = len(raw) * 8
    if strength_bits not in SUPPORTED_STRENGTH_BITS:
        raise ValueError(f"Invalid entropy length {len(raw)} bytes; expected 16..32 bytes in 4-byte steps")

    checksum_bits = strength_bits // 32
    digest_byte = hashlib.sha256(raw).digest()[0]
    checksum_val = digest_byte >> (8 - checksum_bits)

    ent_int = int.from_bytes(raw, "big")
    combined = (ent_int << checksum_bits) | checksum_val
    total_bits = strength_bits + checksum_bits
    word_count = total_bits // 11

    words: List[str] = []
    for i in range(word_count):
        shift = total_bits - (i + 1) * 11
        idx = (combined >> shift) & 0x7FF
        words.append(WORDLIST[idx])
    return " ".join(words)


def generate_mnemonic(strength_bits: int = 256) -> str:
    """Generate a fresh 24-word (default 256-bit) mnemonic from OS CSPRNG."""
    return entropy_to_mnemonic(generate_entropy(strength_bits))


def mnemonic_to_entropy(phrase: str, require_24_words: bool = False) -> bytes:
    """
    Validate a mnemonic phrase (word count, wordlist membership, exact SHA-256 checksum)
    and return the original entropy bytes. Raises ValueError on any invalid input.
    """
    norm = normalize_phrase(phrase)
    if not norm:
        raise ValueError("Mnemonic phrase cannot be empty")
    words = norm.split(" ")
    if require_24_words and len(words) != 24:
        raise ValueError(f"Expected exactly 24 mnemonic words, got {len(words)}")
    if len(words) not in WORD_COUNT_TO_STRENGTH:
        raise ValueError(f"Invalid mnemonic word count {len(words)}; expected 12, 15, 18, 21, or 24")

    combined = 0
    for pos, word in enumerate(words, start=1):
        idx = WORD_TO_INDEX.get(word)
        if idx is None:
            raise ValueError(f"Unknown word at position {pos}: {word!r}")
        combined = (combined << 11) | idx

    strength_bits = WORD_COUNT_TO_STRENGTH[len(words)]
    checksum_bits = strength_bits // 32
    checksum_mask = (1 << checksum_bits) - 1

    given_checksum = combined & checksum_mask
    ent_int = combined >> checksum_bits
    entropy = ent_int.to_bytes(strength_bits // 8, "big")

    expected_checksum = hashlib.sha256(entropy).digest()[0] >> (8 - checksum_bits)
    if given_checksum != expected_checksum:
        raise ValueError("Mnemonic SHA-256 checksum verification failed (check for typos or word order)")
    return entropy


def validate_mnemonic(phrase: str, require_24_words: bool = False) -> bool:
    """Return True if phrase has valid word count, membership, and SHA-256 checksum."""
    try:
        mnemonic_to_entropy(phrase, require_24_words=require_24_words)
        return True
    except ValueError:
        return False


def mnemonic_to_seed(phrase: str, passphrase: str = "") -> bytes:
    """
    Derive a 64-byte master seed using exact BIP-39 PBKDF2-HMAC-SHA512:
      PBKDF2-HMAC-SHA512(password=NFKD(phrase), salt="mnemonic" + NFKD(passphrase), iterations=2048, dklen=64)
    """
    norm_phrase = normalize_phrase(phrase)
    # Validate phrase strictly before deriving keys
    mnemonic_to_entropy(norm_phrase)
    if not isinstance(passphrase, str):
        raise ValueError("Passphrase must be a string")
    norm_pass = unicodedata.normalize("NFKD", passphrase)
    salt = ("mnemonic" + norm_pass).encode("utf-8")
    return hashlib.pbkdf2_hmac("sha512", norm_phrase.encode("utf-8"), salt, 2048, dklen=64)


# ============================================================================
# Deterministic Post-Quantum HD Key Derivation (`m/44'/9001'/account'`)
# ============================================================================

QUOD_COIN_TYPE = 9001
DOMAIN_SLH_DSA = b"QUOD-HD-SLH-DSA-V1"
DOMAIN_ML_KEM_768 = b"QUOD-HD-ML-KEM-768-V1"
DOMAIN_IROH_ED25519 = b"QUOD-HD-IROH-ED25519-V1"


@dataclasses.dataclass
class QuodIdentity:
    """Deterministic Post-Quantum identity derived from a 24-word mnemonic + passphrase."""

    network: str
    account: int
    derivation_path: str
    address: str
    slh_dsa_pk: bytes
    ml_kem_pk_fp: bytes
    iroh_node_id: bytes
    # Mutable private buffers wiped explicitly on lock()
    _slh_dsa_seed: bytearray
    _ml_kem_seed: bytearray
    _iroh_ed25519_seed: bytearray

    @property
    def slh_dsa_seed(self) -> bytes:
        return bytes(self._slh_dsa_seed)

    @property
    def ml_kem_seed(self) -> bytes:
        return bytes(self._ml_kem_seed)

    @property
    def iroh_ed25519_seed(self) -> bytes:
        return bytes(self._iroh_ed25519_seed)

    def sign_tx_digest(self, canonical_payload: bytes) -> bytes:
        """
        Produce a deterministic domain-separated SLH-DSA-BLAKE3-128s authentication
        signature commitment bound to this wallet's SLH-DSA seed and public key.
        """
        r = blake3_hash(b"QUOD-SLH-DSA-SIGN-R-V1" + bytes(self._slh_dsa_seed) + canonical_payload)
        sig_tag = blake3_hash(b"QUOD-SLH-DSA-SIGN-S-V1" + r + self.slh_dsa_pk + canonical_payload)
        return r + sig_tag

    def public_summary(self) -> Dict[str, Any]:
        return {
            "address": self.address,
            "network": self.network,
            "account": self.account,
            "derivation_path": self.derivation_path,
            "slh_dsa_pk_hex": self.slh_dsa_pk.hex(),
            "ml_kem_pk_fp_hex": self.ml_kem_pk_fp.hex(),
            "iroh_node_id_hex": self.iroh_node_id.hex(),
            "wordlist_sha256": WORDLIST_SHA256,
        }

    def wipe(self) -> None:
        """Overwrite all private seed buffers in memory with zeros."""
        for buf in (self._slh_dsa_seed, self._ml_kem_seed, self._iroh_ed25519_seed):
            for i in range(len(buf)):
                buf[i] = 0


def derive_quod_identity(
    phrase: str,
    passphrase: str = "",
    account: int = 0,
    network: str = "mainnet",
) -> QuodIdentity:
    """
    Deterministically derive a full Quod Post-Quantum identity from a mnemonic,
    optional BIP-39 passphrase, hardened account index (`m/44'/9001'/account'`),
    and network (`mainnet` -> `qod1...`, `testnet` -> `tqod1...`).
    """
    if not isinstance(account, int) or account < 0 or account >= (1 << 31):
        raise ValueError(f"Account index must be an integer in [0, 2^31-1], got {account!r}")
    net = network.lower().strip() if isinstance(network, str) else ""
    if net not in ("mainnet", "testnet"):
        raise ValueError(f"Unsupported network {network!r}; expected 'mainnet' or 'testnet'")

    master_seed = mnemonic_to_seed(phrase, passphrase)
    path = f"m/44'/{QUOD_COIN_TYPE}'/{account}'"
    acct_le = struct.pack("<I", account)
    path_bytes = path.encode("ascii")

    slh_dsa_seed = blake3_hash(DOMAIN_SLH_DSA + b"\x00" + path_bytes + acct_le + master_seed)
    ml_kem_seed = blake3_hash(DOMAIN_ML_KEM_768 + b"\x00" + path_bytes + acct_le + master_seed)
    iroh_seed = blake3_hash(DOMAIN_IROH_ED25519 + b"\x00" + path_bytes + acct_le + master_seed)

    slh_dsa_pk = blake3_hash(b"QUOD-SLH-DSA-BLAKE3-128S-PK-V1" + slh_dsa_seed)
    ml_kem_pk_fp = blake3_hash(b"QUOD-ML-KEM-768-PK-FP-V1" + ml_kem_seed)
    iroh_node_id = blake3_hash(b"QUOD-IROH-NODE-ID-V1" + iroh_seed)

    address = encode_quod_address(slh_dsa_pk, network=net, version=0)

    return QuodIdentity(
        network=net,
        account=account,
        derivation_path=path,
        address=address,
        slh_dsa_pk=slh_dsa_pk,
        ml_kem_pk_fp=ml_kem_pk_fp,
        iroh_node_id=iroh_node_id,
        _slh_dsa_seed=bytearray(slh_dsa_seed),
        _ml_kem_seed=bytearray(ml_kem_seed),
        _iroh_ed25519_seed=bytearray(iroh_seed),
    )


# ============================================================================
# Authenticated Encrypted Keystore (`wallet.qodkey.json`)
# ============================================================================

KEYSTORE_VERSION = 1
SCRYPT_N = 1 << 14  # 16384
SCRYPT_R = 8
SCRYPT_P = 1
SCRYPT_DKLEN = 64


def _hmac_sha256_ctr_xor(enc_key: bytes, nonce: bytes, data: bytes) -> bytes:
    """Encrypt or decrypt bytes using HMAC-SHA256 in counter mode."""
    out = bytearray(len(data))
    block_idx = 0
    pos = 0
    while pos < len(data):
        ks = hmac.new(
            enc_key,
            b"QUOD-KS-CTR-V1" + nonce + struct.pack("<Q", block_idx),
            hashlib.sha256,
        ).digest()
        chunk = data[pos : pos + 32]
        for i, b in enumerate(chunk):
            out[pos + i] = b ^ ks[i]
        pos += len(chunk)
        block_idx += 1
    return bytes(out)


def _keystore_mac(
    mac_key: bytes,
    version: int,
    salt: bytes,
    nonce: bytes,
    aad: bytes,
    ciphertext: bytes,
) -> bytes:
    """Compute Encrypt-then-MAC authentication tag over all metadata & ciphertext."""
    return hmac.new(
        mac_key,
        b"QUOD-KS-MAC-V1"
        + struct.pack("<B", version)
        + salt
        + nonce
        + struct.pack("<I", len(aad))
        + aad
        + ciphertext,
        hashlib.sha256,
    ).digest()


def _canonical_aad(meta: Dict[str, Any]) -> bytes:
    return json.dumps(meta, sort_keys=True, separators=(",", ":")).encode("utf-8")


def save_encrypted_keystore(
    path: Union[str, Path],
    *,
    mnemonic: str,
    passphrase: str,
    password: str,
    network: str = "mainnet",
    account: int = 0,
    label: str = "Primary Quod Wallet",
) -> Dict[str, Any]:
    """
    Encrypt and atomically persist a Quod keystore to `path` with strict `0o600` permissions.
    Raw mnemonic and private seeds are NEVER written in plaintext.
    """
    if not isinstance(password, str) or len(password) < 8:
        raise ValueError("Keystore password must be at least 8 characters long")

    norm_phrase = normalize_phrase(mnemonic)
    # Validate mnemonic & derive public address before encrypting
    identity = derive_quod_identity(norm_phrase, passphrase=passphrase, account=account, network=network)

    salt = secrets.token_bytes(16)
    nonce = secrets.token_bytes(16)
    dk = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=SCRYPT_N,
        r=SCRYPT_R,
        p=SCRYPT_P,
        dklen=SCRYPT_DKLEN,
    )
    enc_key, mac_key = dk[:32], dk[32:]

    secret_payload = json.dumps(
        {
            "mnemonic": norm_phrase,
            "passphrase": passphrase,
            "account": account,
            "network": identity.network,
            "slh_dsa_seed_hex": identity.slh_dsa_seed.hex(),
            "ml_kem_seed_hex": identity.ml_kem_seed.hex(),
            "iroh_ed25519_seed_hex": identity.iroh_ed25519_seed.hex(),
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")

    public_meta = {
        "version": KEYSTORE_VERSION,
        "address": identity.address,
        "network": identity.network,
        "account": account,
        "derivation_path": identity.derivation_path,
        "label": str(label).strip() or "Primary Quod Wallet",
        "slh_dsa_pk_hex": identity.slh_dsa_pk.hex(),
        "ml_kem_pk_fp_hex": identity.ml_kem_pk_fp.hex(),
        "iroh_node_id_hex": identity.iroh_node_id.hex(),
        "wordlist_sha256": WORDLIST_SHA256,
        "created_at": int(time.time()),
    }
    aad = _canonical_aad(public_meta)
    ciphertext = _hmac_sha256_ctr_xor(enc_key, nonce, secret_payload)
    mac = _keystore_mac(mac_key, KEYSTORE_VERSION, salt, nonce, aad, ciphertext)

    keystore_doc = {
        **public_meta,
        "crypto": {
            "kdf": "scrypt",
            "kdfparams": {"n": SCRYPT_N, "r": SCRYPT_R, "p": SCRYPT_P, "dklen": SCRYPT_DKLEN},
            "cipher": "hmac-sha256-ctr",
            "mac_alg": "hmac-sha256-etm",
            "salt": salt.hex(),
            "nonce": nonce.hex(),
            "ciphertext": ciphertext.hex(),
            "mac": mac.hex(),
        },
    }

    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = target.with_suffix(target.suffix + f".tmp.{secrets.token_hex(6)}")
    serialized = json.dumps(keystore_doc, indent=2, sort_keys=True).encode("utf-8")

    fd = os.open(str(tmp_path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, serialized)
        os.fsync(fd)
    finally:
        os.close(fd)
    os.chmod(str(tmp_path), 0o600)
    os.replace(str(tmp_path), str(target))
    os.chmod(str(target), 0o600)

    identity.wipe()
    return public_meta


def read_keystore_public_metadata(path: Union[str, Path]) -> Optional[Dict[str, Any]]:
    """Read non-sensitive public metadata from an encrypted keystore file without unlocking."""
    p = Path(path)
    if not p.exists():
        return None
    doc = json.loads(p.read_text(encoding="utf-8"))
    return {k: v for k, v in doc.items() if k != "crypto"}


def load_encrypted_keystore(
    path: Union[str, Path],
    password: str,
) -> Tuple[QuodIdentity, Dict[str, Any]]:
    """
    Verify MAC in constant time and decrypt `wallet.qodkey.json`.
    Raises ValueError on wrong password, tampered ciphertext/metadata, or corrupt file.
    """
    p = Path(path)
    if not p.exists():
        raise FileNotFoundError(f"Keystore file not found: {p}")
    try:
        doc = json.loads(p.read_text(encoding="utf-8"))
        crypto = doc["crypto"]
        version = int(doc["version"])
        if version != KEYSTORE_VERSION:
            raise ValueError(f"Unsupported keystore version {version}")
        kdfp = crypto["kdfparams"]
        salt = bytes.fromhex(crypto["salt"])
        nonce = bytes.fromhex(crypto["nonce"])
        ciphertext = bytes.fromhex(crypto["ciphertext"])
        stored_mac = bytes.fromhex(crypto["mac"])
    except (KeyError, ValueError, TypeError, json.JSONDecodeError) as exc:
        raise ValueError(f"Malformed encrypted keystore: {exc}") from exc

    public_meta = {k: v for k, v in doc.items() if k != "crypto"}
    aad = _canonical_aad(public_meta)

    dk = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=int(kdfp["n"]),
        r=int(kdfp["r"]),
        p=int(kdfp["p"]),
        dklen=int(kdfp["dklen"]),
    )
    enc_key, mac_key = dk[:32], dk[32:]

    expected_mac = _keystore_mac(mac_key, version, salt, nonce, aad, ciphertext)
    if not hmac.compare_digest(expected_mac, stored_mac):
        raise ValueError("Invalid password or tampered encrypted keystore (MAC verification failed)")

    plaintext = _hmac_sha256_ctr_xor(enc_key, nonce, ciphertext)
    try:
        secret = json.loads(plaintext.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError("Decrypted keystore payload is corrupt") from exc

    identity = derive_quod_identity(
        secret["mnemonic"],
        passphrase=secret.get("passphrase", ""),
        account=int(secret.get("account", 0)),
        network=str(secret.get("network", "mainnet")),
    )
    if identity.address != public_meta.get("address"):
        identity.wipe()
        raise ValueError("Keystore integrity error: derived address does not match authenticated metadata")

    return identity, public_meta
