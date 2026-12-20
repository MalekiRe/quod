"""
Exact BIP-350 Bech32m address encoding and decoding for Quod (QOD).

Specification:
  - BIP-350 Bech32m constant: BECH32M_CONST = 0x2bc830a3
  - Quod Mainnet HRP: "qod"  -> qod1...
  - Quod Testnet HRP: "tqod" -> tqod1...
  - Witness/version byte: 0 (SLH-DSA-BLAKE3-128s 32-byte public key hash)

Pure Python 3 standard library only (zero external dependencies).
"""

from __future__ import annotations

from enum import Enum
from typing import Dict, Iterable, List, Optional, Tuple, Union

CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
CHARSET_MAP = {c: i for i, c in enumerate(CHARSET)}

BECH32_CONST = 1
BECH32M_CONST = 0x2BC830A3

MAINNET_HRP = "qod"
TESTNET_HRP = "tqod"
QUOD_WITNESS_VERSION = 0
QUOD_PUBKEY_LEN = 32

_HRP_TO_NETWORK = {
    MAINNET_HRP: "mainnet",
    TESTNET_HRP: "testnet",
}
_NETWORK_TO_HRP = {
    "mainnet": MAINNET_HRP,
    "testnet": TESTNET_HRP,
}

_GENERATOR = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)


class Encoding(Enum):
    """Bech32/Bech32m encoding variant per BIP-173 / BIP-350."""

    BECH32 = 1
    BECH32M = 2


def bech32_polymod(values: Iterable[int]) -> int:
    """Compute the Bech32/Bech32m BCH polymod checksum value."""
    chk = 1
    for value in values:
        top = chk >> 25
        chk = ((chk & 0x1FFFFFF) << 5) ^ value
        for i in range(5):
            chk ^= _GENERATOR[i] if ((top >> i) & 1) else 0
    return chk


def bech32_hrp_expand(hrp: str) -> List[int]:
    """Expand the human-readable part into values for checksum computation."""
    return [ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp]


def bech32_verify_checksum(hrp: str, data: List[int]) -> Optional[Encoding]:
    """Verify checksum and return Encoding.BECH32, Encoding.BECH32M, or None."""
    const = bech32_polymod(bech32_hrp_expand(hrp) + data)
    if const == BECH32_CONST:
        return Encoding.BECH32
    if const == BECH32M_CONST:
        return Encoding.BECH32M
    return None


def bech32_create_checksum(hrp: str, data: List[int], spec: Encoding = Encoding.BECH32M) -> List[int]:
    """Compute the 6-value checksum for HRP and 5-bit data payload."""
    values = bech32_hrp_expand(hrp) + data
    const = BECH32M_CONST if spec == Encoding.BECH32M else BECH32_CONST
    polymod = bech32_polymod(values + [0, 0, 0, 0, 0, 0]) ^ const
    return [(polymod >> 5 * (5 - i)) & 31 for i in range(6)]


def bech32_encode(hrp: str, data: List[int], spec: Encoding = Encoding.BECH32M) -> str:
    """Encode an HRP and 5-bit data values into a Bech32/Bech32m string."""
    if not hrp or len(hrp) > 83:
        raise ValueError("Invalid HRP length")
    if any(ord(x) < 33 or ord(x) > 126 for x in hrp):
        raise ValueError("Invalid ASCII character in HRP")
    hrp_lower = hrp.lower()
    if any(d < 0 or d > 31 for d in data):
        raise ValueError("Data values must be 5-bit integers (0..31)")
    combined = data + bech32_create_checksum(hrp_lower, data, spec)
    encoded = hrp_lower + "1" + "".join(CHARSET[d] for d in combined)
    if len(encoded) > 90:
        raise ValueError("Encoded Bech32m string exceeds 90-character BIP-350 limit")
    return encoded


def bech32_decode(bech: str) -> Tuple[Optional[str], Optional[List[int]], Optional[Encoding]]:
    """
    Validate a Bech32/Bech32m string and return (hrp, data, spec).
    Returns (None, None, None) on any format, case, length, or checksum error.
    """
    if not isinstance(bech, str) or not bech:
        return (None, None, None)
    if any(ord(x) < 33 or ord(x) > 126 for x in bech):
        return (None, None, None)
    # BIP-173/BIP-350: mixed case is strictly forbidden
    if bech.lower() != bech and bech.upper() != bech:
        return (None, None, None)
    bech_lower = bech.lower()
    pos = bech_lower.rfind("1")
    if pos < 1 or pos + 7 > len(bech_lower) or len(bech_lower) > 90:
        return (None, None, None)
    hrp = bech_lower[:pos]
    data_part = bech_lower[pos + 1 :]
    data: List[int] = []
    for ch in data_part:
        val = CHARSET_MAP.get(ch)
        if val is None:
            return (None, None, None)
        data.append(val)
    spec = bech32_verify_checksum(hrp, data)
    if spec is None:
        return (None, None, None)
    return (hrp, data[:-6], spec)


def convertbits(data: Iterable[int], frombits: int, tobits: int, pad: bool = True) -> Optional[List[int]]:
    """General power-of-2 base conversion per BIP-173 / BIP-350."""
    acc = 0
    bits = 0
    ret: List[int] = []
    maxv = (1 << tobits) - 1
    max_acc = (1 << (frombits + tobits - 1)) - 1
    for value in data:
        if value < 0 or (value >> frombits):
            return None
        acc = ((acc << frombits) | value) & max_acc
        bits += frombits
        while bits >= tobits:
            bits -= tobits
            ret.append((acc >> bits) & maxv)
    if pad:
        if bits:
            ret.append((acc << (tobits - bits)) & maxv)
    elif bits >= frombits or ((acc << (tobits - bits)) & maxv):
        return None
    return ret


def decode_segwit_address(hrp: str, addr: str) -> Tuple[Optional[int], Optional[bytes]]:
    """
    Standard BIP-173 / BIP-350 SegWit address decoder (for BIP-350 vector verification).
    Version 0 uses Bech32; versions 1..16 use Bech32m.
    """
    hrpgot, data, spec = bech32_decode(addr)
    if hrpgot != hrp or data is None or len(data) == 0:
        return (None, None)
    witver = data[0]
    if witver > 16:
        return (None, None)
    decoded = convertbits(data[1:], 5, 8, pad=False)
    if decoded is None or len(decoded) < 2 or len(decoded) > 40:
        return (None, None)
    if witver == 0 and len(decoded) not in (20, 32):
        return (None, None)
    if (witver == 0 and spec != Encoding.BECH32) or (witver != 0 and spec != Encoding.BECH32M):
        return (None, None)
    return (witver, bytes(decoded))


def encode_segwit_address(hrp: str, witver: int, witprog: bytes) -> Optional[str]:
    """Standard BIP-173 / BIP-350 SegWit address encoder (for BIP-350 vector verification)."""
    if witver < 0 or witver > 16:
        return None
    if len(witprog) < 2 or len(witprog) > 40:
        return None
    if witver == 0 and len(witprog) not in (20, 32):
        return None
    spec = Encoding.BECH32 if witver == 0 else Encoding.BECH32M
    converted = convertbits(witprog, 8, 5, pad=True)
    if converted is None:
        return None
    ret = bech32_encode(hrp, [witver] + converted, spec)
    if decode_segwit_address(hrp, ret) == (None, None):
        return None
    return ret


def encode_quod_address(
    pubkey32: Union[bytes, bytearray],
    network: str = "mainnet",
    version: int = QUOD_WITNESS_VERSION,
) -> str:
    """
    Encode a 32-byte Quod SLH-DSA-BLAKE3-128s public key hash as a BIP-350 Bech32m address.

    - Mainnet HRP: "qod"  -> qod1...
    - Testnet HRP: "tqod" -> tqod1...
    - Always uses BECH32M_CONST (0x2bc830a3).
    """
    if not isinstance(pubkey32, (bytes, bytearray)):
        raise ValueError("pubkey32 must be bytes or bytearray")
    raw = bytes(pubkey32)
    if len(raw) != QUOD_PUBKEY_LEN:
        raise ValueError(f"Quod public key must be exactly {QUOD_PUBKEY_LEN} bytes, got {len(raw)}")
    net = network.lower().strip() if isinstance(network, str) else ""
    if net not in _NETWORK_TO_HRP:
        raise ValueError(f"Unsupported Quod network {network!r}; expected 'mainnet' or 'testnet'")
    if not isinstance(version, int) or version < 0 or version > 16:
        raise ValueError(f"Invalid witness version {version!r}; expected 0..16")

    hrp = _NETWORK_TO_HRP[net]
    data5 = convertbits(raw, 8, 5, pad=True)
    if data5 is None:
        raise ValueError("Failed 8->5 bit conversion for Quod address")
    return bech32_encode(hrp, [version] + data5, Encoding.BECH32M)


def decode_quod_address(addr: str) -> Tuple[str, int, bytes]:
    """
    Decode and strictly validate a Quod Bech32m address.

    Returns:
        (network, version, pubkey32) where network is "mainnet" or "testnet".

    Raises:
        ValueError on mixed-case, invalid characters, unknown HRP, invalid or
        non-Bech32m checksum, invalid version, bad padding, or wrong payload length.
    """
    if not isinstance(addr, str) or not addr:
        raise ValueError("Address must be a non-empty string")
    if any(ch.isspace() for ch in addr):
        raise ValueError("Address must not contain whitespace")
    if addr.lower() != addr and addr.upper() != addr:
        raise ValueError("Mixed-case Bech32m address is forbidden by BIP-350")

    hrp, data, spec = bech32_decode(addr)
    if hrp is None or data is None or spec is None:
        raise ValueError("Invalid Bech32m address format or checksum mismatch")
    if spec != Encoding.BECH32M:
        raise ValueError("Quod addresses require Bech32m checksum (BECH32M_CONST = 0x2bc830a3)")
    if hrp not in _HRP_TO_NETWORK:
        raise ValueError(f"Invalid Quod HRP {hrp!r}; expected 'qod' or 'tqod'")
    if len(data) < 2:
        raise ValueError("Quod address payload is too short")

    version = data[0]
    if version != QUOD_WITNESS_VERSION:
        raise ValueError(f"Unsupported Quod address version {version}; expected {QUOD_WITNESS_VERSION}")

    payload = convertbits(data[1:], 5, 8, pad=False)
    if payload is None:
        raise ValueError("Invalid 5->8 bit padding in Bech32m payload")
    pubkey32 = bytes(payload)
    if len(pubkey32) != QUOD_PUBKEY_LEN:
        raise ValueError(f"Invalid Quod public key length {len(pubkey32)}; expected {QUOD_PUBKEY_LEN} bytes")

    return (_HRP_TO_NETWORK[hrp], version, pubkey32)


def validate_quod_address(addr: str) -> Dict[str, object]:
    """Return a structured validation result suitable for RPC and UI feedback."""
    try:
        network, version, pubkey32 = decode_quod_address(addr)
        return {
            "valid": True,
            "network": network,
            "hrp": _NETWORK_TO_HRP[network],
            "version": version,
            "pubkey_hex": pubkey32.hex(),
            "canonical": encode_quod_address(pubkey32, network=network, version=version),
            "error": None,
        }
    except ValueError as exc:
        return {
            "valid": False,
            "network": None,
            "hrp": None,
            "version": None,
            "pubkey_hex": None,
            "canonical": None,
            "error": str(exc),
        }
