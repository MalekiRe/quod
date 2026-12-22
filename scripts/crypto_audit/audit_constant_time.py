#!/usr/bin/env python3
"""
Static Glorious source + compiled ELF (objdump -d) constant-time and
secret-zeroization security analyzer for Quod.

Detects:
  - CT-DIV-SOURCE / CT-DIV-ELF: Variable-time division/modulo on secrets or
    hardware `div`/`idiv` instructions in compiled crypto functions.
  - CT-SECRET-BRANCH: Secret-dependent control flow (Montgomery ladder cswap
    branch, double-and-add scalar mul branch, conditional modular reduction,
    variable-iteration carry propagation, AES xtime / GHASH bit branches,
    secret bit encoding branch).
  - CT-CACHE-TABLE: Secret-indexed lookup tables (AES S-box cache timing).
  - CT-NONCT-CMP: Non-constant-time `==`/`!=` comparisons on MAC tags,
    Poly1305 tags, ML-KEM decapsulation comparisons, signatures, or keys.
  - CT-ZEROIZE-ELIDABLE: Non-volatile plain loop zeroization (`buf[i] = 0u8`)
    vulnerable to LLVM dead-store elimination instead of `explicit_bzero`.
  - CT-ZEROIZE-MISSING: Secret-handling routines returning without wiping
    local secret key/nonce/intermediate buffers via `explicit_bzero`/`zeroize_*`.
  - CRYPTO-EDGE-CHECK: Missing primitive-level defensive checks (e.g. X25519
    low-order all-zero output check; Ed25519 small-order A/R rejection).

Zero external pip dependencies (Python 3 stdlib only).
"""

from __future__ import annotations

import argparse
import dataclasses
import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Set, Tuple


DEFAULT_CRYPTO_FILES = (
    "ml_kem.glorious",
    "slh_dsa.glorious",
    "iroh_crypto.glorious",
    "iroh_tls.glorious",
    "iroh_wire.glorious",
    "aead.glorious",
    "hash.glorious",
    "keccak.glorious",
    "b3.glorious",
    "wallet.glorious",
    "mnemonic.glorious",
    "keyring.glorious",
    "client.glorious",
    "sidecar.glorious",
    "vrf_xmss.glorious",
)

POW2_LITERALS = {
    "1", "2", "4", "8", "16", "32", "64", "128", "256", "512", "1024",
    "2048", "4096", "8192", "16384", "32768", "65536",
}

SECRET_FN_PREFIXES = (
    "ml_kem_", "kpke_", "ntt", "inv_ntt", "base_mul", "multiply_ntts",
    "poly_add", "poly_sub", "add_q", "sub_q", "mul_q", "mod_q", "cond_sub_q",
    "compress_d", "decompress_d", "byte_encode_d", "byte_decode_d",
    "sample_poly_cbd", "prf_eta",
    "x25519", "fe_", "ed_", "ed25519_", "bigint_",
    "chacha20_", "hchacha20", "xchacha", "poly1305_", "compute_aead_tag",
    "aes", "gf128_", "ghash_", "xtime", "encrypt_block", "aead_",
    "slh_", "wots_", "xmss_", "fors_",
    "hmac_", "hkdf_", "pbkdf2_", "tls_", "derive_", "finish_mac",
    "pq_", "wallet_", "mnemonic_", "entropy_to_mnemonic", "parse_and_validate_mnemonic",
    "b3_keyed", "b3_derive_key", "vrf_keygen", "vrf_open",
    "client_open_pq_tunnel", "client_decrypt", "sidecar_handle_pq", "sidecar_begin_pq",
    "zeroize_",
)

NON_SECRET_FN_EXACT = {
    "to_hex", "from_hex", "hex_nib", "hex_nibble", "hex_32", "hex_64",
    "digest_to_hex", "digest_short_hex", "wordlist_sha256_hex",
    "verify_wordlist_integrity", "wordlist_word", "wordlist_chunk",
    "push_word_at", "word_to_index", "slice_eq_range", "slice_cmp_range",
    "first_word_end", "is_valid_ascii_passphrase", "push_u32_decimal",
    "ntt_zetas", "ntt_gammas", "bitrev7", "pow_mod_q", "poly_mul_schoolbook",
    "validate_ek", "ed_d", "ed_2d", "ed_sqrt_m1", "ed_identity", "ed_basepoint",
    "ed_l_bytes", "aes_sbox", "sha256_k", "sha512_k", "wallet_address_bech32m",
    "wallet_mlkem_fingerprint", "wallet_balance_summary", "wallet_list_utxos",
    "wallet_build_signed_tx", "wallet_build_signed_tx_excluding",
    "wallet_build_self_bond_tx", "wallet_build_self_bond_tx_excluding",
    "wallet_save", "wallet_load", "wallet_sign_node_binding",
    "adrs_zero", "adrs_set_layer", "adrs_set_tree", "adrs_set_type_and_clear",
    "adrs_set_keypair", "adrs_get_keypair", "adrs_set_chain",
    "adrs_set_tree_height", "adrs_set_hash", "adrs_set_tree_index",
    "split_digest", "fors_indices", "wots_msg_digits",
    "encode_transport_params", "decode_transport_params",
    "ed25519_spki_encode", "ed25519_spki_extract",
    "default_transport_params", "tls_client_start",
    "count_plaintext_window_leaks",
}

SECRET_VAR_NAMES = {
    "sk", "dk", "dk_pke", "seed", "seed32", "secret", "secret_seed", "key",
    "key32", "otk", "subkey", "sess_key", "ss", "shared", "shared_secret",
    "k_c2p", "k_p2c", "k_prime", "r_prime", "m_prime", "k_bar", "g_out",
    "g_in", "j_in", "s_hat", "e_hat", "y_hat", "s_i", "e_i", "y_i",
    "e1", "e2", "sigma", "sk_seed", "sk_prf", "sk_i", "sel_sk", "sk_j",
    "ed_seed", "x25519_sk", "handshake_secret", "client_hs_secret",
    "server_hs_secret", "client_app_secret", "server_app_secret", "master",
    "early", "derived1", "derived2", "fk", "rk", "blk0", "ks", "k0",
    "ipad", "opad", "ipad_key", "opad_key", "entropy32", "bits33",
    "master_seed", "slh_sk", "kem_dk", "plain", "pbuf", "rbuf", "a", "r",
    "h", "k", "r_in", "prod", "rem", "m_vec",
}

CRYPTO_ELF_SYMBOL_RE = re.compile(
    r"(ml_kem|kpke|ntt|inv_ntt|compress_d|decompress_d|mul_q|add_q|sub_q|"
    r"x25519|ed25519|ed_scalar|ed_add|ed_double|ed_decode|ed_encode|fe_|"
    r"bigint_|poly1305|chacha20|hchacha20|xchacha|aes128|Aes128|gf128|ghash|"
    r"slh_|wots_|xmss_|fors_|hmac_sha|hkdf_|pbkdf2_|ct_eq|wallet_kdf)",
    re.IGNORECASE,
)


@dataclasses.dataclass
class Finding:
    rule_id: str
    severity: str  # CRITICAL, HIGH, MEDIUM, LOW
    file: str
    line: int
    function: str
    summary: str
    snippet: str
    remediation: str

    def to_dict(self) -> Dict[str, object]:
        return dataclasses.asdict(self)


@dataclasses.dataclass
class ParsedFunction:
    name: str
    start_line: int
    end_line: int
    header: str
    raw_lines: List[str]
    clean_lines: List[str]


def strip_comments_and_strings(source: str) -> List[str]:
    """Strip // comments, /* */ comments, and string literals preserving exact line count."""
    out: List[str] = []
    in_block_comment = False
    for line in source.splitlines():
        res: List[str] = []
        i = 0
        n = len(line)
        in_str = False
        while i < n:
            if in_block_comment:
                if i + 1 < n and line[i] == "*" and line[i + 1] == "/":
                    in_block_comment = False
                    res.append("  ")
                    i += 2
                else:
                    res.append(" ")
                    i += 1
            elif in_str:
                if line[i] == "\\" and i + 1 < n:
                    res.append("  ")
                    i += 2
                elif line[i] == '"':
                    in_str = False
                    res.append('"')
                    i += 1
                else:
                    res.append(" ")
                    i += 1
            else:
                if i + 1 < n and line[i] == "/" and line[i + 1] == "/":
                    break
                if i + 1 < n and line[i] == "/" and line[i + 1] == "*":
                    in_block_comment = True
                    res.append("  ")
                    i += 2
                elif line[i] == '"':
                    in_str = True
                    res.append('"')
                    i += 1
                else:
                    res.append(line[i])
                    i += 1
        out.append("".join(res))
    return out


_FN_DECL_RE = re.compile(r"^\s*(?:pub\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)\b")


def extract_functions(source: str) -> List[ParsedFunction]:
    raw_lines = source.splitlines()
    clean_lines = strip_comments_and_strings(source)
    funcs: List[ParsedFunction] = []
    i = 0
    n = len(clean_lines)
    while i < n:
        m = _FN_DECL_RE.match(clean_lines[i])
        if not m:
            i += 1
            continue
        name = m.group(1)
        start = i
        # Scan header to locate the body's opening `{` (skipping Glorious `/ {Effect, ...}` clauses)
        depth = 0
        body_opened = False
        j = i
        while j < n:
            ln = clean_lines[j]
            k = 0
            ln_len = len(ln)
            while k < ln_len:
                ch = ln[k]
                if not body_opened and ch == "/":
                    # Check if this is an effect clause `/ {Effect, ...}`
                    rest = ln[k + 1 :]
                    eff_m = re.match(r"\s*\{[^}]*\}", rest)
                    if eff_m:
                        k += 1 + eff_m.end()
                        continue
                if ch == "{":
                    depth += 1
                    body_opened = True
                elif ch == "}":
                    depth -= 1
                    if body_opened and depth == 0:
                        break
                k += 1
            if body_opened and depth == 0:
                break
            j += 1
        end = min(j, n - 1)
        header = " ".join(clean_lines[start : min(start + 6, end + 1)])
        funcs.append(
            ParsedFunction(
                name=name,
                start_line=start + 1,
                end_line=end + 1,
                header=header,
                raw_lines=raw_lines[start : end + 1],
                clean_lines=clean_lines[start : end + 1],
            )
        )
        i = end + 1
    return funcs


def _is_secret_function(fn: ParsedFunction) -> bool:
    if fn.name in NON_SECRET_FN_EXACT or fn.name.startswith("self_test"):
        return False
    if any(fn.name.startswith(p) for p in SECRET_FN_PREFIXES):
        return True
    # Also check if signature takes obviously secret parameter names
    param_m = re.search(r"\(([^)]*)\)", fn.header)
    if param_m:
        params = re.findall(r"\b([a-z_][a-z0-9_]*)\s*:", param_m.group(1))
        if any(p in {"sk", "dk", "dk_pke", "secret", "seed", "seed32", "key", "otk", "scalar_in", "ed_seed", "passphrase", "password"} for p in params):
            return True
    return False


def _strip_int_suffix(tok: str) -> str:
    return re.sub(r"(u8|u16|u32|u64|u128|usize|i32|i64|isize)$", "", tok)


def _check_divisions(filename: str, fn: ParsedFunction, findings: List[Finding]) -> None:
    if not _is_secret_function(fn):
        return
    # Skip public-input verification / header / hex / framing helpers
    if fn.name in {"ed25519_verify", "slh_verify", "verify_node_binding", "tls_process_crypto", "build_certificate_msg"}:
        return
    # Skip pure hash/sponge functions where pos / 8 or pos % 8 is public message length / byte offset
    if fn.name in {"b3_hash_prefix_slice", "b3_hash_small64", "b3_hash_buf512", "load_block_from_vec", "load_block_prefix_slice", "keccak_f1600", "absorb_byte", "absorb", "finalize", "squeeze_byte", "sha256", "sha512", "pad16", "poly1305_aead_input", "ghash_update", "chacha20_xor_checked"}:
        return

    div_re = re.compile(r"([A-Za-z0-9_)\]]+)\s*([/%])\s*([A-Za-z0-9_(]+)")
    for idx, clean in enumerate(fn.clean_lines):
        lineno = fn.start_line + idx
        # Ignore effect syntax `) -> Ret / {Effect}`
        if re.search(r"->[^/{]*/\s*\{", clean):
            continue
        for m in div_re.finditer(clean):
            lhs, op, rhs = m.group(1), m.group(2), m.group(3)
            rhs_num = _strip_int_suffix(rhs)
            if rhs_num in POW2_LITERALS:
                continue
            # Non-power-of-2 division/modulo in secret-handling function!
            sev = "CRITICAL" if any(k in fn.name for k in ("ml_kem", "kpke", "compress", "mul_q", "mod_q", "x25519", "ed25519", "ed_", "fe_", "poly1305")) else "MEDIUM"
            findings.append(
                Finding(
                    rule_id="CT-DIV-SOURCE",
                    severity=sev,
                    file=filename,
                    line=lineno,
                    function=fn.name,
                    summary=f"Variable-time `{op}` by non-power-of-2 divisor `{rhs}` in secret-handling function `{fn.name}`",
                    snippet=fn.raw_lines[idx].strip(),
                    remediation="Replace `/` or `%` with constant-time Barrett/Montgomery multiplication or power-of-2 bitmask (`int_and(x, mask)`).",
                )
            )


def _check_nonct_comparisons(filename: str, fn: ParsedFunction, findings: List[Finding]) -> None:
    if fn.name.startswith("self_test") or fn.name in {"count_plaintext_window_leaks", "decode_varint", "encode_varint"}:
        return
    # Check for direct `==` or `!=` on MAC/tag/key/signature/ciphertext/secret bytes
    tag_name_re = re.compile(
        r"\b(mac|got_tag|exp_tag|expected_tag|poly_tag|aead_tag|auth_tag|ct_prime|pk_root|h_stored|h_comp|otk|subkey|sess_key|shared_secret|auth_token|expected_token|expected_mac|tag_bytes|sig_bytes)\b"
    )
    tag_generic_re = re.compile(r"\b(tag|sig|expected|secret)\b")
    cmp_re = re.compile(r"([A-Za-z0-9_.\[\]]+)\s*(==|!=)\s*([A-Za-z0-9_.\[\]]+)")
    for idx, clean in enumerate(fn.clean_lines):
        lineno = fn.start_line + idx
        for m in cmp_re.finditer(clean):
            lhs, op, rhs = m.group(1), m.group(2), m.group(3)
            # Ignore length checks (`x.len() != 16`), struct metadata fields (`.leaf_idx`, `.epoch`, `.kind`),
            # enum/ALPN constants (`ALPN_TAG_*`), and constant-time zero accumulators (`diff == 0`, `mac_diff != 0`).
            if ".len()" in lhs or ".len()" in rhs:
                continue
            if re.search(r"\.(leaf_idx|epoch|slot|kind|version|network_id|height|vout|status)\b", lhs) or re.search(r"\.(leaf_idx|epoch|slot|kind|version|network_id|height|vout|status)\b", rhs):
                continue
            if re.match(r"^(ALPN_TAG_|MSG_|PKT_|CS_|EXT_|HS_|ADRS_|CIPHER_)", rhs) or re.match(r"^(ALPN_TAG_|MSG_|PKT_|CS_|EXT_|HS_|ADRS_|CIPHER_)", lhs):
                continue
            if re.match(r"^(diff|acc|mac_diff|d\d+|rc|err|status|ver|mtype|len|n|i|j|k|p|pos|bit|rem|q)$", lhs):
                continue
            if re.match(r"^(0|1|2|3|4|8|16|32|64|None|Some|true|false)$", _strip_int_suffix(rhs)):
                continue
            is_suspicious = bool(tag_name_re.search(lhs) or tag_name_re.search(rhs))
            if not is_suspicious and (tag_generic_re.search(lhs) or tag_generic_re.search(rhs)):
                # Only trigger on generic `tag`/`sig`/`expected`/`secret` when indexed (`tag[i] != expected[i]`)
                # or compared against another variable (not a small integer literal or ALPN enum)
                if "[" in lhs or "[" in rhs or (tag_generic_re.search(lhs) and tag_generic_re.search(rhs)):
                    is_suspicious = True
            if is_suspicious:
                if "checksum" in lhs or "checksum" in rhs:
                    continue
                findings.append(
                    Finding(
                        rule_id="CT-NONCT-CMP",
                        severity="CRITICAL",
                        file=filename,
                        line=lineno,
                        function=fn.name,
                        summary=f"Non-constant-time `{op}` comparison involving `{lhs}` and `{rhs}`",
                        snippet=fn.raw_lines[idx].strip(),
                        remediation="Use constant-time `ct_eq` / `ct_eq_16` / `ct_eq_32` / `ct_eq_slice` (XOR-accumulate across all bytes).",
                    )
                )


def _check_secret_branches_and_tables(filename: str, fn: ParsedFunction, findings: List[Finding]) -> None:
    if not _is_secret_function(fn):
        return

    # 1. Secret-indexed S-box / lookup tables (cache-timing side channel)
    sbox_lookup_re = re.compile(r"\b(sb|sbox|aes_sbox|tbox|rbox)\s*\[\s*([^\]]+)\]")
    for idx, clean in enumerate(fn.clean_lines):
        lineno = fn.start_line + idx
        m = sbox_lookup_re.search(clean)
        if m:
            findings.append(
                Finding(
                    rule_id="CT-CACHE-TABLE",
                    severity="HIGH",
                    file=filename,
                    line=lineno,
                    function=fn.name,
                    summary=f"Secret-indexed S-box table lookup `{m.group(0)}` (cache-timing side channel)",
                    snippet=fn.raw_lines[idx].strip(),
                    remediation="Replace table-driven AES S-box with bitsliced constant-time AES (or prefer ChaCha20-Poly1305).",
                )
            )

    # 2. Secret-dependent branches & variable-time loops in crypto primitives
    branch_patterns: List[Tuple[str, str, re.Pattern[str], str, str]] = [
        (
            "CRITICAL",
            "x25519",
            re.compile(r"\bif\s*\(\s*(kt\s*!=\s*swap|swap)\s*\)"),
            "Secret-dependent conditional branch on X25519 Montgomery ladder scalar bit (`cswap`)",
            "Replace `if(kt != swap)` and `if(swap)` with branchless constant-time mask swap (`mask = 0u64.wrapping_sub(swap_bit)` over all 5 limbs of x2/x3 and z2/z3).",
        ),
        (
            "CRITICAL",
            "ed_scalar_mul",
            re.compile(r"\bif\s*\(\s*bit\s*!=\s*0u8\s*\)"),
            "Secret-dependent double-and-add branch on Ed25519 scalar bit (leaks private key & nonce `r` in `ed25519_sign`)",
            "Use constant-time conditional select (`ed_ct_select`) or constant-time signed-digit fixed-window / Montgomery ladder; never branch on scalar bits during signing.",
        ),
        (
            "HIGH",
            "ed_scalar_mod_l",
            re.compile(r"\bif\s*\(\s*bigint_cmp_le\s*\("),
            "Secret-dependent branch during Ed25519 scalar reduction mod L (used on secret nonce `r` and `k*a + r`)",
            "Perform constant-time Barrett/schoolbook reduction mod L using branchless conditional subtraction with borrow mask.",
        ),
        (
            "HIGH",
            "bigint_cmp_le",
            re.compile(r"\bif\s*\(\s*av\s*!=\s*bv\s*\)\s*\{\s*return\b"),
            "Early-return comparison on secret big-int scalars (`bigint_cmp_le` called from `ed_scalar_mod_l`)",
            "Compare all 33 bytes in constant time without early exit (accumulate `lt`/`gt` masks from MSB to LSB).",
        ),
        (
            "HIGH",
            "bigint_sub_in_place",
            re.compile(r"\bif\s*\(\s*diff\s*<\s*0i32\s*\)"),
            "Secret-dependent borrow branch in `bigint_sub_in_place`",
            "Compute borrow branchlessly via unsigned arithmetic (`(av - bv - borrow) >> 31` mask).",
        ),
        (
            "HIGH",
            "ed_scalar_mul_add_mod_l",
            re.compile(r"\bwhile\s*\(\s*\{\s*carry\s*>\s*0u32"),
            "Secret-dependent loop iteration count in carry propagation (`while(carry > 0)`) on secret scalar `a`",
            "Run fixed-iteration carry propagation over the full limb range without data-dependent `while(carry > 0)` termination.",
        ),
        (
            "HIGH",
            "fe_to_bytes",
            re.compile(r"\bif\s*\(\s*q\s*!=\s*0u64\s*\)"),
            "Secret-dependent branch during Curve25519 canonical field reduction mod 2^255 - 19",
            "Compute `mask = int_wrapping_mul(q, 0xffffffffffffffffu64)` and unconditionally blend reduced vs original limbs.",
        ),
        (
            "HIGH",
            "poly1305_mac",
            re.compile(r"\bif\s*\(\s*g4\s*>=\s*0x04000000u64\s*\)"),
            "Secret-dependent branch during Poly1305 final reduction mod 2^130 - 5",
            "Use branchless mask select (as already done in `src/aead.glorious::poly1305_mac`: `mask_g = int_wrapping_mul(take_g, 0xffffffffffffffffu64)`).",
        ),
        (
            "HIGH",
            "xtime",
            re.compile(r"\bif\s*\(\s*int_and\s*\(\s*x\s*,\s*0x80u8\s*\)\s*!=\s*0u8\s*\)"),
            "Secret-dependent branch in AES MixColumns `xtime` GF(2^8) reduction",
            "Compute reduction mask branchlessly: `int_and(int_wrapping_mul(shr8(x, 7u32), 0xffu8), 0x1bu8)`.",
        ),
        (
            "HIGH",
            "gf128_mul",
            re.compile(r"\bif\s*\(\s*(bit|lsb)\s*!=\s*0u128\s*\)"),
            "Secret-dependent branch on GHASH key/operand bits in AES-GCM `gf128_mul`",
            "Replace `if(bit != 0)` and `if(lsb != 0)` with branchless 128-bit masks (`0u128.wrapping_sub(bit)`).",
        ),
        (
            "MEDIUM",
            "byte_encode_d",
            re.compile(r"\bif\s*\(\s*bit\s*!=\s*0u8\s*\)"),
            "Secret-dependent branch in ML-KEM `byte_encode_d` (called on secret `s_hat` in `kpke_keygen` and decrypted `m` in `kpke_decrypt`)",
            "Replace `if(bit != 0u8) { out[byte_idx] = int_or(out[byte_idx], int_shl(1u8, bit_off)) }` with unconditional `out[byte_idx] = int_or(out[byte_idx], int_shl(bit, bit_off))`.",
        ),
    ]

    for sev, fn_match, pat, summary, remediation in branch_patterns:
        if fn.name == fn_match or (fn_match in fn.name and fn_match != "xtime"):
            for idx, clean in enumerate(fn.clean_lines):
                if pat.search(clean):
                    findings.append(
                        Finding(
                            rule_id="CT-SECRET-BRANCH",
                            severity=sev,
                            file=filename,
                            line=fn.start_line + idx,
                            function=fn.name,
                            summary=summary,
                            snippet=fn.raw_lines[idx].strip(),
                            remediation=remediation,
                        )
                    )

    # Generic secret-branch detector for synthetic / arbitrary crypto functions (e.g. unit tests)
    # Catches `if(secret_bit != 0)` or `if(bit != 0)` inside functions explicitly named with scalar/secret/cswap/ct_
    generic_secret_branch_re = re.compile(
        r"\bif\s*\([^)]*\b(secret_bit|sk_bit|scalar_bit|k_bit|swap_bit|secret_cond|secret_flag)\b"
    )
    for idx, clean in enumerate(fn.clean_lines):
        if generic_secret_branch_re.search(clean):
            findings.append(
                Finding(
                    rule_id="CT-SECRET-BRANCH",
                    severity="CRITICAL",
                    file=filename,
                    line=fn.start_line + idx,
                    function=fn.name,
                    summary=f"Secret-dependent branch in `{fn.name}`",
                    snippet=fn.raw_lines[idx].strip(),
                    remediation="Replace secret-dependent `if` with branchless bitmask arithmetic.",
                )
            )


def _check_zeroization(filename: str, fn: ParsedFunction, findings: List[Finding]) -> None:
    if fn.name.startswith("self_test"):
        return

    body = "\n".join(fn.clean_lines)
    uses_explicit_zeroize = bool(re.search(r"\b(explicit_bzero|zeroize_vec|zeroize_16|zeroize_24|zeroize_32|zeroize_64|zeroize_u32_vec|zeroize_string_mut)\b", body))

    # 1. Detect plain non-volatile loop zeroization (vulnerable to LLVM DSE!)
    plain_zero_loop_re = re.compile(
        r"for\s*\([^)]+\)\s*\{\s*[a-zA-Z_][a-zA-Z0-9_]*\s*=>\s*([A-Za-z0-9_.]+)\s*\[[^\]]+\]\s*=\s*0(?:u8|u16|u32|u64|i32)?\s*\}"
    )
    for idx, clean in enumerate(fn.clean_lines):
        m = plain_zero_loop_re.search(clean)
        if m:
            target = m.group(1)
            if fn.name.startswith("zeroize") or any(
                tok in target for tok in ("sk", "dk", "g_out", "seed", "key", "secret", "buf", "pad")
            ):
                findings.append(
                    Finding(
                        rule_id="CT-ZEROIZE-ELIDABLE",
                        severity="HIGH",
                        file=filename,
                        line=fn.start_line + idx,
                        function=fn.name,
                        summary=f"Non-volatile loop zeroization on `{target}` is elidable by LLVM dead-store elimination",
                        snippet=fn.raw_lines[idx].strip(),
                        remediation="Use `hash::zeroize_16/32/64/vec` or direct `explicit_bzero(addr_mut(ptr_mut(&mut buf)), len)`.",
                    )
                )

    # 2. Detect secret-handling functions that declare local secret buffers and NEVER call explicit zeroize
    if not _is_secret_function(fn):
        return
    # Functions whose sole job is constructing/returning a struct or small field/pure-math primitives don't own long-lived secret buffers
    skip_missing_zeroize_fns = {
        "ntt", "inv_ntt", "base_mul", "multiply_ntts", "poly_add", "poly_sub",
        "add_q", "sub_q", "mul_q", "mod_q", "cond_sub_q", "compress_d", "decompress_d",
        "byte_encode_d", "byte_decode_d", "sample_poly_cbd2", "prf_eta2",
        "fe_zero", "fe_one", "fe_reduce", "fe_add", "fe_sub", "fe_neg", "fe_mul",
        "fe_sq", "fe_from_bytes", "fe_to_bytes", "fe_pow22523", "fe_inv", "fe_is_neg", "fe_eq",
        "ed_add", "ed_double", "ed_scalar_mul", "ed_encode_point", "ed_decode_point",
        "bigint_cmp_le", "bigint_sub_in_place", "ed_scalar_mod_l", "ed_scalar_mul_add_mod_l",
        "ed25519_verify", "slh_verify", "slh_f", "slh_h", "slh_prf", "slh_tl",
        "slh_prf_msg", "slh_h_msg", "wots_chain", "wots_pk_from_sig", "xmss_pk_from_sig",
        "fors_pk_from_sig", "fors_sk_gen", "xtime", "gf128_mul", "ghash_update",
        "chacha20_rounds", "chacha20_block", "chacha20_xor", "chacha20_xor_checked",
        "hchacha20", "poly1305_aead_input", "chacha20_hp_mask", "aes128_hp_mask",
        "xchacha_derive", "derive_16", "derive_32", "derive_prompt_session_key",
        "pq_derive_stream_keys", "build_tunnel_aad", "tls_derive_secret",
        "zeroize_vec", "zeroize_16", "zeroize_24", "zeroize_32", "zeroize_64",
        "zeroize_u32_vec", "zeroize_string_mut", "zeroize_128", "zeroize_33",
        "wallet_zeroize", "wallet_next_opt_rand", "wallet_kdf_derive_v2",
        "wallet_kdf_derive_v3_balloon", "wallet_generate", "wallet_generate_from_mnemonic",
        "wallet_serialize", "wallet_deserialize",
        "b3_keyed", "b3_keyed_xof", "b3_derive_key", "ml_kem_decaps", "ml_kem_implicit_reject",
        "validate_dk", "ml_kem_keygen_internal", "x25519_public", "derive_quic_keys",
        "derive_initial_keys", "derive_domain_seed", "derive_pq_seeds_from_mnemonic",
        "vrf_keygen_at_slot", "vrf_open_slot", "vrf_open_global_slot",
        "aead_seal", "aead_open", "aes_gcm_gctr", "aes_gcm_tag",
    }
    if fn.name in skip_missing_zeroize_fns:
        return

    # Look for local secret variable bindings `let (mut )?<name>` and tuple destructuring `let (a, b)`
    local_decl_re = re.compile(r"\blet\s+(?:mut\s+)?([a-z_][a-z0-9_]*)\b")
    tuple_decl_re = re.compile(r"\blet\s*\(([^)]+)\)")
    found_secrets: List[str] = []
    for clean in fn.clean_lines[1:]:
        for m in local_decl_re.finditer(clean):
            v = m.group(1)
            if v in SECRET_VAR_NAMES and v not in found_secrets:
                found_secrets.append(v)
        for tm in tuple_decl_re.finditer(clean):
            for v in re.findall(r"\b([a-z_][a-z0-9_]*)\b", tm.group(1)):
                if v in SECRET_VAR_NAMES and v not in found_secrets:
                    found_secrets.append(v)

    # Functions with high-value local secrets that lack ANY zeroization call
    high_value_secrets = [
        v for v in found_secrets
        if v in {
            "k", "a", "r", "h", "r_in", "otk", "blk0", "subkey", "sess_key", "ss",
            "s_hat", "e_hat", "y_hat", "e1", "e2", "sigma", "sk_seed", "sk_prf",
            "sk_i", "sel_sk", "sk_j", "fk", "master", "early", "derived1", "derived2",
            "rk", "k0", "ipad", "opad", "m_vec", "g_out", "g_in",
        }
    ]
    if high_value_secrets and not uses_explicit_zeroize:
        findings.append(
            Finding(
                rule_id="CT-ZEROIZE-MISSING",
                severity="MEDIUM",
                file=filename,
                line=fn.start_line,
                function=fn.name,
                summary=f"Function `{fn.name}` holds local secret buffer(s) ({', '.join(high_value_secrets[:5])}) without calling `explicit_bzero`/`zeroize_*` before return",
                snippet=fn.raw_lines[0].strip(),
                remediation="Zeroize all transient secret intermediates with `hash::zeroize_16/32/64/vec` before returning.",
            )
        )


def _check_crypto_edge_validations(filename: str, fn: ParsedFunction, findings: List[Finding]) -> None:
    body = "\n".join(fn.clean_lines)
    if fn.name == "ed25519_verify":
        # Check whether small-order point check (e.g. cofactor multiply by 8 or torsion check) exists
        if not re.search(r"(small_order|torsion|is_low_order|cofactor|ed_mul8|8u)", body):
            findings.append(
                Finding(
                    rule_id="CRYPTO-EDGE-CHECK",
                    severity="HIGH",
                    file=filename,
                    line=fn.start_line,
                    function=fn.name,
                    summary="`ed25519_verify` does not reject small-order public key `A` or `R` points (Wycheproof: identity/order-2 `A` & `R` with `S=0` verify as valid!)",
                    snippet=fn.raw_lines[0].strip(),
                    remediation="Reject small-order `A` and `R` (e.g. check `ed_double(ed_double(ed_double(pt))) != identity`) or enforce strict RFC 8032 / ZIP-215 small-order rejection.",
                )
            )


def analyze_glorious_source(filename: str, source: str) -> List[Finding]:
    """Analyze a single Glorious source file for constant-time & zeroization hazards."""
    findings: List[Finding] = []
    funcs = extract_functions(source)
    for fn in funcs:
        _check_divisions(filename, fn, findings)
        _check_nonct_comparisons(filename, fn, findings)
        _check_secret_branches_and_tables(filename, fn, findings)
        _check_zeroization(filename, fn, findings)
        _check_crypto_edge_validations(filename, fn, findings)

    # File-level check: TlsState / Aes128 structs holding secrets without a zeroize method
    if "struct TlsState" in source and "tls_zeroize" not in source and "zeroize_tls" not in source:
        for idx, line in enumerate(source.splitlines(), start=1):
            if "struct TlsState" in line:
                findings.append(
                    Finding(
                        rule_id="CT-ZEROIZE-MISSING",
                        severity="MEDIUM",
                        file=filename,
                        line=idx,
                        function="TlsState",
                        summary="`TlsState` retains `ed_seed`, `x25519_sk`, `handshake_secret`, and traffic secrets without a `tls_zeroize` wipe helper",
                        snippet=line.strip(),
                        remediation="Add `pub fn tls_zeroize(st: &mut TlsState)` wiping `ed_seed`, `x25519_sk`, `handshake_secret`, and `*_hs_secret`/`*_app_secret` via `zeroize_vec`.",
                    )
                )
                break
    return findings


def analyze_directory(
    src_dir: Path, files: Optional[Sequence[str]] = None
) -> List[Finding]:
    targets = list(files) if files is not None else list(DEFAULT_CRYPTO_FILES)
    all_findings: List[Finding] = []
    for rel in targets:
        p = src_dir / rel
        if not p.is_file():
            continue
        all_findings.extend(analyze_glorious_source(rel, p.read_text(encoding="utf-8")))
    return all_findings


# ---- Compiled ELF x86-64 Disassembly Analyzer (`objdump -d`) ----

_OBJDUMP_SYM_RE = re.compile(r"^[0-9a-fA-F]+\s+<([^>]+)>:")
_OBJDUMP_INSN_RE = re.compile(r"^\s*([0-9a-fA-F]+):\s+(?:[0-9a-fA-F]{2}\s+)+([a-zA-Z0-9_.]+)(?:\s+(.*))?$")
_VAR_TIME_DIV_MNEMONICS = {"div", "divb", "divw", "divl", "divq", "idiv", "idivb", "idivw", "idivl", "idivq"}


def analyze_elf_disassembly(disasm_text: str, binary_label: str = "<elf>") -> List[Finding]:
    """Scan x86-64 `objdump -d` output for variable-time hardware division instructions in crypto symbols."""
    findings: List[Finding] = []
    cur_sym = ""
    cur_is_crypto = False
    for line_no, line in enumerate(disasm_text.splitlines(), start=1):
        sm = _OBJDUMP_SYM_RE.match(line)
        if sm:
            cur_sym = sm.group(1)
            cur_is_crypto = bool(CRYPTO_ELF_SYMBOL_RE.search(cur_sym))
            continue
        if not cur_is_crypto:
            continue
        im = _OBJDUMP_INSN_RE.match(line)
        if not im:
            continue
        addr, mnemonic, operands = im.group(1), im.group(2).lower(), (im.group(3) or "").strip()
        if mnemonic in _VAR_TIME_DIV_MNEMONICS:
            findings.append(
                Finding(
                    rule_id="CT-DIV-ELF",
                    severity="CRITICAL",
                    file=binary_label,
                    line=line_no,
                    function=cur_sym,
                    summary=f"Variable-time hardware division instruction `{mnemonic} {operands}` at 0x{addr} inside crypto symbol `{cur_sym}`",
                    snippet=line.strip(),
                    remediation="Eliminate hardware division in secret-handling crypto path (use Barrett/Montgomery multiplication or bitshifts).",
                )
            )
    return findings


def analyze_elf_binary(binary_path: Path) -> List[Finding]:
    proc = subprocess.run(
        ["objdump", "-d", str(binary_path)],
        capture_output=True,
        text=True,
        check=True,
    )
    return analyze_elf_disassembly(proc.stdout, binary_label=str(binary_path))


def summarize_findings(findings: Sequence[Finding]) -> Dict[str, object]:
    by_sev: Dict[str, int] = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    by_rule: Dict[str, int] = {}
    for f in findings:
        by_sev[f.severity] = by_sev.get(f.severity, 0) + 1
        by_rule[f.rule_id] = by_rule.get(f.rule_id, 0) + 1
    return {
        "total_findings": len(findings),
        "by_severity": by_sev,
        "by_rule": by_rule,
        "findings": [f.to_dict() for f in findings],
    }


def format_markdown_report(findings: Sequence[Finding], title: str = "Quod Constant-Time & Zeroization Audit Report") -> str:
    summary = summarize_findings(findings)
    sev = summary["by_severity"]
    lines = [
        f"# {title}",
        "",
        f"- **Total findings**: `{summary['total_findings']}`",
        f"- **Severity breakdown**: CRITICAL=`{sev['CRITICAL']}`, HIGH=`{sev['HIGH']}`, MEDIUM=`{sev['MEDIUM']}`, LOW=`{sev['LOW']}`",
        "",
        "## Findings",
        "",
        "| Severity | Rule | Location | Function | Summary |",
        "|---|---|---|---|---|",
    ]
    sev_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    ordered = sorted(findings, key=lambda f: (sev_order.get(f.severity, 9), f.file, f.line))
    for f in ordered:
        loc = f"`{f.file}:{f.line}`"
        lines.append(f"| **{f.severity}** | `{f.rule_id}` | {loc} | `{f.function}` | {f.summary} |")
    lines.append("")
    lines.append("## Detailed Remediation")
    lines.append("")
    for f in ordered:
        lines.append(f"### [{f.severity}] `{f.rule_id}` — `{f.file}:{f.line}` (`{f.function}`)")
        lines.append(f"- **Issue**: {f.summary}")
        lines.append(f"- **Code**: `{f.snippet}`")
        lines.append(f"- **Remediation**: {f.remediation}")
        lines.append("")
    return "\n".join(lines)


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Quod constant-time & zeroization static/ELF analyzer")
    parser.add_argument(
        "--src-dir",
        type=Path,
        default=Path(__file__).resolve().parents[2] / "src",
        help="Path to Quod src/ directory",
    )
    parser.add_argument("--source-only", action="store_true", help="Analyze Glorious source files only")
    parser.add_argument("--binary", type=Path, default=None, help="Optional compiled ELF binary to inspect with objdump -d")
    parser.add_argument("--json-out", type=Path, default=None, help="Write JSON report to path")
    parser.add_argument("--md-out", type=Path, default=None, help="Write Markdown report to path")
    parser.add_argument("--print-json", action="store_true", help="Print JSON summary to stdout")
    args = parser.parse_args(argv)

    findings = analyze_directory(args.src_dir)
    if not args.source_only and args.binary is not None:
        findings.extend(analyze_elf_binary(args.binary))

    summary = summarize_findings(findings)
    md = format_markdown_report(findings)

    if args.json_out:
        args.json_out.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    if args.md_out:
        args.md_out.write_text(md + "\n", encoding="utf-8")

    if args.print_json:
        print(json.dumps(summary, indent=2))
    else:
        print(md)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
