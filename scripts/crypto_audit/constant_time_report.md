# Quod Constant-Time & Zeroization Audit Report

- **Total findings**: `49`
- **Severity breakdown**: CRITICAL=`3`, HIGH=`19`, MEDIUM=`27`, LOW=`0`

## Findings

| Severity | Rule | Location | Function | Summary |
|---|---|---|---|---|
| **CRITICAL** | `CT-SECRET-BRANCH` | `iroh_crypto.glorious:812` | `x25519` | Secret-dependent conditional branch on X25519 Montgomery ladder scalar bit (`cswap`) |
| **CRITICAL** | `CT-SECRET-BRANCH` | `iroh_crypto.glorious:831` | `x25519` | Secret-dependent conditional branch on X25519 Montgomery ladder scalar bit (`cswap`) |
| **CRITICAL** | `CT-SECRET-BRANCH` | `iroh_crypto.glorious:885` | `ed_scalar_mul` | Secret-dependent double-and-add branch on Ed25519 scalar bit (leaks private key & nonce `r` in `ed25519_sign`) |
| **HIGH** | `CT-SECRET-BRANCH` | `iroh_crypto.glorious:324` | `xtime` | Secret-dependent branch in AES MixColumns `xtime` GF(2^8) reduction |
| **HIGH** | `CT-CACHE-TABLE` | `iroh_crypto.glorious:339` | `new` | Secret-indexed S-box table lookup `sb[rk[prev + 13]` (cache-timing side channel) |
| **HIGH** | `CT-CACHE-TABLE` | `iroh_crypto.glorious:340` | `new` | Secret-indexed S-box table lookup `sb[rk[prev + 14]` (cache-timing side channel) |
| **HIGH** | `CT-CACHE-TABLE` | `iroh_crypto.glorious:341` | `new` | Secret-indexed S-box table lookup `sb[rk[prev + 15]` (cache-timing side channel) |
| **HIGH** | `CT-CACHE-TABLE` | `iroh_crypto.glorious:342` | `new` | Secret-indexed S-box table lookup `sb[rk[prev + 12]` (cache-timing side channel) |
| **HIGH** | `CT-CACHE-TABLE` | `iroh_crypto.glorious:355` | `encrypt_block` | Secret-indexed S-box table lookup `sb[s[i]` (cache-timing side channel) |
| **HIGH** | `CT-SECRET-BRANCH` | `iroh_crypto.glorious:386` | `gf128_mul` | Secret-dependent branch on GHASH key/operand bits in AES-GCM `gf128_mul` |
| **HIGH** | `CT-SECRET-BRANCH` | `iroh_crypto.glorious:389` | `gf128_mul` | Secret-dependent branch on GHASH key/operand bits in AES-GCM `gf128_mul` |
| **HIGH** | `CT-SECRET-BRANCH` | `iroh_crypto.glorious:582` | `poly1305_mac` | Secret-dependent branch during Poly1305 final reduction mod 2^130 - 5 |
| **HIGH** | `CT-SECRET-BRANCH` | `iroh_crypto.glorious:719` | `fe_to_bytes` | Secret-dependent branch during Curve25519 canonical field reduction mod 2^255 - 19 |
| **HIGH** | `CT-SECRET-BRANCH` | `iroh_crypto.glorious:935` | `bigint_cmp_le` | Early-return comparison on secret big-int scalars (`bigint_cmp_le` called from `ed_scalar_mod_l`) |
| **HIGH** | `CT-SECRET-BRANCH` | `iroh_crypto.glorious:946` | `bigint_sub_in_place` | Secret-dependent borrow branch in `bigint_sub_in_place` |
| **HIGH** | `CT-SECRET-BRANCH` | `iroh_crypto.glorious:965` | `ed_scalar_mod_l` | Secret-dependent branch during Ed25519 scalar reduction mod L (used on secret nonce `r` and `k*a + r`) |
| **HIGH** | `CT-SECRET-BRANCH` | `iroh_crypto.glorious:981` | `ed_scalar_mul_add_mod_l` | Secret-dependent loop iteration count in carry propagation (`while(carry > 0)`) on secret scalar `a` |
| **HIGH** | `CRYPTO-EDGE-CHECK` | `iroh_crypto.glorious:1032` | `ed25519_verify` | `ed25519_verify` does not reject small-order public key `A` or `R` points (Wycheproof: identity/order-2 `A` & `R` with `S=0` verify as valid!) |
| **HIGH** | `CT-ZEROIZE-ELIDABLE` | `ml_kem.glorious:640` | `ml_kem_decaps_internal` | Non-volatile loop zeroization on `g_out` is elidable by LLVM dead-store elimination |
| **HIGH** | `CT-ZEROIZE-ELIDABLE` | `mnemonic.glorious:260` | `zeroize_128` | Non-volatile loop zeroization on `buf` is elidable by LLVM dead-store elimination |
| **HIGH** | `CT-ZEROIZE-ELIDABLE` | `mnemonic.glorious:264` | `zeroize_33` | Non-volatile loop zeroization on `buf` is elidable by LLVM dead-store elimination |
| **HIGH** | `CT-ZEROIZE-ELIDABLE` | `wallet.glorious:193` | `wallet_zeroize` | Non-volatile loop zeroization on `w.slh.sk` is elidable by LLVM dead-store elimination |
| **MEDIUM** | `CT-ZEROIZE-MISSING` | `aead.glorious:304` | `compute_aead_tag` | Function `compute_aead_tag` holds local secret buffer(s) (blk0, otk) without calling `explicit_bzero`/`zeroize_*` before return |
| **MEDIUM** | `CT-ZEROIZE-MISSING` | `aead.glorious:362` | `xchacha20_poly1305_seal` | Function `xchacha20_poly1305_seal` holds local secret buffer(s) (subkey) without calling `explicit_bzero`/`zeroize_*` before return |
| **MEDIUM** | `CT-ZEROIZE-MISSING` | `aead.glorious:372` | `xchacha20_poly1305_open` | Function `xchacha20_poly1305_open` holds local secret buffer(s) (subkey) without calling `explicit_bzero`/`zeroize_*` before return |
| **MEDIUM** | `CT-ZEROIZE-MISSING` | `aead.glorious:409` | `pq_seal_prompt` | Function `pq_seal_prompt` holds local secret buffer(s) (sess_key) without calling `explicit_bzero`/`zeroize_*` before return |
| **MEDIUM** | `CT-ZEROIZE-MISSING` | `aead.glorious:449` | `pq_open_prompt` | Function `pq_open_prompt` holds local secret buffer(s) (ss, sess_key) without calling `explicit_bzero`/`zeroize_*` before return |
| **MEDIUM** | `CT-ZEROIZE-MISSING` | `iroh_crypto.glorious:241` | `hmac_sha256` | Function `hmac_sha256` holds local secret buffer(s) (k0, ipad, opad) without calling `explicit_bzero`/`zeroize_*` before return |
| **MEDIUM** | `CT-ZEROIZE-MISSING` | `iroh_crypto.glorious:331` | `new` | Function `new` holds local secret buffer(s) (rk) without calling `explicit_bzero`/`zeroize_*` before return |
| **MEDIUM** | `CT-ZEROIZE-MISSING` | `iroh_crypto.glorious:612` | `chacha20_poly1305_seal` | Function `chacha20_poly1305_seal` holds local secret buffer(s) (otk) without calling `explicit_bzero`/`zeroize_*` before return |
| **MEDIUM** | `CT-ZEROIZE-MISSING` | `iroh_crypto.glorious:620` | `chacha20_poly1305_open` | Function `chacha20_poly1305_open` holds local secret buffer(s) (otk) without calling `explicit_bzero`/`zeroize_*` before return |
| **MEDIUM** | `CT-ZEROIZE-MISSING` | `iroh_crypto.glorious:800` | `x25519` | Function `x25519` holds local secret buffer(s) (k, a) without calling `explicit_bzero`/`zeroize_*` before return |
| **MEDIUM** | `CT-ZEROIZE-MISSING` | `iroh_crypto.glorious:998` | `ed25519_public` | Function `ed25519_public` holds local secret buffer(s) (h, a) without calling `explicit_bzero`/`zeroize_*` before return |
| **MEDIUM** | `CT-ZEROIZE-MISSING` | `iroh_crypto.glorious:1006` | `ed25519_sign` | Function `ed25519_sign` holds local secret buffer(s) (h, a, r_in, r, k) without calling `explicit_bzero`/`zeroize_*` before return |
| **MEDIUM** | `CT-ZEROIZE-MISSING` | `iroh_tls.glorious:189` | `finish_mac` | Function `finish_mac` holds local secret buffer(s) (fk) without calling `explicit_bzero`/`zeroize_*` before return |
| **MEDIUM** | `CT-ZEROIZE-MISSING` | `iroh_tls.glorious:225` | `TlsState` | `TlsState` retains `ed_seed`, `x25519_sk`, `handshake_secret`, and traffic secrets without a `tls_zeroize` wipe helper |
| **MEDIUM** | `CT-ZEROIZE-MISSING` | `iroh_tls.glorious:400` | `derive_hs_schedule` | Function `derive_hs_schedule` holds local secret buffer(s) (early, derived1) without calling `explicit_bzero`/`zeroize_*` before return |
| **MEDIUM** | `CT-ZEROIZE-MISSING` | `iroh_tls.glorious:411` | `derive_app_schedule` | Function `derive_app_schedule` holds local secret buffer(s) (derived2, master) without calling `explicit_bzero`/`zeroize_*` before return |
| **MEDIUM** | `CT-SECRET-BRANCH` | `ml_kem.glorious:247` | `byte_encode_d` | Secret-dependent branch in ML-KEM `byte_encode_d` (called on secret `s_hat` in `kpke_keygen` and decrypted `m` in `kpke_decrypt`) |
| **MEDIUM** | `CT-ZEROIZE-MISSING` | `ml_kem.glorious:374` | `kpke_keygen` | Function `kpke_keygen` holds local secret buffer(s) (g_in, g_out, sigma, s_hat, e_hat) without calling `explicit_bzero`/`zeroize_*` before return |
| **MEDIUM** | `CT-ZEROIZE-MISSING` | `ml_kem.glorious:428` | `kpke_encrypt` | Function `kpke_encrypt` holds local secret buffer(s) (y_hat, e1, e2) without calling `explicit_bzero`/`zeroize_*` before return |
| **MEDIUM** | `CT-ZEROIZE-MISSING` | `ml_kem.glorious:491` | `kpke_decrypt` | Function `kpke_decrypt` holds local secret buffer(s) (s_hat, m_vec) without calling `explicit_bzero`/`zeroize_*` before return |
| **MEDIUM** | `CT-ZEROIZE-MISSING` | `ml_kem.glorious:555` | `ml_kem_encaps_internal` | Function `ml_kem_encaps_internal` holds local secret buffer(s) (g_in, g_out, ss, r) without calling `explicit_bzero`/`zeroize_*` before return |
| **MEDIUM** | `CT-ZEROIZE-MISSING` | `slh_dsa.glorious:243` | `wots_pk_gen` | Function `wots_pk_gen` holds local secret buffer(s) (sk_i) without calling `explicit_bzero`/`zeroize_*` before return |
| **MEDIUM** | `CT-ZEROIZE-MISSING` | `slh_dsa.glorious:268` | `wots_sign` | Function `wots_sign` holds local secret buffer(s) (sk_i) without calling `explicit_bzero`/`zeroize_*` before return |
| **MEDIUM** | `CT-ZEROIZE-MISSING` | `slh_dsa.glorious:436` | `fors_sign_and_pk` | Function `fors_sign_and_pk` holds local secret buffer(s) (sel_sk, sk_j) without calling `explicit_bzero`/`zeroize_*` before return |
| **MEDIUM** | `CT-ZEROIZE-MISSING` | `slh_dsa.glorious:601` | `slh_sign` | Function `slh_sign` holds local secret buffer(s) (sk_seed, sk_prf, r) without calling `explicit_bzero`/`zeroize_*` before return |
| **MEDIUM** | `CT-DIV-SOURCE` | `wallet.glorious:308` | `wallet_kdf_derive_v3_balloon` | Variable-time `%` by non-power-of-2 divisor `n_blocks` in secret-handling function `wallet_kdf_derive_v3_balloon` |
| **MEDIUM** | `CT-DIV-SOURCE` | `wallet.glorious:309` | `wallet_kdf_derive_v3_balloon` | Variable-time `%` by non-power-of-2 divisor `n_blocks` in secret-handling function `wallet_kdf_derive_v3_balloon` |

## Detailed Remediation

### [CRITICAL] `CT-SECRET-BRANCH` — `iroh_crypto.glorious:812` (`x25519`)
- **Issue**: Secret-dependent conditional branch on X25519 Montgomery ladder scalar bit (`cswap`)
- **Code**: `if(kt != swap) {`
- **Remediation**: Replace `if(kt != swap)` and `if(swap)` with branchless constant-time mask swap (`mask = 0u64.wrapping_sub(swap_bit)` over all 5 limbs of x2/x3 and z2/z3).

### [CRITICAL] `CT-SECRET-BRANCH` — `iroh_crypto.glorious:831` (`x25519`)
- **Issue**: Secret-dependent conditional branch on X25519 Montgomery ladder scalar bit (`cswap`)
- **Code**: `if(swap) {`
- **Remediation**: Replace `if(kt != swap)` and `if(swap)` with branchless constant-time mask swap (`mask = 0u64.wrapping_sub(swap_bit)` over all 5 limbs of x2/x3 and z2/z3).

### [CRITICAL] `CT-SECRET-BRANCH` — `iroh_crypto.glorious:885` (`ed_scalar_mul`)
- **Issue**: Secret-dependent double-and-add branch on Ed25519 scalar bit (leaks private key & nonce `r` in `ed25519_sign`)
- **Code**: `if(bit != 0u8) { acc = ed_add(acc, cur) } else { () };`
- **Remediation**: Use constant-time conditional select (`ed_ct_select`) or constant-time signed-digit fixed-window / Montgomery ladder; never branch on scalar bits during signing.

### [HIGH] `CT-SECRET-BRANCH` — `iroh_crypto.glorious:324` (`xtime`)
- **Issue**: Secret-dependent branch in AES MixColumns `xtime` GF(2^8) reduction
- **Code**: `let hi = if(int_and(x, 0x80u8) != 0u8) { 0x1bu8 } else { 0u8 };`
- **Remediation**: Compute reduction mask branchlessly: `int_and(int_wrapping_mul(shr8(x, 7u32), 0xffu8), 0x1bu8)`.

### [HIGH] `CT-CACHE-TABLE` — `iroh_crypto.glorious:339` (`new`)
- **Issue**: Secret-indexed S-box table lookup `sb[rk[prev + 13]` (cache-timing side channel)
- **Code**: `rk[cur]     = int_xor(int_xor(rk[prev],     sb[rk[prev + 13] as usize]), rcon[r]);`
- **Remediation**: Replace table-driven AES S-box with bitsliced constant-time AES (or prefer ChaCha20-Poly1305).

### [HIGH] `CT-CACHE-TABLE` — `iroh_crypto.glorious:340` (`new`)
- **Issue**: Secret-indexed S-box table lookup `sb[rk[prev + 14]` (cache-timing side channel)
- **Code**: `rk[cur + 1] = int_xor(rk[prev + 1], sb[rk[prev + 14] as usize]);`
- **Remediation**: Replace table-driven AES S-box with bitsliced constant-time AES (or prefer ChaCha20-Poly1305).

### [HIGH] `CT-CACHE-TABLE` — `iroh_crypto.glorious:341` (`new`)
- **Issue**: Secret-indexed S-box table lookup `sb[rk[prev + 15]` (cache-timing side channel)
- **Code**: `rk[cur + 2] = int_xor(rk[prev + 2], sb[rk[prev + 15] as usize]);`
- **Remediation**: Replace table-driven AES S-box with bitsliced constant-time AES (or prefer ChaCha20-Poly1305).

### [HIGH] `CT-CACHE-TABLE` — `iroh_crypto.glorious:342` (`new`)
- **Issue**: Secret-indexed S-box table lookup `sb[rk[prev + 12]` (cache-timing side channel)
- **Code**: `rk[cur + 3] = int_xor(rk[prev + 3], sb[rk[prev + 12] as usize]);`
- **Remediation**: Replace table-driven AES S-box with bitsliced constant-time AES (or prefer ChaCha20-Poly1305).

### [HIGH] `CT-CACHE-TABLE` — `iroh_crypto.glorious:355` (`encrypt_block`)
- **Issue**: Secret-indexed S-box table lookup `sb[s[i]` (cache-timing side channel)
- **Code**: `for(0..16) { i => s[i] = sb[s[i] as usize] };`
- **Remediation**: Replace table-driven AES S-box with bitsliced constant-time AES (or prefer ChaCha20-Poly1305).

### [HIGH] `CT-SECRET-BRANCH` — `iroh_crypto.glorious:386` (`gf128_mul`)
- **Issue**: Secret-dependent branch on GHASH key/operand bits in AES-GCM `gf128_mul`
- **Code**: `if(bit != 0u128) { z = int_xor(z, v) } else { () };`
- **Remediation**: Replace `if(bit != 0)` and `if(lsb != 0)` with branchless 128-bit masks (`0u128.wrapping_sub(bit)`).

### [HIGH] `CT-SECRET-BRANCH` — `iroh_crypto.glorious:389` (`gf128_mul`)
- **Issue**: Secret-dependent branch on GHASH key/operand bits in AES-GCM `gf128_mul`
- **Code**: `if(lsb != 0u128) { v = int_xor(v, r_poly) } else { () }`
- **Remediation**: Replace `if(bit != 0)` and `if(lsb != 0)` with branchless 128-bit masks (`0u128.wrapping_sub(bit)`).

### [HIGH] `CT-SECRET-BRANCH` — `iroh_crypto.glorious:582` (`poly1305_mac`)
- **Issue**: Secret-dependent branch during Poly1305 final reduction mod 2^130 - 5
- **Code**: `if(g4 >= 0x04000000u64) {`
- **Remediation**: Use branchless mask select (as already done in `src/aead.glorious::poly1305_mac`: `mask_g = int_wrapping_mul(take_g, 0xffffffffffffffffu64)`).

### [HIGH] `CT-SECRET-BRANCH` — `iroh_crypto.glorious:719` (`fe_to_bytes`)
- **Issue**: Secret-dependent branch during Curve25519 canonical field reduction mod 2^255 - 19
- **Code**: `if(q != 0u64) {`
- **Remediation**: Compute `mask = int_wrapping_mul(q, 0xffffffffffffffffu64)` and unconditionally blend reduced vs original limbs.

### [HIGH] `CT-SECRET-BRANCH` — `iroh_crypto.glorious:935` (`bigint_cmp_le`)
- **Issue**: Early-return comparison on secret big-int scalars (`bigint_cmp_le` called from `ed_scalar_mod_l`)
- **Code**: `if(av != bv) { return(if(av < bv) { -1i32 } else { 1i32 }, @bigint_cmp_le) } else { () }`
- **Remediation**: Compare all 33 bytes in constant time without early exit (accumulate `lt`/`gt` masks from MSB to LSB).

### [HIGH] `CT-SECRET-BRANCH` — `iroh_crypto.glorious:946` (`bigint_sub_in_place`)
- **Issue**: Secret-dependent borrow branch in `bigint_sub_in_place`
- **Code**: `if(diff < 0i32) { a[i] = (diff + 256i32) as u8; borrow = 1i32 }`
- **Remediation**: Compute borrow branchlessly via unsigned arithmetic (`(av - bv - borrow) >> 31` mask).

### [HIGH] `CT-SECRET-BRANCH` — `iroh_crypto.glorious:965` (`ed_scalar_mod_l`)
- **Issue**: Secret-dependent branch during Ed25519 scalar reduction mod L (used on secret nonce `r` and `k*a + r`)
- **Code**: `if(bigint_cmp_le(&rem, &l) >= 0i32) { bigint_sub_in_place(&mut rem, &l) } else { () }`
- **Remediation**: Perform constant-time Barrett/schoolbook reduction mod L using branchless conditional subtraction with borrow mask.

### [HIGH] `CT-SECRET-BRANCH` — `iroh_crypto.glorious:981` (`ed_scalar_mul_add_mod_l`)
- **Issue**: Secret-dependent loop iteration count in carry propagation (`while(carry > 0)`) on secret scalar `a`
- **Code**: `while({ carry > 0u32 and { k < 65 } }) {`
- **Remediation**: Run fixed-iteration carry propagation over the full limb range without data-dependent `while(carry > 0)` termination.

### [HIGH] `CRYPTO-EDGE-CHECK` — `iroh_crypto.glorious:1032` (`ed25519_verify`)
- **Issue**: `ed25519_verify` does not reject small-order public key `A` or `R` points (Wycheproof: identity/order-2 `A` & `R` with `S=0` verify as valid!)
- **Code**: `pub fn ed25519_verify(pub_key: &Vec<u8>, msg: &Vec<u8>, sig: &Vec<u8>) -> Bool {`
- **Remediation**: Reject small-order `A` and `R` (e.g. check `ed_double(ed_double(ed_double(pt))) != identity`) or enforce strict RFC 8032 / ZIP-215 small-order rejection.

### [HIGH] `CT-ZEROIZE-ELIDABLE` — `ml_kem.glorious:640` (`ml_kem_decaps_internal`)
- **Issue**: Non-volatile loop zeroization on `g_out` is elidable by LLVM dead-store elimination
- **Code**: `for(0..64) { i => g_out[i] = 0u8 };`
- **Remediation**: Use `hash::zeroize_16/32/64/vec` or direct `explicit_bzero(addr_mut(ptr_mut(&mut buf)), len)`.

### [HIGH] `CT-ZEROIZE-ELIDABLE` — `mnemonic.glorious:260` (`zeroize_128`)
- **Issue**: Non-volatile loop zeroization on `buf` is elidable by LLVM dead-store elimination
- **Code**: `for(0..128) { i => buf[i] = 0u8 }`
- **Remediation**: Use `hash::zeroize_16/32/64/vec` or direct `explicit_bzero(addr_mut(ptr_mut(&mut buf)), len)`.

### [HIGH] `CT-ZEROIZE-ELIDABLE` — `mnemonic.glorious:264` (`zeroize_33`)
- **Issue**: Non-volatile loop zeroization on `buf` is elidable by LLVM dead-store elimination
- **Code**: `for(0..33) { i => buf[i] = 0u8 }`
- **Remediation**: Use `hash::zeroize_16/32/64/vec` or direct `explicit_bzero(addr_mut(ptr_mut(&mut buf)), len)`.

### [HIGH] `CT-ZEROIZE-ELIDABLE` — `wallet.glorious:193` (`wallet_zeroize`)
- **Issue**: Non-volatile loop zeroization on `w.slh.sk` is elidable by LLVM dead-store elimination
- **Code**: `for(0..SLH_SK_BYTES) { i => w.slh.sk[i] = 0u8 };`
- **Remediation**: Use `hash::zeroize_16/32/64/vec` or direct `explicit_bzero(addr_mut(ptr_mut(&mut buf)), len)`.

### [MEDIUM] `CT-ZEROIZE-MISSING` — `aead.glorious:304` (`compute_aead_tag`)
- **Issue**: Function `compute_aead_tag` holds local secret buffer(s) (blk0, otk) without calling `explicit_bzero`/`zeroize_*` before return
- **Code**: `fn compute_aead_tag<'a, 'b>(key: &[u8; 32], nonce: &[u8; 12], aad: &'a [u8], ct: &'b [u8]) -> [u8; 16] {`
- **Remediation**: Zeroize all transient secret intermediates with `hash::zeroize_16/32/64/vec` before returning.

### [MEDIUM] `CT-ZEROIZE-MISSING` — `aead.glorious:362` (`xchacha20_poly1305_seal`)
- **Issue**: Function `xchacha20_poly1305_seal` holds local secret buffer(s) (subkey) without calling `explicit_bzero`/`zeroize_*` before return
- **Code**: `pub fn xchacha20_poly1305_seal<'a, 'b>(`
- **Remediation**: Zeroize all transient secret intermediates with `hash::zeroize_16/32/64/vec` before returning.

### [MEDIUM] `CT-ZEROIZE-MISSING` — `aead.glorious:372` (`xchacha20_poly1305_open`)
- **Issue**: Function `xchacha20_poly1305_open` holds local secret buffer(s) (subkey) without calling `explicit_bzero`/`zeroize_*` before return
- **Code**: `pub fn xchacha20_poly1305_open<'a, 'b>(`
- **Remediation**: Zeroize all transient secret intermediates with `hash::zeroize_16/32/64/vec` before returning.

### [MEDIUM] `CT-ZEROIZE-MISSING` — `aead.glorious:409` (`pq_seal_prompt`)
- **Issue**: Function `pq_seal_prompt` holds local secret buffer(s) (sess_key) without calling `explicit_bzero`/`zeroize_*` before return
- **Code**: `pub fn pq_seal_prompt<'a, 'b, 'c>(`
- **Remediation**: Zeroize all transient secret intermediates with `hash::zeroize_16/32/64/vec` before returning.

### [MEDIUM] `CT-ZEROIZE-MISSING` — `aead.glorious:449` (`pq_open_prompt`)
- **Issue**: Function `pq_open_prompt` holds local secret buffer(s) (ss, sess_key) without calling `explicit_bzero`/`zeroize_*` before return
- **Code**: `pub fn pq_open_prompt<'a, 'b, 'c>(`
- **Remediation**: Zeroize all transient secret intermediates with `hash::zeroize_16/32/64/vec` before returning.

### [MEDIUM] `CT-ZEROIZE-MISSING` — `iroh_crypto.glorious:241` (`hmac_sha256`)
- **Issue**: Function `hmac_sha256` holds local secret buffer(s) (k0, ipad, opad) without calling `explicit_bzero`/`zeroize_*` before return
- **Code**: `pub fn hmac_sha256(key: &Vec<u8>, data: &Vec<u8>) -> Vec<u8> {`
- **Remediation**: Zeroize all transient secret intermediates with `hash::zeroize_16/32/64/vec` before returning.

### [MEDIUM] `CT-ZEROIZE-MISSING` — `iroh_crypto.glorious:331` (`new`)
- **Issue**: Function `new` holds local secret buffer(s) (rk) without calling `explicit_bzero`/`zeroize_*` before return
- **Code**: `pub fn new(key: &Vec<u8>) -> Aes128 {`
- **Remediation**: Zeroize all transient secret intermediates with `hash::zeroize_16/32/64/vec` before returning.

### [MEDIUM] `CT-ZEROIZE-MISSING` — `iroh_crypto.glorious:612` (`chacha20_poly1305_seal`)
- **Issue**: Function `chacha20_poly1305_seal` holds local secret buffer(s) (otk) without calling `explicit_bzero`/`zeroize_*` before return
- **Code**: `pub fn chacha20_poly1305_seal(key: &Vec<u8>, nonce: &Vec<u8>, aad: &Vec<u8>, pt: &Vec<u8>) -> Vec<u8> {`
- **Remediation**: Zeroize all transient secret intermediates with `hash::zeroize_16/32/64/vec` before returning.

### [MEDIUM] `CT-ZEROIZE-MISSING` — `iroh_crypto.glorious:620` (`chacha20_poly1305_open`)
- **Issue**: Function `chacha20_poly1305_open` holds local secret buffer(s) (otk) without calling `explicit_bzero`/`zeroize_*` before return
- **Code**: `pub fn chacha20_poly1305_open(key: &Vec<u8>, nonce: &Vec<u8>, aad: &Vec<u8>, ct_and_tag: &Vec<u8>) -> Option<Vec<u8>> {`
- **Remediation**: Zeroize all transient secret intermediates with `hash::zeroize_16/32/64/vec` before returning.

### [MEDIUM] `CT-ZEROIZE-MISSING` — `iroh_crypto.glorious:800` (`x25519`)
- **Issue**: Function `x25519` holds local secret buffer(s) (k, a) without calling `explicit_bzero`/`zeroize_*` before return
- **Code**: `pub fn x25519(scalar_in: &Vec<u8>, u_in: &Vec<u8>) -> Vec<u8> {`
- **Remediation**: Zeroize all transient secret intermediates with `hash::zeroize_16/32/64/vec` before returning.

### [MEDIUM] `CT-ZEROIZE-MISSING` — `iroh_crypto.glorious:998` (`ed25519_public`)
- **Issue**: Function `ed25519_public` holds local secret buffer(s) (h, a) without calling `explicit_bzero`/`zeroize_*` before return
- **Code**: `pub fn ed25519_public(seed32: &Vec<u8>) -> Vec<u8> {`
- **Remediation**: Zeroize all transient secret intermediates with `hash::zeroize_16/32/64/vec` before returning.

### [MEDIUM] `CT-ZEROIZE-MISSING` — `iroh_crypto.glorious:1006` (`ed25519_sign`)
- **Issue**: Function `ed25519_sign` holds local secret buffer(s) (h, a, r_in, r, k) without calling `explicit_bzero`/`zeroize_*` before return
- **Code**: `pub fn ed25519_sign(seed32: &Vec<u8>, msg: &Vec<u8>) -> Vec<u8> {`
- **Remediation**: Zeroize all transient secret intermediates with `hash::zeroize_16/32/64/vec` before returning.

### [MEDIUM] `CT-ZEROIZE-MISSING` — `iroh_tls.glorious:189` (`finish_mac`)
- **Issue**: Function `finish_mac` holds local secret buffer(s) (fk) without calling `explicit_bzero`/`zeroize_*` before return
- **Code**: `fn finish_mac(traffic_secret: &Vec<u8>, transcript_hash: &Vec<u8>) -> Vec<u8> {`
- **Remediation**: Zeroize all transient secret intermediates with `hash::zeroize_16/32/64/vec` before returning.

### [MEDIUM] `CT-ZEROIZE-MISSING` — `iroh_tls.glorious:225` (`TlsState`)
- **Issue**: `TlsState` retains `ed_seed`, `x25519_sk`, `handshake_secret`, and traffic secrets without a `tls_zeroize` wipe helper
- **Code**: `pub struct TlsState {`
- **Remediation**: Add `pub fn tls_zeroize(st: &mut TlsState)` wiping `ed_seed`, `x25519_sk`, `handshake_secret`, and `*_hs_secret`/`*_app_secret` via `zeroize_vec`.

### [MEDIUM] `CT-ZEROIZE-MISSING` — `iroh_tls.glorious:400` (`derive_hs_schedule`)
- **Issue**: Function `derive_hs_schedule` holds local secret buffer(s) (early, derived1) without calling `explicit_bzero`/`zeroize_*` before return
- **Code**: `fn derive_hs_schedule(st: &mut TlsState, shared_secret: &Vec<u8>) {`
- **Remediation**: Zeroize all transient secret intermediates with `hash::zeroize_16/32/64/vec` before returning.

### [MEDIUM] `CT-ZEROIZE-MISSING` — `iroh_tls.glorious:411` (`derive_app_schedule`)
- **Issue**: Function `derive_app_schedule` holds local secret buffer(s) (derived2, master) without calling `explicit_bzero`/`zeroize_*` before return
- **Code**: `fn derive_app_schedule(st: &mut TlsState) {`
- **Remediation**: Zeroize all transient secret intermediates with `hash::zeroize_16/32/64/vec` before returning.

### [MEDIUM] `CT-SECRET-BRANCH` — `ml_kem.glorious:247` (`byte_encode_d`)
- **Issue**: Secret-dependent branch in ML-KEM `byte_encode_d` (called on secret `s_hat` in `kpke_keygen` and decrypted `m` in `kpke_decrypt`)
- **Code**: `if(bit != 0u8) {`
- **Remediation**: Replace `if(bit != 0u8) { out[byte_idx] = int_or(out[byte_idx], int_shl(1u8, bit_off)) }` with unconditional `out[byte_idx] = int_or(out[byte_idx], int_shl(bit, bit_off))`.

### [MEDIUM] `CT-ZEROIZE-MISSING` — `ml_kem.glorious:374` (`kpke_keygen`)
- **Issue**: Function `kpke_keygen` holds local secret buffer(s) (g_in, g_out, sigma, s_hat, e_hat) without calling `explicit_bzero`/`zeroize_*` before return
- **Code**: `fn kpke_keygen(d: &[u8; 32]) -> (Vec<u8>, Vec<u8>) {`
- **Remediation**: Zeroize all transient secret intermediates with `hash::zeroize_16/32/64/vec` before returning.

### [MEDIUM] `CT-ZEROIZE-MISSING` — `ml_kem.glorious:428` (`kpke_encrypt`)
- **Issue**: Function `kpke_encrypt` holds local secret buffer(s) (y_hat, e1, e2) without calling `explicit_bzero`/`zeroize_*` before return
- **Code**: `fn kpke_encrypt<'a>(ek_pke: &'a [u8], m: &[u8; 32], r: &[u8; 32]) -> Vec<u8> {`
- **Remediation**: Zeroize all transient secret intermediates with `hash::zeroize_16/32/64/vec` before returning.

### [MEDIUM] `CT-ZEROIZE-MISSING` — `ml_kem.glorious:491` (`kpke_decrypt`)
- **Issue**: Function `kpke_decrypt` holds local secret buffer(s) (s_hat, m_vec) without calling `explicit_bzero`/`zeroize_*` before return
- **Code**: `fn kpke_decrypt<'a, 'b>(dk_pke: &'a [u8], ct: &'b [u8]) -> [u8; 32] {`
- **Remediation**: Zeroize all transient secret intermediates with `hash::zeroize_16/32/64/vec` before returning.

### [MEDIUM] `CT-ZEROIZE-MISSING` — `ml_kem.glorious:555` (`ml_kem_encaps_internal`)
- **Issue**: Function `ml_kem_encaps_internal` holds local secret buffer(s) (g_in, g_out, ss, r) without calling `explicit_bzero`/`zeroize_*` before return
- **Code**: `pub fn ml_kem_encaps_internal<'a>(ek: &'a [u8], m: &[u8; 32]) -> Option<MlKemEncapsOut> {`
- **Remediation**: Zeroize all transient secret intermediates with `hash::zeroize_16/32/64/vec` before returning.

### [MEDIUM] `CT-ZEROIZE-MISSING` — `slh_dsa.glorious:243` (`wots_pk_gen`)
- **Issue**: Function `wots_pk_gen` holds local secret buffer(s) (sk_i) without calling `explicit_bzero`/`zeroize_*` before return
- **Code**: `fn wots_pk_gen(sk_seed: &[u8; 16], pk_seed: &[u8; 16], adrs: &[u8; 22]) -> [u8; 16] {`
- **Remediation**: Zeroize all transient secret intermediates with `hash::zeroize_16/32/64/vec` before returning.

### [MEDIUM] `CT-ZEROIZE-MISSING` — `slh_dsa.glorious:268` (`wots_sign`)
- **Issue**: Function `wots_sign` holds local secret buffer(s) (sk_i) without calling `explicit_bzero`/`zeroize_*` before return
- **Code**: `fn wots_sign(msg: &[u8; 16], sk_seed: &[u8; 16], pk_seed: &[u8; 16], adrs: &[u8; 22], out: &mut Vec<u8>) {`
- **Remediation**: Zeroize all transient secret intermediates with `hash::zeroize_16/32/64/vec` before returning.

### [MEDIUM] `CT-ZEROIZE-MISSING` — `slh_dsa.glorious:436` (`fors_sign_and_pk`)
- **Issue**: Function `fors_sign_and_pk` holds local secret buffer(s) (sel_sk, sk_j) without calling `explicit_bzero`/`zeroize_*` before return
- **Code**: `fn fors_sign_and_pk(`
- **Remediation**: Zeroize all transient secret intermediates with `hash::zeroize_16/32/64/vec` before returning.

### [MEDIUM] `CT-ZEROIZE-MISSING` — `slh_dsa.glorious:601` (`slh_sign`)
- **Issue**: Function `slh_sign` holds local secret buffer(s) (sk_seed, sk_prf, r) without calling `explicit_bzero`/`zeroize_*` before return
- **Code**: `pub fn slh_sign<'a>(sk: &[u8; 64], msg: &'a [u8], opt_rand: &[u8; 16]) -> Vec<u8> {`
- **Remediation**: Zeroize all transient secret intermediates with `hash::zeroize_16/32/64/vec` before returning.

### [MEDIUM] `CT-DIV-SOURCE` — `wallet.glorious:308` (`wallet_kdf_derive_v3_balloon`)
- **Issue**: Variable-time `%` by non-power-of-2 divisor `n_blocks` in secret-handling function `wallet_kdf_derive_v3_balloon`
- **Code**: `let idx1 = (step1[0] as usize) % n_blocks;`
- **Remediation**: Replace `/` or `%` with constant-time Barrett/Montgomery multiplication or power-of-2 bitmask (`int_and(x, mask)`).

### [MEDIUM] `CT-DIV-SOURCE` — `wallet.glorious:309` (`wallet_kdf_derive_v3_balloon`)
- **Issue**: Variable-time `%` by non-power-of-2 divisor `n_blocks` in secret-handling function `wallet_kdf_derive_v3_balloon`
- **Code**: `let idx2 = (step1[1] as usize) % n_blocks;`
- **Remediation**: Replace `/` or `%` with constant-time Barrett/Montgomery multiplication or power-of-2 bitmask (`int_and(x, mask)`).

