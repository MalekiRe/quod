# Quod External Security Audit Scope

Scope, architecture boundaries, critical file inventory, known pre-mainnet gaps, and reproducible attack/verification suites for **two independent external security audits** (Production Readiness Item 28).

Mainnet launch is gated on completing **both Audit Track A and Audit Track B** with two independent firms, fixing 100% of Critical, High, and Medium findings, completing re-audits, and publishing the final reports alongside commit hashes.

---

## 1. Engagement Structure (Two Independent Tracks)

| Track | Focus Area | Primary Auditor Profile |
| :--- | :--- | :--- |
| **Track A** | Zero-Knowledge Proof System (Binius v4 / BabyBear-BB4 BaseFold PCS / Sumcheck / LogUp / Full-Layer Qwen Linking), Post-Quantum Cryptography, Proof-of-Replication, & Lean 4 Formal Proof Review | ZK/cryptography research & auditing firm |
| **Track B** | L1 Consensus, UTXO/Bond/Slashing State Machine, Governance & Economics, Vendored Iroh QUIC/TLS/DHT P2P Stack, Crash-Safe Storage, Loopback Wallet RPC & Key Management | L1 blockchain, systems & network security firm |

---

## 2. Exact File Inventory & Critical Threat Surfaces

All source code is Pure-Glorious under `src/` (~108.5K LOC) plus Lean 4 formal proofs under `proofs/SpotZK/` (~4.6K LOC).

### 2.1 Audit Track A — Cryptography, Spot-ZK, PoR & Formal Proofs

| File | LOC | Security Responsibility & Primary Audit Questions |
| :--- | ---: | :--- |
| `src/binius_cpu_verify.glorious` | 3,217 | **Consensus-critical standalone CPU verifier** (`QFP8V4`/`QFP8V6` Spot-ZK proofs). Verify soundness of every Fiat-Shamir absorption, domain separator, FRI folding/query check, sumcheck degree/boundary check, and zero panics/OOM on adversarial serialized proofs. |
| `src/layer_link_zk.glorious` | 5,305 | Full-layer CPU/ZK link verification (RMSNorm, RoPE, Causal GQA, SwiGLU, residual links, chunk extraction). Verify zero mod-`p` wraparound, binding of all weight-chunk bytes, and zero hidden activation leakage. |
| `src/qwen_zk_links.glorious` | 4,807 | Qwen2.5-7B-FP8 GPU prover & CPU verifier link suite (`[LINKS6]`, `MaskedRmsNormQuantV6Proof`, `QwenOutputTokenProof`). Audit output-token soundness, masking/zero-knowledge blinding, and fixed-point tolerance bounds. |
| `src/spot_audit.glorious` | 2,113 | Pre-beacon `(28 x T)` `QwenSessionStateTree` commitment construction and spot cell derivation from post-commit epoch beacon `eta`. |
| `src/spot_circuit.glorious` | 1,117 | Spot-ZK circuit arithmetization and witness binding. |
| `src/turbo_spot.glorious` | 1,763 | Hyper-turbo FP8 E4M3 256-LUT LogUp + Single-FRI BaseFold prover/verifier integration. |
| `src/bb31.glorious` | 799 | BabyBear (`p = 2013265921 = 15 * 2^27 + 1`) & degree-4 extension `BB4` arithmetic. Check modular reduction, inversion at zero, overflow guards. |
| `src/bb31_pcs.glorious` | 2,999 | BabyBear/BB4 BaseFold polynomial commitment scheme (Merkle openings, FRI proximity gap, query grinding resistance). |
| `src/pcs.glorious` | 2,134 | Binary-tower / BaseFold PCS routines. |
| `src/sumcheck.glorious` | 1,206 | Multilinear sumcheck prover & verifier. Check degree enforcement, Fiat-Shamir transcript binding, and edge-case `n = 0`. |
| `src/logup.glorious` | 591 | LogUp lookup argument (FP8 LUT + range checks). Verify denominator zero-handling and multiplicity soundness. |
| `src/tower.glorious` | 414 | Binary tower field arithmetic (`GF(2^k)`). |
| `src/transcript.glorious` | 311 | BLAKE3 Fiat-Shamir sponge / challenge derivation (domain separation, length prefixing, state absorption completeness). |
| `src/fast_matmul.glorious` / `src/matmul.glorious` / `src/multidtype.glorious` | 8,133 | FP8/BF16 matrix multiplication proving & witness reduction kernels. |
| `src/ml_kem.glorious` | 671 | Pure-Glorious ML-KEM-768 (FIPS 203). Verify NIST KAT compliance, implicit rejection on invalid ciphertext, constant-time execution, and secret zeroization. |
| `src/slh_dsa.glorious` | 817 | Pure-Glorious SLH-DSA-BLAKE3-128s. Verify EUF-CMA domain separation, signature length/canonicality checks, and side-channel resistance. |
| `src/aead.glorious` | 479 | XChaCha20-Poly1305 AEAD. Verify nonce uniqueness, Poly1305 clamping/reduction, constant-time tag comparison. |
| `src/hash.glorious` / `src/b3.glorious` / `src/keccak.glorious` | 1,573 | BLAKE3, Keccak, OS CSPRNG, `ct_eq_32`/`ct_eq_slice`, `zeroize_32`, `disable_core_dumps`. Verify compiler does not dead-store-eliminate zeroization. |
| `src/smt.glorious` | 554 | Sparse Merkle Tree state root (`state_root`). Check second-preimage resistance, leaf/internal node domain separation, non-membership proofs. |
| `src/vrf_xmss.glorious` | 1,415 | Inference-weighted VRF & XMSS/WOTS one-time state management. Check biasability, key reuse prevention, and verification determinism. |
| `src/merkle.glorious` / `src/seal.glorious` / `src/challenge.glorious` / `src/por_wire.glorious` | 1,989 | Proof of Retrievability (`L=4` DRG+Expander sealing, BLAKE3 Merkle chunk proofs). Check grinding, outsourcing/storage-time tradeoffs, and decoder bounds. |
| `proofs/SpotZK/*.lean` | 4,578 | Lean 4 formal proofs (`Cancellation.lean`, `SpotSoundness.lean`, `Core.lean`, `ProtocolSafety.lean`, `RmsNormSoundness.lean`). Audit theorem statements for vacuous hypotheses and code-to-model refinement fidelity against `src/`. |

### 2.2 Audit Track B — L1 Consensus, Economics, P2P, Storage & Wallet Security

| File | LOC | Security Responsibility & Primary Audit Questions |
| :--- | ---: | :--- |
| `src/ledger.glorious` | 7,746 | **Consensus-critical L1 state machine**: UTXO accounting (`u128` atto-QOD, `MAX_SUPPLY = 10^27`), unlock heights, founder 1,460-day vesting, Circular Emission Reserve, two-step work commit (`H`) -> post-commit beacon (`eta_H`) -> finalize (`H+1`), single-use client nullifiers, per-session weight expiry, 100% fraud / 75% timeout slashing, and block/tx validation. |
| `src/audit_rules.glorious` | 2,442 | Spot-ZK challenge lifecycle (`GOV_OP_OPEN_AUDIT_CHALLENGE`, `ANSWER`, `TIMEOUT`), self-challenge rejection, bounty/burn accounting, re-challenge prevention. |
| `src/governance.glorious` | 1,964 | Curator fraud proofs, model registry governance, BIP-9 `--signal-bits` activation windows, kappa stake voting (`±5%` clamp). |
| `src/por_consensus.glorious` | 332 | PoR / bonded VRF fallback consensus under low inference volume. Audit takeover/grinding vectors when inference traffic drops near zero. |
| `src/genesis_config.glorious` | 1,045 | Canonical genesis manifest parser/serializer & `genesis_hash`/`state_root` verification (`genesis/mainnet.json`, `genesis/testnet.json`). |
| `src/storage.glorious` | 2,931 | On-disk chain/block/state persistence, reorg rollback, crash recovery, atomic writes, corruption detection. |
| `src/p2p.glorious` / `src/p2p_daemon.glorious` | 6,716 | Fork-choice rules, block/tx/audit gossip, `QUODPING` (`>= 256B` anti-amplification), `QUODCOOK` key-bound cookie challenge, peer scoring/LRU ban list, eclipse resistance, headers-first sync. |
| `src/dht_tracker.glorious` | 5,423 | Mainline DHT BEP-5 + BEP-44 topic tracker, routing table poisoning resistance, `dtt_is_disallowed_ip` SSRF/bogon filtering, background thread IPC (`QTOP`/`QDHT` tag authentication). |
| `src/iroh_crypto.glorious`, `iroh_tls.glorious`, `iroh_quic.glorious`, `iroh_wire.glorious`, `iroh_relay.glorious`, `iroh_endpoint.glorious` | 4,352 | Vendored Pure-Glorious Iroh QUIC v1 + TLS 1.3 transport. Audit parser bounds (OOM, integer overflow, panics on crafted packets), handshake state machine, key schedule, and replay/downgrade protection. |
| `src/node_daemon.glorious` | 1,178 | Epoll event loop, `signalfd` graceful shutdown ordering (persist & zeroize BEFORE DHT thread join), `0700` datadir + POSIX `.lock`, core-dump suppression. |
| `src/wallet_rpc.glorious` | 9,022 | Loopback-only HTTP/JSON-RPC & OpenAI `/v1` gateway: anti-DNS-rebinding `Host` check, strict `Origin` + `X-Quod-Token` CSRF + `X-Quod-Rpc-Cookie` + `X-Quod-Challenge` MAC authentication, 256 KiB bounded HTTP parser, idle auto-lock, `/metrics` DoS safety, client-to-provider ML-KEM tunnel orchestration. |
| `src/wallet.glorious`, `mnemonic.glorious`, `keyring.glorious`, `bech32m.glorious` | 1,989 | Keystore encryption (KDF strength, AEAD framing, `0600` permissions), BIP-39 24-word PQ HD derivation, Linux `@u` kernel keyring lifecycle, Bech32m `qod1`/`tqod1` encoding. |
| `src/qwen_server.glorious`, `stories_gpu_server.glorious`, `qwen_engine.glorious`, `safetensors.glorious`, `qwen_tok.glorious`, `sidecar.glorious`, `sidecar_bridge.glorious` | 5,043 | Inference serving engines, beacon-seeded sampling & surprisal calculation, `/v1/audit-trace` ring buffer, Safetensors mmap bounds, BPE tokenizer edge cases, vLLM/SGLang sidecar verification. |

---

## 3. Explicit Threat Boundaries & Known Pre-Mainnet Gaps

Auditors should treat the following boundaries as **explicitly in-scope for verification** and note the **currently disclosed pre-mainnet gaps** (tracked in `PRODUCTION_TODO.md`) so audit time focuses on uncovering unknown flaws rather than rediscovering documented open work:

### Security Boundaries (Must Hold Unconditionally)
1. **Malicious GPU Provider:** Controls GPU hardware, model files, weights, serving code, and network timing. Must NOT be able to forge a passing `binius_cpu_verify` proof for skipped layers, degraded/swapped weights, wrong prompt/context, or precomputed responses without risking `> 1x` negative-EV bond slash.
2. **Malicious P2P Peer / Network Adversary:** Can inject arbitrary UDP/QUIC/TLS/DHT/P2P frames, drop/reorder packets, attempt UDP amplification, eclipse honest nodes, or spam invalid proofs/challenges. Must NOT crash/OOM any node, amplify UDP traffic (`> 1x`), poison peer tables with RFC1918/loopback SSRF targets, or cause consensus divergence.
3. **Malicious Browser / Local Unprivileged Process:** Attempts DNS rebinding, CSRF, or cross-origin requests against `127.0.0.1:8545`. Must NOT unlock wallet, steal `quod-sk-...` API key, sign transactions, or read balances without possessing the `0600` `.rpc_cookie` / CSRF token.
4. **Prompt Privacy:** On-chain blocks, receipts, audit challenges, and Spot-ZK proofs MUST NOT leak user prompt tokens or plaintext outputs to validators or passive chain observers.

### Honestly Disclosed Open Gaps (Must Close Prior to Final Audit Freeze)
- **Full-vocab LM-Head proving (`PRODUCTION_TODO.md` #2):** `QwenOutputTokenProof` currently checks against `tok_alt` / sampled rows rather than full `152,064`-vocab softmax/CDF soundness.
- **L1 real-model wiring & proof size (`PRODUCTION_TODO.md` #1, #4, #5):** Replacing the L1 `d=8` surrogate with real served-model proofs, folding to `<= 1 MiB`, and pre-committed validator-lightweight weight openings.
- **Exact fixed-point serving/ZK parity (`PRODUCTION_TODO.md` #3) & full-file model hashing (`PRODUCTION_TODO.md` #8):** Tightening quantization tolerance bands and hashing the entire 8.7 GB Safetensors file rather than the first 32 MiB.
- **Transport PQ status (`PRODUCTION_TODO.md` #26):** Vendored Iroh transport (`src/iroh_crypto.glorious`, `src/iroh_tls.glorious`) currently uses classical Ed25519/X25519 for P2P transport handshakes; post-quantum confidentiality and authenticity for prompts, receipts, and L1 transactions are enforced via ML-KEM-768 + XChaCha20-Poly1305 + SLH-DSA-BLAKE3-128s at the application and consensus layers.
- **Constant-time & NIST KAT verification (`PRODUCTION_TODO.md` #22):** Pure-Glorious crypto primitives require formal NIST KAT / Wycheproof runs and compiler-output constant-time review (`dudect` / assembly inspection).
- **Lean-to-Glorious refinement (`proofs/README.md`):** Lean 4 proofs check the formalized state machine and RMSNorm integer lifting, not automated extraction from the Glorious compiler IR.

---

## 4. Reproducible Verification & Attack Regression Suites

Auditors can reproduce every shipped security, consensus, P2P, ZK, and formal proof suite from a clean checkout:

### 4.1 Deterministic Build & Binary Gate
```bash
./deploy/build-reproducible.sh --cpu-only --verify-determinism
./deploy/verify-release.sh --quod-cpu target/bin/quod-cpu --genesis-dir genesis
```

### 4.2 CPU-Only Security & Adversarial Suites (Zero GPU Required)
```bash
# Adversarial attack regression suite (Attacks 1-9, on-chain, 1-cell session, RMSNorm/token leak)
./target/bin/quod-cpu attack-test

# Standalone CPU-only Binius v4 FP8 E4M3 verifier & exploit suite
./target/bin/quod-cpu cpu-verify-test

# Governance: u128 arithmetic, 1460-day founder vest, curator fraud & BIP-9 signaling
./target/bin/quod-cpu gov-test

# Consensus, VRF/XMSS & Spot-ZK audit rules suite
./target/bin/quod-cpu audit-test

# Iroh QUIC v1 WAN P2P, topic tracker & fork-choice suite
./target/bin/quod-cpu p2p-test

# Mainline DHT BEP-5 / BEP-44 tracker & SSRF filter tests
./target/bin/quod-cpu dht-test

# Loopback Wallet HTTP/JSON-RPC, CSRF, DNS-rebinding & UDP P2P daemon suite
./target/bin/quod-cpu daemon-test

# Live UDP QUIC v1 + TLS 1.3 handshake smoke test
./target/bin/quod-cpu iroh-smoke

# 3-node local devnet E2E & live adversarial P2P/proposer/gov/audit testnet
./target/bin/quod-cpu devnet
./target/bin/quod-cpu live-testnet

# Bit-exact genesis manifest verification
./target/bin/quod-cpu genesis verify genesis/mainnet.json
./target/bin/quod-cpu genesis verify genesis/testnet.json
```

### 4.3 GPU Prover & End-to-End Suites (NVIDIA RTX `sm_86` Host)
```bash
# Binius v4 GPU/CPU soundness & adversarial exploit suite
./target/bin/quod binius-test

# Live Qwen2.5-7B-Instruct-FP8-dynamic full-blockchain E2E
./target/bin/quod qwen-e2e
```

### 4.4 Formal Proof & Axiom Check (Lean 4)
```bash
cd proofs
lake build
```
Confirm zero `sorry`, zero custom axioms, and `-DwarningAsError=true -DautoImplicit=false` (see `proofs/README.md` for `#print axioms` verification commands).

---

## 5. Severity Classification, Remediation SLA & Sign-Off Criteria

| Severity | Definition (Quod Context) | Pre-Mainnet Requirement |
| :--- | :--- | :--- |
| **Critical** | Forged Spot-ZK proof accepted by `binius_cpu_verify`; unauthorized QOD minting / supply inflation; consensus split or permanent chain halt; theft of bonded funds or private keys; prompt plaintext leakage on-chain. | **100% Fixed + Regression Test + Independent Re-Audit Pass** |
| **High** | False-positive slashing of honest providers; eclipse attack / remote crash-DoS on `quod-cpu node` or `relay`; bypass of per-session expiry, nullifier single-use, or commit-then-prove beacon binding; DNS-rebinding/CSRF bypass on loopback RPC. | **100% Fixed + Regression Test + Independent Re-Audit Pass** |
| **Medium** | Griefing / resource exhaustion without halt; non-canonical wire decoding accepted; weak KDF/zeroization edge cases; economic parameter edge cases reducing deterrence headroom. | **100% Fixed + Re-Audit Verification (or explicit documented mitigation signed off by auditor)** |
| **Low / Informational** | Defense-in-depth hardening, logging hygiene, code clarity, documentation discrepancies. | Tracked publicly; resolved where practical prior to release tag |

Every fix for a Critical, High, or Medium audit finding MUST include a permanent negative regression test in `attack-test`, `cpu-verify-test`, `gov-test`, `p2p-test`, or `daemon-test` proving the original exploit fails deterministically.
