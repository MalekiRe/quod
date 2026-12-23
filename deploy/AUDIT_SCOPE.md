# Quod External Security Audit Scope

Scope, architecture boundaries, exact file inventory, honest pre-mainnet disclosures, and reproducible attack/verification suites for **two independent external security audits** (Production Readiness Item 28).

Quod is at **Pre-Mainnet Release Candidate** status on `main`. Mainnet launch is strictly gated on completing:
- **Item 27:** Multi-week external public adversarial testnet (`deploy/TESTNET_OPERATIONS.md`).
- **Item 28:** **Both Audit Track A and Audit Track B** with two independent firms, fixing 100% of Critical, High, and Medium findings, completing re-audits, and publishing the final reports alongside commit hashes.
- **Item 29:** Public multi-party verifiable genesis ceremony (`deploy/GENESIS_CEREMONY.md`).

---

## 1. Engagement Structure (Two Independent Tracks)

| Track | Focus Area | Primary Auditor Profile |
| :--- | :--- | :--- |
| **Track A** | Zero-Knowledge Proof System (Grand Unified Single-FRI `QCL6`/`QCOMP1`, `QwenWeightPcsRegistry`, Binius v4 / BabyBear-BB4 BaseFold PCS / Sumcheck / LogUp / Full-Layer Qwen Linking & `152,064`-vocab LM-Head Proving), Post-Quantum Cryptography, Argon2id v4 KDF, Proof-of-Replication, & Lean 4 Formal Proof Review | ZK/cryptography research & auditing firm |
| **Track B** | L1 Consensus (`k = 4` Multi-Cell Auditing, UTXO/Bond/Slashing State Machine, BIP-9 Upgrades & Hardened Economics), Vendored Iroh QUIC/TLS/DHT P2P Stack (`QNAC` + 3-way `HELLO_ACK`), `QWAL`/`fsync` Crash-Safe Storage & SMT Fast-Sync Snapshots, OpenAI `/v1` Gateway & Escrow Metering, Multi-Model Registry, Loopback Wallet RPC & Key Management | L1 blockchain, systems & network security firm |

---

## 2. Exact File Inventory & Critical Threat Surfaces

All core node, ZK, crypto, consensus, P2P, and inference code is Pure-Glorious under `src/` (**79 files, 151,578 LOC**), accompanied by machine-checked Lean 4 formal proofs under `proofs/SpotZK/` (**6 files, 7,746 LOC**) and the zero-dependency Python vLLM/SGLang sidecar hook under `adapters/` (**2 files, 1,993 LOC**).

### 2.1 Audit Track A — Cryptography, Spot-ZK, Weight-PCS, PoR & Formal Proofs

| File | LOC | Security Responsibility & Primary Audit Questions |
| :--- | ---: | :--- |
| `src/qwen_compact_cpu_verify.glorious` | 4,397 | **Consensus-critical standalone CPU verifier** for real `Qwen2.5-7B-Instruct-FP8-dynamic` `QCL6`/`QCOMP1` Grand Unified Single-FRI proofs (`753–776 KiB`, `q=64`) using ONLY the `1,896 B` `QwenWeightPcsRegistry` (zero GPU, zero 8.7 GB model file). Verify Fiat-Shamir binding, FRI query/folding checks, KV-layer consistency, tight deterministic fixed-point bounds (`<= 2` LSB Affine/RMSNorm/SwiGLU/GQA-O, `<= 1` LSB RoPE, `<= 0.5` LSB Softmax), full `152,064 × 3584` LM-Head vocabulary verification, and zero panics/OOM on adversarial wire inputs. |
| `src/qwen_compact_proof.glorious`, `src/qwen_compact_fri.glorious`, `src/qwen_compact_prims.glorious` | 7,974 | GPU prover & unified single-FRI folding/polynomial primitives for `QCL6`/`QCOMP1` proofs. Audit 2D FP8 mask cancellation, KV-layer equivocation guards, zero-knowledge blinding, and canonical serialization. |
| `src/weight_pcs.glorious` | 4,361 | `1,896 B` `QwenWeightPcsRegistry` commitment scheme binding all 28 Qwen2.5-7B-FP8 layers + full LM-Head weights on-chain for zero-weight-file CPU verification. Audit weight commitment completeness, binding, and opening soundness. |
| `src/binius_cpu_verify.glorious` | 3,217 | Standalone CPU verifier (`QFP8V4`/`QFP8V6` Spot-ZK proofs). Verify soundness of every Fiat-Shamir absorption, domain separator, FRI folding/query check, sumcheck degree/boundary check, and zero panics/OOM on adversarial serialized proofs. |
| `src/layer_link_zk.glorious` | 5,377 | Full-layer CPU/ZK link verification (RMSNorm, RoPE, Causal GQA, SwiGLU, residual links, chunk extraction). Verify zero mod-`p` wraparound, binding of all weight-chunk bytes, and zero hidden activation leakage. |
| `src/qwen_zk_links.glorious` | 7,626 | Qwen2.5-7B-FP8 GPU prover & CPU verifier link suite (`[LINKS6]`, 128×32 `B_H=4096` `MaskedRmsNormQuantV6Proof`, full `152,064`-vocab `QwenOutputTokenProof`). Audit output-token soundness, masking/zero-knowledge blinding, and exact fixed-point bounds. |
| `src/spot_audit.glorious` | 2,747 | Pre-beacon `(28 x T)` `QwenSessionStateTree` commitment construction, salted `embed_tree_root` preimage hiding, and `k = 4` spot cell derivation from post-commit epoch beacon `eta`. |
| `src/spot_circuit.glorious` | 1,117 | Spot-ZK circuit arithmetization and witness binding. |
| `src/turbo_spot.glorious` | 1,763 | Hyper-turbo FP8 E4M3 256-LUT LogUp + Single-FRI BaseFold prover/verifier integration. |
| `src/bb31.glorious` | 799 | BabyBear (`p = 2013265921 = 15 * 2^27 + 1`) & degree-4 extension `BB4` arithmetic. Check modular reduction, inversion at zero, overflow guards. |
| `src/bb31_pcs.glorious` | 3,288 | BabyBear/BB4 BaseFold polynomial commitment scheme (Merkle openings, FRI proximity gap, query grinding resistance). |
| `src/pcs.glorious` | 2,134 | Binary-tower / BaseFold PCS routines. |
| `src/sumcheck.glorious` | 1,206 | Multilinear sumcheck prover & verifier. Check degree enforcement, Fiat-Shamir transcript binding, and edge-case `n = 0`. |
| `src/logup.glorious` | 591 | LogUp lookup argument (FP8 LUT + range checks). Verify denominator zero-handling and multiplicity soundness. |
| `src/tower.glorious` | 414 | Binary tower field arithmetic (`GF(2^k)`). |
| `src/transcript.glorious` | 311 | BLAKE3 Fiat-Shamir sponge / challenge derivation (domain separation, length prefixing, state absorption completeness). |
| `src/fast_matmul.glorious`, `src/matmul.glorious`, `src/multidtype.glorious` | 8,133 | FP8/BF16 matrix multiplication proving & witness reduction kernels. |
| `src/ml_kem.glorious` | 692 | Pure-Glorious ML-KEM-768 (FIPS 203). Verify NIST KAT compliance, implicit rejection on invalid ciphertext, constant-time execution, and secret zeroization. |
| `src/slh_dsa.glorious` | 825 | Pure-Glorious SLH-DSA-BLAKE3-128s. Verify EUF-CMA domain separation, signature length/canonicality checks, and side-channel resistance. |
| `src/aead.glorious` | 491 | XChaCha20-Poly1305 AEAD. Verify nonce uniqueness, Poly1305 clamping/reduction, constant-time tag comparison. |
| `src/argon2.glorious` | 520 | Pure-Glorious RFC 7693 BLAKE2b & RFC 9106 Argon2id (`v0x13`, default `m=64 MiB, t=3, p=1`) keystore KDF with `explicit_bzero` secret wiping. |
| `src/hash.glorious`, `src/b3.glorious`, `src/keccak.glorious` | 1,629 | BLAKE3, Keccak, OS CSPRNG, `ct_eq_32`/`ct_eq_slice`, `zeroize_32`, `explicit_bzero`, `disable_core_dumps`. Verify compiler does not dead-store-eliminate zeroization. |
| `src/smt.glorious` | 554 | Sparse Merkle Tree state root (`state_root`). Check second-preimage resistance, leaf/internal node domain separation, non-membership proofs. |
| `src/vrf_xmss.glorious` | 1,415 | Inference-weighted VRF & XMSS/WOTS one-time state management. Check biasability, key reuse prevention, and verification determinism. |
| `src/merkle.glorious`, `src/seal.glorious`, `src/challenge.glorious`, `src/por_wire.glorious` | 2,304 | Proof of Retrievability (`L=4` DRG+Expander sealing, BLAKE3 Merkle chunk proofs). Check grinding, outsourcing/storage-time tradeoffs, and decoder bounds. |
| `src/crypto_kat_test.glorious` | 1,226 | Native 112-vector NIST/RFC/Wycheproof KAT suite, `dudect` timing checks, 7 hardened parser fuzz targets (`fuzz-parse`), and air-gapped offline tx signing/verification (`tx-sign-offline`, `tx-verify-offline`). |
| `proofs/SpotZK/*.lean` (`Cancellation.lean`, `Core.lean`, `ProtocolSafety.lean`, `RmsNormSoundness.lean`, `SpotSoundness.lean`, `ZeroKnowledgePrivacy.lean`) | 7,746 | Machine-checked Lean 4 formal proofs (261 theorems total / 123 public theorems, zero `sorry`, zero custom axioms). Audit theorem statements for vacuous hypotheses and trust boundary alignment (`proofs/README.md`). |

### 2.2 Audit Track B — L1 Consensus, Economics, P2P, Storage, Serving & Wallet Security

| File | LOC | Security Responsibility & Primary Audit Questions |
| :--- | ---: | :--- |
| `src/ledger.glorious` | 9,831 | **Consensus-critical L1 state machine**: UTXO accounting (`u128` atto-QOD, `MAX_SUPPLY = 10^27`), unlock heights, founder 1,460-day vesting (`0.1%` mainnet; `0%` fair-launch testnet), Circular Emission Reserve, weight-coupled wash-burn-proof subsidy cap, two-step work commit (`H`) -> strictly future independent-proposer unmalleable post-commit beacon (`H_b > H`, `proposer_pk != provider_pk`) -> finalize (`H_b + 1`), single-use client nullifiers, per-session weight expiry, stratified distinct-layer `k = 4` multi-cell `QCOMP1` auditing (with `QAUD v3` `d=8` toy surrogate rejected on mainnet & Weight-PCS models), `QCOMP1` block-stuffing reservation & congestion-paused finalize/challenge deadlines with post-apply pause-byte accounting, `1,504`-block recent-beacon ring + aged off-chain receipt challenge defense, 100% fraud / 75% (or BIP-9 `BIT 0` 100%) timeout slashing with sibling escrow auto-refund and closed-challenge recycling, and fork-isolated block/tx validation. |
| `src/audit_rules.glorious` | 2,647 | Spot-ZK challenge lifecycle (`GOV_OP_OPEN_AUDIT_CHALLENGE`, `ANSWER`, `TIMEOUT`), self-challenge rejection, bounty/burn accounting, re-challenge prevention, blinded-only on-chain audit records (zero raw prompts). |
| `src/governance.glorious` | 1,964 | Curator fraud proofs, model registry governance, `QwenWeightPcsRegistry` anchoring authorization, BIP-9 `--signal-bits` activation windows, kappa stake voting (`±5%` clamp). |
| `src/por_consensus.glorious` | 332 | Bounded fair-launch PoR bootstrap / bonded VRF fallback consensus under low inference volume. Audit takeover/grinding vectors when inference traffic drops near zero. |
| `src/genesis_config.glorious` | 1,045 | Canonical genesis manifest parser/serializer & `genesis_hash`/`state_root` verification (`genesis/mainnet.json`, `genesis/testnet.json`). |
| `src/storage.glorious` | 3,771 | Crash-safe `QWAL` write-ahead log + `fsync` persistence, atomic reorg rollback, corruption detection, and verified SMT fast-sync snapshot export/import (`snapshot export`/`import`). |
| `src/p2p.glorious`, `src/p2p_daemon.glorious` | 7,765 | Fork-choice rules, block/tx/audit gossip, `QUODPING` (`>= 256B` anti-amplification), `QNAC` + 3-way `HELLO_ACK` key-bound cookie handshake, peer scoring/LRU ban list, eclipse resistance, headers-first sync. |
| `src/dht_tracker.glorious` | 5,423 | Mainline DHT BEP-5 + BEP-44 topic tracker, routing table poisoning resistance, `dtt_is_disallowed_ip` SSRF/bogon filtering, background thread IPC (`QTOP`/`QDHT` tag authentication). |
| `src/iroh_crypto.glorious`, `src/iroh_tls.glorious`, `src/iroh_quic.glorious`, `src/iroh_wire.glorious`, `src/iroh_relay.glorious`, `src/iroh_endpoint.glorious` | 4,518 | Vendored Pure-Glorious Iroh QUIC v1 + TLS 1.3 transport (constant-time, Wycheproof-strict X25519/Ed25519). Audit parser bounds (OOM, integer overflow, panics on crafted packets), handshake state machine, key schedule, and replay/downgrade protection. |
| `src/node_daemon.glorious` | 1,307 | Epoll event loop, `signalfd` graceful shutdown ordering (persist & zeroize BEFORE DHT thread join), `0700` datadir + POSIX `.lock`, core-dump suppression, snapshot CLI dispatch. |
| `src/wallet_rpc.glorious` | 9,783 | Loopback-only HTTP/JSON-RPC & OpenAI `/v1` gateway: anti-DNS-rebinding `Host` check, strict `Origin` + `X-Quod-Token` CSRF + `X-Quod-Rpc-Cookie` + `X-Quod-Challenge` MAC authentication, bounded HTTP parser, idle auto-lock, `/metrics` DoS safety, client-to-provider ML-KEM tunnel orchestration, mainnet `QCOMP1`-only work-submission guards & priority `FINALIZE`/`ANSWER` block-space reservation. |
| `src/openai_api.glorious` | 2,411 | Full OpenAI `/v1/chat/completions` & `/v1/models` parity (SSE streaming, tool calls, `response_format`, `logprobs`, `usage`) and `u128` atto-QOD per-token escrow metering & settlement. |
| `src/model_registry.glorious` | 3,005 | Multi-model catalog (7B/32B/70B), pinned tokenizer BLAKE3 hashes, checked `u64` TP=1/2/4/8 sharding planner, dynamic VRAM lifecycle manager, and 32K PagedAttention CoW KV-cache allocator. |
| `src/wallet.glorious`, `src/mnemonic.glorious`, `src/keyring.glorious`, `src/bech32m.glorious` | 2,155 | Argon2id v4 + XChaCha20-Poly1305 encrypted `0600` keystore, `mlock` secret protection, BIP-39 24-word PQ HD derivation, Linux `@u` kernel keyring lifecycle, Bech32m `qod1`/`tqod1` encoding. |
| `src/qwen_engine.glorious`, `src/qwen_server.glorious`, `src/stories_gpu_server.glorious`, `src/stories_server.glorious`, `src/safetensors.glorious`, `src/qwen_tok.glorious`, `src/sidecar.glorious`, `src/sidecar_bridge.glorious`, `src/client.glorious` | 12,207 | Resident-VRAM 32K FP8 inference engine, PagedAttention KV-cache, continuous batching with CoW prefix sharing, rolling GPU BLAKE3 commitment capture, `/v1/compact-proof` & `/v1/audit-trace`, Safetensors mmap bounds & full-file hashing, BPE tokenizer edge cases, vLLM/SGLang sidecar verification. |
| `src/main.glorious`, `src/main_cpu.glorious` | 865 | CLI dispatch, passphrase env-var enforcement (`--key-pass` rejection), and binary boundary separation (`quod-cpu` links ONLY `libc.so.6` and `libm.so.6`). |
| `src/governance_test.glorious`, `src/qwen_e2e.glorious`, `src/p2p_fork_test.glorious`, `src/daemon_rpc_test.glorious`, `src/v33_audit_test.glorious`, `src/live_testnet.glorious`, `src/cpu_verify_test.glorious`, `src/binius_soundness_test.glorious`, `src/devnet_test.glorious`, `src/iroh_smoke.glorious` | 17,438 | Built-in adversarial, consensus, P2P/fork, daemon/RPC, GPU prover, and full-blockchain E2E regression suites. |
| `adapters/quod_vllm_hook.py`, `adapters/test_vllm_hook.py` | 1,993 | Zero-dependency Python vLLM/SGLang sidecar hook (`QuodBeaconSampler`, `QuodLayerCommitmentTap`, `VllmOpenAIMiddleware`, `QuodSidecarClient`) and 12-test cross-language parity & concurrency hardening suite. |

---

## 3. Explicit Threat Boundaries & Honest Pre-Mainnet Disclosures

### Security Boundaries (Must Hold Unconditionally)
1. **Malicious GPU Provider:** Controls GPU hardware, model files, weights, serving code, and network timing. Must NOT be able to forge a passing `qwen_compact_cpu_verify` / `binius_cpu_verify` proof for skipped layers, degraded/swapped weights, wrong prompt/context, or precomputed responses without risking `> 1x` negative-EV bond slash. `QAUD v3` `d=8` toy surrogates are strictly rejected on mainnet and Weight-PCS models.
2. **Malicious P2P Peer / Network Adversary:** Can inject arbitrary UDP/QUIC/TLS/DHT/P2P frames, drop/reorder packets, attempt UDP amplification, eclipse honest nodes, or spam invalid proofs/challenges. Must NOT crash/OOM any node, amplify UDP traffic (`> 1x`), poison peer tables with RFC1918/loopback SSRF targets, or cause consensus divergence.
3. **Malicious Browser / Local Unprivileged Process:** Attempts DNS rebinding, CSRF, or cross-origin requests against `127.0.0.1:8545`. Must NOT unlock wallet, steal `quod-sk-...` API key, sign transactions, or read balances without possessing the `0600` `.rpc_cookie` / CSRF token.
4. **Zero Raw User Prompts On-Chain:** On-chain blocks, receipts, slash records, audit challenges, and Spot-ZK proofs contain ONLY blinded commitments/hashes (`prompt_commit_salted` with secret `client_salt`) and MUST NEVER leak raw prompt text or plaintext outputs to validators or passive chain observers.

### Mandatory Honest Disclosures & Scope Boundaries
Auditors should explicitly verify and account for the following disclosed design boundaries:
1. **Transport vs. Application/Consensus Post-Quantum Boundary:** L1 signatures (`SLH-DSA-BLAKE3-128s`), prompt encryption (`ML-KEM-768` + `XChaCha20-Poly1305`), and BaseFold Spot-ZK proofs are post-quantum; the vendored Iroh QUIC v1 transport layer (`src/iroh_crypto.glorious`, `src/iroh_tls.glorious`) currently uses classical `X25519` / `Ed25519` (hardened constant-time & Wycheproof-strict) until Iroh upstream migrates to post-quantum transport.
2. **Genesis Founder Allocation:** `genesis/mainnet.json` allocates `1,000,000 QOD` (**0.1%** of the `1,000,000,000 QOD` hard cap) to the founder address under a 1,460-day linear daily vesting schedule; `genesis/testnet.json` (`fair_launch: true` via `quod-cpu genesis init-testnet`) allocates `0 QOD` to the founder with Block-1 PoR self-start.
3. **Lean 4 Formal Verification Boundary (`proofs/README.md`):** The 261 Lean 4 theorems (123 public theorems, zero `sorry`, zero custom axioms) formally prove arithmetic/deterrence bounds, BabyBear/BB4 OTP masking & Attack-7/13 ZK privacy, 128×32 `B_H=4096` RMSNorm no-wraparound, two-step commit finality, single-use nullifiers, per-session expiry, wash-burn `EV < 0`, and BIP-9 75%/100% 4-pool slashing conservation. Outside the Lean model sit cryptographic hardness assumptions (BLAKE3, SLH-DSA, FRI/BaseFold), range-table-safe vs. uniform full-field witness masks, Glorious code-to-model refinement, and CUDA PTX kernel lowering.
4. **Serving vs. Auditing Window & Multi-GPU Execution:** Live `serve-qwen` supports 4K–32K context via PagedAttention KV-cache and rolling GPU BLAKE3 commitments, whereas audited `QCL6`/`QCOMP1` sessions currently prove within the `<= 64`-token pre-beacon cell window. Multi-GPU `TP=2/4/8` sharding is verified in the `model-reg-test` planner and determinism suite; physical multi-GPU NCCL execution requires multi-GPU hardware.
5. **Pre-Mainnet Launch Gates (Items 27–29):** All core engineering, ZK, consensus, P2P/WAN, crypto, wallet, ops, and formal-proof milestones are implemented and internally verified, but mainnet launch remains gated on a multi-week public adversarial testnet (Item 27), two independent external audits (Item 28), and a public multi-party genesis ceremony (Item 29).

---

## 4. Reproducible Verification & Attack Regression Suites

Auditors can reproduce every shipped security, cryptography, consensus, P2P/WAN, ZK, serving, and formal proof suite from a clean checkout:

### 4.1 Deterministic Build & Binary Gate
```bash
rm -rf target/.glorious-cache/front && glorious-build build --release
./deploy/build-reproducible.sh --cpu-only --verify-determinism
./deploy/verify-release.sh --quod-cpu target/bin/quod-cpu --genesis-dir genesis
```
Verify `quod-cpu` links ONLY `libc.so.6` and `libm.so.6` (`ldd` + `readelf -d`) and bit-exact genesis manifests:
```bash
./target/bin/quod-cpu genesis verify genesis/mainnet.json
./target/bin/quod-cpu genesis verify genesis/testnet.json
```

### 4.2 CPU-Only Security, Crypto, Consensus, API & Adversarial Suites (Zero GPU Required)
```bash
# Native 112/112 NIST/RFC/Wycheproof KATs, Argon2id v4, mlock, offline signing & dudect checks
./target/bin/quod-cpu kat-test

# Full OpenAI /v1/chat/completions & /v1/models parity, SSE & u128 escrow metering (12/12)
./target/bin/quod-cpu openai-test

# Multi-model 7B/32B/70B registry, pinned tokenizer, TP=1/2/4/8 planner, VRAM & 32K CoW KV (5/5)
./target/bin/quod-cpu model-reg-test

# Adversarial attack regression suite (Attacks 1-13, 15-30; 29/29 blocked) & Round-4-7 subset (9/9)
./target/bin/quod-cpu attack-test
./target/bin/quod-cpu attack4-test

# Standalone CPU-only Binius v4 FP8 E4M3 verifier & exploit suite
./target/bin/quod-cpu cpu-verify-test

# Standalone CPU-only real Qwen2.5-7B-FP8 QCOMP1/QCL6 verifier (uses ONLY 1,896 B registry, zero weights)
./target/bin/quod-cpu verify-qcomp <weight_pcs_registry.bin> <qcomp1_proof.bin>

# Governance: u128 arithmetic, 1460-day founder vest, curator fraud, QCOMP1 L1 rules & BIP-9 signaling
./target/bin/quod-cpu gov-test

# Consensus, VRF/XMSS & Spot-ZK audit rules suite
./target/bin/quod-cpu audit-test

# Iroh QUIC v1 WAN P2P, QNAC + 3-way HELLO_ACK, topic tracker & fork-choice suite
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

# Native desktop wallet headless render test
./target/bin/quod-desktop --headless-render-test
```

### 4.3 Live WAN, Economic Simulation, Crypto Audit & vLLM Parity Suites (Python)
```bash
# Live 4-scenario WAN P2P suite (200ms RTT+5% loss, CGNAT relay, firewall hole-punch+DHT, 15s partition heal; 4/4 PASS)
python3 scripts/wan_test/run_wan_suite.py --bin ./target/bin/quod-cpu --scenarios 1,2,3,4

# Hardened L1 economic & game-theoretic Monte Carlo invariant suite (22/22)
python3 -m unittest discover -s scripts/econ_sim -p "test_*.py"

# Constant-time & zeroization static audit (0 findings) & 142/142 external KAT vectors
python3 scripts/crypto_audit/audit_constant_time.py --source-only --src-dir src
python3 scripts/crypto_audit/verify_vectors.py

# Cross-language vLLM/SGLang sidecar hook parity & concurrency hardening suite (12/12)
python3 adapters/test_vllm_hook.py
```

### 4.4 GPU Prover, Weight-PCS, Compact Proof & Resident Engine Suites (NVIDIA RTX `sm_86` Host)
```bash
# Binius v4 GPU/CPU soundness & adversarial exploit suite
./target/bin/quod binius-test

# 1,896 B QwenWeightPcsRegistry commitment & opening verification suite
./target/bin/quod weight-pcs-test

# Grand Unified Single-FRI QCL6/QCOMP1 (753-776 KiB, q=64) GPU prove & standalone CPU verify suite
./target/bin/quod compact-test

# Resident-VRAM 32K FP8 Engine, PagedAttention KV & GPU BLAKE3 commit overhead benchmark
./target/bin/quod engine-bench

# Live RTX 3080 L1 QCOMP1 k=4 multi-cell auditing + standalone quod-cpu verify-qcomp E2E
./target/bin/quod l1-qwen-e2e

# Live Qwen2.5-7B-Instruct-FP8-dynamic full-blockchain E2E
./target/bin/quod qwen-e2e
```

### 4.5 Formal Proof & Axiom Check (Lean 4)
```bash
cd proofs
lake build
```
Confirm zero `sorry`, zero custom axioms, and `-DwarningAsError=true -DautoImplicit=false` (see `proofs/README.md` for `#print axioms` verification commands).

---

## 5. Severity Classification, Remediation SLA & Sign-Off Criteria

| Severity | Definition (Quod Context) | Pre-Mainnet Requirement |
| :--- | :--- | :--- |
| **Critical** | Forged Spot-ZK (`QCOMP1`/`QCL6`/`QFP8V4`) proof accepted by CPU verifier; unauthorized QOD minting / supply inflation; consensus split or permanent chain halt; theft of bonded funds or private keys; prompt plaintext leakage on-chain. | **100% Fixed + Regression Test + Independent Re-Audit Pass** |
| **High** | False-positive slashing of honest providers; eclipse attack / remote crash-DoS on `quod-cpu node` or `relay`; bypass of per-session expiry, nullifier single-use, or commit-then-prove beacon binding; DNS-rebinding/CSRF bypass on loopback RPC. | **100% Fixed + Regression Test + Independent Re-Audit Pass** |
| **Medium** | Griefing / resource exhaustion without halt; non-canonical wire decoding accepted; weak KDF/zeroization edge cases; economic parameter edge cases reducing deterrence headroom. | **100% Fixed + Re-Audit Verification (or explicit documented mitigation signed off by auditor)** |
| **Low / Informational** | Defense-in-depth hardening, logging hygiene, code clarity, documentation discrepancies. | Tracked publicly; resolved where practical prior to release tag |

Every fix for a Critical, High, or Medium audit finding MUST include a permanent negative regression test in `attack-test`, `cpu-verify-test`, `kat-test`, `gov-test`, `p2p-test`, `openai-test`, `model-reg-test`, or `daemon-test` proving the original exploit fails deterministically.
