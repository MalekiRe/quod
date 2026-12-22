# Quod Production Readiness TODO

Honest, end-to-end checklist of **every item required** before Quod can be considered production-ready and released as a mainnet.

Status legend: `[ ]` Not started · `[-]` In progress · `[x]` Done & verified

---

## 0. Immediate Active Milestone (Current Sprint)

- [x] **Fix the failing link check in `[LINKS6]` on live RTX 3080 `quod qwen-e2e`**
  - *Adversarially verified (`Qwen Softmax Final Verifier` `VERDICT: VERIFIED`)*: all 7/7 `QFP8V6` masked projections + all 11 masked links mathematically `< BB_P/2` wraparound-free (Affine, 128×32 RMSNorm, RoPE, 2-step SwiGLU, NeoX RoPE + 28Q/4KV Causal GQA with exact `is_max` attainment, inactive `exp == 0`, exact `|2*err_sm| <= Z` rounding, Attack-7 zero-leakage, anchored `adjudicate_gpu_binius_layer_audit_v33`), A1–A6f + all 5 extremal real Qwen2.5-7B-FP8 layers (`l=0@0, 1@58, 2@53, 16@2, 27@12`) PASS 100% live on RTX 3080.
- [x] **Tighten `QwenOutputTokenProof` (`src/qwen_zk_links.glorious`)** to include 16 post-beacon verifier-random vocab challenge rows (batched into the same 12-var `sc_lm` sumcheck, adversarially verified) as an intermediate step toward full-vocab LM-Head proving.
- [-] **Merge `fix/items-1-4` (commit `bbc52d3`) into `main`** and remove temporary worktree — closes Red-Team Round-3 Attacks 10, 11, 12, 13, and 15.
- [-] **Remove `byte % 5` toy weight reduction in CPU `src/layer_link_zk.glorious`** (`extract_bounded_fp8_matrix_from_chunk`) and bind all 4,096 bytes of every chunk with a permanent flip-any-byte regression test in `attack-test`.
- [ ] **Run full CPU + RTX 3080 GPU verification matrix** (`quod qwen-e2e`, `quod binius-test`, `quod-cpu attack-test`, `cpu-verify-test`, `p2p-test`, `daemon-test`, `live-testnet`, `gov-test`, `genesis verify`, `ldd quod-cpu`, `quod-desktop --headless-render-test`, Lean 4 `lake build`).

---

## 1. Core ZK Proof of Real Served Inference (Highest Priority)

- [ ] **1. Replace the L1 `d=8` toy surrogate with real served-model proofs**
  - Wire the actual served model's proof directly into L1 consensus (`src/ledger.glorious`, `src/wallet_rpc.glorious`, `src/node_daemon.glorious`).
  - Delete the disconnected 2-layer `d=8` surrogate and hash-only vLLM proxy commitment path.
- [ ] **2. Prove the real output token across the full vocabulary (close the `tok_alt` hole)**
  - Replace the single prover-chosen `tok_alt` check with a sound proof over the full `lm_head` (`152,064 × 3584`) + softmax/CDF draw (e.g., committed logits + verifier-random checks + exact max/CDF verification) so a provider cannot return a wrong token while proving it beat a garbage decoy.
- [ ] **3. Eliminate loose quantization slack**
  - Make the serving engine and ZK circuit execute the **exact same deterministic fixed-point / FP8 arithmetic** — remove `±64/896` and `±3 LSB` slack bands that could allow subtle weight/activation degradation inside tolerance windows.
- [ ] **4. Compress the full-layer Qwen proof to ≤ 512 KiB – 1 MiB**
  - Fold all 43 FP8 blocks + BlockSum + SliceConcat + RMSNorm1/2 + RoPE + Causal GQA + O/Down residuals + SwiGLU + LM-Head into a **single unified FRI** (or recursive proof wrapper) instead of separate ~15–25 MB BaseFold openings.
- [ ] **5. Validator-lightweight weight verification (no 8.7 GB download to sync L1)**
  - Pre-commit approved model weight matrices as BaseFold/PCS polynomial commitments at model registration so L1 full/light validators verify `W(r_row, r_col)` via a ~50 KiB opening proof instead of storing gigabytes per model.
- [ ] **6. Multi-cell auditing & deterrence math**
  - Sample `k > 1` cells per audited session and/or enforce provably sufficient bond-to-reward slashing ratios for real context lengths (1 cell out of `28 × 4096` only catches a 10% cheater 10% of the time).
- [ ] **7. Formal zero-knowledge privacy proof & automated leakage harness**
  - Prove and continuously test that zero prompt tokens or activations leak from any opening (`QFP8V6`, `RMSNorm` `inv_rms_q`, `GQA` scores/probs, `SwiGLU`, `LM-Head`, `embed_tree_root`), including at Layer 0, Pos 0.
- [ ] **8. Hash the entire model file for `model_id`**
  - Compute the canonical Merkle root over all 8.7 GB+ of model weights (not just the first 32 MiB as in `src/qwen_e2e.glorious`).

---

## 2. Real Production Inference Engine & Serving

- [ ] **9. Production-speed serving at real context lengths (4K–32K+)**
  - Replace the 128-token PCIe-streaming prototype (`src/qwen_engine.glorious`, ~1 tok/s) with resident-VRAM FP8 Tensor Core (`mma.sync`) serving + PagedAttention / KV-cache + continuous batching — or hook activation capture directly into vLLM/SGLang so the exact forward pass serving users produces pre-beacon commitments at `< 10%` overhead.
- [ ] **10. Multi-model & multi-GPU support**
  - Support multiple approved models (7B, 32B, 70B+), tensor parallelism, dynamic VRAM load/unload, and pinned canonical tokenizer + chat-template versions.
- [ ] **11. Full OpenAI API parity & metering**
  - Complete `/v1/chat/completions` support: system prompts, stop sequences, tool calling, streaming SSE, request cancellation, timeouts, and per-token fee escrow / micropayment settlement between client and provider.

---

## 3. Consensus, Economics, & Game Theory

- [ ] **12. Wire Items 1–4 (`fix/items-1-4`) directly to real GPU proofs**
  - Connect two-step commit (`H`) → post-commit beacon (`eta_H`) → finalize (`H+1`), single-use client nullifiers, per-session weight expiry, ML-KEM secret `client_salt`, and daemon auto-responder to the real served-model GPU proof path.
- [-] **13. Close Sybil / self-inference economics**
  - *Adversarial economic model & 22-test simulator VERIFIED in `scripts/econ_sim/`*: proved all 7 hardened L1 rules (weight-coupled subsidy cap `0.85 * W_tot / (4*1440)`, single active VRF key per `provider_pk`, per-session expiry + `80*kf` weight enforcement, 100% timeout slash + bond freeze + 1504-block unbond lock, bounded 7-day bootstrap + circulating-supply-ramped `kappa` quorum, reserved audit block priority + all-tx low-free-space timeout pause + 0.5% challenger bond, and non-circular client-settled-fee `kappa`) eliminate ALL attacks (`0/112` A, `0/7` A2, `0/45` B, `0/168` C, `0/21` D, `21/21` honest viable).
  - *Remaining*: Implement these exact 7 hardened rules in `src/ledger.glorious` / `src/audit_rules.glorious` and verify via `gov-test` + `attack-test`.
- [ ] **14. Harden low-traffic liveness & fallback consensus**
  - Ensure PoR / bonded VRF fallback when inference volume is low cannot be exploited to take over block production without serving real inference.
- [ ] **15. Complete on-chain slashing & anti-griefing**
  - Deterministic slashing for invalid proofs, 75% timeout non-response, double-signed receipts/blocks, and challenger-bond / fee rules to prevent challenge-spam DoS — without ever posting raw user prompts on-chain.
- [x] **16. Align Lean 4 proofs (`proofs/`) with the actual protocol**
  - Verified by independent adversarial audit (`lake clean && lake build` 8/8 jobs, 0 warnings, 0 `sorry`s, 0 custom axioms across 46 theorems): added `ProtocolSafety.lean` (two-step commit finality, single-use nullifiers, per-session expiry, slashing & supply conservation, terminal slash immutability, bond/burn caps) and `RmsNormSoundness.lean` (single-limb & 32-block 2-limb Qwen byte-column carry/borrow no-wraparound soundness) + `proofs/README.md` trust boundary.

---

## 4. P2P Networking, Sync, & Storage (Real Public WAN)

- [-] **17. Real WAN testing (beyond localhost)**
  - *Adversarially verified WAN impairment & CGNAT/DHT test harness in `scripts/wan_test/` (11/11 tests passing, plus Linux `ip netns`/`tc netem`/`nftables` script)*: Scenario 2 (dual Symmetric CGNAT -> `quod-cpu relay`) PASSED live end-to-end; Scenarios 1/3/4 exposed 2 real WAN bugs in `src/p2p_daemon.glorious` (unreliable raw-UDP `QFRG` without fragment retransmit/FEC + unauthenticated oversized/early-QP2M instant 600s honest-peer auto-ban race under WAN jitter/loss).
  - *Remaining*: Fix both WAN bugs in `src/p2p_daemon.glorious`, pass all 4 `run_wan_suite.py` scenarios live, and run across real public internet hosts.
- [ ] **18. P2P DoS & Eclipse hardening**
  - Subnet/ASN diversity in peer tables, peer scoring/banning, per-peer CPU & bandwidth rate limits, mempool fee-rate eviction & size caps, and headers-first parallel block sync.
- [ ] **19. Deep reorgs, partitions, & fast-sync snapshots**
  - Stress-test multi-block reorgs with full UTXO / work-session / nullifier rollback, network partition recovery, and verified state snapshots so new nodes do not replay from block 0 forever.
- [ ] **20. Crash-safe, scalable storage**
  - Replace full-file rewrites with an atomic crash-safe database (WAL + `fsync`, checksummed blocks/state, compaction, corruption detection, schema migrations).
- [-] **21. Strict canonical wire codecs + 24/7 fuzzing**
  - *Adversarially verified deterministic 7-parser fuzz corpus & runner in `scripts/crypto_audit/fuzz_corpus.py`* (P2P frames, QUIC frames, TLS 1.3 records, HTTP/JSON-RPC, proof codecs, Safetensors, BPE tokenizer).
  - *Remaining*: Wire `quod-cpu fuzz-parse` CLI hook in `src/` and run multi-thousand-case mutation fuzz sweeps + fix any crashes/OOMs.

---

## 5. Cryptography & Key Management

- [-] **22. NIST KATs, Wycheproof, & constant-time verification**
  - *Adversarially verified in `scripts/crypto_audit/` (142/142 KAT/RFC/Wycheproof vectors cross-checked bit-for-bit against OpenSSL 3.6.3; 12/12 tests passing; static + ELF `objdump` constant-time scanner verified)*: surfaced 49 real findings in `src/` (3 CRITICAL: `x25519`/`ed_scalar_mul` secret branches; 19 HIGH: `ed25519_verify` small-order `A`/`R` acceptance, AES-128 table lookups/GCM branches, `poly1305`/`fe_to_bytes`/Ed25519 bigint branches, elidable loop zeroization; 27 MEDIUM: missing secret intermediate zeroization).
  - *Remaining*: Fix all 49 findings in `src/`, wire `quod-cpu kat-test`, and verify clean ELF `objdump -d` + `dudect` check.
- [ ] **23. Production wallet security**
  - Memory-hard KDF (Argon2id) for encrypted keystores, cross-platform OS keyring integration, `mlock` + zeroization on every secret buffer, hardware/air-gapped signing support, and tested mnemonic recovery.

---

## 6. Operations, UX, & Honest Documentation

- [-] **24. Production ops & infrastructure**
  - *Verified in `deploy/` by independent `Ops & Release Auditor`*: hardened systemd units (`quod-node`, `quod-provider`, `quod-relay`), multi-stage CPU/GPU Dockerfiles + testnet Compose, Prometheus/Grafana alerts & dashboard (17/17 real metrics), `build-reproducible.sh` + `verify-release.sh` (strict `ldd`, bit-exact genesis, signature-first exact-once `SHA256SUMS`), and `TESTNET_OPERATIONS.md` / `AUDIT_SCOPE.md` / `GENESIS_CEREMONY.md`.
  - *Remaining*: BIP-9 / versioned protocol upgrade signaling in `src/ledger.glorious` + live independent seed/relay deployment.
- [ ] **25. Cross-platform GUI & reproducible releases**
  - Clean HiDPI Linux/macOS/Windows builds, system tray UX, clear onboarding/sync/bond/earnings states, signed binaries, and reproducible build checksums.
- [ ] **26. 100% honest paper, README, & disclosures**
  - Every claim in the whitepaper/README matching actual shipped code: exact threat model, exact X25519/Ed25519 status in Iroh until PQ migration, exact founder allocation/fair-launch terms, and exact Lean proof scope.

---

## 7. Mandatory Pre-Mainnet Release Gate

- [ ] **27. Multi-week public incentivized adversarial testnet**
  - External GPU operators and red-teamers actively attacking consensus, proofs, P2P, and economics.
- [ ] **28. At least two independent external security audits**
  - One ZK/cryptography audit and one L1 consensus/networking/economics audit, with all Critical/High/Medium findings fixed and re-audited.
- [ ] **29. Verifiable genesis ceremony & live bug bounty / incident response process**
