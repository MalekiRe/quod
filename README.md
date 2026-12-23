<p align="center">
  <br />
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/logo-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="docs/logo-light.svg" />
    <img src="docs/logo-light.svg" alt="Quod" width="54" height="54" />
  </picture>
</p>

<h1 align="center">Quod</h1>

<p align="center">
  <em>quod erat demonstrandum</em>
</p>

<p align="center">
  <a href="docs/whitepaper.pdf"><strong>Whitepaper</strong></a> (<a href="docs/whitepaper.typ">Typst</a>)
  &nbsp;&middot;&nbsp;
  <a href="docs/spec.pdf"><strong>Formal Specification</strong></a> (<a href="docs/spec.typ">Typst</a>)
  &nbsp;&middot;&nbsp;
  <a href="proofs/README.md"><strong>Lean 4 Proofs</strong></a>
  &nbsp;&middot;&nbsp;
  <a href="deploy/AUDIT_SCOPE.md"><strong>Audit Scope</strong></a>
  &nbsp;&middot;&nbsp;
  <a href="docs/OPERATORS.md"><strong>Operator Guide</strong></a>
</p>

<br />

Quod is a post-quantum Layer-1 blockchain secured by verifiable AI inference instead of wasted hashing. GPU providers earn consensus weight by serving real models, storage nodes earn rewards by hosting open weights, and random zero-knowledge spot audits catch cheating without exposing user prompts to the chain.

> **Status: Pre-Mainnet Release Candidate.** All core engineering, Zero-Knowledge proving/verification, L1 consensus, P2P/WAN networking, post-quantum cryptography, hardened wallet, operations, and Lean 4 formal-proof milestones are implemented and adversarially verified internally. **Mainnet launch remains strictly gated on Items 27–29:** (1) a multi-week external public adversarial testnet ([`deploy/TESTNET_OPERATIONS.md`](deploy/TESTNET_OPERATIONS.md)), (2) two independent third-party security audits ([`deploy/AUDIT_SCOPE.md`](deploy/AUDIT_SCOPE.md)), and (3) a public verifiable multi-party genesis ceremony ([`deploy/GENESIS_CEREMONY.md`](deploy/GENESIS_CEREMONY.md)). Do not deploy with real funds prior to mainnet launch.

<br />

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/flow-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="docs/flow-light.svg" />
    <img src="docs/flow-light.svg" alt="Quod protocol flow" width="100%" />
  </picture>
</p>

<br />

---

## Why Quod

Cryptocurrency broke its promise to be a currency and became a casino. Since the beginning, the dream of Proof-of-Work was always to do *useful* work instead of throwing compute into the void. AI inference runs on blind trust and hides quantization and model swaps behind an API.

Quod solves both at once. The work that secures the chain is real AI computation, verified mathematically rather than on trust. There is no passive staking yield: ongoing issuance from the Circular Emission Reserve goes strictly to verified inference compute and Proof-of-Replication storage work under a fixed `1,000,000,000 QOD` hard cap (`u128` `10^27` atto-QOD accounting). As disclosed below, `genesis/mainnet.json` allocates `1,000,000 QOD` (**0.1%**) to the founder address under a 1,460-day linear daily vesting schedule, alongside a `fair_launch: true` (`0 QOD` founder) testnet genesis manifest.

<br />

## How It Works

1. **Encrypted serving.** A user sends a prompt to a bonded GPU provider over a post-quantum `ML-KEM-768` + `XChaCha20-Poly1305` channel and receives the reply with an `SLH-DSA-BLAKE3-128s`-signed receipt. Zero raw user prompts touch the chain.

2. **Proving fresh work.** Token sampling is seeded from the chain's latest public randomness. Once a reply accumulates `>= 64` bits of realized surprisal, it could not have been precomputed — turning real inference into unforgeable consensus work under two-step commit-then-prove finality (`H` → post-commit beacon `eta_H` → `H+1`).

3. **Zero-knowledge spot audits.** After commitment close, public randomness selects `k = 4` audit cells on mainnet. The provider generates a Grand Unified Single-FRI proof (`QCL6`/`QCOMP1`, `q = 64`) on its GPU; any ordinary CPU-only node (`quod-cpu`) verifies the full transformer layer and `152,064 × 3584` LM-Head vocabulary using only the `1,896 B` on-chain `QwenWeightPcsRegistry` — zero GPU and zero 8.7 GB model file required on validators.

4. **Bonds and slashing.** Providers lock a refundable coin bond covering both consensus weight and daily serving volume. Degraded weights, swapped models, or missed audits slash the bond automatically (`100%` fraud slash; `75%` timeout slash, upgradeable to `100%` with automatic sibling-escrow refunds via BIP-9 `BIT 0`).

5. **Storage and zero-capital start.** Storage nodes prove they host canonical open-weight shards via `L = 4` DRG+Expander Proof-of-Replication, keeping open models permanently available and letting new operators bootstrap from Block 1.

<br />

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/invariants-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="docs/invariants-light.svg" />
    <img src="docs/invariants-light.svg" alt="Quod protocol invariants" width="100%" />
  </picture>
</p>

<br />

## Measured Performance & Shipped Capabilities

All numbers below are measured directly on `main` using a single consumer **NVIDIA RTX 3080 (10 GB)** and CPU-only `quod-cpu` (dynamically linked ONLY to `libc.so.6` and `libm.so.6`):

| Subsystem | Measured Result / Shipped Capability |
| :--- | :--- |
| **Grand Unified Single-FRI Spot-ZK (`QCL6`/`QCOMP1`, `q = 64`)** | Real `Qwen2.5-7B-Instruct-FP8-dynamic`: **`753–776 KiB`** on the wire, **`~20 s`** GPU prove on RTX 3080, **`64–100 ms`** standalone **CPU-only `quod-cpu` L1 verification** using ONLY the **`1,896 B` `QwenWeightPcsRegistry`** (zero 8.7 GB weight file on validators). |
| **Arithmetic Parity & Full-Vocab Proving** | Tight deterministic FP8/fixed-point bounds (`<= 2` LSB Affine/RMSNorm/SwiGLU/GQA-O, `<= 1` LSB RoPE, `<= 0.5` LSB Softmax), full **`152,064 × 3584` LM-Head vocabulary** proving, `k = 4` multi-cell mainnet auditing, and `QAUD v3` `d = 8` toy surrogate strictly rejected on mainnet & Weight-PCS models. |
| **Resident-VRAM 32K FP8 Engine (`serve-qwen` / `engine-bench`)** | **`~62–64 tok/s`** raw decode, **`~61–62 tok/s`** committed decode (**`2–4%`** GPU BLAKE3-256 commitment overhead, `< 10%` target), **4K–32K PagedAttention KV-cache** (`~33 tok/s` decode @ 4K), continuous batching with CoW prefix sharing, and dynamic VRAM unload/reload. |
| **OpenAI API & Multi-Model Registry** | Full OpenAI `/v1/chat/completions` (SSE streaming, tools, `response_format`, `logprobs`, `usage`) & `/v1/models` parity + `u128` escrow metering (`12/12` tests); 7B/32B/70B catalog, pinned tokenizer BLAKE3 hashes, and checked `TP = 1/2/4/8` sharding planner (`5/5` tests). |
| **Cryptography & Wallet Hardening** | Pure-Glorious RFC 9106 **Argon2id v4** (`64 MiB, t=3, p=1`) + XChaCha20-Poly1305 `0600` keystore, `mlock` + `explicit_bzero` zeroization, air-gapped offline signing (`tx-sign-offline` / `tx-verify-offline`), **`0` constant-time/zeroize audit findings**, **`112/112` native KATs** (`kat-test`), and **`142/142` external NIST/RFC/Wycheproof vectors**. |
| **WAN P2P, Crash-Safe Storage & Economics** | **`4/4` live WAN scenarios** (200ms RTT + 5% loss, symmetric CGNAT relay fallback, asymmetric firewall hole-punch + DHT, 15s partition heal; `QNAC` + 3-way `HELLO_ACK`), `QWAL`/`fsync` crash-safe storage + SMT fast-sync snapshots (`snapshot export`/`import`), hardened wash-burn-proof L1 economics (`22/22` Monte Carlo invariants) & BIP-9 upgrade signaling. |
| **Formal Proofs (Lean 4)** | **6 modules** (`proofs/SpotZK/*.lean`, `7,746` LOC, `261` total / `123` public machine-checked theorems; zero `sorry`, zero custom axioms, `-DwarningAsError=true`). |

<br />

## Honest Disclosures & Scope Boundaries

1. **Transport vs. Application/Consensus Post-Quantum Cryptography:** L1 signatures (`SLH-DSA-BLAKE3-128s`), prompt encryption (`ML-KEM-768` + `XChaCha20-Poly1305`), and BaseFold ZK proofs are post-quantum. The vendored Iroh QUIC v1 transport layer currently uses classical `X25519` / `Ed25519` (hardened constant-time & Wycheproof-strict) until Iroh upstream migrates to post-quantum transport.
2. **Genesis Founder Allocation:** `genesis/mainnet.json` allocates `1,000,000 QOD` (**0.1%** of the `1,000,000,000 QOD` hard cap) to the founder address under a 1,460-day linear daily vesting schedule (`1,440` blocks/day). Fair-launch `0 QOD` founder genesis mode (`fair_launch: true`, Block-1 PoR self-start) is also supported and used in `genesis/testnet.json` (`quod-cpu genesis init-testnet`).
3. **Lean 4 Formal Verification Scope:** The Lean 4 modules in [`proofs/`](proofs/README.md) formally prove arithmetic/deterrence bounds, BabyBear/BB4 uniform OTP masking & Attack-7/13 ZK privacy, 128×32 `B_H = 4096` RMSNorm no-wraparound, two-step commit finality, single-use client nullifiers, per-session weight expiry, wash-burn `EV < 0`, and BIP-9 75%/100% 4-pool slashing conservation. **Outside the Lean model** sit cryptographic hardness assumptions (BLAKE3, SLH-DSA, FRI/BaseFold), range-table-safe vs. uniform full-field witness masks, Glorious code-to-model refinement, and CUDA PTX kernel lowering.
4. **Serving vs. Auditing Windows & Multi-GPU Execution:** Live `serve-qwen` supports 4K–32K context via PagedAttention KV-cache and rolling GPU BLAKE3 commitments, while audited `QCL6`/`QCOMP1` sessions currently prove within the `<= 64`-token pre-beacon cell window. Multi-GPU `TP = 2/4/8` sharding is verified in the planner/determinism suite (`model-reg-test`), while physical multi-GPU NCCL execution requires multi-GPU hardware.
5. **Zero Raw User Prompts On-Chain:** All on-chain slash, receipt, and audit records contain ONLY blinded commitments/hashes (`prompt_commit_salted` with secret `client_salt`) — never raw user prompt text or plaintext completions.

<br />

## Quickstart & Verification

```bash
# Clean release build of all three binaries: quod-cpu, quod, and quod-desktop
rm -rf target/.glorious-cache/front && glorious-build build --release

# Verify quod-cpu dynamic linkage (ONLY libc.so.6 + libm.so.6) & bit-exact genesis manifests
./deploy/verify-release.sh

# Run core CPU-only security, crypto, API, model-registry & adversarial suites (zero GPU required)
./target/bin/quod-cpu kat-test          # 112/112 NIST/RFC/Wycheproof KATs, Argon2id v4, dudect
./target/bin/quod-cpu attack-test       # 29/29 adversarial attacks blocked (Attacks 1-13, 15-30)
./target/bin/quod-cpu attack4-test      # 9/9 Round-4-7 red-team regression suite (Attacks 22-30)
./target/bin/quod-cpu cpu-verify-test   # Standalone CPU-only Spot-ZK verifier & exploit suite
./target/bin/quod-cpu openai-test       # 12/12 OpenAI /v1 parity, SSE & u128 escrow metering
./target/bin/quod-cpu model-reg-test    # 5/5 multi-model catalog, TP planner & 32K CoW KV suite

# Run live 4-scenario WAN P2P suite, economic sim, crypto static audit & vLLM hook parity
python3 scripts/wan_test/run_wan_suite.py --bin ./target/bin/quod-cpu --scenarios 1,2,3,4
python3 -m unittest discover -s scripts/econ_sim -p "test_*.py"
python3 scripts/crypto_audit/audit_constant_time.py --source-only --src-dir src
python3 scripts/crypto_audit/verify_vectors.py
python3 adapters/test_vllm_hook.py

# Verify all Lean 4 formal proofs (0 warnings, 0 errors, 0 sorry)
cd proofs && lake build

# Live RTX 3080 GPU suites (requires sm_86 CUDA GPU & Qwen2.5-7B-Instruct-FP8-dynamic weights)
./target/bin/quod binius-test
./target/bin/quod compact-test
./target/bin/quod engine-bench

# Launch persistent local testnet node & native desktop tray wallet
./target/bin/quod-cpu node --network testnet
./target/bin/quod-desktop --rpc http://127.0.0.1:8545
```

<sub>Run <code>target/bin/quod-cpu --help</code> and <code>target/bin/quod --help</code> for full CLI subcommands (including <code>verify-qcomp</code>, <code>tx-sign-offline</code>, <code>snapshot</code>, <code>weight-pcs-test</code>, and <code>l1-qwen-e2e</code>). See <a href="docs/OPERATORS.md">docs/OPERATORS.md</a> and <a href="deploy/TESTNET_OPERATIONS.md">deploy/TESTNET_OPERATIONS.md</a> for operator runbooks.</sub>

<br />

## Repository

| Path | Role |
| :--- | :--- |
| [`src/`](src/) | Pure-Glorious node, PQ crypto, Argon2id v4, PoR, Single-FRI `QCL6`/`QCOMP1` & Binius Spot-ZK, consensus, QUIC/DHT, OpenAI `/v1` & 32K FP8 engine |
| [`pkg/quod-desktop/`](pkg/quod-desktop/) | Native Pure-Glorious desktop wallet, taskbar tray app & Linux keyring unlock |
| [`wallet-app/ui/`](wallet-app/ui/) | Static web wallet, 24-word recovery, `qod1...` addresses, explorer & AI chat |
| [`adapters/`](adapters/) | Zero-dependency Python `vLLM` / `SGLang` sidecar hook (`quod_vllm_hook.py`) & 12-test parity suite |
| [`scripts/`](scripts/) | Live 4-scenario WAN harness, economic Monte Carlo sim, constant-time audit & 142-vector KAT verifier |
| [`deploy/`](deploy/) | Hardened `systemd` units, reproducible build/release verification gates, audit scope, testnet & genesis runbooks |
| [`genesis/`](genesis/) | Mainnet (`0.1%` 4-year vested founder) and fair-launch (`0%` founder) testnet genesis manifests |
| [`docs/`](docs/) | Whitepaper, formal specification, operator guide & light/dark vector diagrams |
| [`proofs/`](proofs/) | Machine-checked Lean 4 economic, consensus, RMSNorm & ZK privacy proofs |

<br />

---

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/logo-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="docs/logo-light.svg" />
    <img src="docs/logo-light.svg" alt="∎" width="18" height="18" />
  </picture>
  <br />
  <sub><em>quod erat demonstrandum</em></sub>
</p>
