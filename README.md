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
  <a href="proofs/"><strong>Lean 4 Proofs</strong></a>
</p>

<br />

Quod is a post-quantum Layer-1 blockchain secured by verifiable AI inference instead of wasted hashing. GPU providers earn consensus weight by serving real models, storage nodes earn rewards by hosting open weights, and random zero-knowledge spot audits catch cheating without exposing user prompts to the chain.

> **Status:** Active research & engineering prototype (devnet). Core primitives — hidden-output Binius Spot-ZK proofs, full-layer linking, real weight-shard Proof-of-Replication, inference-secured consensus weight, and on-chain audit-timeout slashing — are actively being completed and audited; do not deploy with real funds.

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

Quod solves both at once. The work that secures the chain is real AI computation, verified mathematically rather than on trust. There is no ticker and no passive staking yield; ongoing issuance goes to verified compute and storage work (with a transparent 0.1% 4-year linear-vesting founder allocation in `genesis/mainnet.json`, alongside a 0%-founder fair-launch testnet manifest).

<br />

## How It Works

1. **Encrypted serving.** A user sends a prompt to a bonded GPU provider over a post-quantum encrypted tunnel and receives the reply with a signed commitment. Zero plaintext touches the chain.

2. **Proving fresh work.** Token sampling is seeded from the chain's latest public randomness. Once a reply accumulates enough genuine randomness, it could not have been precomputed — turning real inference into unforgeable consensus work.

3. **Zero-knowledge spot audits.** After an epoch closes, public randomness selects a single transformer layer and token position. The provider proves that layer's matrix multiplications in zero knowledge on its GPU; any ordinary CPU node verifies it without seeing the prompt.

4. **Bonds and slashing.** Providers lock a refundable coin bond covering both consensus weight and daily serving volume. Degraded weights, swapped models, or missed audits slash the bond automatically.

5. **Storage and zero-capital start.** Storage nodes prove they host canonical open-weight shards via Proof-of-Replication, keeping open models permanently available and letting new operators earn their initial bond from Block 1.

<br />

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/invariants-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="docs/invariants-light.svg" />
    <img src="docs/invariants-light.svg" alt="Quod protocol invariants" width="100%" />
  </picture>
</p>

<br />

## Quickstart

```bash
# Build GPU+CPU node (quod), CPU-only verifier (quod-cpu), and native desktop tray app (quod-desktop)
glorious-build build --release

# Launch persistent local devnet node (zero-seed Mainline DHT discovery, wallet GUI, explorer, and private AI chat)
glorious-build run --release -p quod_cpu -- node --network testnet

# Launch native Pure-Glorious desktop wallet and taskbar tray app
glorious-build run --release -p quod_desktop

# Run 3-node local devnet and adversarial checks
glorious-build run --release -p quod_cpu -- devnet

# Verify all 23 Lean 4 theorems
cd proofs && lake build
```

<sub>Run <code>target/bin/quod-cpu --help</code> for keygen, genesis verification, CPU-only proof auditing, governance, P2P, DHT, live testnet, and GPU end-to-end suites. See <a href="docs/OPERATORS.md">docs/OPERATORS.md</a> for production deployment.</sub>

<br />

## Repository

| Path | Role |
| :--- | :--- |
| [`src/`](src/) | Pure-Glorious node, post-quantum crypto, PoR, Binius Spot-ZK, consensus, QUIC & Mainline DHT |
| [`pkg/quod-desktop/`](pkg/quod-desktop/) | Native Pure-Glorious desktop wallet, taskbar tray app & Linux keyring unlock |
| [`wallet-app/ui/`](wallet-app/ui/) | Static web wallet, 24-word recovery, `qod1...` addresses, explorer & AI chat |
| [`adapters/`](adapters/) | Drop-in `vLLM` / `SGLang` sidecar adapter, OpenAI-compatible proxy & parity tests |
| [`deploy/`](deploy/) | Hardened `systemd` service units for headless nodes, relays & GPU providers |
| [`genesis/`](genesis/) | Mainnet and fair-launch testnet genesis manifests |
| [`docs/`](docs/) | Whitepaper, formal specification, operator guide & light/dark vector diagrams |
| [`proofs/`](proofs/) | Machine-checked Lean 4 economic and soundness proofs |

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
