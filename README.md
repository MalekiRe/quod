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

> Modern cryptocurrency has failed to deliver on its original promise, falling instead to the altar of get-rich-quick schemes, speculative tickers, and passive rent-seeking. Quod rejects that entirely. There is no ticker, no passive yield, and no way to earn from the network except by serving real AI computation or hosting open weights for real users.

<br />

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/flow-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="docs/flow-light.svg" />
    <img src="docs/flow-light.svg" alt="Quod protocol flow" width="100%" />
  </picture>
</p>

<br />

## Why Quod

- **Crypto** — Replaces Proof-of-Work's wasted energy with useful compute while keeping consensus unforgeable and post-quantum from genesis.
- **Inference** — Lets anyone verify that a remote GPU ran the full-precision model they paid for without hardware enclaves or public prompt re-execution. Block subsidies push down the cost of normal sampled inference, while exact deterministic (`temperature = 0`) queries remain available at unsubsidized market rates.
- **Open AI** — Incentivizes permanent decentralized hosting of open weights and gives independent GPU fleets steady, permissionless revenue alongside inference fees.

## How It Works

1. **Encrypted Serving** — A user picks a bonded GPU provider, sends a prompt over a post-quantum encrypted tunnel, and receives the reply along with a signed commitment. Nothing about the prompt or completion touches the blockchain.
2. **Proving Fresh Work** — Token sampling is seeded from the chain's latest public randomness. Once the generated reply accumulates enough genuine randomness, the computation could not have been precomputed — turning ordinary LLM traffic into unforgeable consensus work without touching the user's prompt.
3. **Zero-Knowledge Spot Audits** — After an epoch closes, public randomness selects a single transformer layer and token position to audit. The provider proves that layer's matrix multiplications in zero knowledge on its GPU, and any CPU node can verify the proof without ever seeing the prompt.
4. **Bonds & Slashing** — Providers lock a refundable coin bond covering both consensus weight and daily serving volume. If an audit catches degraded weights, a swapped model, or an unanswered challenge, the chain slashes the bond automatically — making honest inference strictly more profitable than cheating.
5. **Storage & Zero-Capital Start** — Storage nodes earn block rewards by proving they hold canonical open-weight shards via Proof-of-Replication. This keeps open models permanently available and lets new operators mint their initial bond from Block 1 without buying in first.

## Quickstart

```bash
glorious-build build --release                          # Build GPU+CPU node (target/bin/quod) & CPU-only verifier (target/bin/quod-cpu)
glorious-build run --release -p quod_cpu -- node        # Launch persistent node, local wallet GUI, explorer & private AI chat on 127.0.0.1:8545
glorious-build run --release -p quod_cpu -- devnet      # Run 3-node local devnet and adversarial checks
cd proofs && lake build                                 # Check all 23 Lean 4 proofs
```

Run `./target/bin/quod help` for the full CLI (`keygen`, `inspect`, `genesis`, `sidecar-verify`, `cpu-verify-test`, `gov-test`, `audit-test`, `p2p-test`, `daemon-test`, `binius-test`, `qwen-e2e`).

## Repository

| Path | Description |
| :--- | :--- |
| `src/` | Node, post-quantum cryptography, Proof-of-Replication, zero-knowledge (Binius) prover & verifier, consensus, governance, and QUIC networking |
| `wallet-app/ui/` | Static offline-first GUI wallet, 24-word recovery phrases, `qod1...` addresses, and private AI chat served by the Pure-Glorious node |
| `adapters/` | Drop-in `vLLM` / `SGLang` adapter and parity tests |
| `genesis/` | Mainnet and fair-launch testnet genesis manifests |
| `docs/` | Whitepaper, formal specification, and vector emblems |
| `proofs/` | Machine-checked Lean 4 proofs |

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
