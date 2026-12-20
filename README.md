# Quod

*quod erat demonstrandum*

Quod is a post-quantum Layer-1 blockchain secured by verifiable AI inference instead of wasted hashing. GPU providers earn consensus weight by serving real models, storage nodes earn rewards by hosting open weights, and random zero-knowledge spot audits catch cheating without exposing user prompts to the chain.

Most of modern cryptocurrency has drifted far from its original vision — trading practical peer-to-peer infrastructure for tickers, speculative tokens, and passive rent-seeking. Quod rejects that model outright. There is no ticker, no passive yield, and no way to earn from the network except by serving real AI computation or hosting open weights for real users.

- [Whitepaper](docs/whitepaper.pdf) ([Typst](docs/whitepaper.typ))
- [Formal Specification](docs/spec.pdf) ([Typst](docs/spec.typ))
- [Lean 4 Proofs](proofs/)

## Why Quod

- **Crypto:** Replaces Proof-of-Work's wasted energy with useful compute while keeping consensus unforgeable and post-quantum from genesis.
- **Inference:** Lets anyone verify that a remote GPU ran the full-precision model they paid for without hardware enclaves or public prompt re-execution. Block subsidies push down the cost of normal sampled inference, while exact deterministic (`temperature = 0`) queries remain available at unsubsidized market rates.
- **Open AI:** Incentivizes permanent decentralized hosting of open weights and gives independent GPU fleets steady, permissionless revenue alongside inference fees.

## How It Works

1. **Encrypted Serving:** A user picks a bonded GPU provider, sends a prompt over a post-quantum encrypted tunnel, and receives the reply along with a signed commitment. Nothing about the prompt or completion touches the blockchain.
2. **Proving Fresh Work:** Token sampling is seeded from the chain's latest public randomness. Once the generated reply accumulates enough genuine randomness, the computation could not have been precomputed — turning ordinary LLM traffic into unforgeable consensus work without touching the user's prompt.
3. **Zero-Knowledge Spot Audits:** After an epoch closes, public randomness selects a single transformer layer and token position to audit. The provider proves that layer's matrix multiplications in zero knowledge on its GPU, and any CPU node can verify the proof without ever seeing the prompt.
4. **Bonds & Slashing:** Providers lock a refundable coin bond covering both consensus weight and daily serving volume. If an audit catches degraded weights, a swapped model, or an unanswered challenge, the chain slashes the bond automatically — making honest inference strictly more profitable than cheating.
5. **Storage & Zero-Capital Start:** Storage nodes earn block rewards by proving they hold canonical open-weight shards via Proof-of-Replication. This keeps open models permanently available and lets new operators mint their initial bond from Block 1 without buying in first.

## Quickstart

```bash
./build.sh                 # Build GPU+CPU node (target/quod) and CPU-only verifier (target/quod-cpu)
./wallet-app/launch.sh     # Launch local GUI wallet, explorer, and private AI chat
./target/quod-cpu devnet   # Run 3-node local devnet and adversarial checks
cd proofs && lake build    # Check all Lean 4 proofs
```

Run `./target/quod help` for the full CLI (`keygen`, `genesis`, `sidecar-verify`, `p2p-test`, `binius-test`, `qwen-e2e`).

## Repository

| Path | Description |
|---|---|
| `src/` | Node, post-quantum cryptography, Proof-of-Replication, zero-knowledge (Binius) prover & verifier, consensus, and QUIC networking |
| `wallet-app/` | Offline-first GUI wallet, 24-word recovery phrases, `qod1...` addresses, and local RPC daemon |
| `adapters/` | Drop-in `vLLM` / `SGLang` adapter and tests |
| `genesis/` | Mainnet and fair-launch testnet genesis manifests |
| `docs/` | Whitepaper and formal specification |
| `proofs/` | Machine-checked Lean 4 proofs |
