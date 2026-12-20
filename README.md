<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/logo-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="docs/logo-light.svg" />
    <img src="docs/logo-light.svg" alt="Quod" width="52" height="52" />
  </picture>
</p>

<h1 align="center">Quod</h1>
<p align="center"><em>quod erat demonstrandum</em></p>

Quod is a post-quantum Layer-1 blockchain secured by verifiable AI inference instead of wasted hashing. GPU providers earn consensus weight by serving real models, storage nodes earn rewards by hosting open weights, and random zero-knowledge spot audits catch cheating without exposing user prompts to the chain.

Modern cryptocurrency has failed to deliver on its original promise, falling instead to the altar of get-rich-quick schemes, speculative tickers, and passive rent-seeking. Quod rejects that entirely. There is no ticker, no passive yield, and no way to earn from the network except by serving real AI computation or hosting open weights for real users.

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
glorious-build build --release                               # Build GPU+CPU node (target/bin/quod) and zero-libcuda CPU verifier (target/bin/quod-cpu)
glorious-build run --release -p quod_cpu -- node             # Launch persistent Pure-Glorious P2P node + local GUI wallet (http://127.0.0.1:8545/)
glorious-build run --release -p quod_cpu -- cpu-verify-test  # Run standalone CPU-only Binius v4 FP8 verifier & exploit suite (zero libcuda)
glorious-build run --release -p quod_cpu -- daemon-test      # Run live loopback Pure-Glorious Wallet RPC + GUI + UDP P2P daemon suite
glorious-build run --release -p quod_cpu -- devnet           # Run 3-node local devnet and adversarial checks
cd proofs && lake build                                      # Check all Lean 4 proofs
```

Run `./target/bin/quod help` (or `./target/bin/quod-cpu help`) for the full CLI (`node`, `keygen`, `inspect`, `cpu-verify-test`, `verify-proof`, `daemon-test`, `genesis`, `sidecar-verify`, `devnet`, `gov-test`, `audit-test`, `p2p-test`, `binius-test`, `qwen-e2e`, `iroh-smoke`).

## Repository

| Path | Description |
|---|---|
| `Glorious.toml`, `pkg/` | Native Pure-Glorious workspace manifest (`quod` GPU `sm_86` + CPU and zero-`libcuda` `quod-cpu`) |
| `src/` | Pure-Glorious node daemon, hardened Wallet HTTP/JSON-RPC server, BIP-350 Bech32m, BIP-39 24-word PQ HD mnemonic, PQ crypto, PoR, Binius v4 GPU prover & standalone CPU verifier, consensus, and Iroh QUIC networking |
| `wallet-app/ui/` | Offline-first static GUI wallet, explorer, and private AI chat frontend (served natively by `quod node`) |
| `adapters/` | Drop-in `vLLM` / `SGLang` adapter and tests |
| `genesis/` | Mainnet and fair-launch testnet genesis manifests |
| `docs/` | Whitepaper and formal specification |
| `proofs/` | Machine-checked Lean 4 proofs |
