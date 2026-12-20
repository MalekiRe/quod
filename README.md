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

<table>
  <tr>
    <td valign="top" width="33%">
      <strong>Crypto</strong><br /><br />
      Replaces Proof-of-Work's wasted energy with useful compute while keeping consensus unforgeable, post-quantum from genesis, and strictly capped at one billion coins via a circular emission reserve.
    </td>
    <td valign="top" width="33%">
      <strong>Inference</strong><br /><br />
      Verifies that a remote GPU ran the full-precision model you paid for without hardware enclaves or public prompt re-execution. Block subsidies lower sampled serving costs while deterministic (<code>temperature = 0</code>) queries clear at market rates.
    </td>
    <td valign="top" width="33%">
      <strong>Open AI</strong><br /><br />
      Incentivizes permanent decentralized hosting of open weights, lets new models and matrix workloads enter permissionlessly via staked curation and fraud proofs, and gives independent GPU fleets steady revenue.
    </td>
  </tr>
</table>

<br />

## How It Works

| Step | Mechanism |
| :--- | :--- |
| **`01`** &nbsp;**Encrypted Serving** | A user picks a bonded GPU provider, sends a prompt over a post-quantum encrypted tunnel, and receives the reply with a signed commitment. Zero plaintext touches the blockchain. |
| **`02`** &nbsp;**Proving Fresh Work** | Token sampling is seeded from the chain's latest public randomness. Once the reply accumulates enough genuine randomness, the work could not have been precomputed — turning ordinary LLM traffic into unforgeable consensus work without touching the prompt. |
| **`03`** &nbsp;**Zero-Knowledge Spot Audits** | After an epoch closes, public randomness selects a single transformer layer and token position to audit. The provider proves that layer's matrix multiplications in zero knowledge on its GPU; any ordinary CPU node verifies the proof without ever seeing the prompt. |
| **`04`** &nbsp;**Bonds & Slashing** | Providers lock a refundable coin bond covering both consensus weight and daily serving volume. Degraded weights, swapped models, or missed audit deadlines slash the bond automatically — making honest serving strictly more profitable than cheating. |
| **`05`** &nbsp;**Storage & Zero-Capital Start** | Storage nodes prove they hold canonical open-weight shards via Proof-of-Replication, keeping open models permanently available and letting new operators mint their initial bond from Block 1 without buying in first. |

<br />

## Quickstart

```bash
glorious-build build --release                          # Build GPU+CPU node (target/bin/quod) & CPU-only verifier (target/bin/quod-cpu)
glorious-build run --release -p quod_cpu -- node        # Launch persistent node, local wallet GUI, explorer & private AI chat on 127.0.0.1:8545
glorious-build run --release -p quod_cpu -- devnet      # Run 3-node local devnet and adversarial checks
cd proofs && lake build                                 # Verify all 23 Lean 4 theorems
```

<details>
<summary><strong>Full CLI Reference &amp; Verification Suites</strong></summary>

<br />

| Command | Purpose |
| :--- | :--- |
| `quod-cpu node` | Persistent P2P QUIC node + local wallet GUI & JSON-RPC (`$XDG_DATA_HOME/quod`) |
| `quod-cpu keygen <path>` | Generate an encrypted BIP-39 24-word post-quantum wallet (`qod1...`) |
| `quod-cpu inspect <path>` | Decrypt and inspect a wallet keystore and Bech32m addresses |
| `quod-cpu genesis verify <path>` | Verify mainnet or testnet genesis manifest, model registry, and SMT root |
| `quod-cpu cpu-verify-test` | Standalone zero-CUDA CPU verification of serialized FP8 zero-knowledge proofs |
| `quod-cpu daemon-test` | Live loopback HTTP/JSON-RPC, CSRF/Host/Origin, BIP-39 & UDP QUIC daemon suite |
| `quod-cpu gov-test` | `u128` 1B supply, 1,460-day vesting, circular reserve, curator fraud proofs & `versionbits` |
| `quod-cpu audit-test` | Consensus, VRF/XMSS/beacon & unified targeted private audit suite |
| `quod-cpu p2p-test` | Live UDP Iroh QUIC v1, NAT/Relay/DISCO, atomic reorg & protocol exploit suite |
| `quod binius-test` | GPU/CPU Binius v4 soundness & verifier-DoS regression suite |
| `quod qwen-e2e` | Full RTX 3080 `Qwen2.5-7B-FP8` live inference, Spot-ZK audit & on-chain slash E2E |

</details>

<br />

## Repository

| Path | Role |
| :--- | :--- |
| [`src/`](src/) | Pure-Glorious node, post-quantum cryptography, Proof-of-Replication, zero-knowledge (Binius) prover & verifier, consensus, workload curation, and QUIC networking |
| [`wallet-app/ui/`](wallet-app/ui/) | Static GUI wallet, 24-word recovery flow, `qod1...` addresses, explorer, and private AI chat served by the node |
| [`adapters/`](adapters/) | Drop-in `vLLM` / `SGLang` adapter and cross-language parity tests |
| [`genesis/`](genesis/) | Mainnet and fair-launch testnet genesis manifests |
| [`docs/`](docs/) | Whitepaper, formal specification, and light/dark vector diagrams |
| [`proofs/`](proofs/) | Machine-checked Lean 4 economic & soundness proofs |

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
