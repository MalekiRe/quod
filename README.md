# Quod (`QOD`) — Unified Pure-Glorious Monorepo

Self-contained, zero-duplication Pure-Glorious monorepo unifying the full Quod protocol stack:

- **PQ Crypto**: Keccak/BLAKE3, ML-KEM-768, XChaCha20-Poly1305, SLH-DSA-BLAKE3-128s, 256-bit Sparse Merkle Tree (`keccak`, `hash`, `ml_kem`, `aead`, `slh_dsa`, `smt`)
- **Proof of Retrievability (PoR)**: Canonical BLAKE3 Merkle sharding, L=4 DRG+Expander sealing, PoR challenges, PoR framing (`b3`, `merkle`, `seal`, `challenge`, `por_wire`)
- **Binius v4 (GPU `sm_86` PTX + CPU Verifier)**: Binary tower / BabyBear-31 fields, BaseFold PCS, sumcheck, LogUp, FP8 E4M3 256-LUT hyper-turbo Spot-ZK (`tower`, `transcript`, `pcs`, `sumcheck`, `logup`, `matmul`, `spot_circuit`, `bb31`, `bb31_pcs`, `fast_matmul`, `multidtype`, `turbo_spot`)
- **L1 Node & Consensus**: UTXO + `unlock_height` timelocks, PoR consensus, cold disk storage, Spot-ZK audit enforcement & bond slashing, P2P gossip sync (`ledger`, `por_consensus`, `storage`, `audit_rules`, `p2p`)
- **Wallet, Sidecar & Client**: PQ wallets, private-inference PQ prompt tunnel, sidecar, 3-node local devnet E2E (`wallet`, `sidecar`, `client`, `devnet_test`)
- **Qwen2.5-7B-FP8 E2E**: Safetensors streaming loader, Qwen2.5 BPE tokenizer, RTX 3080 inference engine, live Spot-ZK audit (`safetensors`, `qwen_tok`, `qwen_engine`, `spot_audit`, `qwen_e2e`)
- **Vendored Pure-Glorious Iroh**: QUIC v1 (RFC 9000/9001/9002), TLS 1.3, Ed25519/X25519, STUN/DISCO/Relay, live OS UDP endpoint (`iroh_crypto`, `iroh_wire`, `iroh_tls`, `iroh_quic`, `iroh_relay`, `iroh_endpoint`, `iroh_smoke`)

## Building

```bash
./build.sh                  # Build both target/quod (GPU+CPU) and target/quod-cpu (CPU-only)
./build.sh cpu              # Build only target/quod-cpu
./build.sh run <args...>    # Build and run target/quod
./build.sh run-cpu <args...> # Build and run target/quod-cpu
```

## CLI Subcommands

- `keygen <path>` — Generate and persist a PQ wallet (`SLH-DSA` + `ML-KEM-768`)
- `inspect <path>` — Load and inspect a persisted PQ wallet
- `devnet` — Run the full 3-node local devnet E2E suite
- `iroh-smoke` — Run the live loopback UDP (`127.0.0.1`) QUIC v1 + TLS 1.3 handshake smoke test
- `qwen-e2e` (`quod` only) — Run the live RTX 3080 Qwen2.5-7B-Instruct-FP8-dynamic full-blockchain E2E suite
- `help` — Show CLI usage (running with no arguments prints usage and executes `devnet` + `iroh-smoke`)
