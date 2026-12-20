# Quod (`QOD`) — Unified Pure-Glorious Monorepo

Self-contained, zero-duplication Pure-Glorious monorepo unifying the full Quod v1.0-dev protocol stack:

- **PQ Crypto**: Keccak/BLAKE3, ML-KEM-768, XChaCha20-Poly1305, SLH-DSA-BLAKE3-128s, 256-bit Sparse Merkle Tree (`keccak`, `hash`, `ml_kem`, `aead`, `slh_dsa`, `smt`)
- **Proof of Retrievability (PoR)**: Canonical BLAKE3 Merkle sharding, L=4 DRG+Expander sealing, PoR challenges, PoR framing (`b3`, `merkle`, `seal`, `challenge`, `por_wire`)
- **Binius v4 (GPU `sm_86` PTX + CPU Verifier)**: Binary tower / BabyBear-31 fields, BaseFold PCS, sumcheck, LogUp, FP8 E4M3 256-LUT hyper-turbo Spot-ZK (`tower`, `transcript`, `pcs`, `sumcheck`, `logup`, `matmul`, `spot_circuit`, `bb31`, `bb31_pcs`, `fast_matmul`, `multidtype`, `turbo_spot`)
- **Quod v0.33 Consensus, Audit Rules & L1 Node**: UTXO + `unlock_height` timelocks, longest-valid-chain fork choice & atomic reorg (`ChainManager`), PoR consensus, cold disk storage, depth-16 VRF / depth-8 XMSS / committee beacon, unified 2-rule bond & v0.33 targeted private audit adjudication (`ledger`, `por_consensus`, `storage`, `vrf_xmss`, `audit_rules`, `p2p`)
- **Genesis & Model Registry**: Canonical mainnet (`0x514f4431` `"QOD1"`, 0.1% 1-year timelocked founder allocation) & testnet (`0x514f4454` `"QODT"`, 0% fair launch) JSON manifests with real model registry hashes and `ledger_from_genesis` SMT root verification (`genesis_config`, `genesis/mainnet.json`, `genesis/testnet.json`)
- **Drop-In `vLLM` / `SGLang` Sidecar Hook**: Pure-Glorious `sidecar-verify` bridge + zero-dependency Python 3 serving hook with bit-exact BLAKE3, `QuodBeaconSampler`, `QuodModeCHeader`, `QuodLayerCommitmentTap`, and `vllm_openai_middleware` (`sidecar_bridge`, `adapters/quod_vllm_hook.py`, `adapters/test_vllm_hook.py`)
- **Wallet, Sidecar & Client**: PQ wallets, private-inference PQ prompt tunnel, sidecar, 3-node local devnet E2E (`wallet`, `sidecar`, `client`, `devnet_test`)
- **Qwen2.5-7B-FP8 Live RTX 3080 E2E**: Safetensors streaming loader, Qwen2.5 BPE tokenizer, RTX 3080 inference engine, live Spot-ZK audit wired to v0.33 `adjudicate_gpu_binius_layer_audit_v33` & live OS UDP Iroh QUIC v1 post-slash sync (`safetensors`, `qwen_tok`, `qwen_engine`, `spot_audit`, `qwen_e2e`)
- **Vendored Pure-Glorious Iroh**: QUIC v1 (RFC 9000/9001/9002), TLS 1.3, Ed25519/X25519, STUN/DISCO/Relay, distributed topic tracker, live OS UDP endpoint (`iroh_crypto`, `iroh_wire`, `iroh_tls`, `iroh_quic`, `iroh_relay`, `iroh_endpoint`, `iroh_smoke`, `p2p_fork_test`)

## Building

```bash
./build.sh                   # Build both target/quod (GPU sm_86 + CPU) and target/quod-cpu (CPU-only, zero libcuda)
./build.sh cpu               # Build only target/quod-cpu
./build.sh run <args...>     # Build and run target/quod
./build.sh run-cpu <args...> # Build and run target/quod-cpu
```

## CLI Subcommands

- `keygen <path>` — Generate and persist a PQ wallet (`SLH-DSA` + `ML-KEM-768`)
- `inspect <path>` — Load and inspect a persisted PQ wallet
- `genesis init-mainnet <path> [founder_pk_hex]` — Generate canonical mainnet genesis manifest JSON (`QOD1`, 0.1% founder alloc locked 525,600 blocks)
- `genesis init-testnet <path>` — Generate canonical fair-launch testnet genesis manifest JSON (`QODT`, 0% premine)
- `genesis verify <path>` — Parse and verify genesis manifest JSON, model registry metadata, `genesis_hash`, and `ledger_from_genesis` 256-bit SMT `state_root`
- `sidecar-verify <request_file>` — Validate a serving-engine sidecar request against Pure-Glorious Quod v0.33 (`validate_canonical_request_inputs_v33`, honest issuer, 7,856-byte SLH-DSA receipt signing, `client_verify_receipt_v33`, `PrefixWindowRegistryV33`) and emit machine-readable JSON (exit `0` accepted / `2` rejected)
- `devnet` — Run the full 3-node local devnet E2E suite
- `audit-test` — Run the full Quod v0.33 consensus, VRF/XMSS/beacon & unified audit rules test suite
- `p2p-test` — Run the real Iroh QUIC v1 WAN P2P, topic tracker, relay/STUN/DISCO & fork-choice / atomic reorg test suite
- `iroh-smoke` — Run the live loopback UDP (`127.0.0.1`) QUIC v1 + TLS 1.3 handshake smoke test
- `qwen-e2e` (`quod` only) — Run the live RTX 3080 `Qwen2.5-7B-Instruct-FP8-dynamic` full-blockchain + v0.33 Spot-ZK + live OS UDP Iroh QUIC v1 E2E suite
- `help` — Show CLI usage (running with no arguments prints usage and executes `devnet` + `iroh-smoke`)

## Drop-In `vLLM` / `SGLang` Sidecar Integration

```python
from adapters.quod_vllm_hook import QuodSidecarClient, vllm_openai_middleware

sidecar = QuodSidecarClient("./target/quod-cpu")
hook = vllm_openai_middleware(sidecar, model_id_hex=MODEL_ID_HEX, vocab_size=152064)
sampler = hook.make_sampler(mode="mode_a", client_salt=4242, prefill_len=20, temperature=0.8)
# Pass `sampler` into vLLM SamplingParams(logits_processors=[sampler]) and optionally attach `hook.layer_tap`
rc, receipt = hook.finalize_request(mode="mode_a", tokens=tokens, prefill_len=20, sampler=sampler)
```

Run the live cross-language Python ↔ Pure-Glorious parity suite:

```bash
python3 adapters/test_vllm_hook.py
```
