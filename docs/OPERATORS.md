# Quod Operator Guide

*quod erat demonstrandum* — running a Quod pre-mainnet release candidate node, resident-VRAM GPU inference server, native desktop tray app, and public P2P seed/relay node.

> **Release Status:** Quod is currently a **Pre-Mainnet Release Candidate**. Mainnet launch is gated on a multi-week public adversarial testnet, two independent external security audits ([`deploy/AUDIT_SCOPE.md`](../deploy/AUDIT_SCOPE.md)), and a public verifiable genesis ceremony ([`deploy/GENESIS_CEREMONY.md`](../deploy/GENESIS_CEREMONY.md)). Use `--network testnet` for live testing.

---

## 1. Building All Three Binaries

Quod builds as a single Pure-Glorious workspace producing three independent release binaries:

```bash
glorious-build build --release
./deploy/verify-release.sh
```

| Binary | Path | System Links | Purpose |
| :--- | :--- | :--- | :--- |
| **`quod-cpu`** | `target/bin/quod-cpu` | `libc.so.6`, `libm.so.6` ONLY (zero CUDA, zero SDL3) | Headless node, Iroh QUIC v1 / UDP P2P daemon, standalone CPU-only `QCOMP1`/`QCL6` & Binius v4 verifier (zero model weights required), Argon2id v4 PQ wallet RPC, offline tx signing, SMT snapshots, & OpenAI `/v1` gateway |
| **`quod`** | `target/bin/quod` | `libcuda`, `libm`, `libc` | Unified GPU (`sm_86` PTX) + CPU binary: Grand Unified Single-FRI `QCL6`/`QCOMP1` & Binius v4 GPU prover, resident-VRAM 32K FP8 `serve-qwen`, `serve-stories-gpu`, `engine-bench` |
| **`quod-desktop`** | `target/bin/quod-desktop` | `libSDL3`, `libdbus-1`, `libm`, `libc` | Native Pure-Glorious `covey_ui` desktop & Linux D-Bus `StatusNotifierItem` taskbar tray wallet |

### Installing Locally (User Services)

```bash
mkdir -p ~/.local/bin
install -m 0755 target/bin/quod-cpu target/bin/quod target/bin/quod-desktop ~/.local/bin/
```

---

## 2. Creating a Wallet & Running a Node

### Generate an Encrypted Post-Quantum Keystore (`0600`, Argon2id v4)

Keystores are encrypted with XChaCha20-Poly1305 keyed via pure-Glorious RFC 9106 Argon2id (`m=64 MiB, t=3, p=1`), `mlock`-protected in memory, and explicitly zeroized on lock/exit. Passphrases are read exclusively from the `QUOD_WALLET_PASS` environment variable (never CLI flags):

```bash
export QUOD_WALLET_PASS="choose-a-strong-passphrase"
mkdir -p ~/.local/share/quod
quod-cpu keygen ~/.local/share/quod/wallet.qod --network testnet
unset QUOD_WALLET_PASS
```

Record the 24-word BIP-39 recovery phrase offline.

### Air-Gapped Offline Transaction Signing

```bash
# On an air-gapped machine (opens zero network sockets):
export QUOD_WALLET_PASS="your-passphrase"
quod-cpu tx-sign-offline ~/.local/share/quod/wallet.qod unsigned_tx.json --out signed_tx.json
unset QUOD_WALLET_PASS

# Verify offline before broadcasting:
quod-cpu tx-verify-offline signed_tx.json
```

### Start the Node Daemon

```bash
quod-cpu node \
  --network testnet \
  --p2p 0.0.0.0:4001 \
  --rpc 127.0.0.1:8545 \
  --autolock-mins 30 \
  --backend-url http://127.0.0.1:8088/v1/chat/completions
```

- `--datadir` defaults to `$XDG_DATA_HOME/quod` (or `~/.local/share/quod`) with `0700` permissions, crash-safe `QWAL`/`fsync` storage, and an exclusive POSIX `.lock`.
- `--autolock-mins` automatically locks the in-memory keystore and revokes the Linux kernel user keyring (`@u`) entry after idle inactivity.
- Pass `--bootstrap <iroh1:...|ip:port>` to dial a specific seed/relay node on startup, and `--advertise <PUBLIC_IPV4>:4001` on public WAN nodes.
- Pass `--signal-bits <u32>` to participate in BIP-9 protocol upgrade signaling (e.g., `BIT 0` hardened 100% timeout slashing).
- For fast bootstrapping from a verified state checkpoint, use SMT-anchored snapshots:
  ```bash
  quod-cpu snapshot export ~/.local/share/quod state.qsnap
  quod-cpu snapshot import state.qsnap ~/.local/share/quod-new
  ```
- For local development without live peers or GPU hardware, pass `--sandbox` (loopback test faucet + deterministic test provider).

> **Genesis Transparency:** `genesis/mainnet.json` allocates `1,000,000 QOD` (`0.1%` of the `1,000,000,000 QOD` hard cap) to the founder address under a 1,460-day linear daily vesting schedule; `genesis/testnet.json` (`quod-cpu genesis init-testnet`) uses `fair_launch: true` (`0 QOD` founder allocation, Block-1 PoR self-start).

---

## 3. Native Desktop & Taskbar Tray App (`quod-desktop`)

`quod-desktop` is a Pure-Glorious native desktop client built on `covey_ui`, SDL3, and Linux D-Bus `StatusNotifierItem`. It talks exclusively to your local loopback node (`127.0.0.1:8545`) using the per-session `X-Quod-Token` CSRF header.

```bash
# Launch normally
quod-desktop --rpc http://127.0.0.1:8545

# Launch hidden in the Linux taskbar tray (autostart mode)
quod-desktop --minimized --rpc http://127.0.0.1:8545
```

- Closing the window hides it to the taskbar tray (Halmos `∎` icon) without stopping your running node.
- Left-clicking the tray icon toggles window visibility.
- Live polling refreshes block height, balances, active providers, and keyring state every 3 seconds.

---

## 4. GPU Inference Serving

Providers earn consensus weight and block rewards by serving verified inference behind a loopback OpenAI-compatible backend (`127.0.0.1:8088`). All GPU backends enforce loopback-only binding.

### Option A: Built-in Resident-VRAM Qwen2.5-7B-FP8 Server (`serve-qwen`)

Serves `Qwen2.5-7B-Instruct-FP8-dynamic` directly from resident GPU VRAM with 4K–32K PagedAttention KV-cache (`--max-ctx`), continuous batching with CoW prefix sharing, low-overhead GPU BLAKE3 commitment capture, automatic VRAM unload/reload (`--idle-unload-secs` and during heavy BaseFold proving on `/v1/compact-proof`), and `QCL6`/`QCOMP1` single-FRI audit proving:

```bash
quod serve-qwen \
  --listen 127.0.0.1:8088 \
  --model-dir ~/.local/share/quod/models/Qwen2.5-7B-Instruct-FP8-dynamic \
  --max-ctx 4096 \
  --idle-unload-secs 300
```

> **Serving vs. Auditing Window:** Live serving supports 4K–32K context via rolling GPU BLAKE3 commitments; audited `QCL6`/`QCOMP1` sessions currently prove within the `<= 64`-token pre-beacon cell window. Standalone CPU validators verify `QCOMP1` proofs using only the `1,896 B` on-chain `QwenWeightPcsRegistry` (`quod-cpu verify-qcomp <reg.bin> <proof.bin>`) with zero GPU and zero 8.7 GB model file.

### Option B: Built-in Lightweight GPU Server (`serve-stories-gpu`)

Ideal for desktops sharing a GPU or lightweight devnet testing — automatically unloads weights from VRAM after `--idle-unload-secs`:

```bash
quod serve-stories-gpu \
  --listen 127.0.0.1:8088 \
  --model-dir ~/.local/share/quod/models/TinyStories-8M \
  --idle-unload-secs 60
```

### Option C: External `vLLM` / `SGLang` Sidecar Hook (`adapters/quod_vllm_hook.py`)

External Python serving engines integrate via the zero-dependency sidecar hook in [`adapters/quod_vllm_hook.py`](../adapters/quod_vllm_hook.py) (`QuodBeaconSampler`, `QuodLayerCommitmentTap`, `VllmOpenAIMiddleware`, and `QuodSidecarClient`), which hashes raw `bf16`/`fp8` tensors, enforces canonical sampling & surprisal accounting, and invokes `quod-cpu sidecar-verify` over strict JSON to produce verified SLH-DSA receipts:

```bash
# Run the 12-test cross-language parity & hardening suite against quod-cpu
python3 adapters/test_vllm_hook.py
```

Once your wallet is unlocked and funded (or bootstrapping via PoR storage), enable **Auto-Provide** in `quod-desktop` (Provide tab) to automatically bond stake and advertise your provider on-chain.

---

## 5. Connecting OMP & OpenAI SDKs

Your local Quod node exposes a drop-in OpenAI-compatible API on loopback (`http://127.0.0.1:8545/v1` — `/v1/chat/completions` with streaming SSE, tool calls, `response_format`, `logprobs`, `usage`, `u128` escrow metering, and `/v1/models`) that transparently routes prompts through post-quantum `ML-KEM-768` + `XChaCha20-Poly1305` tunnels and verifies every `SLH-DSA-BLAKE3-128s` `InferenceReceipt`. Zero raw user prompts touch the chain (on-chain slash and audit records contain only blinded salted commitments/hashes).

1. Unlock your wallet and copy your local API key (`quod-sk-...`) from the **Node** tab in `quod-desktop` (or read `<datadir>/api_key`, mode `0600`).
2. Configure your client:

### Python (`openai` SDK)

```python
from openai import OpenAI

client = OpenAI(
    base_url="http://127.0.0.1:8545/v1",
    api_key="quod-sk-...",
)
resp = client.chat.completions.create(
    model="Qwen2.5-7B-Instruct-FP8-dynamic",
    messages=[{"role": "user", "content": "Summarize proof of useful work."}],
)
print(resp.choices[0].message.content)
```

### Environment Variables (OMP / CLI Agents)

```bash
export OPENAI_BASE_URL="http://127.0.0.1:8545/v1"
export OPENAI_API_KEY="quod-sk-..."
```

Every `/v1/chat/completions` response includes cryptographic audit headers (`X-Quod-Receipt-Hash`, `X-Quod-Provider`, `X-Quod-Plaintext-Leaks`, `X-Quod-Verified`).

---

## 6. Systemd & Desktop Autostart Setup

Ready-to-use hardened service templates live in [`deploy/`](../deploy/).

### Desktop / Workstation (`systemd --user`)

```bash
mkdir -p ~/.config/systemd/user ~/.config/autostart ~/.local/share/applications
cp deploy/quod-node.service deploy/quod-gpu.service deploy/quod-desktop.service ~/.config/systemd/user/
cp deploy/quod.desktop ~/.local/share/applications/quod.desktop
cp deploy/quod.desktop ~/.config/autostart/quod.desktop

systemctl --user daemon-reload
systemctl --user enable --now quod-node.service
systemctl --user enable --now quod-gpu.service
# Optional: manage the tray app via systemd user session instead of XDG autostart
# systemctl --user enable --now quod-desktop.service
```

Check logs anytime:

```bash
journalctl --user -u quod-node.service -u quod-gpu.service -f
```

### Public Seed / Relay Node (System Service)

See [`deploy/TESTNET_OPERATIONS.md`](../deploy/TESTNET_OPERATIONS.md) for the complete multi-region seed, relay, provider, Prometheus, and Grafana deployment runbook.

```bash
sudo useradd --system --home-dir /var/lib/quod --shell /usr/sbin/nologin quod
sudo install -m 0755 target/bin/quod-cpu /usr/local/bin/quod-cpu
sudo install -m 0644 deploy/quod-seed.service /etc/systemd/system/quod-seed.service

sudo systemctl daemon-reload
sudo systemctl enable --now quod-seed.service
sudo journalctl -u quod-seed.service -f
```

---

## 7. Firewall & Port Requirements

| Port / Protocol | Bind Address | Exposure | Purpose |
| :--- | :--- | :--- | :--- |
| **`UDP 4001`** | `0.0.0.0:4001` | **Public (Inbound/Outbound)** | Quod P2P / Iroh QUIC v1 transport (anti-amplification `>= 256B` padded handshakes, `QNAC` + 3-way `HELLO_ACK`, rate-limited; currently classical `X25519`/`Ed25519` transport under PQ application/L1 crypto) |
| **`TCP 8545`** | `127.0.0.1:8545` | **Loopback ONLY — NEVER expose** | Hardened Wallet HTTP/JSON-RPC, `/metrics`, & local OpenAI `/v1` gateway (DNS-rebinding + CSRF + cookie protected) |
| **`TCP 8088`** | `127.0.0.1:8088` | **Loopback ONLY — NEVER expose** | Local GPU inference backend (`serve-qwen`, `serve-stories-gpu`, or `vLLM` hook) |

### Example `ufw` Configuration (Public Node / Seed)

```bash
sudo ufw allow 4001/udp comment "Quod P2P QUIC"
# Do NOT allow TCP 8545 or TCP 8088 externally.
```
