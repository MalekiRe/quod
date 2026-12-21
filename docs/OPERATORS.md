# Quod Operator Guide

*quod erat demonstrandum* — running a Quod mainnet node, GPU inference server, native desktop tray app, and public P2P seed node.

---

## 1. Building All Three Binaries

Quod builds as a single Pure-Glorious workspace producing three independent release binaries:

```bash
glorious-build build --release
```

| Binary | Path | System Links | Purpose |
| :--- | :--- | :--- | :--- |
| **`quod-cpu`** | `target/bin/quod-cpu` | `libm` only (zero CUDA, zero SDL3) | Headless mainnet/testnet node, P2P UDP/QUIC daemon, CPU-only Binius v4 verifier, PQ wallet RPC & OpenAI `/v1` gateway |
| **`quod`** | `target/bin/quod` | `libcuda`, `libm` | Unified GPU (`sm_86` PTX) + CPU binary: Binius v4 GPU prover, `serve-stories-gpu`, `serve-qwen` |
| **`quod-desktop`** | `target/bin/quod-desktop` | `libSDL3`, `libdbus-1`, `libm` | Native Pure-Glorious `covey_ui` desktop & Linux D-Bus `StatusNotifierItem` taskbar tray wallet |

### Installing Locally (User Services)

```bash
mkdir -p ~/.local/bin
install -m 0755 target/bin/quod-cpu target/bin/quod target/bin/quod-desktop ~/.local/bin/
```

---

## 2. Creating a Wallet & Running a Mainnet Node

### Generate an Encrypted Post-Quantum Keystore (`0600`)

Passphrases are read exclusively from the `QUOD_WALLET_PASS` environment variable (never CLI flags):

```bash
export QUOD_WALLET_PASS="choose-a-strong-passphrase"
mkdir -p ~/.local/share/quod
quod-cpu keygen ~/.local/share/quod/wallet.qod --network mainnet
unset QUOD_WALLET_PASS
```

Record the 24-word BIP-39 recovery phrase offline.

### Start the Mainnet Node Daemon

```bash
quod-cpu node \
  --network mainnet \
  --p2p 0.0.0.0:4001 \
  --rpc 127.0.0.1:8545 \
  --autolock-mins 30 \
  --backend-url http://127.0.0.1:8088/v1/chat/completions
```

- `--datadir` defaults to `$XDG_DATA_HOME/quod` (or `~/.local/share/quod`) with `0700` permissions and an exclusive POSIX `.lock`.
- `--autolock-mins` automatically locks the in-memory keystore and revokes the Linux kernel user keyring (`@u`) entry after idle inactivity.
- Pass `--bootstrap <iroh1:...>` to dial a specific seed node ticket on startup.
- For local development without live peers or GPU hardware, pass `--sandbox` (loopback test faucet + deterministic test provider).

> **Upgrade Note (Canonical Beacon Chaining):** Quod v1.0 enforces canonical `consensus_proof_hash` epoch-beacon chaining starting from genesis Block `#1`. If upgrading an existing pre-v1.0 devnet node, stop the daemon and wipe the old `<datadir>/chain_*` directory before restarting so the chain syncs cleanly from genesis.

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

### Option A: Built-in Lightweight GPU Server (`serve-stories-gpu`)

Ideal for desktops sharing a GPU — automatically unloads weights from VRAM after `--idle-unload-secs`:

```bash
quod serve-stories-gpu \
  --listen 127.0.0.1:8088 \
  --model-dir ~/.local/share/quod/models/TinyStories-8M \
  --idle-unload-secs 60
```

### Option B: Built-in Qwen2.5-7B-FP8 Server (`serve-qwen`)

```bash
quod serve-qwen \
  --listen 127.0.0.1:8088 \
  --model-dir ~/.local/share/quod/models/Qwen2.5-7B-Instruct-FP8-dynamic
```

### Option C: External `vLLM` / `SGLang` / `llama-server` Proxy

Point `quod-cpu node` at any loopback OpenAI-compatible inference server via `adapters/quod_vllm_proxy.py` (pass `--model <served-vllm-model>` so the proxy maps Quod's canonical model label onto the exact model name served by vLLM/SGLang):

```bash
# 1. Example: vLLM bound strictly to loopback
vllm serve Qwen/Qwen2.5-7B-Instruct-FP8 \
  --host 127.0.0.1 --port 8000

# 2. Start the Quod adapter proxy with explicit --model <served-vllm-model>
python3 adapters/quod_vllm_proxy.py \
  --listen 127.0.0.1:8088 \
  --upstream http://127.0.0.1:8000 \
  --quod-node http://127.0.0.1:8545 \
  --model Qwen/Qwen2.5-7B-Instruct-FP8

# 3. Point the Quod node at the proxy
quod-cpu node --network mainnet --backend-url http://127.0.0.1:8088/v1/chat/completions
```

Once your wallet is unlocked and funded (or bootstrapping via PoR storage), enable **Auto-Provide** in `quod-desktop` (Provide tab) to automatically bond stake and advertise your provider on-chain.

---

## 5. Connecting OMP & OpenAI SDKs

Your local Quod node exposes a drop-in OpenAI-compatible API on loopback (`http://127.0.0.1:8545/v1`) that transparently routes prompts through post-quantum ML-KEM-768 + XChaCha20-Poly1305 tunnels and verifies every SLH-DSA `InferenceReceipt`.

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

Ready-to-use service templates live in [`deploy/`](../deploy/).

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

### Public Mainnet Seed / Relay Node (System Service)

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
| **`UDP 4001`** | `0.0.0.0:4001` | **Public (Inbound/Outbound)** | Quod P2P / Iroh QUIC v1 transport (anti-amplification `>= 256B` padded handshakes, rate-limited) |
| **`TCP 8545`** | `127.0.0.1:8545` | **Loopback ONLY — NEVER expose** | Hardened Wallet HTTP/JSON-RPC & local OpenAI `/v1` gateway (DNS-rebinding + CSRF protected) |
| **`TCP 8088`** | `127.0.0.1:8088` | **Loopback ONLY — NEVER expose** | Local GPU inference backend (`serve-stories-gpu`, `serve-qwen`, or `vLLM`) |

### Example `ufw` Configuration (Public Node / Seed)

```bash
sudo ufw allow 4001/udp comment "Quod P2P QUIC"
# Do NOT allow TCP 8545 or TCP 8088 externally.
```
