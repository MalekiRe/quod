# Quod Public Adversarial Testnet Operations Runbook

Operational runbook for deploying, monitoring, stress-testing, and graduating a multi-week public incentivized adversarial Quod testnet (Production Readiness Items 24 & 27).

Every CLI flag, port, endpoint, genesis hash, and Prometheus metric in this document is verified directly against `src/main_cpu.glorious`, `src/main.glorious`, `src/node_daemon.glorious`, `src/p2p_daemon.glorious`, `src/wallet_rpc.glorious`, `src/qwen_server.glorious`, and `src/stories_gpu_server.glorious`.

---

## 1. Testnet Manifest & Invariants

| Parameter | Value (`genesis/testnet.json`) |
| :--- | :--- |
| `network_name` | `testnet` |
| `network_id` | `1364149332` (`0x514f4454` = `"QODT"`) |
| `decimals` | `18` (`1 QOD = 10^18` atto-QOD, native `u128`) |
| `max_supply` | `1,000,000,000 QOD` (`10^27` atto-QOD) |
| `fair_launch` | `true` (`founder_alloc = 0`, Block-1 PoR self-start) |
| `initial_beacon` | `5974b1da9c139d96aaeaf366dbd24496f4a2075d135c32a3c0606116ce08b291` |
| `state_root` | `0c117af473386621e00af799b3b80de54bcfd4d3513cd5c4da5d94208029866f` |
| `genesis_hash` | `78e8d177185827c56ae1de5e71efae9c4674da2db5deb6dbc6888c7e0700ae25` |
| Approved Models | `Qwen2.5-7B-Instruct-FP8-dynamic` (`143d58ef...56bca4`), `TinyStories-8M` (`c7b7594d...7b157`) |

Always verify binaries and genesis manifests before deploying any testnet host:

```bash
./deploy/verify-release.sh --quod-cpu /usr/local/bin/quod-cpu --genesis-dir ./genesis
```

---

## 2. Production Testnet Topology

### 2.1 Public WAN Infrastructure (Minimum Baseline)

Deploy across **at least 3 independent cloud providers / ASNs and 3 geographic regions** (e.g., US-East, EU-Central, AP-Northeast) to test real WAN latency, asymmetric NAT/CGNAT, packet loss, and eclipse resistance:

| Role | Count | Binary & Subcommand | Systemd Unit | Public Ports | Loopback-Only Ports |
| :--- | :---: | :--- | :--- | :--- | :--- |
| **Headless P2P Relay** | ≥ 3 | `quod-cpu relay --listen 0.0.0.0:4001 --network testnet` | `deploy/quod-relay.service` | `UDP 4001` | None (zero RPC/wallet) |
| **Public Seed Node** | ≥ 3 | `quod-cpu node --network testnet --seed --p2p 0.0.0.0:4001 --advertise <PUBLIC_IP>:4001 --rpc 127.0.0.1:8545` | `deploy/quod-node.service` | `UDP 4001` | `TCP 127.0.0.1:8545` |
| **GPU Inference Provider** | ≥ 5 (external + ops) | `quod serve-qwen` or `quod serve-stories-gpu` + `quod-cpu node --backend-url http://127.0.0.1:8088/v1/chat/completions` | `deploy/quod-provider.service` + `deploy/quod-node.service` | `UDP 4001` | `TCP 127.0.0.1:8545`, `TCP 127.0.0.1:8088` |
| **Observability** | 1 per seed/provider or federated | Prometheus + Alertmanager + Grafana | `deploy/prometheus.yml`, `deploy/alerts.yml` | None (SSH tunnel / VPN only) | `TCP 127.0.0.1:9090`, `TCP 127.0.0.1:3000` |

### 2.2 Critical Networking & Security Constraints Enforced by Shipped Binaries

Operators MUST respect these hard-coded invariants (they cannot be bypassed via flags):

1. **Loopback-Only RPC & Anti-DNS-Rebinding (`src/wallet_rpc.glorious`, `src/node_daemon.glorious`)**:
   - `quod-cpu node --rpc` refuses any non-loopback address (`is_loopback_addr_str`).
   - Every HTTP request (including `GET /metrics` and `GET /api/status`) MUST carry an exact loopback `Host:` header (`127.0.0.1:<port>`, `localhost:<port>`, or `[::1]:<port>`).
   - **Never** proxy `/api/*` or `/v1/*` onto a public interface. For remote Prometheus federation, either scrape locally on each host with a local Prometheus agent (`remote_write` over mTLS/WireGuard) or forward strictly `GET /metrics` over SSH/WireGuard while rewriting `Host: 127.0.0.1:8545`.
2. **Loopback-Only GPU Backends (`src/qwen_server.glorious`, `src/stories_gpu_server.glorious`)**:
   - `quod serve-qwen` and `quod serve-stories-gpu` refuse any `--listen` address not starting with `127.0.0.1:`.
3. **SSRF / Bogon IP Filtering (`src/dht_tracker.glorious:dtt_is_disallowed_ip`)**:
   - Peer dialing and Mainline DHT discovery reject RFC1918 (`10/8`, `172.16/12`, `192.168/16`), CGNAT (`100.64/10`), link-local (`169.254/16`), and multicast (`224/4`).
   - On public WAN nodes bound to `0.0.0.0:4001`, ALWAYS pass `--advertise <PUBLIC_IPV4>:4001` so the node publishes its routable IP in `NodeTicket` and BEP-44 DHT records instead of `[0,0,0,0]`.
   - For single-host local Compose testing (`deploy/docker-compose.testnet.yml`), services use `network_mode: host` with `--p2p 127.0.0.1:<port>` and `--no-dht` so loopback peer dialing is permitted without weakening `dtt_is_disallowed_ip`.
4. **Wallet Passphrase Discipline (`src/main_cpu.glorious`)**:
   - `--key-pass` is forbidden and rejected with exit code 1. Passphrases are supplied only via `QUOD_WALLET_PASS` during `keygen`/`inspect` or via authenticated loopback unlock (`POST /api/wallet/unlock`).

### 2.3 Host Provisioning Checklist (Systemd)

```bash
# 1. Create dedicated non-root system user
sudo useradd --system --home-dir /var/lib/quod --shell /usr/sbin/nologin quod

# 2. Install verified binaries & genesis manifests
sudo install -m 0755 target/bin/quod-cpu /usr/local/bin/quod-cpu
sudo install -d -m 0755 /etc/quod /etc/quod/genesis /usr/share/quod/ui
sudo install -m 0644 genesis/mainnet.json genesis/testnet.json /etc/quod/genesis/
sudo cp -r wallet-app/ui/* /usr/share/quod/ui/

# 3. Install hardened systemd units
sudo install -m 0644 deploy/quod-relay.service /etc/systemd/system/
sudo install -m 0644 deploy/quod-node.service /etc/systemd/system/
# On GPU provider hosts only:
# sudo install -m 0755 target/bin/quod /usr/local/bin/quod
# sudo install -m 0644 deploy/quod-provider.service /etc/systemd/system/

# 4. Configure /etc/quod/node.env (0640 root:quod)
sudo tee /etc/quod/node.env >/dev/null <<'EOF'
QUOD_NETWORK=testnet
QUOD_P2P_ADDR=0.0.0.0:4001
QUOD_RPC_ADDR=127.0.0.1:8545
QUOD_AUTOLOCK_MINS=30
QUOD_BLOCK_INTERVAL_SECS=60
QUOD_SIGNAL_BITS=0
QUOD_EXTRA_ARGS=--seed --advertise <PUBLIC_IPV4>:4001 --bootstrap <RELAY_1_IP>:4001 --bootstrap <SEED_1_IP>:4001
EOF
sudo chown root:quod /etc/quod/node.env
sudo chmod 0640 /etc/quod/node.env

# 5. Firewall (UDP 4001 ONLY)
sudo ufw allow 4001/udp comment "Quod P2P QUIC/UDP"
sudo ufw deny 8545/tcp comment "Block external access to Quod RPC"
sudo ufw deny 8088/tcp comment "Block external access to Quod GPU backend"

# 6. Enable and start
sudo systemctl daemon-reload
sudo systemctl enable --now quod-node.service
sudo journalctl -u quod-node.service -f
```

### 2.4 Single-Host Local Docker Compose Stack

```bash
export GRAFANA_ADMIN_PASSWORD="change-me-strong-password"
export QUOD_MODELS_HOST_DIR="$HOME/.local/share/quod/models"
docker compose -f deploy/docker-compose.testnet.yml up -d --build
```

Verify loopback health and Prometheus scraping:

```bash
curl -fsS http://127.0.0.1:8545/api/status | python3 -m json.tool
curl -fsS http://127.0.0.1:8545/metrics | head -n 40
curl -fsS http://127.0.0.1:8088/health
```

---

## 3. Six-Week Public Adversarial Testnet Schedule

Mainnet MUST NOT launch until a public testnet completes **all six phases** with zero unresolved Critical/High incidents.

### Week 1 — WAN Bootstrap, NAT Traversal & DHT Soak
- **Objective:** Validate Iroh QUIC v1, `quod-cpu relay`, BEP-5/BEP-44 Mainline DHT (`src/dht_tracker.glorious`), and peer discovery across heterogeneous external networks (residential CGNAT, asymmetric firewalls, 150–300 ms RTT).
- **Success criteria:**
  - New nodes sync from Block `#0` to tip with zero manual `--bootstrap` (DHT-only) AND with relay fallback.
  - `quod_peers_connected >= 4` steady-state on public nodes; `quod_chain_height` divergence stays `< 2` across regions.
  - Zero daemon crashes, FD leaks (`lsof -p <pid> | wc -l`), or unbounded RSS growth over 7 days.

### Week 2 — Adversarial Spot-ZK Proving & Slashing Red-Team
- **Objective:** Invite external GPU operators and red-teamers to attempt forged proofs, weight degradation, quantized/smaller-model substitution, single-layer skipping, replay of old sessions, and audit non-response.
- **Checks:**
  - Deliberate cheater providers trigger `quod_audits_failed_total` and `quod_audits_slashed_total` (100% fraud slash on invalid proof; 75% timeout slash on non-response).
  - Honest `serve-qwen` and `serve-stories-gpu` providers achieve **0.0% false-positive slash rate**.
  - Verify zero prompt plaintext appears anywhere in blocks, receipts, proofs, or logs (`X-Quod-Plaintext-Leaks: 0`).

### Week 3 — Economic & Self-Inference Stress Test
- **Objective:** Incentivize participants to attempt self-inference farming, Sybil provider splitting, low-surprisal spam (`< 64` bits), and work-weight lease manipulation.
- **Checks:**
  - Track `quod_verified_inferences_total / quod_total_inferences_total`, `quod_surprisal_millibits_total`, `quod_inference_vrf_blocks_total`, and `quod_emission_reserve_quods`.
  - Confirm `burn + GPU energy + bond lockup` makes self-inference strictly negative-EV relative to honest fee-earning inference.
  - Confirm `quod_blocks_proposed_total` distribution matches empirical bonded/verified work weight without PoR fallback takeover during low traffic.

### Week 4 — P2P DoS, Eclipse, Deep Reorg & Partition Chaos
- **Objective:** Run controlled chaos drills + open P2P red-team bounty.
- **Drills:**
  - Malformed UDP flood & spoofed-source `QUODPING` amplification test (verify `<= 1x` amplification, `quod_p2p_dos_drops_total` increments, `quod_p2p_bans_total` triggers without banning honest peers).
  - 30-minute regional network partition (split EU from US/AP via `iptables` on test seeds) followed by heal: verify clean fork-choice convergence, full UTXO / work-session / client-nullifier rollback on the losing fork, and identical `state_root` across all healed nodes.
  - Sudden `SIGKILL` crash-recovery drill on a busy node: verify datadir `.lock` recovery and zero chain corruption on restart.

### Week 5 — Live Protocol Upgrade Drill (BIP-9 `--signal-bits`)
- **Objective:** Rehearse a non-disruptive protocol upgrade end-to-end before mainnet.
- **Procedure:**
  1. Publish deterministic release candidate via `deploy/build-reproducible.sh --tarball` and distribute `SHA256SUMS` + detached signatures.
  2. Operators verify binaries with `deploy/verify-release.sh --dist-dir <dir> --require-manifest`.
  3. Rolling restart of seeds and providers with updated `QUOD_SIGNAL_BITS=<bitmask>` in `/etc/quod/node.env` (`sudo systemctl restart quod-node.service`).
  4. Verify graceful `SIGTERM` persistence (zero lost blocks/state) and threshold signaling activation on-chain.

### Week 6 — Soak Freeze & Mainnet Go/No-Go Review
- **Mandatory Go/No-Go Gate (ALL must pass):**
  - 14 consecutive days with zero consensus splits, zero chain halts (`> 10 min`), and zero false-positive slashes.
  - Zero open Critical, High, or Medium findings from both independent external audits (`deploy/AUDIT_SCOPE.md`).
  - All P0 items in `PRODUCTION_TODO.md` completed and verified on both CPU and GPU matrices.
  - Reproducible release build verified bit-identical by ≥ 3 independent builders.

---

## 4. Metrics & Alert Triage Playbook

All 17 metrics exported by `GET http://127.0.0.1:8545/metrics` (`src/wallet_rpc.glorious:build_prometheus_metrics`):

| Metric | Type | Operational Meaning |
| :--- | :--- | :--- |
| `quod_chain_height` | gauge | Active chain tip height |
| `quod_epoch_id` | gauge | Current 64-block epoch (`1 + height / 64`) |
| `quod_peers_connected` | gauge | Authenticated P2P peers |
| `quod_mempool_txs` | gauge | Pending validated mempool transactions |
| `quod_active_providers` | gauge | Active, audit-clean bonded providers |
| `quod_total_inferences_total` | counter | All inferences served |
| `quod_verified_inferences_total` | counter | Mode-A (`>= 64`-bit surprisal) verified inferences |
| `quod_surprisal_millibits_total` | counter | Cumulative verified Shannon surprisal (millibits) |
| `quod_audits_passed_total` | counter | Spot-ZK audits passed |
| `quod_audits_failed_total` | counter | Spot-ZK audits failed (unverified/timeout) |
| `quod_audits_slashed_total` | counter | Spot-ZK QSZK slashes queued |
| `quod_blocks_proposed_total` | counter | Total blocks proposed by this node |
| `quod_inference_vrf_blocks_total` | counter | Inference-weighted VRF blocks proposed by this node |
| `quod_emission_reserve_quods` | gauge | Remaining Circular Emission Reserve (QOD) |
| `quod_p2p_bans_total` | counter | DoS peer auto-bans triggered |
| `quod_p2p_dos_drops_total` | counter | Malformed/banned P2P packets dropped |
| `quod_onchain_workloads_active` | gauge | Active on-chain workloads |

### Alert Response Procedures (`deploy/alerts.yml`)

| Alert | Immediate Diagnostics | Remediation |
| :--- | :--- | :--- |
| `QuodNodeDown` | `sudo systemctl status quod-node.service`; `sudo journalctl -u quod-node.service -n 200 --no-pager` | Check OOM (`dmesg -T \| grep -i oom`), disk space (`df -h /var/lib/quod`), stale `.lock`, or corrupt chain state error. |
| `QuodChainStalled` | `curl -fsS http://127.0.0.1:8545/api/status \| python3 -m json.tool` | Check `peers_connected`, `active_bonded_providers`, and proposer logs. Verify system clock via `timedatectl status` (1h `NodeIdBinding` epoch requires synced NTP!). |
| `QuodChainHeightDivergence` | Compare `tip_hash` and `state_root` from `/api/status` across all seed hosts. | Determine if caused by transient partition or consensus bug. If same height has different `state_root`, immediately escalate to Sev-1 Incident Response (`deploy/GENESIS_CEREMONY.md` §3). |
| `QuodNodeIsolatedNoPeers` | `sudo ss -ulpn \| grep 4001`; check `ufw status` and relay uptime. | Verify UDP `4001` inbound/outbound reachability and confirm `--advertise` matches host public IPv4. Restart with healthy `--bootstrap` seed/relay IPs. |
| `QuodP2PDosDropSpike` / `QuodP2PBanWave` | Inspect `journalctl -u quod-node.service -u quod-relay.service` and `tcpdump -ni any udp port 4001 -c 200`. | Confirm anti-amplification & LRU ban list are absorbing flood without CPU saturation. Apply upstream NIC/nftables rate-limit only if packet volume saturates NIC PPS. |
| `QuodSpotAuditFailureDetected` / `QuodSpotAuditSlashExecuted` | `curl -fsS http://127.0.0.1:8545/api/gov/audits \| python3 -m json.tool`; inspect provider GPU logs (`journalctl -u quod-provider.service`). | Distinguish genuine fraud/timeout from false-positive verifier/GPU divergence. If an honest provider is slashed, preserve exact proof artifact and verify locally with `quod-cpu verify-proof <file>`, then declare Sev-1. |
| `QuodEmissionReserveAnomalousJump` | Compare `emission_reserve_atto` and `circulating_supply_atto` across `/api/status` and `/api/explorer`. | Treat as critical consensus/supply bug until disproved; halt coordinated seed promotion and escalate immediately. |

---

## 5. Maintenance: Graceful Restart, Backup & Clean Chain Reset

### Graceful Restart (Preserves Chain State & Zeroizes Secrets)
```bash
# Sends SIGTERM (trapped by signalfd in src/node_daemon.glorious) with 45s TimeoutStopSec
sudo systemctl restart quod-node.service
```

### Cold Backup (Non-Wallet Node State)
```bash
sudo systemctl stop quod-node.service
sudo tar -C /var/lib/quod --exclude='.lock' --exclude='.rpc_cookie' --exclude='wallet.qod' \
    -czf "/var/backups/quod-chain-$(date -u +%Y%m%dT%H%M%SZ).tar.gz" .
sudo systemctl start quod-node.service
```
> **Never** back up `wallet.qod` unencrypted or alongside hot server backups; recover wallets exclusively from offline 24-word BIP-39 mnemonics (`quod-cpu keygen <path> --from-mnemonic-file <f>`).

### Intentional Testnet Reset (Between Major Breaking Testnet Iterations)
```bash
sudo systemctl stop quod-node.service
sudo rm -rf /var/lib/quod/chain_*
sudo systemctl start quod-node.service
```
