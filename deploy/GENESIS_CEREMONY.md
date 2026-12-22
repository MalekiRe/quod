# Quod Mainnet Genesis Ceremony, Incident Response & Bug Bounty Runbook

Verifiable multi-party mainnet genesis procedure, post-launch incident response playbook, and live bug bounty policy (Production Readiness Item 29).

---

## 1. Canonical Mainnet Genesis Specification

The current canonical mainnet manifest lives at `genesis/mainnet.json` and is verified deterministically by `src/genesis_config.glorious` (`quod-cpu genesis verify genesis/mainnet.json`):

| Field | Canonical Value (`genesis/mainnet.json`) |
| :--- | :--- |
| `version` | `1` |
| `network_name` | `mainnet` |
| `network_id` | `1364149297` (`0x514f4431` = `"QOD1"`) |
| `decimals` | `18` (`1 QOD = 10^18` atto-QOD, native `u128`) |
| `max_supply` | `1000000000000000000000000000` (`1,000,000,000 QOD`) |
| `fair_launch` | `false` |
| `founder_alloc` | `1000000000000000000000000` (`1,000,000 QOD` = `0.1%` of max supply) |
| `founder_pk` | `ff158c0451598efd5678bbc4b89aa89c083fefe96ecd0f12e6fe4ce57dfa4ffb` |
| `founder_vest_days` | `1460` (4 years linear daily vesting) |
| `founder_vest_interval_blocks` | `1440` (1,440 blocks/day at 60s block cadence) |
| `initial_beacon` | `d2113e735676978dc5318381399171784ed54ae89688ef25e5d19cd650868524` |
| `approved_models[0]` | `Qwen2.5-7B-Instruct-FP8-dynamic` (`143d58ef57dbf480b0112a527545a66cab5c91ea890e32025ab6b968dd56bca4`) |
| `approved_models[1]` | `TinyStories-8M` (`c7b7594def99ac9c8bf7a4c8128f21e192f278195b4246a89dfd0d4b5417b157`) |
| `state_root` | `3dddab44b7a5a9a84f7f87c74a806e514e2e7bd13eb4d18c87091bf5bf301234` |
| `genesis_hash` | `3f01113b8ff6bbe3f3e2471fc5381ca267387ae9d4f974655e5e3426921d9b7e` |

> **Transparency & Immutability Rule:** `genesis/mainnet.json` MUST NEVER be silently mutated. Any pre-mainnet final ceremony that rotates `initial_beacon` (e.g., to bind an unpredictable future external randomness beacon) or regenerates `founder_pk` MUST follow the full multi-party public transcript protocol in §2 below, update the pinned hashes in `deploy/verify-release.sh` and `deploy/build-reproducible.sh` in a single signed commit, and be independently reproduced by every genesis witness.

---

## 2. Verifiable Multi-Party Mainnet Genesis Ceremony

### 2.1 Pre-Ceremony Prerequisites (T-14 Days)
1. **Audit & Testnet Gates Closed:** Both Track A and Track B external security audit final reports published (`deploy/AUDIT_SCOPE.md`); 6-week adversarial public testnet graduated (`deploy/TESTNET_OPERATIONS.md`).
2. **Release Tag Frozen:** Git tag `v1.0.0` created on the audited commit; `deploy/build-reproducible.sh --cpu-only --verify-determinism --tarball` produces bit-identical `quod-cpu` binaries across ≥ 3 independent machines.
3. **Genesis Witness Committee Assembled:** At least **5 independent witnesses** (mix of core maintainers, external audit partners, and independent testnet GPU/seed operators) publish their PGP/minisign/SLH-DSA public keys in advance.

### 2.2 Air-Gapped Key Generation & Custody (Founder Vesting Key)
If generating or verifying the mainnet founder key (`founder_pk`) for a fresh ceremony:
1. Boot a clean, live, network-disconnected (air-gapped) Linux image verified by SHA-256 checksum.
2. Copy the independently verified `quod-cpu` binary via read-only media and check its SHA-256 against `SHA256SUMS`.
3. Generate the encrypted PQ wallet without passing secrets on the command line:
   ```bash
   read -r -s -p "Keystore passphrase: " QUOD_WALLET_PASS; echo
   export QUOD_WALLET_PASS
   ./quod-cpu keygen /run/quod-ceremony/founder.wallet --network mainnet
   unset QUOD_WALLET_PASS
   ```
4. Record the 24-word BIP-39 mnemonic on fire-resistant physical media (Shamir-split `2-of-3` or `3-of-5` across geographically separated custody locations).
5. Export **ONLY** the public `slh_pk` hex and `qod1...` mainnet address onto clean transfer media; power off the air-gapped machine (RAM cleared).

### 2.3 Verifiable Unpredictable `initial_beacon` (Anti-Grinding Protocol)
To prove nobody pre-mined Block `#1` or biased the genesis beacon prior to launch:
1. **T-48h Public Commitment:** Publish the exact ceremony parameters (`git_commit`, `founder_pk`, approved model manifest hashes, and target external randomness anchor — e.g., a future Bitcoin block height `B_anchor` + drand League of Entropy round `R_anchor` scheduled ~2 hours before T-0) along with SHA-256 commitments `H(r_i)` from each of the `N >= 5` witnesses.
2. **T-2h Public Reveal:** Once `B_anchor` has ≥ 6 confirmations and drand round `R_anchor` is published, witnesses publicly reveal `r_1, ..., r_N`.
3. **Deterministic Beacon & Manifest Verification:** Compute the canonical genesis manifest using the public inputs (or verify the frozen `genesis/mainnet.json` if using the committed manifest):
   ```bash
   ./target/bin/quod-cpu genesis verify genesis/mainnet.json
   ```
   Every witness independently checks that:
   - `network_id == 1364149297`
   - `max_supply == 1000000000000000000000000000` (`1,000,000,000 QOD`)
   - `founder_alloc == 1000000000000000000000000` (`0.1%`, `1460` days @ `1440` blocks/day)
   - `approved_models` hashes match the published Safetensors `config.json` + `model.safetensors.index.json` manifests
   - `state_root` and `genesis_hash` match bit-for-bit across all witnesses.

### 2.4 Independent Attestation & Release Signing (T-1h)
Each witness runs:
```bash
./deploy/verify-release.sh \
    --dist-dir dist/quod-1.0.0-<gitsha>-x86_64 \
    --require-manifest \
    --run-tests
```
Each witness produces a detached PGP or minisign signature over `SHA256SUMS` and `genesis/mainnet.json` (`SHA256SUMS.witness-<name>.asc`) and publishes it to the release repository, IPFS/archive mirror, and public announcement channels.

### 2.5 Synchronized T-0 Launch Checklist
1. **T-30m:** Independently operated public relays (`quod-relay.service`, ≥ 5 regions/ASNs) start on `--network mainnet --listen 0.0.0.0:4001` and publish their `iroh1:...` tickets & static IPv4:4001 endpoints.
2. **T-15m:** Seed nodes (`quod-node.service`) verify `genesis/mainnet.json` via `verify-release.sh`, configure `/etc/quod/node.env` with `--network mainnet --seed --advertise <PUBLIC_IP>:4001`, and wait for T-0.
3. **T-0:** Seed nodes and external genesis GPU providers start simultaneously. Operators monitor `quod_chain_height`, `quod_peers_connected`, `quod_active_providers`, and `quod_audits_passed_total` in Grafana (`deploy/grafana/dashboards/quod-testnet.json` template adapted to mainnet targets).
4. **T+1h:** Verify Block `#1`+ propagation, identical `tip_hash` and `state_root` across all independent seeds, and zero `QuodChainHeightDivergence` or `QuodSpotAuditSlashExecuted` alerts.

---

## 3. Security Incident Response Plan

### 3.1 Incident Severity Levels & Response SLAs

| Level | Criteria | Initial Ack | War-Room Assembly | Status Update Cadence |
| :--- | :--- | :---: | :---: | :---: |
| **Sev-1 (Emergency)** | Active consensus split / divergent `state_root`; forged Spot-ZK proof accepted on-chain; unauthorized supply minting; active false-positive slashing of honest providers; widespread remote crash/DoS halting block production. | ≤ 15 min | ≤ 30 min | Every 30 min until mitigated |
| **Sev-2 (High)** | Unexploited Critical/High vulnerability privately reported; single-region relay/seed outage; localized P2P DoS flood; wallet RPC security issue without active exploitation. | ≤ 2 hours | ≤ 4 hours | Every 4 hours |
| **Sev-3 (Medium)** | Non-critical bug in provider tooling, metrics, desktop UI, or minor P2P edge case. | ≤ 24 hours | Next business day | Daily |

### 3.2 War-Room Command Roles
- **Incident Commander (IC):** Owns decision-making, timeline log, and operator coordination; never writes code while serving as IC.
- **Technical Lead:** Leads root-cause reproduction (`attack-test`, `verify-proof`, log/state diffing) and patch engineering.
- **Communications Lead:** Drafts factual operator advisories, coordinates with external seed/provider operators, and publishes the post-mortem.

### 3.3 Containment & Recovery Decision Tree (Sev-1)
1. **Preserve Evidence FIRST:** Before restarting any affected node, capture:
   - `curl -fsS http://127.0.0.1:8545/api/status`
   - `curl -fsS http://127.0.0.1:8545/api/explorer`
   - `curl -fsS http://127.0.0.1:8545/api/gov/audits`
   - `curl -fsS http://127.0.0.1:8545/metrics`
   - `journalctl -u quod-node.service -u quod-provider.service --since "2 hours ago"`
   - Offending serialized proof file (if audit/ZK related), tested locally with `quod-cpu verify-proof <file>`.
2. **Assess Scope:**
   - **Non-consensus bug (P2P DoS, RPC, provider crash):** Ship hotfix binary via `deploy/build-reproducible.sh`, verify via `deploy/verify-release.sh`, notify operators to perform rolling `systemctl restart`.
   - **Consensus / Soundness / Supply bug:** Do NOT push unverified emergency binaries. Reproduce deterministically in a local `attack-test` / `live-testnet` harness, peer-review the minimal fix across ≥ 2 core engineers + external auditor (when available), coordinate an activation height (or BIP-9 `--signal-bits` / explicit hard-fork height if state-breaking), and publish signed `SHA256SUMS`.
3. **Blameless Post-Mortem (Within 72 Hours of Resolution):**
   - Exact UTC timeline, affected commit/release, root cause, affected blocks/providers (if any), permanent regression test added, and preventative action items with owners.

---

## 4. Live Bug Bounty & Responsible Disclosure Program

### 4.1 Reporting Channel
- **Primary encrypted channel:** Publish a dedicated security contact (`security@<quod-domain>` with PGP fingerprint published in `SECURITY.md` + GitHub Private Security Advisories enabled on the canonical repository).
- **Never** open public GitHub issues, Discord/Telegram posts, or PRs containing live exploit PoCs for unpatched vulnerabilities.
- Include in every report: affected commit/binary version, minimal deterministic reproduction steps (ideally a standalone `quod-cpu` test or crafted proof/packet), security impact assessment, and a payout address (`qod1...` or agreed settlement method).

### 4.2 Reward Tiers (Indicative Pre-Mainnet / Mainnet Structure)

Final fiat/QOD caps are funded and published prior to mainnet T-0; payouts scale with exploitability, blast radius, and quality of PoC:

| Severity | Examples in Quod | Target Payout Range |
| :--- | :--- | :--- |
| **Critical** | Forging a passing `binius_cpu_verify` Spot-ZK proof without honest computation; minting QOD above emission schedule / double-spend; remote code execution on `quod-cpu node` or `relay`; stealing private keys remotely; unsealing user prompt plaintext from on-chain data. | Up to **100%** of max pool (high-impact cap, paid promptly upon fix verification) |
| **High** | Triggering false-positive slashing of an honest provider; bypassing commit-then-prove beacon binding, client nullifier single-use, or per-session weight expiry; crashing/OOM-killing public nodes via a single P2P/QUIC/DHT packet; bypassing loopback `Host`/`Origin`/CSRF protections. | **20% – 40%** of max pool |
| **Medium** | Resource exhaustion / asymmetric CPU DoS without crash; eclipse vulnerability requiring moderate resources; non-fatal storage/reorg edge case; minor cryptographic implementation flaw without direct exploit. | **5% – 15%** of max pool |
| **Low** | Defense-in-depth hardening, missing bounds check on unreachable/authenticated paths, informational crypto hygiene. | **1% – 3%** of max pool |

### 4.3 Coordinated Disclosure & Safe Harbor
- **Acknowledgment:** Within 24 hours of encrypted report receipt; technical triage within 72 hours.
- **Embargo Window:** Standard 30-day coordinated disclosure window (accelerated for actively exploited flaws; extended only by mutual agreement for complex consensus upgrades requiring operator rollout).
- **Safe Harbor:** Good-faith security research conducted exclusively against local instances or explicitly designated public testnets — without exfiltrating user data, degrading public service availability, or exploiting mainnet funds — will never be met with legal action. Always test destructive DoS/exploit PoCs locally (`quod-cpu devnet` / `deploy/docker-compose.testnet.yml`) rather than against third-party live nodes.
