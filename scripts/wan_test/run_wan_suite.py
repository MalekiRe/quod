#!/usr/bin/env python3
"""
Quod End-to-End WAN / NAT / Packet-Loss / High-Latency Test Orchestrator.

Runs REAL `quod-cpu node` and `quod-cpu relay` daemons through the rootless
`wan_udp_proxy.py` (`WanFabric`) middlebox and local BEP-5 + BEP-44 Mainline
DHT bootstrap server (`mini_dht.py`), validating four production WAN scenarios:

  Scenario 1: 200ms RTT (+/-40ms jitter) + 5% packet loss + 3% reorder + 1280B MTU
              block sync & mempool transaction gossip across 3 nodes.
  Scenario 2: Symmetric CGNAT (RFC 4787 EDM + APDF; direct UDP blocked both ways)
              forced relay fallback via `quod-cpu relay` + chain & tx convergence.
  Scenario 3: Asymmetric Firewall (PORT_RESTRICTED_CONE) + UDP hole-punching +
              Mainline DHT (BEP-5 + BEP-44) topic discovery with zero `--bootstrap`.
  Scenario 4: Network Partition (100% drop for 15s) -> Heal -> chain convergence
              (identical tip height & SMT state_root across all 3 nodes).

Companion kernel netem/nftables script: `netns_tc_wan.sh` (pass `--netem-script`).
"""

from __future__ import annotations

import argparse
import asyncio
from dataclasses import dataclass, asdict
import http.client
import json
import os
from pathlib import Path
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
from typing import Any, Dict, List, Optional, Set, Tuple

THIS_DIR = Path(__file__).resolve().parent
if str(THIS_DIR) not in sys.path:
    sys.path.insert(0, str(THIS_DIR))

from mini_dht import LocalDhtBootstrapNode  # noqa: E402
from wan_udp_proxy import Addr, NatMode, WanFabric, WanImpairment  # noqa: E402

DEFAULT_QUOD_BIN = Path("/home/malek/Projects/quod/target/bin/quod-cpu")
NETEM_SCRIPT_PATH = THIS_DIR / "netns_tc_wan.sh"


class PortAllocator:
    """Allocates distinct free loopback UDP/TCP ports without reusing within a run."""

    def __init__(self, host: str = "127.0.0.1") -> None:
        self._host = host
        self._used_udp: Set[int] = set()
        self._used_tcp: Set[int] = set()

    def alloc_udp(self) -> int:
        for _ in range(128):
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.bind((self._host, 0))
                port = int(s.getsockname()[1])
            if port not in self._used_udp:
                self._used_udp.add(port)
                return port
        raise RuntimeError("Failed to allocate free UDP port")

    def alloc_tcp(self) -> int:
        for _ in range(128):
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.bind((self._host, 0))
                port = int(s.getsockname()[1])
            if port not in self._used_tcp:
                self._used_tcp.add(port)
                return port
        raise RuntimeError("Failed to allocate free TCP port")


def _http_request_sync(
    rpc_port: int,
    method: str,
    path: str,
    cookie: Optional[str] = None,
    payload: Optional[Dict[str, Any]] = None,
    timeout: float = 15.0,
) -> Tuple[int, Dict[str, Any]]:
    conn = http.client.HTTPConnection("127.0.0.1", rpc_port, timeout=timeout)
    try:
        headers: Dict[str, str] = {"Connection": "close"}
        if cookie:
            headers["X-Quod-Rpc-Cookie"] = cookie
        body_bytes = b""
        if payload is not None:
            body_bytes = json.dumps(payload).encode("utf-8")
            headers["Content-Type"] = "application/json"
            headers["Content-Length"] = str(len(body_bytes))
        conn.request(method, path, body=body_bytes if payload is not None else None, headers=headers)
        resp = conn.getresponse()
        raw = resp.read().decode("utf-8", errors="replace")
        try:
            parsed = json.loads(raw) if raw.strip() else {}
        except json.JSONDecodeError:
            parsed = {"raw": raw}
        return resp.status, parsed
    finally:
        conn.close()


async def http_json(
    rpc_port: int,
    method: str,
    path: str,
    cookie: Optional[str] = None,
    payload: Optional[Dict[str, Any]] = None,
    timeout: float = 15.0,
) -> Tuple[int, Dict[str, Any]]:
    return await asyncio.to_thread(_http_request_sync, rpc_port, method, path, cookie, payload, timeout)


class ManagedQuodProcess:
    """Manages a real `quod-cpu node` or `quod-cpu relay` subprocess with clean SIGTERM teardown."""

    def __init__(
        self,
        name: str,
        cmd: List[str],
        log_path: Path,
        datadir: Optional[Path] = None,
        rpc_port: Optional[int] = None,
        p2p_port: Optional[int] = None,
    ) -> None:
        self.name = name
        self.cmd = cmd
        self.log_path = log_path
        self.datadir = datadir
        self.rpc_port = rpc_port
        self.p2p_port = p2p_port
        self.proc: Optional[subprocess.Popen[bytes]] = None
        self._log_fp: Optional[Any] = None
        self.rpc_cookie: Optional[str] = None
        self.wallet_address: Optional[str] = None

    def start(self) -> None:
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        self._log_fp = open(self.log_path, "wb")
        self.proc = subprocess.Popen(
            self.cmd,
            stdout=self._log_fp,
            stderr=subprocess.STDOUT,
            stdin=subprocess.DEVNULL,
            start_new_session=True,
        )

    def is_alive(self) -> bool:
        return self.proc is not None and self.proc.poll() is None

    def read_log_tail(self, max_chars: int = 1200) -> str:
        try:
            txt = self.log_path.read_text(encoding="utf-8", errors="replace")
            return txt[-max_chars:]
        except OSError:
            return ""

    async def wait_rpc_ready(self, timeout: float = 20.0) -> Dict[str, Any]:
        assert self.rpc_port is not None
        assert self.datadir is not None
        deadline = time.monotonic() + timeout
        cookie_path = self.datadir / ".rpc_cookie"
        last_err = ""
        while time.monotonic() < deadline:
            if not self.is_alive():
                raise RuntimeError(
                    f"Node {self.name} exited early (rc={self.proc.returncode if self.proc else '?'}):\n"
                    f"{self.read_log_tail()}"
                )
            if cookie_path.is_file():
                try:
                    c = cookie_path.read_text(encoding="utf-8").strip()
                    if len(c) == 64:
                        self.rpc_cookie = c
                except OSError:
                    pass
            try:
                status, data = await http_json(self.rpc_port, "GET", "/api/status", timeout=2.0)
                if status == 200 and self.rpc_cookie:
                    return data
            except Exception as exc:
                last_err = str(exc)
            await asyncio.sleep(0.15)
        raise TimeoutError(
            f"Node {self.name} RPC :{self.rpc_port} not ready after {timeout}s ({last_err}):\n"
            f"{self.read_log_tail()}"
        )

    async def get_status(self) -> Dict[str, Any]:
        assert self.rpc_port is not None
        code, data = await http_json(self.rpc_port, "GET", "/api/status")
        if code != 200:
            raise RuntimeError(f"{self.name} GET /api/status failed ({code}): {data}")
        return data

    async def create_wallet(self, label: str, password: str) -> str:
        assert self.rpc_port is not None and self.rpc_cookie is not None
        code, gen = await http_json(
            self.rpc_port,
            "POST",
            "/api/wallet/generate",
            cookie=self.rpc_cookie,
            payload={"network": "testnet"},
        )
        if code != 200 or "mnemonic" not in gen:
            raise RuntimeError(f"{self.name} wallet/generate failed ({code}): {gen}")
        mnemonic = gen["mnemonic"]
        code, created = await http_json(
            self.rpc_port,
            "POST",
            "/api/wallet/create",
            cookie=self.rpc_cookie,
            payload={
                "mnemonic": mnemonic,
                "password": password,
                "network": "testnet",
                "label": label,
                "force_overwrite": True,
                "remember_keyring": False,
            },
        )
        if code != 200 or "wallet" not in created:
            raise RuntimeError(f"{self.name} wallet/create failed ({code}): {created}")
        addr = str(created["wallet"]["address"])
        self.wallet_address = addr
        return addr

    async def enable_auto_provide(self, model: str = "TinyStories-8M") -> Dict[str, Any]:
        assert self.rpc_port is not None and self.rpc_cookie is not None
        code, resp = await http_json(
            self.rpc_port,
            "POST",
            "/api/provide/auto",
            cookie=self.rpc_cookie,
            payload={"enabled": True, "model": model},
        )
        if code != 200:
            raise RuntimeError(f"{self.name} provide/auto failed ({code}): {resp}")
        return resp

    async def get_liquid_atto(self) -> int:
        assert self.rpc_port is not None and self.rpc_cookie is not None
        code, resp = await http_json(
            self.rpc_port, "GET", "/api/wallet/balances", cookie=self.rpc_cookie
        )
        if code != 200:
            raise RuntimeError(f"{self.name} wallet/balances failed ({code}): {resp}")
        return int(resp.get("liquid_unlocked_atto", "0"))

    async def send_tx(self, to_address: str, amount: str, fee: str = "1", memo: str = "") -> Dict[str, Any]:
        assert self.rpc_port is not None and self.rpc_cookie is not None
        code, resp = await http_json(
            self.rpc_port,
            "POST",
            "/api/tx/send",
            cookie=self.rpc_cookie,
            payload={"to_address": to_address, "amount": amount, "fee": fee, "memo": memo},
        )
        if code != 200:
            raise RuntimeError(f"{self.name} tx/send failed ({code}): {resp}")
        return resp

    async def stop(self, graceful_timeout: float = 5.0) -> None:
        if self.proc is not None and self.proc.poll() is None:
            try:
                self.proc.send_signal(signal.SIGTERM)
            except OSError:
                pass
            deadline = time.monotonic() + graceful_timeout
            while self.proc.poll() is None and time.monotonic() < deadline:
                await asyncio.sleep(0.05)
            if self.proc.poll() is None:
                try:
                    self.proc.kill()
                except OSError:
                    pass
                try:
                    self.proc.wait(timeout=2.0)
                except subprocess.TimeoutExpired:
                    pass
        if self._log_fp is not None:
            try:
                self._log_fp.close()
            except OSError:
                pass
            self._log_fp = None


@dataclass
class ScenarioResult:
    scenario: int
    name: str
    passed: bool
    duration_sec: float
    details: Dict[str, Any]
    proxy_stats: Dict[str, int]
    error: str = ""


def _resolve_ui_dir(quod_bin: Path) -> Optional[Path]:
    for cand in (
        quod_bin.parent.parent.parent / "wallet-app" / "ui",
        Path("/home/malek/Projects/quod/wallet-app/ui"),
        Path.cwd() / "wallet-app" / "ui",
    ):
        if (cand / "index.html").is_file():
            return cand
    return None


def _build_node_cmd(
    quod_bin: Path,
    p2p_port: int,
    advertise_addr: Addr,
    rpc_port: int,
    datadir: Path,
    ui_dir: Optional[Path],
    bootstrap: Optional[List[str]] = None,
    seed_mode: bool = False,
    enable_dht: bool = False,
    dht_bootstrap: Optional[List[str]] = None,
    block_interval_secs: int = 0,
) -> List[str]:
    cmd = [
        str(quod_bin),
        "node",
        "--network",
        "testnet",
        "--p2p",
        f"127.0.0.1:{p2p_port}",
        "--advertise",
        f"{advertise_addr[0]}:{advertise_addr[1]}",
        "--rpc",
        f"127.0.0.1:{rpc_port}",
        "--datadir",
        str(datadir),
        "--block-interval-secs",
        str(block_interval_secs),
        "--quiet",
    ]
    if ui_dir is not None:
        cmd.extend(["--ui-dir", str(ui_dir)])
    if seed_mode:
        cmd.append("--seed")
    if enable_dht:
        cmd.append("--dht")
        for db in dht_bootstrap or []:
            cmd.extend(["--dht-bootstrap", db])
    else:
        cmd.append("--no-dht")
    for bt in bootstrap or []:
        cmd.extend(["--bootstrap", bt])
    return cmd


async def wait_for_height(node: ManagedQuodProcess, min_height: int, timeout: float) -> Dict[str, Any]:
    deadline = time.monotonic() + timeout
    last: Dict[str, Any] = {}
    while time.monotonic() < deadline:
        last = await node.get_status()
        if int(last.get("height", 0)) >= min_height:
            return last
        await asyncio.sleep(0.25)
    raise TimeoutError(
        f"{node.name} did not reach height >= {min_height} within {timeout}s (last={last})"
    )


async def wait_for_peers(node: ManagedQuodProcess, min_peers: int, timeout: float) -> Dict[str, Any]:
    deadline = time.monotonic() + timeout
    last: Dict[str, Any] = {}
    while time.monotonic() < deadline:
        last = await node.get_status()
        if int(last.get("peers_connected", 0)) >= min_peers:
            return last
        await asyncio.sleep(0.25)
    raise TimeoutError(
        f"{node.name} did not reach peers_connected >= {min_peers} within {timeout}s (last={last})"
    )


async def wait_for_convergence(
    nodes: List[ManagedQuodProcess], min_height: int, timeout: float
) -> Tuple[int, str]:
    deadline = time.monotonic() + timeout
    last_snap: List[Tuple[str, int, str, int]] = []
    while time.monotonic() < deadline:
        statuses = [await n.get_status() for n in nodes]
        last_snap = [
            (
                n.name,
                int(s.get("height", -1)),
                str(s.get("state_root", "")),
                int(s.get("peers_connected", 0)),
            )
            for n, s in zip(nodes, statuses)
        ]
        heights = {h for _, h, _, _ in last_snap}
        roots = {r for _, _, r, _ in last_snap}
        if len(heights) == 1 and len(roots) == 1:
            h = next(iter(heights))
            r = next(iter(roots))
            if h >= min_height and len(r) == 64:
                return h, r
        await asyncio.sleep(0.3)
    raise TimeoutError(
        f"Nodes failed to converge (min_height={min_height}) within {timeout}s: {last_snap}"
    )


async def wait_for_balance(
    node: ManagedQuodProcess, min_atto: int, timeout: float
) -> int:
    deadline = time.monotonic() + timeout
    last = 0
    while time.monotonic() < deadline:
        last = await node.get_liquid_atto()
        if last >= min_atto:
            return last
        await asyncio.sleep(0.3)
    raise TimeoutError(
        f"{node.name} balance did not reach >= {min_atto} atto within {timeout}s (last={last})"
    )


# =============================================================================
# Scenario 1: 200ms RTT (+/-40ms jitter) + 5% Loss Block Sync & Tx Gossip
# =============================================================================


async def run_scenario_1(
    quod_bin: Path,
    workdir: Path,
    seed: int,
    timeout: float,
    rtt_ms: Optional[float] = None,
    jitter_ms: Optional[float] = None,
    loss_rate: Optional[float] = None,
) -> ScenarioResult:
    t0 = time.monotonic()
    pa = PortAllocator()
    ui_dir = _resolve_ui_dir(quod_bin)
    eff_rtt = 200.0 if rtt_ms is None else rtt_ms
    eff_jitter = 40.0 if jitter_ms is None else jitter_ms
    eff_loss = 0.05 if loss_rate is None else loss_rate
    sc1_name = (
        f"{eff_rtt:g}ms RTT +/-{eff_jitter:g}ms jitter + {eff_loss * 100:g}% loss "
        "3-node block sync & tx gossip"
    )
    imp = WanImpairment.from_rtt(
        rtt_ms=eff_rtt,
        rtt_jitter_ms=eff_jitter,
        loss_rate=eff_loss,
        reorder_rate=0.03 if eff_loss > 0.0 else 0.0,
        reorder_delay_ms=25.0,
        duplicate_rate=0.01 if eff_loss > 0.0 else 0.0,
        mtu_bytes=1280,
        bandwidth_mbps=20.0,
    )
    fabric = WanFabric(default_impairment=imp, seed=seed)
    procs: List[ManagedQuodProcess] = []
    try:
        await fabric.start()
        p1, p2, p3 = pa.alloc_udp(), pa.alloc_udp(), pa.alloc_udp()
        r1, r2, r3 = pa.alloc_tcp(), pa.alloc_tcp(), pa.alloc_tcp()

        w1 = await fabric.register_node("n1", ("127.0.0.1", p1), NatMode.OPEN)
        w2 = await fabric.register_node("n2", ("127.0.0.1", p2), NatMode.OPEN)
        w3 = await fabric.register_node("n3", ("127.0.0.1", p3), NatMode.OPEN)

        d1, d2, d3 = workdir / "s1_n1", workdir / "s1_n2", workdir / "s1_n3"
        n1 = ManagedQuodProcess(
            "s1-n1",
            _build_node_cmd(quod_bin, p1, w1, r1, d1, ui_dir, seed_mode=True, block_interval_secs=2),
            workdir / "s1_n1.log",
            datadir=d1,
            rpc_port=r1,
            p2p_port=p1,
        )
        n2 = ManagedQuodProcess(
            "s1-n2",
            _build_node_cmd(quod_bin, p2, w2, r2, d2, ui_dir, bootstrap=[f"{w1[0]}:{w1[1]}"]),
            workdir / "s1_n2.log",
            datadir=d2,
            rpc_port=r2,
            p2p_port=p2,
        )
        n3 = ManagedQuodProcess(
            "s1-n3",
            _build_node_cmd(quod_bin, p3, w3, r3, d3, ui_dir, bootstrap=[f"{w1[0]}:{w1[1]}"]),
            workdir / "s1_n3.log",
            datadir=d3,
            rpc_port=r3,
            p2p_port=p3,
        )
        procs = [n1, n2, n3]
        n1.start()
        await n1.wait_rpc_ready(timeout=20.0)
        await n1.create_wallet("S1-Proposer", "WanSuitePass1!")
        await n1.enable_auto_provide("TinyStories-8M")
        await wait_for_height(n1, 2, timeout=min(timeout, 25.0))

        n2.start()
        n3.start()
        await asyncio.gather(n2.wait_rpc_ready(20.0), n3.wait_rpc_ready(20.0))
        addr2 = await n2.create_wallet("S1-Peer2", "WanSuitePass2!")
        addr3 = await n3.create_wallet("S1-Peer3", "WanSuitePass3!")

        h_sync, sr_sync = await wait_for_convergence([n1, n2, n3], min_height=2, timeout=timeout)

        # Tx gossip under 200ms RTT + 5% loss: N1 funds N3 (50 quods), then non-proposer N3 -> N2 (10 quods)
        await n1.send_tx(addr3, "50", fee="1", memo="wan-s1-fund-n3")
        bal3 = await wait_for_balance(n3, 50 * 10**18, timeout=timeout)
        await n3.send_tx(addr2, "10", fee="1", memo="wan-s1-gossip-n3-to-n2")
        bal2 = await wait_for_balance(n2, 10 * 10**18, timeout=timeout)

        s1_tip = int((await n1.get_status())["height"])
        h_final, sr_final = await wait_for_convergence([n1, n2, n3], min_height=s1_tip, timeout=timeout)

        stats = fabric.stats.snapshot()
        if stats["delayed"] == 0:
            raise AssertionError(f"Expected real WAN delay, got stats={stats}")
        if eff_loss > 0.0 and stats["dropped_by_loss"] == 0:
            raise AssertionError(f"Expected real WAN packet loss at loss_rate={eff_loss}, got stats={stats}")

        return ScenarioResult(
            scenario=1,
            name=sc1_name,
            passed=True,
            duration_sec=round(time.monotonic() - t0, 2),
            details={
                "initial_sync_height": h_sync,
                "final_height": h_final,
                "state_root": sr_final,
                "n3_funded_atto": str(bal3),
                "n2_gossip_received_atto": str(bal2),
            },
            proxy_stats=stats,
        )
    except Exception as exc:
        return ScenarioResult(
            scenario=1,
            name=sc1_name,
            passed=False,
            duration_sec=round(time.monotonic() - t0, 2),
            details={},
            proxy_stats=fabric.stats.snapshot(),
            error=str(exc),
        )
    finally:
        for pr in procs:
            await pr.stop()
        await fabric.stop()


# =============================================================================
# Scenario 2: Symmetric CGNAT (Direct UDP Blocked) -> Forced Relay Fallback
# =============================================================================


async def run_scenario_2(
    quod_bin: Path, workdir: Path, seed: int, timeout: float
) -> ScenarioResult:
    t0 = time.monotonic()
    pa = PortAllocator()
    ui_dir = _resolve_ui_dir(quod_bin)
    # Realistic WAN latency + MTU clamping; stateless relay does not serve historical GETDATA,
    # so loss=0.0 isolates deterministic Symmetric CGNAT blocking + live relay fallback.
    imp = WanImpairment.from_rtt(
        rtt_ms=80.0,
        rtt_jitter_ms=16.0,
        loss_rate=0.0,
        mtu_bytes=1280,
        bandwidth_mbps=20.0,
    )
    fabric = WanFabric(default_impairment=imp, seed=seed)
    procs: List[ManagedQuodProcess] = []
    try:
        await fabric.start()
        p_relay, p1, p2 = pa.alloc_udp(), pa.alloc_udp(), pa.alloc_udp()
        r1, r2 = pa.alloc_tcp(), pa.alloc_tcp()

        w_relay = await fabric.register_node("relay", ("127.0.0.1", p_relay), NatMode.OPEN)
        w1 = await fabric.register_node("n1", ("127.0.0.1", p1), NatMode.SYMMETRIC_CGNAT)
        w2 = await fabric.register_node("n2", ("127.0.0.1", p2), NatMode.SYMMETRIC_CGNAT)

        relay_proc = ManagedQuodProcess(
            "s2-relay",
            [
                str(quod_bin),
                "relay",
                "--listen",
                f"127.0.0.1:{p_relay}",
                "--network",
                "testnet",
                "--quiet",
            ],
            workdir / "s2_relay.log",
            p2p_port=p_relay,
        )
        d1, d2 = workdir / "s2_n1", workdir / "s2_n2"
        n1 = ManagedQuodProcess(
            "s2-n1",
            _build_node_cmd(
                quod_bin,
                p1,
                w1,
                r1,
                d1,
                ui_dir,
                bootstrap=[f"{w_relay[0]}:{w_relay[1]}"],
                block_interval_secs=2,
            ),
            workdir / "s2_n1.log",
            datadir=d1,
            rpc_port=r1,
            p2p_port=p1,
        )
        n2 = ManagedQuodProcess(
            "s2-n2",
            _build_node_cmd(
                quod_bin,
                p2,
                w2,
                r2,
                d2,
                ui_dir,
                bootstrap=[f"{w_relay[0]}:{w_relay[1]}"],
                block_interval_secs=0,
            ),
            workdir / "s2_n2.log",
            datadir=d2,
            rpc_port=r2,
            p2p_port=p2,
        )
        procs = [relay_proc, n1, n2]
        relay_proc.start()
        await asyncio.sleep(0.5)
        if not relay_proc.is_alive():
            raise RuntimeError(f"quod-cpu relay exited early:\n{relay_proc.read_log_tail()}")

        n1.start()
        n2.start()
        await asyncio.gather(n1.wait_rpc_ready(20.0), n2.wait_rpc_ready(20.0))
        await n1.create_wallet("S2-CGNAT-Proposer", "WanSuitePass1!")
        addr2 = await n2.create_wallet("S2-CGNAT-Peer", "WanSuitePass2!")

        # Wait for BOTH CGNAT-isolated nodes to authenticate with the public relay
        await asyncio.gather(
            wait_for_peers(n1, 1, timeout=20.0),
            wait_for_peers(n2, 1, timeout=20.0),
        )

        # Explicitly verify unsolicited direct probes to both CGNAT WAN ports & CGNAT external ports are dropped!
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
            probe.sendto(b"QUODPING" + b"\x00" * 248, w1)
            probe.sendto(b"QUODPING" + b"\x00" * 248, w2)
            for ext_addr in fabric.get_cgnat_external_addrs("n1").values():
                probe.sendto(b"QUODPING" + b"\x00" * 248, ext_addr)
            for ext_addr in fabric.get_cgnat_external_addrs("n2").values():
                probe.sendto(b"QUODPING" + b"\x00" * 248, ext_addr)
        await asyncio.sleep(0.25)

        # Start Auto-Provide on N1 AFTER both nodes are authenticated to the relay so
        # MSG_P2P_POR_REG + live MSG_P2P_BLOCKs traverse the relay to N2!
        await n1.enable_auto_provide("TinyStories-8M")
        h_conv, sr_conv = await wait_for_convergence([n1, n2], min_height=3, timeout=timeout)

        # Send a transaction N1 -> N2 through the relay and verify confirmation on N2
        await n1.send_tx(addr2, "25", fee="1", memo="wan-s2-cgnat-relayed-tx")
        bal2 = await wait_for_balance(n2, 25 * 10**18, timeout=timeout)
        h_final, sr_final = await wait_for_convergence([n1, n2], min_height=h_conv + 1, timeout=timeout)

        s1_st = await n1.get_status()
        s2_st = await n2.get_status()
        stats = fabric.stats.snapshot()

        if stats["nat_mappings_created"] < 2:
            raise AssertionError(f"Expected >= 2 symmetric CGNAT mappings, got {stats}")
        if stats["dropped_by_nat"] == 0:
            raise AssertionError(f"Expected Symmetric CGNAT to block direct UDP, got {stats}")
        if int(s1_st["peers_connected"]) != 1 or int(s2_st["peers_connected"]) != 1:
            raise AssertionError(
                f"Expected relay-only peers_connected==1 on both CGNAT nodes, got "
                f"n1={s1_st['peers_connected']} n2={s2_st['peers_connected']}"
            )

        return ScenarioResult(
            scenario=2,
            name="Symmetric CGNAT forced relay fallback via quod-cpu relay + convergence",
            passed=True,
            duration_sec=round(time.monotonic() - t0, 2),
            details={
                "converged_height": h_final,
                "state_root": sr_final,
                "n1_peers_connected": int(s1_st["peers_connected"]),
                "n2_peers_connected": int(s2_st["peers_connected"]),
                "n2_relayed_tx_atto": str(bal2),
                "cgnat_n1_mappings": len(fabric.get_cgnat_external_addrs("n1")),
                "cgnat_n2_mappings": len(fabric.get_cgnat_external_addrs("n2")),
            },
            proxy_stats=stats,
        )
    except Exception as exc:
        return ScenarioResult(
            scenario=2,
            name="Symmetric CGNAT forced relay fallback via quod-cpu relay + convergence",
            passed=False,
            duration_sec=round(time.monotonic() - t0, 2),
            details={},
            proxy_stats=fabric.stats.snapshot(),
            error=str(exc),
        )
    finally:
        for pr in procs:
            await pr.stop()
        await fabric.stop()


# =============================================================================
# Scenario 3: Asymmetric Firewall + UDP Hole-Punching + Mainline DHT Discovery
# =============================================================================


async def run_scenario_3(
    quod_bin: Path,
    workdir: Path,
    seed: int,
    timeout: float,
    loss_rate: Optional[float] = None,
) -> ScenarioResult:
    t0 = time.monotonic()
    pa = PortAllocator()
    ui_dir = _resolve_ui_dir(quod_bin)
    eff_loss = 0.03 if loss_rate is None else loss_rate
    # P2P WAN impairment between nodes: 120ms RTT +/- 20ms jitter + 3% loss + 1280B MTU
    p2p_imp = WanImpairment.from_rtt(
        rtt_ms=120.0,
        rtt_jitter_ms=20.0,
        loss_rate=eff_loss,
        mtu_bytes=1280,
    )
    # DHT RPC link kept within dht_tracker's 150ms per-query UDP read timeout
    dht_imp = WanImpairment.from_rtt(
        rtt_ms=30.0,
        rtt_jitter_ms=6.0,
        loss_rate=0.0,
        mtu_bytes=1280,
    )
    fabric = WanFabric(default_impairment=p2p_imp, seed=seed)
    dht = LocalDhtBootstrapNode(bind_addr=("127.0.0.1", 0))
    procs: List[ManagedQuodProcess] = []
    try:
        dht_real = await dht.start()
        await fabric.start()

        p1, p2 = pa.alloc_udp(), pa.alloc_udp()
        r1, r2 = pa.alloc_tcp(), pa.alloc_tcp()

        w_dht = await fabric.register_node("dht", dht_real, NatMode.OPEN)
        w1 = await fabric.register_node("n1", ("127.0.0.1", p1), NatMode.OPEN)
        # Node 2 is behind an asymmetric PORT_RESTRICTED_CONE firewall (drops unsolicited inbound!)
        w2 = await fabric.register_node("n2", ("127.0.0.1", p2), NatMode.PORT_RESTRICTED_CONE)

        fabric.set_link_impairment("transient", "dht", dht_imp, bidirectional=True)
        fabric.set_link_impairment("n1", "dht", dht_imp, bidirectional=True)
        fabric.set_link_impairment("n2", "dht", dht_imp, bidirectional=True)

        d1, d2 = workdir / "s3_n1", workdir / "s3_n2"
        n1 = ManagedQuodProcess(
            "s3-n1",
            _build_node_cmd(
                quod_bin,
                p1,
                w1,
                r1,
                d1,
                ui_dir,
                seed_mode=True,
                enable_dht=True,
                dht_bootstrap=[f"{w_dht[0]}:{w_dht[1]}"],
                block_interval_secs=2,
            ),
            workdir / "s3_n1.log",
            datadir=d1,
            rpc_port=r1,
            p2p_port=p1,
        )
        # Node 2 has ZERO `--bootstrap` peers — MUST discover Node 1 via Mainline DHT and punch out!
        n2 = ManagedQuodProcess(
            "s3-n2",
            _build_node_cmd(
                quod_bin,
                p2,
                w2,
                r2,
                d2,
                ui_dir,
                bootstrap=None,
                enable_dht=True,
                dht_bootstrap=[f"{w_dht[0]}:{w_dht[1]}"],
                block_interval_secs=0,
            ),
            workdir / "s3_n2.log",
            datadir=d2,
            rpc_port=r2,
            p2p_port=p2,
        )
        procs = [n1, n2]
        n1.start()
        await n1.wait_rpc_ready(20.0)
        await n1.create_wallet("S3-DHT-Proposer", "WanSuitePass1!")
        await n1.enable_auto_provide("TinyStories-8M")
        await wait_for_height(n1, 2, timeout=25.0)

        # Wait for N1's background DHT worker (fires at t=5s) to publish to our local DHT
        dht_pub_deadline = time.monotonic() + 25.0
        while time.monotonic() < dht_pub_deadline:
            if dht.stats.announce_peer_queries >= 1 and dht.stats.bep44_put_accepted >= 1:
                break
            await asyncio.sleep(0.25)
        if dht.stats.announce_peer_queries == 0 or dht.stats.bep44_put_accepted == 0:
            raise TimeoutError(
                f"N1 did not publish BEP-5 + BEP-44 records to local DHT: {dht.stats.snapshot()}"
            )

        # Start N2 behind asymmetric firewall with NO bootstrap peers
        n2.start()
        await n2.wait_rpc_ready(20.0)
        await n2.create_wallet("S3-Firewalled-Peer", "WanSuitePass2!")

        # Prove unsolicited inbound UDP to N2's asymmetric firewall is DROPPED before hole-punch!
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as unsol:
            for _ in range(4):
                unsol.sendto(b"QUODPING" + b"\x00" * 248, w2)
        await asyncio.sleep(0.25)
        drops_before_punch = fabric.stats.dropped_by_nat
        if drops_before_punch < 4:
            raise AssertionError(
                f"Expected asymmetric firewall to drop >= 4 unsolicited packets, got {drops_before_punch}"
            )

        # Now N2's background DHT worker discovers N1 via BEP-5/BEP-44, initiates outbound UDP
        # to N1 (punching N2's PORT_RESTRICTED_CONE pinhole!), and syncs N1's chain!
        h_conv, sr_conv = await wait_for_convergence([n1, n2], min_height=2, timeout=timeout)

        return ScenarioResult(
            scenario=3,
            name="Asymmetric firewall + UDP hole-punching + Mainline DHT topic discovery",
            passed=True,
            duration_sec=round(time.monotonic() - t0, 2),
            details={
                "converged_height": h_conv,
                "state_root": sr_conv,
                "unsolicited_inbound_dropped_before_punch": drops_before_punch,
                "dht_stats": dht.stats.snapshot(),
            },
            proxy_stats=fabric.stats.snapshot(),
        )
    except Exception as exc:
        return ScenarioResult(
            scenario=3,
            name="Asymmetric firewall + UDP hole-punching + Mainline DHT topic discovery",
            passed=False,
            duration_sec=round(time.monotonic() - t0, 2),
            details={"dht_stats": dht.stats.snapshot()},
            proxy_stats=fabric.stats.snapshot(),
            error=str(exc),
        )
    finally:
        for pr in procs:
            await pr.stop()
        await fabric.stop()
        await dht.stop()


# =============================================================================
# Scenario 4: Network Partition (100% Drop for 15s) -> Heal -> Convergence
# =============================================================================


async def run_scenario_4(
    quod_bin: Path,
    workdir: Path,
    seed: int,
    timeout: float,
    partition_secs: float,
    loss_rate: Optional[float] = None,
) -> ScenarioResult:
    t0 = time.monotonic()
    pa = PortAllocator()
    ui_dir = _resolve_ui_dir(quod_bin)
    eff_loss = 0.03 if loss_rate is None else loss_rate
    imp = WanImpairment.from_rtt(
        rtt_ms=100.0,
        rtt_jitter_ms=20.0,
        loss_rate=eff_loss,
        reorder_rate=0.02 if eff_loss > 0.0 else 0.0,
        mtu_bytes=1280,
    )
    fabric = WanFabric(default_impairment=imp, seed=seed)
    procs: List[ManagedQuodProcess] = []
    try:
        await fabric.start()
        p1, p2, p3 = pa.alloc_udp(), pa.alloc_udp(), pa.alloc_udp()
        r1, r2, r3 = pa.alloc_tcp(), pa.alloc_tcp(), pa.alloc_tcp()

        w1 = await fabric.register_node("n1", ("127.0.0.1", p1), NatMode.OPEN)
        w2 = await fabric.register_node("n2", ("127.0.0.1", p2), NatMode.OPEN)
        w3 = await fabric.register_node("n3", ("127.0.0.1", p3), NatMode.OPEN)

        d1, d2, d3 = workdir / "s4_n1", workdir / "s4_n2", workdir / "s4_n3"
        n1 = ManagedQuodProcess(
            "s4-n1",
            _build_node_cmd(quod_bin, p1, w1, r1, d1, ui_dir, seed_mode=True, block_interval_secs=2),
            workdir / "s4_n1.log",
            datadir=d1,
            rpc_port=r1,
            p2p_port=p1,
        )
        n2 = ManagedQuodProcess(
            "s4-n2",
            _build_node_cmd(quod_bin, p2, w2, r2, d2, ui_dir, bootstrap=[f"{w1[0]}:{w1[1]}"]),
            workdir / "s4_n2.log",
            datadir=d2,
            rpc_port=r2,
            p2p_port=p2,
        )
        n3 = ManagedQuodProcess(
            "s4-n3",
            _build_node_cmd(quod_bin, p3, w3, r3, d3, ui_dir, bootstrap=[f"{w1[0]}:{w1[1]}"]),
            workdir / "s4_n3.log",
            datadir=d3,
            rpc_port=r3,
            p2p_port=p3,
        )
        procs = [n1, n2, n3]
        n1.start()
        await n1.wait_rpc_ready(20.0)
        await n1.create_wallet("S4-Proposer", "WanSuitePass1!")
        await n1.enable_auto_provide("TinyStories-8M")
        await wait_for_height(n1, 2, timeout=25.0)

        n2.start()
        n3.start()
        await asyncio.gather(n2.wait_rpc_ready(20.0), n3.wait_rpc_ready(20.0))
        await n2.create_wallet("S4-Peer2", "WanSuitePass2!")
        await n3.create_wallet("S4-PartitionedPeer3", "WanSuitePass3!")

        h_pre, sr_pre = await wait_for_convergence([n1, n2, n3], min_height=2, timeout=timeout)

        # Inject 100% network partition isolating n3 from {n1, n2} for `partition_secs` (default 15s)
        fabric.set_partition(["n3"], ["n1", "n2"], partitioned=True)
        await asyncio.sleep(partition_secs)

        st1_mid = await n1.get_status()
        st2_mid = await n2.get_status()
        st3_mid = await n3.get_status()
        h1_mid = int(st1_mid["height"])
        h2_mid = int(st2_mid["height"])
        h3_mid = int(st3_mid["height"])
        part_drops = fabric.stats.dropped_by_partition

        if part_drops == 0:
            raise AssertionError("Expected dropped_by_partition > 0 during 100% network partition")
        if h1_mid <= h3_mid + 2:
            raise AssertionError(
                f"Expected n1 to advance >2 blocks ahead of partitioned n3: h1={h1_mid}, h3={h3_mid}"
            )
        if h2_mid <= h3_mid:
            raise AssertionError(
                f"Expected unpartitioned n2 to advance ahead of n3: h2={h2_mid}, h3={h3_mid}"
            )

        # Heal the partition and verify full chain convergence (same tip height & SMT state_root!)
        fabric.set_partition(["n3"], ["n1", "n2"], partitioned=False)
        h_healed, sr_healed = await wait_for_convergence(
            [n1, n2, n3], min_height=h1_mid + 1, timeout=timeout
        )

        return ScenarioResult(
            scenario=4,
            name=f"Network partition (100% drop for {partition_secs:.0f}s) -> heal -> convergence",
            passed=True,
            duration_sec=round(time.monotonic() - t0, 2),
            details={
                "pre_partition_height": h_pre,
                "pre_partition_state_root": sr_pre,
                "mid_partition_heights": {"n1": h1_mid, "n2": h2_mid, "n3": h3_mid},
                "dropped_during_partition": part_drops,
                "post_heal_height": h_healed,
                "post_heal_state_root": sr_healed,
            },
            proxy_stats=fabric.stats.snapshot(),
        )
    except Exception as exc:
        return ScenarioResult(
            scenario=4,
            name=f"Network partition (100% drop for {partition_secs:.0f}s) -> heal -> convergence",
            passed=False,
            duration_sec=round(time.monotonic() - t0, 2),
            details={},
            proxy_stats=fabric.stats.snapshot(),
            error=str(exc),
        )
    finally:
        for pr in procs:
            await pr.stop()
        await fabric.stop()


async def run_all(args: argparse.Namespace) -> int:
    if args.netem_script:
        print(f"Kernel netns + tc netem + nftables CGNAT companion script: {NETEM_SCRIPT_PATH}")
        if not NETEM_SCRIPT_PATH.is_file():
            print(f"[ERROR] Missing companion script: {NETEM_SCRIPT_PATH}", file=sys.stderr)
            return 1
        print(f"Usage: sudo bash {NETEM_SCRIPT_PATH} {{setup|partition|heal|status|run-guide|teardown}}")
        return 0

    quod_bin = Path(args.bin).resolve()
    if not quod_bin.is_file() or not os.access(quod_bin, os.X_OK):
        print(f"[ERROR] quod-cpu binary not found or not executable: {quod_bin}", file=sys.stderr)
        return 1

    selected = [int(x.strip()) for x in args.scenarios.split(",") if x.strip()]
    for s in selected:
        if s not in (1, 2, 3, 4):
            print(f"[ERROR] Unknown scenario id: {s} (valid: 1,2,3,4)", file=sys.stderr)
            return 1

    workdir = Path(tempfile.mkdtemp(prefix="quod-wan-suite-"))
    results: List[ScenarioResult] = []
    try:
        print("========================================================================")
        print("  QUOD END-TO-END WAN / NAT / PACKET-LOSS / PARTITION TEST SUITE")
        print(f"  Binary    : {quod_bin}")
        print(f"  Scenarios : {selected} | Seed: {args.seed} | Workdir: {workdir}")
        print("========================================================================")

        for idx, sid in enumerate(selected):
            sc_seed = args.seed + sid * 100
            if sid == 1:
                res = await run_scenario_1(
                    quod_bin,
                    workdir,
                    sc_seed,
                    args.timeout,
                    rtt_ms=args.rtt_ms,
                    jitter_ms=args.jitter_ms,
                    loss_rate=args.loss_rate,
                )
            elif sid == 2:
                res = await run_scenario_2(quod_bin, workdir, sc_seed, args.timeout)
            elif sid == 3:
                res = await run_scenario_3(
                    quod_bin, workdir, sc_seed, args.timeout, loss_rate=args.loss_rate
                )
            else:
                res = await run_scenario_4(
                    quod_bin,
                    workdir,
                    sc_seed,
                    args.timeout,
                    args.partition_secs,
                    loss_rate=args.loss_rate,
                )
            results.append(res)
            tag = "PASS" if res.passed else "FAIL"
            print(f"  [{tag}] Scenario {res.scenario}: {res.name} ({res.duration_sec:.2f}s)")
            if res.passed:
                print(f"         details={json.dumps(res.details)}")
                print(f"         proxy_stats={json.dumps(res.proxy_stats)}")
            else:
                print(f"         ERROR: {res.error}", file=sys.stderr)
                print(f"         proxy_stats={json.dumps(res.proxy_stats)}", file=sys.stderr)

        report = {
            "binary": str(quod_bin),
            "seed": args.seed,
            "all_passed": all(r.passed for r in results),
            "results": [asdict(r) for r in results],
        }
        if args.json_report:
            Path(args.json_report).write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

        passed_n = sum(1 for r in results if r.passed)
        print("========================================================================")
        print(f"  SUMMARY: {passed_n}/{len(results)} WAN scenarios passed")
        print("========================================================================")
        return 0 if passed_n == len(results) else 1
    finally:
        if not args.keep_temp:
            shutil.rmtree(workdir, ignore_errors=True)
        else:
            print(f"  [INFO] Retained temp directory (--keep-temp): {workdir}")


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Quod end-to-end WAN / NAT / CGNAT / DHT / partition test suite"
    )
    parser.add_argument(
        "--bin",
        default=str(DEFAULT_QUOD_BIN),
        help=f"Path to quod-cpu binary (default: {DEFAULT_QUOD_BIN})",
    )
    parser.add_argument(
        "--scenarios",
        default="1,2,3,4",
        help="Comma-separated scenario IDs to run (default: 1,2,3,4)",
    )
    parser.add_argument("--seed", type=int, default=42, help="Deterministic RNG seed (default: 42)")
    parser.add_argument(
        "--timeout",
        type=float,
        default=60.0,
        help="Per-phase convergence timeout in seconds (default: 60)",
    )
    parser.add_argument(
        "--partition-secs",
        type=float,
        default=15.0,
        help="Duration of Scenario 4 100%% network partition in seconds (default: 15)",
    )
    parser.add_argument(
        "--rtt-ms",
        type=float,
        default=None,
        help="Optional override for Scenario 1 RTT in ms (default: 200.0)",
    )
    parser.add_argument(
        "--jitter-ms",
        type=float,
        default=None,
        help="Optional override for Scenario 1 RTT jitter +/- ms (default: 40.0)",
    )
    parser.add_argument(
        "--loss-rate",
        type=float,
        default=None,
        help="Optional override for packet loss rate [0..1] across Scenarios 1/3/4 (default: 0.05/0.03/0.03)",
    )
    parser.add_argument(
        "--netem-script",
        action="store_true",
        help="Print path & usage of the root/CAP_NET_ADMIN kernel netns+tc netem+nftables CGNAT script",
    )
    parser.add_argument("--json-report", default="", help="Optional path to write JSON report")
    parser.add_argument(
        "--keep-temp",
        action="store_true",
        help="Preserve temporary datadirs and node logs for post-mortem debugging",
    )
    args = parser.parse_args(argv)
    return asyncio.run(run_all(args))


if __name__ == "__main__":
    sys.exit(main())
