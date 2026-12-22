#!/usr/bin/env python3
"""
Quod Userspace WAN Impairment & NAT/CGNAT Middlebox Simulator.

Zero-dependency Python 3 stdlib (`asyncio`) UDP impairment proxy and virtual WAN
fabric supporting:
  - RFC 4787 NAT / CGNAT models:
      * OPEN                  (public endpoint, allows unsolicited inbound)
      * FULL_CONE             (EIM + EIF)
      * RESTRICTED_CONE       (EIM + ADF)
      * PORT_RESTRICTED_CONE  (EIM + APDF; asymmetric firewall + UDP hole-punching)
      * SYMMETRIC_CGNAT       (EDM + APDF; per-destination ephemeral external port,
                               unsolicited & cross-peer inbound strictly dropped)
  - Configurable one-way latency / RTT, bounded jitter (uniform or clipped normal),
    packet loss, packet reordering, packet duplication, MTU clamping (e.g. 1280 B),
    bandwidth pacing/queueing (Mbps), and live network partition/heal toggles.
  - Deterministic seeded RNG for reproducible failure replay.
  - Live structured packet & NAT counters (`ProxyStats`).
"""

from __future__ import annotations

import argparse
import asyncio
from dataclasses import dataclass, field, asdict
from enum import Enum
import json
import random
import signal
import socket
import sys
import time
from typing import Callable, Dict, Iterable, List, Optional, Set, Tuple

Addr = Tuple[str, int]
IPV4_UDP_HEADER_BYTES = 28  # 20B IPv4 + 8B UDP
PROXY_SOCKET_BUF_BYTES = 2 * 1024 * 1024  # 2 MiB to prevent accidental OS drops on multi-fragment bursts


def _tune_udp_transport(transport: asyncio.BaseTransport) -> None:
    sock = transport.get_extra_info("socket")
    if sock is None:
        return
    for opt in (socket.SO_RCVBUF, socket.SO_SNDBUF):
        try:
            sock.setsockopt(socket.SOL_SOCKET, opt, PROXY_SOCKET_BUF_BYTES)
        except OSError:
            pass


def _safe_sendto(
    transport: Optional[asyncio.DatagramTransport], payload: bytes, addr: Addr
) -> bool:
    """Safely send a UDP datagram, returning False if transport is closed/closing or errors."""
    if transport is None or transport.is_closing():
        return False
    try:
        transport.sendto(payload, addr)
    except (OSError, AttributeError, RuntimeError):
        return False
    return True


class NatMode(str, Enum):
    OPEN = "open"
    FULL_CONE = "full-cone"
    RESTRICTED_CONE = "restricted-cone"
    PORT_RESTRICTED_CONE = "port-restricted"
    SYMMETRIC_CGNAT = "symmetric-cgnat"


@dataclass
class WanImpairment:
    """One-way link impairment profile applied to every forwarded UDP datagram."""

    one_way_delay_ms: float = 0.0
    jitter_ms: float = 0.0
    jitter_dist: str = "uniform"  # "uniform" or "normal"
    loss_rate: float = 0.0
    reorder_rate: float = 0.0
    reorder_delay_ms: float = 35.0
    duplicate_rate: float = 0.0
    duplicate_delay_ms: float = 5.0
    mtu_bytes: int = 0  # 0 = unlimited; e.g., 1280 clamps IP+UDP <= 1280 B
    mtu_header_bytes: int = IPV4_UDP_HEADER_BYTES
    bandwidth_mbps: float = 0.0  # 0 = unlimited
    max_queue_bytes: int = 262_144
    partitioned: bool = False

    def __post_init__(self) -> None:
        if self.one_way_delay_ms < 0.0:
            raise ValueError("one_way_delay_ms must be >= 0")
        if self.jitter_ms < 0.0:
            raise ValueError("jitter_ms must be >= 0")
        if self.jitter_dist not in ("uniform", "normal"):
            raise ValueError("jitter_dist must be 'uniform' or 'normal'")
        if not (0.0 <= self.loss_rate <= 1.0):
            raise ValueError("loss_rate must be in [0.0, 1.0]")
        if not (0.0 <= self.reorder_rate <= 1.0):
            raise ValueError("reorder_rate must be in [0.0, 1.0]")
        if not (0.0 <= self.duplicate_rate <= 1.0):
            raise ValueError("duplicate_rate must be in [0.0, 1.0]")
        if self.mtu_bytes < 0:
            raise ValueError("mtu_bytes must be >= 0")
        if self.bandwidth_mbps < 0.0:
            raise ValueError("bandwidth_mbps must be >= 0")

    @classmethod
    def from_rtt(
        cls,
        rtt_ms: float = 200.0,
        rtt_jitter_ms: float = 40.0,
        loss_rate: float = 0.05,
        reorder_rate: float = 0.0,
        reorder_delay_ms: float = 35.0,
        duplicate_rate: float = 0.0,
        duplicate_delay_ms: float = 5.0,
        mtu_bytes: int = 1280,
        bandwidth_mbps: float = 0.0,
        jitter_dist: str = "uniform",
        partitioned: bool = False,
    ) -> "WanImpairment":
        return cls(
            one_way_delay_ms=rtt_ms / 2.0,
            jitter_ms=rtt_jitter_ms / 2.0,
            jitter_dist=jitter_dist,
            loss_rate=loss_rate,
            reorder_rate=reorder_rate,
            reorder_delay_ms=reorder_delay_ms,
            duplicate_rate=duplicate_rate,
            duplicate_delay_ms=duplicate_delay_ms,
            mtu_bytes=mtu_bytes,
            bandwidth_mbps=bandwidth_mbps,
            partitioned=partitioned,
        )

    def clone(self) -> "WanImpairment":
        return WanImpairment(**asdict(self))


@dataclass
class ProxyStats:
    """Live packet and NAT/firewall telemetry counters."""

    rx_packets: int = 0
    rx_bytes: int = 0
    forwarded: int = 0
    forwarded_bytes: int = 0
    dropped_by_loss: int = 0
    dropped_by_nat: int = 0
    dropped_by_mtu: int = 0
    dropped_by_bandwidth: int = 0
    dropped_by_partition: int = 0
    delayed: int = 0
    reordered: int = 0
    duplicated: int = 0
    nat_mappings_created: int = 0
    nat_mappings_expired: int = 0

    def snapshot(self) -> Dict[str, int]:
        return asdict(self)


class _UdpProtocol(asyncio.DatagramProtocol):
    def __init__(self, on_datagram: Callable[[bytes, Addr], None]) -> None:
        self._on_datagram = on_datagram
        self.transport: Optional[asyncio.DatagramTransport] = None

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self.transport = transport  # type: ignore[assignment]

    def datagram_received(self, data: bytes, addr: Addr) -> None:
        self._on_datagram(data, (addr[0], int(addr[1])))

    def error_received(self, exc: Exception) -> None:
        # Transient ICMP Port Unreachable errors on loopback/WAN are expected during
        # startup/shutdown/NAT-drop scenarios; never crash the middlebox loop.
        return

    def connection_lost(self, exc: Optional[Exception]) -> None:
        self.transport = None


class _LinkPacer:
    """Per-direction virtual TX serialization queue pacer (independent of propagation delay)."""

    def __init__(self) -> None:
        self.next_tx_time: float = 0.0


class _ImpairmentEngine:
    """Deterministic impairment scheduler shared by WanUdpProxy and WanFabric."""

    def __init__(self, loop: asyncio.AbstractEventLoop, seed: int, stats: ProxyStats) -> None:
        self._loop = loop
        self._rng = random.Random(seed)
        self._stats = stats
        self._pacers: Dict[str, _LinkPacer] = {}
        self._timers: Set[asyncio.TimerHandle] = set()
        self._closed = False

    def _sample_jitter_ms(self, imp: WanImpairment) -> float:
        if imp.jitter_ms <= 0.0:
            return 0.0
        if imp.jitter_dist == "normal":
            # sigma = jitter_ms / 2 so ~95% fall in [-jitter_ms, +jitter_ms], clipped cleanly
            val = self._rng.gauss(0.0, imp.jitter_ms / 2.0)
            return max(-imp.jitter_ms, min(imp.jitter_ms, val))
        return self._rng.uniform(-imp.jitter_ms, imp.jitter_ms)

    def schedule_send(
        self,
        direction_key: str,
        imp: WanImpairment,
        data: bytes,
        send_fn: Callable[[bytes], bool],
    ) -> bool:
        """Apply partition, MTU, loss, bandwidth pacing, delay/jitter, reorder, and duplication."""
        if self._closed:
            return False

        plen = len(data)

        if imp.partitioned:
            self._stats.dropped_by_partition += 1
            return False

        if imp.mtu_bytes > 0 and (plen + imp.mtu_header_bytes) > imp.mtu_bytes:
            self._stats.dropped_by_mtu += 1
            return False

        if imp.loss_rate > 0.0:
            if imp.loss_rate >= 1.0 or self._rng.random() < imp.loss_rate:
                self._stats.dropped_by_loss += 1
                return False

        now = self._loop.time()
        extra_bw_sec = 0.0
        if imp.bandwidth_mbps > 0.0:
            pacer = self._pacers.setdefault(direction_key, _LinkPacer())
            wire_bytes = plen + imp.mtu_header_bytes
            bytes_per_sec = (imp.bandwidth_mbps * 1_000_000.0) / 8.0
            # Exact TX serialization queue occupancy (bytes still awaiting transmission
            # onto the wire — NOT bytes already serialized and in-flight on the fiber!).
            backlog_bytes = max(0.0, pacer.next_tx_time - now) * bytes_per_sec
            if backlog_bytes + wire_bytes > imp.max_queue_bytes:
                self._stats.dropped_by_bandwidth += 1
                return False
            tx_dur = wire_bytes / bytes_per_sec
            start_tx = max(now, pacer.next_tx_time)
            finish_tx = start_tx + tx_dur
            pacer.next_tx_time = finish_tx
            extra_bw_sec = finish_tx - now

        delay_ms = max(0.0, imp.one_way_delay_ms + self._sample_jitter_ms(imp))
        if imp.reorder_rate > 0.0 and self._rng.random() < imp.reorder_rate:
            delay_ms += max(1.0, imp.reorder_delay_ms)
            self._stats.reordered += 1

        total_delay_sec = extra_bw_sec + (delay_ms / 1000.0)

        def _deliver(payload: bytes) -> None:
            if self._closed:
                return
            try:
                sent = bool(send_fn(payload))
            except (OSError, AttributeError, RuntimeError):
                return
            if sent:
                self._stats.forwarded += 1
                self._stats.forwarded_bytes += len(payload)

        if total_delay_sec <= 0.0:
            _deliver(data)
        else:
            self._stats.delayed += 1
            self._schedule_timer(total_delay_sec, lambda: _deliver(data))

        if imp.duplicate_rate > 0.0 and self._rng.random() < imp.duplicate_rate:
            self._stats.duplicated += 1
            dup_delay_sec = total_delay_sec + max(0.0005, imp.duplicate_delay_ms / 1000.0)
            self._schedule_timer(dup_delay_sec, lambda: _deliver(data))

        return True

    def _schedule_timer(self, delay_sec: float, fn: Callable[[], None]) -> None:
        handle_box: List[Optional[asyncio.TimerHandle]] = [None]

        def _cb() -> None:
            h = handle_box[0]
            if h is not None:
                self._timers.discard(h)
            if not self._closed:
                fn()

        h = self._loop.call_later(delay_sec, _cb)
        handle_box[0] = h
        self._timers.add(h)

    def close(self) -> None:
        self._closed = True
        for h in list(self._timers):
            h.cancel()
        self._timers.clear()
        self._pacers.clear()


# =============================================================================
# Standalone Point-to-Point / Multi-Client NAT + Impairment UDP Proxy
# =============================================================================


@dataclass
class _ClientMapping:
    client_addr: Addr
    upstream_transport: asyncio.DatagramTransport
    upstream_addr: Addr
    target_addr: Addr
    last_active: float


class WanUdpProxy:
    """
    Standalone userspace UDP impairment & NAT/CGNAT middlebox proxy.

    Listens on `(listen_host, listen_port)` and forwards client datagrams to
    `(target_host, target_port)` with bidirectional impairment and RFC 4787 NAT
    mapping/filtering semantics:
      - Each client gets an upstream NAT UDP socket (for SYMMETRIC_CGNAT, every
        `(client, target)` pair allocates a distinct ephemeral external port and
        strictly drops packets arriving on that port from any sender other than
        `target_addr`).
      - Supports live `set_partitioned(bool)`, `impairment` mutation, `stats`,
        and clean shutdown.
    """

    def __init__(
        self,
        listen_addr: Addr,
        target_addr: Addr,
        impairment: Optional[WanImpairment] = None,
        reverse_impairment: Optional[WanImpairment] = None,
        nat_mode: NatMode = NatMode.PORT_RESTRICTED_CONE,
        seed: int = 1337,
        nat_timeout_sec: float = 120.0,
        loop: Optional[asyncio.AbstractEventLoop] = None,
    ) -> None:
        self._listen_req = listen_addr
        self.target_addr = target_addr
        self.impairment = (impairment or WanImpairment()).clone()
        self.reverse_impairment = (
            reverse_impairment.clone() if reverse_impairment is not None else self.impairment
        )
        self.nat_mode = nat_mode
        self.seed = seed
        self.nat_timeout_sec = nat_timeout_sec
        self._loop = loop
        self.stats = ProxyStats()

        self._engine: Optional[_ImpairmentEngine] = None
        self._listen_transport: Optional[asyncio.DatagramTransport] = None
        self.listen_addr: Optional[Addr] = None
        self._mappings: Dict[Addr, _ClientMapping] = {}
        self._pending_queues: Dict[Addr, List[bytes]] = {}
        self._reaper_task: Optional[asyncio.Task[None]] = None
        self._running = False

    async def start(self) -> Addr:
        if self._running:
            assert self.listen_addr is not None
            return self.listen_addr
        loop = self._loop or asyncio.get_running_loop()
        self._loop = loop
        self._engine = _ImpairmentEngine(loop, self.seed, self.stats)
        transport, _ = await loop.create_datagram_endpoint(
            lambda: _UdpProtocol(self._on_client_datagram),
            local_addr=self._listen_req,
        )
        _tune_udp_transport(transport)
        self._listen_transport = transport  # type: ignore[assignment]
        sockname = transport.get_extra_info("sockname")
        self.listen_addr = (str(sockname[0]), int(sockname[1]))
        self._running = True
        self._reaper_task = loop.create_task(self._reap_expired_mappings())
        return self.listen_addr

    async def stop(self) -> None:
        if not self._running:
            return
        self._running = False
        if self._reaper_task is not None:
            self._reaper_task.cancel()
            try:
                await self._reaper_task
            except asyncio.CancelledError:
                pass
            self._reaper_task = None
        if self._engine is not None:
            self._engine.close()
        for m in list(self._mappings.values()):
            m.upstream_transport.close()
        self._mappings.clear()
        if self._listen_transport is not None:
            self._listen_transport.close()
            self._listen_transport = None

    def set_partitioned(self, partitioned: bool) -> None:
        self.impairment.partitioned = partitioned
        self.reverse_impairment.partitioned = partitioned

    def _on_client_datagram(self, data: bytes, client_addr: Addr) -> None:
        if not self._running or self._engine is None:
            return
        self.stats.rx_packets += 1
        self.stats.rx_bytes += len(data)
        mapping = self._mappings.get(client_addr)
        if mapping is not None:
            mapping.last_active = time.monotonic()
            self._forward_to_target(mapping, data)
            return
        if client_addr in self._pending_queues:
            q = self._pending_queues[client_addr]
            if len(q) < 64:
                q.append(data)
            return
        self._pending_queues[client_addr] = [data]
        assert self._loop is not None
        self._loop.create_task(self._create_mapping_and_send(client_addr))

    async def _create_mapping_and_send(self, client_addr: Addr) -> None:
        assert self._loop is not None
        try:
            if not self._running:
                return
            bind_host = self.listen_addr[0] if self.listen_addr else "127.0.0.1"
            mapping_holder: List[Optional[_ClientMapping]] = [None]

            def _on_upstream(data: bytes, remote_addr: Addr) -> None:
                m = mapping_holder[0]
                if m is not None:
                    self._on_upstream_datagram(m, data, remote_addr)

            transport, _ = await self._loop.create_datagram_endpoint(
                lambda: _UdpProtocol(_on_upstream),
                local_addr=(bind_host, 0),
            )
            _tune_udp_transport(transport)
            sockname = transport.get_extra_info("sockname")
            up_addr = (str(sockname[0]), int(sockname[1]))
            mapping = _ClientMapping(
                client_addr=client_addr,
                upstream_transport=transport,  # type: ignore[arg-type]
                upstream_addr=up_addr,
                target_addr=self.target_addr,
                last_active=time.monotonic(),
            )
            mapping_holder[0] = mapping
            if not self._running:
                transport.close()
                return
            self._mappings[client_addr] = mapping
            self.stats.nat_mappings_created += 1
            queued = self._pending_queues.pop(client_addr, [])
            for pkt in queued:
                self._forward_to_target(mapping, pkt)
        finally:
            self._pending_queues.pop(client_addr, None)

    def _forward_to_target(self, mapping: _ClientMapping, data: bytes) -> None:
        if self._engine is None:
            return
        dir_key = f"c2t:{mapping.client_addr}->{mapping.target_addr}"
        self._engine.schedule_send(
            dir_key,
            self.impairment,
            data,
            lambda payload: _safe_sendto(mapping.upstream_transport, payload, mapping.target_addr),
        )

    def _on_upstream_datagram(
        self, mapping: _ClientMapping, data: bytes, remote_addr: Addr
    ) -> None:
        if not self._running or self._engine is None or self._listen_transport is None:
            return
        self.stats.rx_packets += 1
        self.stats.rx_bytes += len(data)
        # RFC 4787 filtering check on upstream NAT port
        if self.nat_mode in (NatMode.PORT_RESTRICTED_CONE, NatMode.SYMMETRIC_CGNAT):
            if remote_addr != mapping.target_addr:
                self.stats.dropped_by_nat += 1
                return
        elif self.nat_mode == NatMode.RESTRICTED_CONE:
            if remote_addr[0] != mapping.target_addr[0]:
                self.stats.dropped_by_nat += 1
                return

        mapping.last_active = time.monotonic()
        dir_key = f"t2c:{remote_addr}->{mapping.client_addr}"
        listen_tx = self._listen_transport
        self._engine.schedule_send(
            dir_key,
            self.reverse_impairment,
            data,
            lambda payload: _safe_sendto(listen_tx, payload, mapping.client_addr),
        )

    async def _reap_expired_mappings(self) -> None:
        try:
            while self._running:
                await asyncio.sleep(min(5.0, max(0.05, self.nat_timeout_sec / 4.0)))
                now = time.monotonic()
                expired = [
                    addr
                    for addr, m in self._mappings.items()
                    if (now - m.last_active) > self.nat_timeout_sec
                ]
                for addr in expired:
                    m = self._mappings.pop(addr, None)
                    if m is not None:
                        m.upstream_transport.close()
                        self.stats.nat_mappings_expired += 1
        except asyncio.CancelledError:
            return


# =============================================================================
# Multi-Node Virtual WAN Fabric with Per-Node RFC 4787 NAT/CGNAT Middleboxes
# =============================================================================


@dataclass
class _FabricNode:
    name: str
    real_addr: Addr
    nat_mode: NatMode
    virtual_ip: str
    wan_transport: Optional[asyncio.DatagramTransport] = None
    wan_addr: Optional[Addr] = None
    # Cone NAT pinhole state:
    cone_active: bool = False
    allowed_virtual_ips: Set[str] = field(default_factory=set)
    # (remote_node_name, remote_source_wan_addr) allowed to enter this node's NAT:
    allowed_endpoints: Set[Tuple[str, Addr]] = field(default_factory=set)
    # Symmetric CGNAT endpoint-dependent mappings: dst_wan_addr -> _CgnatSlot
    cgnat_slots: Dict[Addr, "_CgnatSlot"] = field(default_factory=dict)


@dataclass
class _CgnatSlot:
    owner: _FabricNode
    dst_node: _FabricNode
    ext_transport: asyncio.DatagramTransport
    ext_addr: Addr
    last_active: float


@dataclass
class _TransientSlot:
    client_addr: Addr
    dst_node: _FabricNode
    proxy_transport: asyncio.DatagramTransport
    proxy_addr: Addr
    last_active: float


class WanFabric:
    """
    Multi-node userspace virtual WAN & NAT/CGNAT switch for real `quod-cpu` nodes.

    Every registered node `i` runs its real UDP socket on `real_addr = (127.0.0.1, P_i)`
    and is assigned a WAN socket `wan_addr = (127.0.0.1, W_i)` on the fabric:
      - Nodes address peers using their WAN addresses (`--bootstrap 127.0.0.1:W_j`,
        `--advertise 127.0.0.1:W_i`).
      - For `OPEN`, `FULL_CONE`, `RESTRICTED_CONE`, and `PORT_RESTRICTED_CONE`:
        egress uses the node's stable `W_i` (endpoint-independent mapping) and
        ingress enforces the exact RFC 4787 filtering rule (dropping unsolicited
        inbound packets with `dropped_by_nat += 1`, and opening pinholes on
        outbound traffic for UDP hole-punching!).
      - For `SYMMETRIC_CGNAT`:
        * `W_i` rejects ALL unsolicited inbound packets (`dropped_by_nat += 1`).
        * Each outbound destination `W_j` allocates a *distinct* ephemeral CGNAT
          UDP port `C_{i,j}` (endpoint-dependent mapping!).
        * `C_{i,j}` enforces strict Address-and-Port-Dependent Filtering: ONLY
          packets arriving from `dst_node.real_addr` are forwarded back to `i`;
          any third-party / cross-peer direct UDP attempt to `C_{i,j}` is dropped
          with `dropped_by_nat += 1`!
      - Transient / unregistered ephemeral client sockets (such as `quod-cpu`'s
        background Mainline DHT worker UDP socket) are transparently proxied to
        OPEN nodes (e.g., local DHT bootstrap servers) through the same impairment
        engine.
    """

    def __init__(
        self,
        default_impairment: Optional[WanImpairment] = None,
        seed: int = 42,
        bind_host: str = "127.0.0.1",
        nat_timeout_sec: float = 180.0,
        loop: Optional[asyncio.AbstractEventLoop] = None,
    ) -> None:
        self.default_impairment = (default_impairment or WanImpairment()).clone()
        self.seed = seed
        self.bind_host = bind_host
        self.nat_timeout_sec = nat_timeout_sec
        self._loop = loop
        self.stats = ProxyStats()

        self._engine: Optional[_ImpairmentEngine] = None
        self._nodes: Dict[str, _FabricNode] = {}
        self._real_to_node: Dict[Addr, _FabricNode] = {}
        self._wan_to_node: Dict[Addr, _FabricNode] = {}
        self._link_overrides: Dict[Tuple[str, str], WanImpairment] = {}
        self._partitioned_links: Set[Tuple[str, str]] = set()
        self._transient_slots: Dict[Tuple[Addr, str], _TransientSlot] = {}
        self._pending_cgnat_queues: Dict[Tuple[str, Addr], List[bytes]] = {}
        self._pending_transient_queues: Dict[Tuple[Addr, str], List[bytes]] = {}
        self._reaper_task: Optional[asyncio.Task[None]] = None
        self._running = False
        self._next_vip = 1

    async def start(self) -> None:
        if self._running:
            return
        loop = self._loop or asyncio.get_running_loop()
        self._loop = loop
        self._engine = _ImpairmentEngine(loop, self.seed, self.stats)
        self._running = True
        self._reaper_task = loop.create_task(self._reap_expired_slots())

    async def stop(self) -> None:
        if not self._running:
            return
        self._running = False
        if self._reaper_task is not None:
            self._reaper_task.cancel()
            try:
                await self._reaper_task
            except asyncio.CancelledError:
                pass
            self._reaper_task = None
        if self._engine is not None:
            self._engine.close()
        for node in self._nodes.values():
            for slot in node.cgnat_slots.values():
                slot.ext_transport.close()
            node.cgnat_slots.clear()
            if node.wan_transport is not None:
                node.wan_transport.close()
                node.wan_transport = None
        for ts in self._transient_slots.values():
            ts.proxy_transport.close()
        self._transient_slots.clear()
        self._nodes.clear()
        self._real_to_node.clear()
        self._wan_to_node.clear()

    async def _reap_expired_slots(self) -> None:
        try:
            while self._running:
                await asyncio.sleep(min(5.0, max(0.05, self.nat_timeout_sec / 4.0)))
                now = time.monotonic()
                for node in list(self._nodes.values()):
                    expired_cgnat = [
                        dst_addr
                        for dst_addr, slot in node.cgnat_slots.items()
                        if (now - slot.last_active) > self.nat_timeout_sec
                    ]
                    for dst_addr in expired_cgnat:
                        slot = node.cgnat_slots.pop(dst_addr, None)
                        if slot is not None:
                            slot.ext_transport.close()
                            self.stats.nat_mappings_expired += 1
                expired_transient = [
                    key
                    for key, ts in self._transient_slots.items()
                    if (now - ts.last_active) > self.nat_timeout_sec
                ]
                for key in expired_transient:
                    ts = self._transient_slots.pop(key, None)
                    if ts is not None:
                        ts.proxy_transport.close()
        except asyncio.CancelledError:
            return

    async def register_node(
        self,
        name: str,
        real_addr: Addr,
        nat_mode: NatMode = NatMode.OPEN,
        wan_port: int = 0,
    ) -> Addr:
        if not self._running:
            await self.start()
        if name in self._nodes:
            raise ValueError(f"Duplicate node name: {name}")
        assert self._loop is not None

        vip = f"198.51.100.{self._next_vip}"
        self._next_vip += 1
        node = _FabricNode(
            name=name,
            real_addr=(real_addr[0], int(real_addr[1])),
            nat_mode=nat_mode,
            virtual_ip=vip,
        )

        transport, _ = await self._loop.create_datagram_endpoint(
            lambda: _UdpProtocol(lambda data, src: self._on_wan_socket_rx(node, data, src)),
            local_addr=(self.bind_host, wan_port),
        )
        _tune_udp_transport(transport)
        sockname = transport.get_extra_info("sockname")
        wan_addr = (str(sockname[0]), int(sockname[1]))
        node.wan_transport = transport  # type: ignore[assignment]
        node.wan_addr = wan_addr

        self._nodes[name] = node
        self._real_to_node[node.real_addr] = node
        self._wan_to_node[wan_addr] = node
        return wan_addr

    def get_wan_addr(self, name: str) -> Addr:
        node = self._nodes[name]
        assert node.wan_addr is not None
        return node.wan_addr

    def get_cgnat_external_addrs(self, name: str) -> Dict[Addr, Addr]:
        """Return `{dst_wan_addr: allocated_cgnat_external_addr}` for inspection/tests."""
        node = self._nodes[name]
        return {dst: slot.ext_addr for dst, slot in node.cgnat_slots.items()}

    def set_link_impairment(
        self, src_name: str, dst_name: str, impairment: WanImpairment, bidirectional: bool = True
    ) -> None:
        self._link_overrides[(src_name, dst_name)] = impairment.clone()
        if bidirectional:
            self._link_overrides[(dst_name, src_name)] = impairment.clone()

    def set_partition(
        self, group_a: Iterable[str], group_b: Iterable[str], partitioned: bool
    ) -> None:
        """Toggle a clean 100% network partition between two disjoint sets of nodes."""
        ga = list(group_a)
        gb = list(group_b)
        for a in ga:
            for b in gb:
                if a == b:
                    continue
                if partitioned:
                    self._partitioned_links.add((a, b))
                    self._partitioned_links.add((b, a))
                else:
                    self._partitioned_links.discard((a, b))
                    self._partitioned_links.discard((b, a))

    def _effective_impairment(self, src_name: str, dst_name: str) -> WanImpairment:
        base = self._link_overrides.get((src_name, dst_name), self.default_impairment)
        if (src_name, dst_name) in self._partitioned_links:
            if base.partitioned:
                return base
            cp = base.clone()
            cp.partitioned = True
            return cp
        return base

    def _check_dst_inbound_nat(
        self, dst: _FabricNode, src_name: str, src_vip: str, src_wan_addr: Addr
    ) -> bool:
        if dst.nat_mode == NatMode.OPEN:
            return True
        if dst.nat_mode == NatMode.FULL_CONE:
            return dst.cone_active
        if dst.nat_mode == NatMode.RESTRICTED_CONE:
            return src_vip in dst.allowed_virtual_ips
        if dst.nat_mode == NatMode.PORT_RESTRICTED_CONE:
            return (src_name, src_wan_addr) in dst.allowed_endpoints
        # SYMMETRIC_CGNAT base WAN port never admits unsolicited inbound traffic
        return False

    def _record_outbound_pinhole(self, src: _FabricNode, dst: _FabricNode) -> None:
        assert dst.wan_addr is not None
        if src.nat_mode in (
            NatMode.FULL_CONE,
            NatMode.RESTRICTED_CONE,
            NatMode.PORT_RESTRICTED_CONE,
        ):
            src.cone_active = True
            src.allowed_virtual_ips.add(dst.virtual_ip)
            src.allowed_endpoints.add((dst.name, dst.wan_addr))

    def _on_wan_socket_rx(self, dst_node: _FabricNode, data: bytes, sender_addr: Addr) -> None:
        if not self._running or self._engine is None:
            return
        self.stats.rx_packets += 1
        self.stats.rx_bytes += len(data)

        src_node = self._real_to_node.get(sender_addr)
        if src_node is None:
            # Unregistered external/ephemeral client socket (e.g. DHT worker or test probe)
            if not self._check_dst_inbound_nat(dst_node, f"ext:{sender_addr}", sender_addr[0], sender_addr):
                self.stats.dropped_by_nat += 1
                return
            self._handle_transient_to_node(sender_addr, dst_node, data)
            return

        if src_node.name == dst_node.name:
            return

        # 1. Source egress NAT handling
        assert dst_node.wan_addr is not None
        if src_node.nat_mode == NatMode.SYMMETRIC_CGNAT:
            slot = src_node.cgnat_slots.get(dst_node.wan_addr)
            if slot is None:
                key = (src_node.name, dst_node.wan_addr)
                if key in self._pending_cgnat_queues:
                    q = self._pending_cgnat_queues[key]
                    if len(q) < 64:
                        q.append(data)
                    return
                self._pending_cgnat_queues[key] = [data]
                assert self._loop is not None
                self._loop.create_task(self._create_cgnat_slot_and_send(src_node, dst_node))
                return
            slot.last_active = time.monotonic()
            self._deliver_from_cgnat(slot, data)
            return

        # Endpoint-independent mapping (OPEN / FULL_CONE / RESTRICTED_CONE / PORT_RESTRICTED_CONE)
        self._record_outbound_pinhole(src_node, dst_node)
        assert src_node.wan_addr is not None
        assert src_node.wan_transport is not None

        # 2. Destination ingress NAT / firewall filter check
        if not self._check_dst_inbound_nat(
            dst_node, src_node.name, src_node.virtual_ip, src_node.wan_addr
        ):
            self.stats.dropped_by_nat += 1
            return

        # 3. Apply WAN link impairment & deliver from src_node.wan_transport -> dst_node.real_addr
        imp = self._effective_impairment(src_node.name, dst_node.name)
        src_tx = src_node.wan_transport
        dst_real = dst_node.real_addr
        self._engine.schedule_send(
            f"{src_node.name}->{dst_node.name}",
            imp,
            data,
            lambda payload: _safe_sendto(src_tx, payload, dst_real),
        )

    async def _create_cgnat_slot_and_send(
        self, src_node: _FabricNode, dst_node: _FabricNode
    ) -> None:
        assert self._loop is not None
        assert dst_node.wan_addr is not None
        key = (src_node.name, dst_node.wan_addr)
        try:
            if not self._running:
                return
            slot_holder: List[Optional[_CgnatSlot]] = [None]

            def _on_cgnat_rx(data: bytes, remote_addr: Addr) -> None:
                sl = slot_holder[0]
                if sl is not None:
                    self._on_cgnat_slot_rx(sl, data, remote_addr)

            transport, _ = await self._loop.create_datagram_endpoint(
                lambda: _UdpProtocol(_on_cgnat_rx),
                local_addr=(self.bind_host, 0),
            )
            _tune_udp_transport(transport)
            sockname = transport.get_extra_info("sockname")
            ext_addr = (str(sockname[0]), int(sockname[1]))
            slot = _CgnatSlot(
                owner=src_node,
                dst_node=dst_node,
                ext_transport=transport,  # type: ignore[arg-type]
                ext_addr=ext_addr,
                last_active=time.monotonic(),
            )
            slot_holder[0] = slot
            if not self._running:
                transport.close()
                return
            src_node.cgnat_slots[dst_node.wan_addr] = slot
            self.stats.nat_mappings_created += 1
            queued = self._pending_cgnat_queues.pop(key, [])
            for pkt in queued:
                self._deliver_from_cgnat(slot, pkt)
        finally:
            self._pending_cgnat_queues.pop(key, None)

    def _deliver_from_cgnat(self, slot: _CgnatSlot, data: bytes) -> None:
        if self._engine is None:
            return
        src_node = slot.owner
        dst_node = slot.dst_node
        # Check destination ingress NAT using this slot's unique CGNAT external addr
        if not self._check_dst_inbound_nat(
            dst_node, src_node.name, src_node.virtual_ip, slot.ext_addr
        ):
            self.stats.dropped_by_nat += 1
            return
        imp = self._effective_impairment(src_node.name, dst_node.name)
        ext_tx = slot.ext_transport
        dst_real = dst_node.real_addr
        self._engine.schedule_send(
            f"{src_node.name}->{dst_node.name}",
            imp,
            data,
            lambda payload: _safe_sendto(ext_tx, payload, dst_real),
        )

    def _on_cgnat_slot_rx(self, slot: _CgnatSlot, data: bytes, remote_addr: Addr) -> None:
        """
        Strict RFC 4787 Address-and-Port-Dependent Filtering on Symmetric CGNAT port:
        ONLY packets arriving from the exact destination `slot.dst_node.real_addr`
        are forwarded back to `slot.owner.real_addr`! Any other peer/probe is DROPPED.
        """
        if not self._running or self._engine is None:
            return
        self.stats.rx_packets += 1
        self.stats.rx_bytes += len(data)
        if remote_addr != slot.dst_node.real_addr:
            self.stats.dropped_by_nat += 1
            return
        slot.last_active = time.monotonic()
        dst_tx = slot.dst_node.wan_transport
        if dst_tx is None:
            return
        imp = self._effective_impairment(slot.dst_node.name, slot.owner.name)
        owner_real = slot.owner.real_addr
        self._engine.schedule_send(
            f"{slot.dst_node.name}->{slot.owner.name}",
            imp,
            data,
            lambda payload: _safe_sendto(dst_tx, payload, owner_real),
        )

    def _handle_transient_to_node(
        self, client_addr: Addr, dst_node: _FabricNode, data: bytes
    ) -> None:
        key = (client_addr, dst_node.name)
        slot = self._transient_slots.get(key)
        if slot is not None:
            slot.last_active = time.monotonic()
            self._deliver_transient_outbound(slot, data)
            return
        if key in self._pending_transient_queues:
            q = self._pending_transient_queues[key]
            if len(q) < 64:
                q.append(data)
            return
        self._pending_transient_queues[key] = [data]
        assert self._loop is not None
        self._loop.create_task(self._create_transient_slot_and_send(client_addr, dst_node))

    async def _create_transient_slot_and_send(
        self, client_addr: Addr, dst_node: _FabricNode
    ) -> None:
        assert self._loop is not None
        key = (client_addr, dst_node.name)
        try:
            if not self._running:
                return
            holder: List[Optional[_TransientSlot]] = [None]

            def _on_reply(data: bytes, remote_addr: Addr) -> None:
                sl = holder[0]
                if sl is not None:
                    self._on_transient_reply(sl, data, remote_addr)

            transport, _ = await self._loop.create_datagram_endpoint(
                lambda: _UdpProtocol(_on_reply),
                local_addr=(self.bind_host, 0),
            )
            _tune_udp_transport(transport)
            sockname = transport.get_extra_info("sockname")
            p_addr = (str(sockname[0]), int(sockname[1]))
            slot = _TransientSlot(
                client_addr=client_addr,
                dst_node=dst_node,
                proxy_transport=transport,  # type: ignore[arg-type]
                proxy_addr=p_addr,
                last_active=time.monotonic(),
            )
            holder[0] = slot
            if not self._running:
                transport.close()
                return
            self._transient_slots[key] = slot
            queued = self._pending_transient_queues.pop(key, [])
            for pkt in queued:
                self._deliver_transient_outbound(slot, pkt)
        finally:
            self._pending_transient_queues.pop(key, None)

    def _deliver_transient_outbound(self, slot: _TransientSlot, data: bytes) -> None:
        if self._engine is None:
            return
        imp = self._effective_impairment("transient", slot.dst_node.name)
        ptx = slot.proxy_transport
        dst_real = slot.dst_node.real_addr
        self._engine.schedule_send(
            f"ext:{slot.client_addr}->{slot.dst_node.name}",
            imp,
            data,
            lambda payload: _safe_sendto(ptx, payload, dst_real),
        )

    def _on_transient_reply(
        self, slot: _TransientSlot, data: bytes, remote_addr: Addr
    ) -> None:
        if not self._running or self._engine is None:
            return
        self.stats.rx_packets += 1
        self.stats.rx_bytes += len(data)
        if remote_addr != slot.dst_node.real_addr:
            self.stats.dropped_by_nat += 1
            return
        slot.last_active = time.monotonic()
        dst_tx = slot.dst_node.wan_transport
        if dst_tx is None:
            return
        imp = self._effective_impairment(slot.dst_node.name, "transient")
        cli_addr = slot.client_addr
        self._engine.schedule_send(
            f"{slot.dst_node.name}->ext:{slot.client_addr}",
            imp,
            data,
            lambda payload: _safe_sendto(dst_tx, payload, cli_addr),
        )


def _parse_host_port(spec: str) -> Addr:
    if ":" not in spec:
        raise argparse.ArgumentTypeError(f"Expected host:port, got {spec!r}")
    host, port_s = spec.rsplit(":", 1)
    port = int(port_s)
    if not (0 <= port <= 65535):
        raise argparse.ArgumentTypeError(f"Port out of range: {port}")
    return (host, port)


async def _run_cli(args: argparse.Namespace) -> None:
    imp = WanImpairment.from_rtt(
        rtt_ms=args.rtt_ms,
        rtt_jitter_ms=args.jitter_ms,
        loss_rate=args.loss,
        reorder_rate=args.reorder,
        reorder_delay_ms=args.reorder_delay_ms,
        duplicate_rate=args.duplicate,
        duplicate_delay_ms=args.duplicate_delay_ms,
        mtu_bytes=args.mtu,
        bandwidth_mbps=args.bw_mbps,
        jitter_dist=args.jitter_dist,
    )
    proxy = WanUdpProxy(
        listen_addr=_parse_host_port(args.listen),
        target_addr=_parse_host_port(args.target),
        impairment=imp,
        nat_mode=NatMode(args.nat),
        seed=args.seed,
    )
    bound = await proxy.start()
    print(
        json.dumps(
            {
                "event": "started",
                "listen": f"{bound[0]}:{bound[1]}",
                "target": f"{proxy.target_addr[0]}:{proxy.target_addr[1]}",
                "nat_mode": proxy.nat_mode.value,
                "seed": proxy.seed,
                "impairment": asdict(imp),
            }
        ),
        flush=True,
    )

    stop_ev = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, stop_ev.set)
        except NotImplementedError:
            pass
    try:
        loop.add_signal_handler(
            signal.SIGUSR1,
            lambda: print(json.dumps({"event": "stats", **proxy.stats.snapshot()}), flush=True),
        )
    except (AttributeError, NotImplementedError):
        pass

    await stop_ev.wait()
    await proxy.stop()
    print(json.dumps({"event": "stopped", **proxy.stats.snapshot()}), flush=True)


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Quod userspace UDP WAN impairment & NAT/CGNAT middlebox proxy"
    )
    parser.add_argument("--listen", required=True, help="Local listen host:port (port 0 allowed)")
    parser.add_argument("--target", required=True, help="Target upstream host:port")
    parser.add_argument("--rtt-ms", type=float, default=200.0, help="Target RTT in ms (default 200)")
    parser.add_argument(
        "--jitter-ms", type=float, default=40.0, help="Target RTT jitter +/- ms (default 40)"
    )
    parser.add_argument(
        "--jitter-dist", choices=("uniform", "normal"), default="uniform", help="Jitter distribution"
    )
    parser.add_argument("--loss", type=float, default=0.05, help="One-way packet loss [0..1]")
    parser.add_argument("--reorder", type=float, default=0.0, help="Packet reorder prob [0..1]")
    parser.add_argument(
        "--reorder-delay-ms", type=float, default=35.0, help="Extra delay for reordered packets"
    )
    parser.add_argument("--duplicate", type=float, default=0.0, help="Packet dup prob [0..1]")
    parser.add_argument(
        "--duplicate-delay-ms", type=float, default=5.0, help="Extra delay for duplicate copy"
    )
    parser.add_argument("--mtu", type=int, default=1280, help="MTU clamp in bytes (0=unlimited)")
    parser.add_argument("--bw-mbps", type=float, default=0.0, help="Bandwidth cap Mbps (0=unlimited)")
    parser.add_argument(
        "--nat",
        choices=[m.value for m in NatMode],
        default=NatMode.PORT_RESTRICTED_CONE.value,
        help="RFC 4787 NAT mode",
    )
    parser.add_argument("--seed", type=int, default=42, help="Deterministic RNG seed")
    args = parser.parse_args(argv)
    asyncio.run(_run_cli(args))
    return 0


if __name__ == "__main__":
    sys.exit(main())
