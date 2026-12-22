#!/usr/bin/env python3
"""
Comprehensive automated unittest suite for `wan_udp_proxy.py` and `mini_dht.py`.

Exercises REAL OS loopback UDP sockets + asyncio event loops to verify:
  1. Latency & jitter distribution (200ms RTT +/- 40ms jitter)
  2. Packet loss rate (~10%) + exact deterministic seeded reproducibility
  3. Out-of-order packet reordering
  4. Packet duplication
  5. MTU clamping (1280 B boundary: 1252 B payload passes, 1253 B dropped)
  6. Bandwidth pacing cap (Mbps serialization delay)
  7. Symmetric CGNAT (RFC 4787 EDM + APDF):
       - Different destinations get DIFFERENT external CGNAT ports
       - Unsolicited inbound to base WAN port dropped
       - Cross-peer packet to another destination's CGNAT port dropped
       - Solicited return from matched destination forwarded back cleanly
  8. Asymmetric Firewall (PORT_RESTRICTED_CONE) + UDP hole-punching
  9. Live 100% network partition -> heal toggle
 10. Clean shutdown with in-flight delayed packets cancelled cleanly
 11. LocalDhtBootstrapNode canonical bencode + BEP-5 + BEP-44 KRPC semantics
"""

from __future__ import annotations

import asyncio
import hashlib
import os
from pathlib import Path
import statistics
import struct
import sys
import time
import unittest
from typing import List, Optional, Tuple

THIS_DIR = Path(__file__).resolve().parent
if str(THIS_DIR) not in sys.path:
    sys.path.insert(0, str(THIS_DIR))

from mini_dht import LocalDhtBootstrapNode, bencode_decode, bencode_encode  # noqa: E402
from wan_udp_proxy import (  # noqa: E402
    Addr,
    NatMode,
    WanFabric,
    WanImpairment,
    WanUdpProxy,
)


class _TestUdpEndpoint(asyncio.DatagramProtocol):
    """Real asyncio UDP socket helper for deterministic tests."""

    def __init__(self, echo: bool = False) -> None:
        self.echo = echo
        self.transport: Optional[asyncio.DatagramTransport] = None
        self.local_addr: Optional[Addr] = None
        self.received: List[Tuple[bytes, Addr, float]] = []
        self._queue: asyncio.Queue[Tuple[bytes, Addr, float]] = asyncio.Queue()

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self.transport = transport  # type: ignore[assignment]
        sn = transport.get_extra_info("sockname")
        self.local_addr = (str(sn[0]), int(sn[1]))

    def datagram_received(self, data: bytes, addr: Addr) -> None:
        now = time.monotonic()
        src = (str(addr[0]), int(addr[1]))
        self.received.append((data, src, now))
        self._queue.put_nowait((data, src, now))
        if self.echo and self.transport is not None:
            self.transport.sendto(data, src)

    def send(self, data: bytes, dst: Addr) -> None:
        assert self.transport is not None
        self.transport.sendto(data, dst)

    async def recv(self, timeout: float = 1.0) -> Tuple[bytes, Addr, float]:
        return await asyncio.wait_for(self._queue.get(), timeout=timeout)

    def close(self) -> None:
        if self.transport is not None:
            self.transport.close()
            self.transport = None


async def _make_endpoint(echo: bool = False) -> _TestUdpEndpoint:
    loop = asyncio.get_running_loop()
    proto = _TestUdpEndpoint(echo=echo)
    await loop.create_datagram_endpoint(lambda: proto, local_addr=("127.0.0.1", 0))
    assert proto.local_addr is not None
    return proto


class TestWanUdpProxy(unittest.IsolatedAsyncioTestCase):
    async def test_01_latency_and_jitter_200ms_pm_40ms(self) -> None:
        """Verify 200ms RTT +/- 40ms jitter produces accurate RTT distribution."""
        server = await _make_endpoint(echo=True)
        client = await _make_endpoint(echo=False)
        imp = WanImpairment.from_rtt(rtt_ms=200.0, rtt_jitter_ms=40.0, loss_rate=0.0, mtu_bytes=0)
        proxy = WanUdpProxy(
            listen_addr=("127.0.0.1", 0),
            target_addr=server.local_addr,  # type: ignore[arg-type]
            impairment=imp,
            nat_mode=NatMode.PORT_RESTRICTED_CONE,
            seed=101,
        )
        try:
            proxy_addr = await proxy.start()
            # Pipeline 32 pings staggered by 10ms so total runtime is ~0.6s while measuring 32 full RTTs
            n_pings = 32
            sent_ts = {}
            for seq in range(n_pings):
                sent_ts[seq] = time.monotonic()
                client.send(struct.pack("!I", seq), proxy_addr)
                await asyncio.sleep(0.01)

            rtts_ms: List[float] = []
            for _ in range(n_pings):
                data, _, rx_ts = await client.recv(timeout=2.0)
                (seq,) = struct.unpack("!I", data)
                rtts_ms.append((rx_ts - sent_ts[seq]) * 1000.0)

            mean_rtt = statistics.mean(rtts_ms)
            stdev_rtt = statistics.stdev(rtts_ms)
            min_rtt = min(rtts_ms)
            max_rtt = max(rtts_ms)

            self.assertGreaterEqual(mean_rtt, 180.0, f"Mean RTT too low: {mean_rtt:.1f}ms")
            self.assertLessEqual(mean_rtt, 225.0, f"Mean RTT too high: {mean_rtt:.1f}ms")
            self.assertGreaterEqual(min_rtt, 155.0, f"Min RTT below 200-40ms bound: {min_rtt:.1f}ms")
            self.assertLessEqual(max_rtt, 265.0, f"Max RTT unreasonably high: {max_rtt:.1f}ms")
            self.assertGreater(stdev_rtt, 5.0, f"Expected real jitter stdev > 5ms, got {stdev_rtt:.2f}ms")
            self.assertEqual(proxy.stats.forwarded, n_pings * 2)
            self.assertEqual(proxy.stats.delayed, n_pings * 2)
        finally:
            await proxy.stop()
            client.close()
            server.close()

    async def test_02_loss_rate_10pct_and_deterministic_seed_replay(self) -> None:
        """Verify 10% packet loss rate and bit-identical sequence drops with identical seed."""

        async def _run_loss_trial(seed: int) -> Tuple[List[int], int]:
            server = await _make_endpoint(echo=False)
            client = await _make_endpoint(echo=False)
            imp = WanImpairment(one_way_delay_ms=0.0, loss_rate=0.10, mtu_bytes=0)
            proxy = WanUdpProxy(
                listen_addr=("127.0.0.1", 0),
                target_addr=server.local_addr,  # type: ignore[arg-type]
                impairment=imp,
                seed=seed,
            )
            try:
                paddr = await proxy.start()
                total = 300
                for seq in range(total):
                    client.send(struct.pack("!I", seq), paddr)
                    if seq % 30 == 29:
                        await asyncio.sleep(0.005)
                await asyncio.sleep(0.15)
                got_seqs = [struct.unpack("!I", d)[0] for d, _, _ in server.received]
                return got_seqs, proxy.stats.dropped_by_loss
            finally:
                await proxy.stop()
                client.close()
                server.close()

        seqs_a, drops_a = await _run_loss_trial(seed=4242)
        seqs_b, drops_b = await _run_loss_trial(seed=4242)

        self.assertEqual(drops_a, 300 - len(seqs_a))
        loss_pct = drops_a / 300.0
        self.assertGreaterEqual(loss_pct, 0.05, f"Observed loss too low: {loss_pct:.3f}")
        self.assertLessEqual(loss_pct, 0.16, f"Observed loss too high: {loss_pct:.3f}")
        # Deterministic RNG seed must replay the EXACT same dropped packet indices!
        self.assertEqual(seqs_a, seqs_b, "Same seed must produce identical packet drop sequence")
        self.assertEqual(drops_a, drops_b)

    async def test_03_reordering_and_duplication(self) -> None:
        """Verify out-of-order delivery and duplicate packet injection."""
        server = await _make_endpoint(echo=False)
        client = await _make_endpoint(echo=False)
        imp = WanImpairment(
            one_way_delay_ms=10.0,
            jitter_ms=0.0,
            loss_rate=0.0,
            reorder_rate=0.35,
            reorder_delay_ms=35.0,
            duplicate_rate=0.25,
            duplicate_delay_ms=6.0,
            mtu_bytes=0,
        )
        proxy = WanUdpProxy(
            listen_addr=("127.0.0.1", 0),
            target_addr=server.local_addr,  # type: ignore[arg-type]
            impairment=imp,
            seed=777,
        )
        try:
            paddr = await proxy.start()
            total = 60
            for seq in range(total):
                client.send(struct.pack("!I", seq), paddr)
                await asyncio.sleep(0.004)
            await asyncio.sleep(0.25)

            arrivals = [struct.unpack("!I", d)[0] for d, _, _ in server.received]
            # Every original packet must arrive at least once
            self.assertEqual(set(arrivals), set(range(total)))
            # Duplication must produce extra arrivals matching stats.duplicated
            self.assertGreater(proxy.stats.duplicated, 0)
            self.assertEqual(len(arrivals), total + proxy.stats.duplicated)
            # Reordering must produce out-of-order arrival inversions
            inversions = sum(1 for i in range(1, len(arrivals)) if arrivals[i] < arrivals[i - 1])
            self.assertGreater(proxy.stats.reordered, 0)
            self.assertGreater(inversions, 0, "Expected out-of-order arrivals from reorder_rate=0.35")
        finally:
            await proxy.stop()
            client.close()
            server.close()

    async def test_04_mtu_clamping_1280b_and_bandwidth_cap(self) -> None:
        """Verify 1280B MTU clamping (28B IPv4+UDP header) and Mbps bandwidth pacing."""
        server = await _make_endpoint(echo=False)
        client = await _make_endpoint(echo=False)
        imp = WanImpairment(
            one_way_delay_ms=0.0,
            loss_rate=0.0,
            mtu_bytes=1280,
            bandwidth_mbps=1.0,  # 1 Mbps = 125 KB/s -> 20 * 1028B = ~164ms serialization time
        )
        proxy = WanUdpProxy(
            listen_addr=("127.0.0.1", 0),
            target_addr=server.local_addr,  # type: ignore[arg-type]
            impairment=imp,
            seed=99,
        )
        try:
            paddr = await proxy.start()
            # MTU boundary check: 1252B payload + 28B header = 1280B (PASS), 1253B + 28B = 1281B (DROP)
            client.send(b"A" * 1252, paddr)
            client.send(b"B" * 1253, paddr)
            client.send(b"C" * 1400, paddr)
            await asyncio.sleep(0.08)

            self.assertEqual(len(server.received), 1)
            self.assertEqual(len(server.received[0][0]), 1252)
            self.assertEqual(proxy.stats.dropped_by_mtu, 2)

            # Bandwidth pacing check: 20 * 1000B packets at 1 Mbps takes >= 120ms to serialize
            server.received.clear()
            t_start = time.monotonic()
            for i in range(20):
                client.send(struct.pack("!I", i) + (b"X" * 996), paddr)
            while len(server.received) < 20 and (time.monotonic() - t_start) < 2.0:
                await asyncio.sleep(0.01)
            self.assertEqual(len(server.received), 20)
            span_ms = (server.received[-1][2] - server.received[0][2]) * 1000.0
            self.assertGreaterEqual(
                span_ms, 110.0, f"Expected bandwidth pacing span >= 110ms at 1 Mbps, got {span_ms:.1f}ms"
            )
        finally:
            await proxy.stop()
            client.close()
            server.close()

    async def test_05_symmetric_cgnat_edm_and_apdf_filtering(self) -> None:
        """
        Verify RFC 4787 Symmetric CGNAT in WanFabric:
          - Endpoint-dependent mapping: same CGNAT client contacting Server A and Server B
            gets TWO DIFFERENT external CGNAT UDP ports (port_A != port_B).
          - Address-and-port-dependent filtering:
              * Unsolicited packet to client's base WAN port is DROPPED.
              * Cross-peer packet from Server B sent to port_A (mapped for Server A) is DROPPED.
              * Solicited return packet from Server A sent to port_A is FORWARDED back to client!
        """
        cli = await _make_endpoint(echo=False)
        srv_a = await _make_endpoint(echo=False)
        srv_b = await _make_endpoint(echo=False)
        fabric = WanFabric(default_impairment=WanImpairment(one_way_delay_ms=5.0), seed=55)
        try:
            await fabric.start()
            w_cli = await fabric.register_node("cli", cli.local_addr, NatMode.SYMMETRIC_CGNAT)  # type: ignore[arg-type]
            w_a = await fabric.register_node("srv_a", srv_a.local_addr, NatMode.OPEN)  # type: ignore[arg-type]
            w_b = await fabric.register_node("srv_b", srv_b.local_addr, NatMode.OPEN)  # type: ignore[arg-type]

            # 1. Unsolicited inbound from Server A to CGNAT client's base WAN port MUST be dropped!
            srv_a.send(b"UNSOLICITED_TO_BASE", w_cli)
            await asyncio.sleep(0.05)
            self.assertEqual(len(cli.received), 0)
            self.assertEqual(fabric.stats.dropped_by_nat, 1)

            # 2. Client sends outbound to Server A and Server B -> gets distinct CGNAT ports!
            cli.send(b"HELLO_A", w_a)
            cli.send(b"HELLO_B", w_b)
            data_a, observed_a, _ = await srv_a.recv(timeout=1.0)
            data_b, observed_b, _ = await srv_b.recv(timeout=1.0)
            self.assertEqual(data_a, b"HELLO_A")
            self.assertEqual(data_b, b"HELLO_B")
            self.assertNotEqual(
                observed_a,
                observed_b,
                "Symmetric CGNAT MUST allocate distinct external ports per destination (EDM)!",
            )
            self.assertEqual(fabric.stats.nat_mappings_created, 2)

            # 3. Cross-peer packet from Server B to client's Server-A CGNAT port MUST be dropped (APDF)!
            srv_b.send(b"SPOOF_FROM_B_TO_A_PORT", observed_a)
            await asyncio.sleep(0.06)
            self.assertEqual(len(cli.received), 0)
            self.assertEqual(fabric.stats.dropped_by_nat, 2)

            # 4. Solicited return from Server A to observed_a MUST be forwarded back to client!
            srv_a.send(b"REPLY_FROM_A", observed_a)
            reply_data, reply_src, _ = await cli.recv(timeout=1.0)
            self.assertEqual(reply_data, b"REPLY_FROM_A")
            self.assertEqual(reply_src, w_a)
        finally:
            await fabric.stop()
            cli.close()
            srv_a.close()
            srv_b.close()

    async def test_06_asymmetric_firewall_hole_punching(self) -> None:
        """
        Verify PORT_RESTRICTED_CONE asymmetric firewall drops unsolicited inbound,
        opens pinhole on outbound packet, and STILL blocks unrelated third-party peers.
        """
        pub_a = await _make_endpoint(echo=False)
        pub_c = await _make_endpoint(echo=False)
        fw_b = await _make_endpoint(echo=False)
        fabric = WanFabric(default_impairment=WanImpairment(one_way_delay_ms=5.0), seed=66)
        try:
            await fabric.start()
            w_a = await fabric.register_node("a", pub_a.local_addr, NatMode.OPEN)  # type: ignore[arg-type]
            w_c = await fabric.register_node("c", pub_c.local_addr, NatMode.OPEN)  # type: ignore[arg-type]
            w_b = await fabric.register_node("b", fw_b.local_addr, NatMode.PORT_RESTRICTED_CONE)  # type: ignore[arg-type]

            # Unsolicited from A -> B dropped
            pub_a.send(b"UNSOLICITED_A", w_b)
            await asyncio.sleep(0.05)
            self.assertEqual(len(fw_b.received), 0)
            self.assertEqual(fabric.stats.dropped_by_nat, 1)

            # B initiates outbound to A -> punches pinhole for A!
            fw_b.send(b"PUNCH_TO_A", w_a)
            got_a, src_a, _ = await pub_a.recv(timeout=1.0)
            self.assertEqual(got_a, b"PUNCH_TO_A")
            self.assertEqual(src_a, w_b)

            # A's reply now passes through B's punched pinhole!
            pub_a.send(b"PONG_FROM_A", w_b)
            got_b, src_b, _ = await fw_b.recv(timeout=1.0)
            self.assertEqual(got_b, b"PONG_FROM_A")
            self.assertEqual(src_b, w_a)

            # Unrelated peer C (never contacted by B) is STILL blocked!
            pub_c.send(b"UNSOLICITED_C", w_b)
            await asyncio.sleep(0.05)
            self.assertEqual(len(fw_b.received), 1)
            self.assertEqual(fabric.stats.dropped_by_nat, 2)
        finally:
            await fabric.stop()
            pub_a.close()
            pub_c.close()
            fw_b.close()

    async def test_07_live_partition_heal_and_clean_shutdown(self) -> None:
        """Verify 100% partition toggle, heal recovery, and clean shutdown with pending timers."""
        n1 = await _make_endpoint(echo=True)
        n2 = await _make_endpoint(echo=False)
        fabric = WanFabric(default_impairment=WanImpairment(one_way_delay_ms=10.0), seed=88)
        try:
            await fabric.start()
            w1 = await fabric.register_node("n1", n1.local_addr, NatMode.OPEN)  # type: ignore[arg-type]
            await fabric.register_node("n2", n2.local_addr, NatMode.OPEN)  # type: ignore[arg-type]

            # Pre-partition works
            n2.send(b"PRE", w1)
            d, _, _ = await n2.recv(timeout=1.0)
            self.assertEqual(d, b"PRE")

            # Partition active -> 100% dropped
            fabric.set_partition(["n1"], ["n2"], partitioned=True)
            for i in range(5):
                n2.send(f"PART_{i}".encode(), w1)
            await asyncio.sleep(0.08)
            self.assertEqual(len(n2.received), 1)
            self.assertEqual(fabric.stats.dropped_by_partition, 5)

            # Heal -> traffic flows again
            fabric.set_partition(["n1"], ["n2"], partitioned=False)
            n2.send(b"HEALED", w1)
            d2, _, _ = await n2.recv(timeout=1.0)
            self.assertEqual(d2, b"HEALED")

            # Queue slow in-flight packets (500ms) and immediately shut down cleanly
            fabric.default_impairment.one_way_delay_ms = 500.0
            for i in range(10):
                n2.send(f"INFLIGHT_{i}".encode(), w1)
            await asyncio.sleep(0.01)
            await fabric.stop()
            # Ensure no lingering timers fire or crash after stop()
            await asyncio.sleep(0.05)
        finally:
            await fabric.stop()
            n1.close()
            n2.close()

    async def test_08_local_dht_bootstrap_bep5_and_bep44(self) -> None:
        """Verify LocalDhtBootstrapNode bencode + BEP-5 announce/get_peers + BEP-44 put/get."""
        # Canonical bencode round-trip & sorted dict keys
        enc = bencode_encode({b"z": 1, b"a": [b"hi", -42, 0]})
        self.assertEqual(enc, b"d1:al2:hii-42ei0ee1:zi1ee")
        self.assertEqual(bencode_decode(enc), {b"a": [b"hi", -42, 0], b"z": 1})

        dht = LocalDhtBootstrapNode(bind_addr=("127.0.0.1", 0))
        cli = await _make_endpoint(echo=False)
        try:
            dht_addr = await dht.start()
            my_id = os.urandom(20)
            ih = hashlib.sha1(b"quod-topic-mainnet-test").digest()

            # 1. BEP-5 get_peers -> receive token
            q_gp = bencode_encode(
                {b"t": b"gp01", b"y": b"q", b"q": b"get_peers", b"a": {b"id": my_id, b"info_hash": ih}}
            )
            cli.send(q_gp, dht_addr)
            raw_r, _, _ = await cli.recv(timeout=1.0)
            r_gp = bencode_decode(raw_r)
            assert isinstance(r_gp, dict)
            tok = r_gp[b"r"][b"token"]

            # 2. BEP-5 announce_peer with advertised port 4001 -> get_peers returns it
            q_ann = bencode_encode(
                {
                    b"t": b"an01",
                    b"y": b"q",
                    b"q": b"announce_peer",
                    b"a": {b"id": my_id, b"info_hash": ih, b"port": 4001, b"implied_port": 0, b"token": tok},
                }
            )
            cli.send(q_ann, dht_addr)
            raw_ann, _, _ = await cli.recv(timeout=1.0)
            self.assertEqual(bencode_decode(raw_ann)[b"y"], b"r")

            cli.send(q_gp, dht_addr)
            raw_r2, _, _ = await cli.recv(timeout=1.0)
            vals = bencode_decode(raw_r2)[b"r"][b"values"]
            self.assertEqual(len(vals), 1)
            self.assertEqual(struct.unpack("!H", vals[0][4:6])[0], 4001)

            # 3. BEP-44 put -> get -> reject stale seq (302)
            pk = os.urandom(32)
            sig = os.urandom(64)
            target = hashlib.sha1(pk).digest()
            q_put = bencode_encode(
                {
                    b"t": b"pt01",
                    b"y": b"q",
                    b"q": b"put",
                    b"a": {b"id": my_id, b"token": tok, b"k": pk, b"sig": sig, b"seq": 10, b"v": b"payload-v1"},
                }
            )
            cli.send(q_put, dht_addr)
            raw_pt, _, _ = await cli.recv(timeout=1.0)
            self.assertEqual(bencode_decode(raw_pt)[b"y"], b"r")

            q_get = bencode_encode(
                {b"t": b"gt01", b"y": b"q", b"q": b"get", b"a": {b"id": my_id, b"target": target}}
            )
            cli.send(q_get, dht_addr)
            raw_gt, _, _ = await cli.recv(timeout=1.0)
            gt_dec = bencode_decode(raw_gt)
            self.assertEqual(gt_dec[b"r"][b"seq"], 10)
            self.assertEqual(gt_dec[b"r"][b"v"], b"payload-v1")

            # Stale seq=10 must be rejected with BEP-44 error 302
            cli.send(q_put, dht_addr)
            raw_stale, _, _ = await cli.recv(timeout=1.0)
            stale_dec = bencode_decode(raw_stale)
            self.assertEqual(stale_dec[b"y"], b"e")
            self.assertEqual(stale_dec[b"e"][0], 302)
        finally:
            await dht.stop()
            cli.close()

    async def test_09_bandwidth_queue_independent_of_propagation_delay(self) -> None:
        """
        Regression test: bandwidth TX queue occupancy MUST only count bytes awaiting
        serialization (not bytes already serialized and in-flight on propagation delay!).
        """
        server = await _make_endpoint(echo=False)
        client = await _make_endpoint(echo=False)
        # 20 Mbps link with 100ms propagation delay and small 32 KiB TX queue:
        # 80 * 1000B = 80 KiB sent at ~8 Mbps (< 20 Mbps) overlaps in-flight on the
        # 100ms pipe, yet TX serialization queue never exceeds ~4 KiB -> ZERO drops!
        imp = WanImpairment(
            one_way_delay_ms=100.0,
            jitter_ms=0.0,
            loss_rate=0.0,
            mtu_bytes=1280,
            bandwidth_mbps=20.0,
            max_queue_bytes=32_768,
        )
        proxy = WanUdpProxy(
            listen_addr=("127.0.0.1", 0),
            target_addr=server.local_addr,  # type: ignore[arg-type]
            impairment=imp,
            seed=901,
        )
        try:
            paddr = await proxy.start()
            total = 80
            for seq in range(total):
                client.send(struct.pack("!I", seq) + (b"Q" * 996), paddr)
                await asyncio.sleep(0.001)  # ~8 Mbps sustained, < 20 Mbps cap
            deadline = time.monotonic() + 2.0
            while len(server.received) < total and time.monotonic() < deadline:
                await asyncio.sleep(0.01)

            self.assertEqual(
                proxy.stats.dropped_by_bandwidth,
                0,
                f"Spurious bandwidth drop during propagation delay: {proxy.stats.snapshot()}",
            )
            self.assertEqual(len(server.received), total)

            # Now verify genuine TX serialization queue overflow STILL drops excess packets:
            proxy.impairment.bandwidth_mbps = 1.0
            proxy.impairment.max_queue_bytes = 16_384
            for seq in range(40):
                client.send(struct.pack("!I", seq) + (b"Z" * 996), paddr)
            await asyncio.sleep(0.05)
            self.assertGreater(
                proxy.stats.dropped_by_bandwidth,
                0,
                "Expected genuine TX queue overflow to drop excess burst packets",
            )
        finally:
            await proxy.stop()
            client.close()
            server.close()

    async def test_10_fabric_cgnat_and_transient_slot_expiration(self) -> None:
        """
        Verify WanFabric periodically reaps idle SYMMETRIC_CGNAT and transient slots,
        closes their transports (`is_closing() == True`), and cleanly allocates fresh
        slots on subsequent traffic.
        """
        cli = await _make_endpoint(echo=False)
        transient = await _make_endpoint(echo=False)
        srv = await _make_endpoint(echo=True)
        fabric = WanFabric(
            default_impairment=WanImpairment(one_way_delay_ms=2.0),
            seed=1010,
            nat_timeout_sec=0.15,
        )
        try:
            await fabric.start()
            await fabric.register_node("cli", cli.local_addr, NatMode.SYMMETRIC_CGNAT)  # type: ignore[arg-type]
            w_srv = await fabric.register_node("srv", srv.local_addr, NatMode.OPEN)  # type: ignore[arg-type]

            cli.send(b"CGNAT_PING", w_srv)
            transient.send(b"TRANSIENT_PING", w_srv)
            d1, _, _ = await cli.recv(timeout=1.0)
            d2, _, _ = await transient.recv(timeout=1.0)
            self.assertEqual(d1, b"CGNAT_PING")
            self.assertEqual(d2, b"TRANSIENT_PING")
            self.assertEqual(fabric.stats.nat_mappings_created, 1)
            self.assertEqual(len(fabric.get_cgnat_external_addrs("cli")), 1)
            self.assertEqual(len(fabric._transient_slots), 1)

            cgnat_tx = next(iter(fabric._nodes["cli"].cgnat_slots.values())).ext_transport
            transient_tx = next(iter(fabric._transient_slots.values())).proxy_transport
            self.assertFalse(cgnat_tx.is_closing())
            self.assertFalse(transient_tx.is_closing())

            # Wait for idle timeout reaping (> 0.15s)
            await asyncio.sleep(0.35)
            self.assertEqual(fabric.stats.nat_mappings_expired, 1)
            self.assertEqual(len(fabric.get_cgnat_external_addrs("cli")), 0)
            self.assertEqual(len(fabric._transient_slots), 0)
            self.assertTrue(cgnat_tx.is_closing())
            self.assertTrue(transient_tx.is_closing())

            # Post-reap traffic MUST cleanly allocate fresh slots and succeed
            cli.send(b"CGNAT_POST_REAP", w_srv)
            transient.send(b"TRANSIENT_POST_REAP", w_srv)
            d3, _, _ = await cli.recv(timeout=1.0)
            d4, _, _ = await transient.recv(timeout=1.0)
            self.assertEqual(d3, b"CGNAT_POST_REAP")
            self.assertEqual(d4, b"TRANSIENT_POST_REAP")
            self.assertEqual(fabric.stats.nat_mappings_created, 2)
            self.assertEqual(len(fabric.get_cgnat_external_addrs("cli")), 1)
            self.assertEqual(len(fabric._transient_slots), 1)
        finally:
            await fabric.stop()
            cli.close()
            transient.close()
            srv.close()

    async def test_11_reaper_vs_inflight_delayed_timer_race(self) -> None:
        """
        Regression test: if a NAT/CGNAT/transient slot expires and closes its transport
        while delayed/duplicated timers are still pending, firing timers MUST NOT raise
        unhandled loop exceptions and MUST NOT falsely increment `stats.forwarded`.
        """
        loop = asyncio.get_running_loop()
        prev_handler = loop.get_exception_handler()
        unhandled: List[dict] = []

        def _capture_exc(_loop: asyncio.AbstractEventLoop, context: dict) -> None:
            unhandled.append(context)

        loop.set_exception_handler(_capture_exc)
        cli = await _make_endpoint(echo=False)
        transient = await _make_endpoint(echo=False)
        srv = await _make_endpoint(echo=False)
        proxy_srv = await _make_endpoint(echo=False)
        proxy_cli = await _make_endpoint(echo=False)

        imp = WanImpairment(one_way_delay_ms=300.0, duplicate_rate=0.5, duplicate_delay_ms=10.0)
        fabric = WanFabric(default_impairment=imp, seed=1111, nat_timeout_sec=0.10)
        proxy = WanUdpProxy(
            listen_addr=("127.0.0.1", 0),
            target_addr=proxy_srv.local_addr,  # type: ignore[arg-type]
            impairment=imp,
            nat_mode=NatMode.SYMMETRIC_CGNAT,
            seed=1112,
            nat_timeout_sec=0.10,
        )
        try:
            await fabric.start()
            await fabric.register_node("cli", cli.local_addr, NatMode.SYMMETRIC_CGNAT)  # type: ignore[arg-type]
            w_srv = await fabric.register_node("srv", srv.local_addr, NatMode.OPEN)  # type: ignore[arg-type]
            p_addr = await proxy.start()

            # Send packets that schedule 300ms delayed timers, while reaper expires slots at ~100ms
            for i in range(4):
                cli.send(f"FAB_CGNAT_{i}".encode(), w_srv)
                transient.send(f"FAB_TRANS_{i}".encode(), w_srv)
                proxy_cli.send(f"PROXY_{i}".encode(), p_addr)

            # Wait > 420ms so slots expire at ~125ms AND all 300ms+10ms timers fire against closed transports
            await asyncio.sleep(0.45)

            self.assertEqual(unhandled, [], f"Unhandled asyncio exceptions during reaper race: {unhandled}")
            self.assertEqual(fabric.stats.nat_mappings_expired, 1)
            self.assertEqual(fabric.stats.forwarded, 0, "Closed transport MUST NOT increment fabric forwarded")
            self.assertEqual(len(srv.received), 0)
            self.assertEqual(proxy.stats.nat_mappings_expired, 1)
            self.assertEqual(proxy.stats.forwarded, 0, "Closed transport MUST NOT increment proxy forwarded")
            self.assertEqual(len(proxy_srv.received), 0)
        finally:
            loop.set_exception_handler(prev_handler)
            await fabric.stop()
            await proxy.stop()
            cli.close()
            transient.close()
            srv.close()
            proxy_srv.close()
            proxy_cli.close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
