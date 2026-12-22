#!/usr/bin/env python3
"""
Lightweight Pure-Python Mainline DHT Bootstrap Node (BEP-5 + BEP-44 KRPC over UDP).

Matches Quod's `dht_tracker.glorious` (`DttMiniNode`) wire protocol exactly so
real `quod-cpu node --dht --dht-bootstrap <ip:port>` daemons can perform full
BEP-5 (`get_peers`/`announce_peer`) and BEP-44 (`get`/`put`) topic discovery
locally and through `wan_udp_proxy.py` without touching public DHT routers.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, asdict
import hashlib
import hmac
import os
import socket
import struct
from typing import Any, Dict, List, Optional, Tuple

BENC_MAX_DEPTH = 16
BENC_MAX_PACKET_BYTES = 4096
BENC_MAX_ITEMS = 256
BEP44_MAX_VALUE_BYTES = 1000
BEP44_MAX_SALT_BYTES = 64

Addr = Tuple[str, int]


def bencode_encode(val: Any) -> bytes:
    """Canonical bencode encoder (sorted byte keys for dicts)."""
    out = bytearray()

    def _enc(v: Any) -> None:
        if isinstance(v, int) and not isinstance(v, bool):
            out.extend(b"i")
            out.extend(str(v).encode("ascii"))
            out.extend(b"e")
        elif isinstance(v, (bytes, bytearray)):
            b = bytes(v)
            out.extend(str(len(b)).encode("ascii"))
            out.extend(b":")
            out.extend(b)
        elif isinstance(v, str):
            b = v.encode("utf-8")
            out.extend(str(len(b)).encode("ascii"))
            out.extend(b":")
            out.extend(b)
        elif isinstance(v, list):
            out.extend(b"l")
            for item in v:
                _enc(item)
            out.extend(b"e")
        elif isinstance(v, dict):
            out.extend(b"d")
            norm_items: List[Tuple[bytes, Any]] = []
            for k, dv in v.items():
                kb = k.encode("utf-8") if isinstance(k, str) else bytes(k)
                norm_items.append((kb, dv))
            norm_items.sort(key=lambda kv: kv[0])
            for kb, dv in norm_items:
                out.extend(str(len(kb)).encode("ascii"))
                out.extend(b":")
                out.extend(kb)
                _enc(dv)
            out.extend(b"e")
        else:
            raise TypeError(f"Unsupported bencode type: {type(v)!r}")

    _enc(val)
    return bytes(out)


def bencode_decode(data: bytes) -> Optional[Any]:
    """Bounded bencode decoder (rejects malformed, oversized, or deeply nested payloads)."""
    if not data or len(data) > BENC_MAX_PACKET_BYTES:
        return None
    n = len(data)
    pos = 0
    items = 0

    def _dec_bytes() -> Optional[bytes]:
        nonlocal pos
        if pos >= n or not (48 <= data[pos] <= 57):
            return None
        start = pos
        first = data[pos]
        length = 0
        while pos < n and 48 <= data[pos] <= 57:
            if first == 48 and pos > start:
                return None
            length = length * 10 + (data[pos] - 48)
            if length > BENC_MAX_PACKET_BYTES:
                return None
            pos += 1
        if pos >= n or data[pos] != 58:  # ':'
            return None
        pos += 1
        if length > n - pos:
            return None
        res = data[pos : pos + length]
        pos += length
        return res

    def _dec_int() -> Optional[int]:
        nonlocal pos
        if pos >= n or data[pos] != 105:  # 'i'
            return None
        pos += 1
        if pos >= n:
            return None
        neg = False
        if data[pos] == 45:  # '-'
            neg = True
            pos += 1
            if pos >= n:
                return None
        if not (48 <= data[pos] <= 57):
            return None
        if data[pos] == 48:
            if neg:
                return None
            pos += 1
            if pos >= n or data[pos] != 101:
                return None
            pos += 1
            return 0
        acc = 0
        while pos < n and 48 <= data[pos] <= 57:
            acc = acc * 10 + (data[pos] - 48)
            pos += 1
        if pos >= n or data[pos] != 101:
            return None
        pos += 1
        val = -acc if neg else acc
        if val < -(1 << 63) or val > (1 << 63) - 1:
            return None
        return val

    def _dec(depth: int) -> Optional[Any]:
        nonlocal pos, items
        if depth > BENC_MAX_DEPTH or items >= BENC_MAX_ITEMS or pos >= n:
            return None
        items += 1
        tag = data[pos]
        if tag == 105:  # 'i'
            return _dec_int()
        if tag == 108:  # 'l'
            pos += 1
            lst: List[Any] = []
            while pos < n and data[pos] != 101:
                elem = _dec(depth + 1)
                if elem is None:
                    return None
                lst.append(elem)
            if pos >= n or data[pos] != 101:
                return None
            pos += 1
            return lst
        if tag == 100:  # 'd'
            pos += 1
            dct: Dict[bytes, Any] = {}
            while pos < n and data[pos] != 101:
                if items >= BENC_MAX_ITEMS:
                    return None
                k = _dec_bytes()
                if k is None or k in dct:
                    return None
                v = _dec(depth + 1)
                if v is None:
                    return None
                dct[k] = v
            if pos >= n or data[pos] != 101:
                return None
            pos += 1
            return dct
        if 48 <= tag <= 57:
            return _dec_bytes()
        return None

    val = _dec(0)
    if val is None or pos != n:
        return None
    return val


@dataclass
class Bep44Record:
    target: bytes
    pk: bytes
    salt: bytes
    seq: int
    sig: bytes
    v: Any


@dataclass
class DhtStats:
    rx_packets: int = 0
    tx_packets: int = 0
    ping_queries: int = 0
    find_node_queries: int = 0
    get_peers_queries: int = 0
    announce_peer_queries: int = 0
    bep44_get_queries: int = 0
    bep44_put_queries: int = 0
    bep44_put_accepted: int = 0
    rejected_packets: int = 0

    def snapshot(self) -> Dict[str, int]:
        return asdict(self)


class _DhtProtocol(asyncio.DatagramProtocol):
    def __init__(self, server: "LocalDhtBootstrapNode") -> None:
        self._server = server
        self.transport: Optional[asyncio.DatagramTransport] = None

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self.transport = transport  # type: ignore[assignment]

    def datagram_received(self, data: bytes, addr: Addr) -> None:
        reply = self._server.handle_packet(data, (addr[0], int(addr[1])))
        if reply is not None and self.transport is not None:
            self.transport.sendto(reply, addr)
            self._server.stats.tx_packets += 1

    def error_received(self, exc: Exception) -> None:
        return


class LocalDhtBootstrapNode:
    """
    Pure-stdlib asyncio BEP-5 + BEP-44 KRPC DHT bootstrap responder.
    """

    def __init__(
        self,
        bind_addr: Addr = ("127.0.0.1", 0),
        node_id: Optional[bytes] = None,
        token_secret: Optional[bytes] = None,
    ) -> None:
        self._bind_req = bind_addr
        self.node_id = node_id if node_id is not None else os.urandom(20)
        assert len(self.node_id) == 20
        self._token_secret = token_secret if token_secret is not None else os.urandom(32)
        self.peers_table: Dict[bytes, List[Tuple[bytes, int]]] = {}
        self.bep44_store: Dict[bytes, Bep44Record] = {}
        self.stats = DhtStats()
        self._transport: Optional[asyncio.DatagramTransport] = None
        self.local_addr: Optional[Addr] = None

    async def start(self) -> Addr:
        loop = asyncio.get_running_loop()
        transport, _ = await loop.create_datagram_endpoint(
            lambda: _DhtProtocol(self),
            local_addr=self._bind_req,
        )
        self._transport = transport  # type: ignore[assignment]
        sockname = transport.get_extra_info("sockname")
        self.local_addr = (str(sockname[0]), int(sockname[1]))
        return self.local_addr

    async def stop(self) -> None:
        if self._transport is not None:
            self._transport.close()
            self._transport = None

    def _compute_token(self, ip_bytes: bytes) -> bytes:
        return hmac.new(self._token_secret, b"dtt-tok:" + ip_bytes, hashlib.sha256).digest()[:8]

    def _make_error(self, tid: bytes, code: int, msg: str) -> bytes:
        return bencode_encode({b"t": tid, b"y": b"e", b"e": [code, msg.encode("utf-8")]})

    def _make_resp(self, tid: bytes, r: Dict[bytes, Any]) -> bytes:
        return bencode_encode({b"t": tid, b"y": b"r", b"r": r})

    def handle_packet(self, pkt: bytes, peer_addr: Addr) -> Optional[bytes]:
        self.stats.rx_packets += 1
        root = bencode_decode(pkt)
        if not isinstance(root, dict):
            self.stats.rejected_packets += 1
            return None
        if root.get(b"y") != b"q":
            return None
        tid = root.get(b"t")
        q = root.get(b"q")
        a = root.get(b"a")
        if not isinstance(tid, bytes) or not isinstance(q, bytes):
            self.stats.rejected_packets += 1
            return None
        if not isinstance(a, dict):
            self.stats.rejected_packets += 1
            return self._make_error(tid, 203, "missing args")

        try:
            peer_ip = socket.inet_aton(peer_addr[0])
        except OSError:
            self.stats.rejected_packets += 1
            return None
        peer_port = int(peer_addr[1])
        expected_tok = self._compute_token(peer_ip)

        if q == b"ping":
            self.stats.ping_queries += 1
            return self._make_resp(tid, {b"id": self.node_id})

        if q == b"find_node":
            self.stats.find_node_queries += 1
            return self._make_resp(tid, {b"id": self.node_id, b"nodes": b""})

        if q == b"get_peers":
            self.stats.get_peers_queries += 1
            ih = a.get(b"info_hash")
            if not isinstance(ih, bytes) or len(ih) != 20:
                self.stats.rejected_packets += 1
                return self._make_error(tid, 203, "bad info_hash")
            peers = self.peers_table.get(ih, [])
            r: Dict[bytes, Any] = {b"id": self.node_id, b"token": expected_tok}
            if peers:
                r[b"values"] = [ip4 + struct.pack("!H", p) for ip4, p in peers]
            else:
                r[b"nodes"] = b""
            return self._make_resp(tid, r)

        if q == b"announce_peer":
            self.stats.announce_peer_queries += 1
            tok = a.get(b"token")
            if not isinstance(tok, bytes) or not hmac.compare_digest(tok, expected_tok):
                self.stats.rejected_packets += 1
                return self._make_error(tid, 203, "bad token")
            ih = a.get(b"info_hash")
            if not isinstance(ih, bytes) or len(ih) != 20:
                self.stats.rejected_packets += 1
                return self._make_error(tid, 203, "bad info_hash")
            implied = a.get(b"implied_port", 0)
            if isinstance(implied, int) and implied != 0:
                ann_port = peer_port
            else:
                p_arg = a.get(b"port")
                ann_port = p_arg if isinstance(p_arg, int) and 1 <= p_arg <= 65535 else peer_port
            bucket = self.peers_table.setdefault(ih, [])
            entry = (peer_ip, ann_port)
            if entry not in bucket:
                bucket.append(entry)
            return self._make_resp(tid, {b"id": self.node_id})

        if q == b"get":
            self.stats.bep44_get_queries += 1
            tgt = a.get(b"target")
            if not isinstance(tgt, bytes) or len(tgt) != 20:
                self.stats.rejected_packets += 1
                return self._make_error(tid, 203, "bad target")
            r = {b"id": self.node_id, b"token": expected_tok, b"nodes": b""}
            rec = self.bep44_store.get(tgt)
            if rec is not None:
                r[b"k"] = rec.pk
                r[b"seq"] = rec.seq
                r[b"sig"] = rec.sig
                r[b"v"] = rec.v
            return self._make_resp(tid, r)

        if q == b"put":
            self.stats.bep44_put_queries += 1
            tok = a.get(b"token")
            if not isinstance(tok, bytes) or not hmac.compare_digest(tok, expected_tok):
                self.stats.rejected_packets += 1
                return self._make_error(tid, 203, "bad token")
            pk = a.get(b"k")
            sig = a.get(b"sig")
            seq = a.get(b"seq")
            v = a.get(b"v")
            salt = a.get(b"salt", b"")
            cas = a.get(b"cas")
            if (
                not isinstance(pk, bytes)
                or len(pk) != 32
                or not isinstance(sig, bytes)
                or len(sig) != 64
                or not isinstance(seq, int)
                or seq < 0
                or v is None
                or not isinstance(salt, bytes)
                or len(salt) > BEP44_MAX_SALT_BYTES
            ):
                self.stats.rejected_packets += 1
                return self._make_error(tid, 203, "invalid bep44 put args")
            v_enc = bencode_encode(v)
            if len(v_enc) > BEP44_MAX_VALUE_BYTES:
                self.stats.rejected_packets += 1
                return self._make_error(tid, 205, "value too big")
            target = hashlib.sha1(pk + salt).digest()
            existing = self.bep44_store.get(target)
            if existing is not None:
                if cas is not None and cas != existing.seq:
                    self.stats.rejected_packets += 1
                    return self._make_error(tid, 301, "cas mismatch")
                if seq <= existing.seq:
                    self.stats.rejected_packets += 1
                    return self._make_error(tid, 302, "seq not monotonic")
            self.bep44_store[target] = Bep44Record(
                target=target, pk=pk, salt=salt, seq=seq, sig=sig, v=v
            )
            self.stats.bep44_put_accepted += 1
            return self._make_resp(tid, {b"id": self.node_id})

        self.stats.rejected_packets += 1
        return self._make_error(tid, 204, "method unknown")
