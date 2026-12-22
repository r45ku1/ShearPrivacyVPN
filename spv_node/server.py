"""Shear Privacy VPN node: one RPT v3 relay.

Keeps nothing about its users. There is no log of any kind: no connection log, no
traffic log, no list of devices (each session uses a fresh device key). A session
lives in memory only, and is forgotten on BYE, on idle, or when the process stops.
The node writes its own ElGamal key and, when it bills (--billing), its credit store:
credit ids with the bytes they have left and the payments already counted, nothing
about who or when (spv_node/billing.py, docs/BILLING.md).

The tunnel interface, its address and the exit NAT are set up by spv-node-net
(run by the systemd unit before and after this process); this process only
attaches to the interface.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import ipaddress
import json
import os
import platform
import re
import select
import signal
import socket
import struct
import shutil
import subprocess
import sys
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path

from spv.elgamal import ElGamalPrivateKey, fingerprint_public, generate_keypair
from spv.handshake import HandshakeError, TunnelParams, node_complete_hello
from spv.session import SessionCrypto
from spv.wire import HEADER_LEN, HYBRID_MIN, MsgType, WireError, pack_busy, pack_cookie, parse_hello_cookie, peek_type

from . import flows
from .billing import Biller, BillingConfig, ChainView, CreditStore, SessionBill
from .dns import DnsForwarder, lookup
from .wallet_path import WalletPath

TUNSETIFF = 0x400454CA
IFF_TUN = 0x0001
IFF_NO_PI = 0x1000

IDLE_SEC = 180.0
UNCONFIRMED_SEC = 10.0  # a session no sealed frame has confirmed yet
MAX_SESSIONS = 250
MAX_SESSIONS_PER_SOURCE = 4  # one address never holds every seat
# A full node also ends a session that for this long has moved nothing but the wallet path's
# packets, and has no payment on its way: time enough to catch up and pay.
PATH_SEAT_SEC = 1800.0
EVICT_IDLE_SEC = 30.0  # a full node ends an unpaid session that has moved no data for this long
# A freed tunnel address is given out again only once the kernel's flows for it are cleared
# and this long has passed (past a pending DNS answer, 5 s), so nothing of its last user's
# traffic, NAT mappings or lookups ever reaches the next one.
REUSE_AFTER_SEC = 10.0
COOKIES_PER_SEC = 200  # cookies handed out per second in all (a flood of bare hellos costs little)
CHALLENGE_EVERY = 1.0  # at most one roaming challenge a second per session
TUN_READS_PER_ROUND = 64
MIN_CLIENT_HELLO = HEADER_LEN + 32 + 256 + 4 + HYBRID_MIN + 64  # the smallest frame that can be a hello
EMPTY_TELL_SEC = 5.0  # how often a session that ran out of credit is told so
COOKIE_EPOCH_SEC = 30.0  # a cookie is good for this epoch and the one before it
LIMITER_MAX_SOURCES = 4096
DNS_PORT = 53
HELLO_PER_SOURCE = (4, 10.0)  # at most 4 hellos per 10 s from one address
HELLO_GLOBAL_PER_SEC = 20


@dataclass
class Session:
    crypto: SessionCrypto
    addr: tuple[str, int]
    vpn_ip: str
    last: float = field(default_factory=time.monotonic)
    confirmed: bool = False
    bill: SessionBill | None = None
    hello_key: bytes | None = None  # while unconfirmed: the hello whose answer is kept for a repeat
    data_last: float = field(default_factory=time.monotonic)  # the last DATA either way
    path_since: float | None = None  # on the wallet path only, since then
    challenge: bytes | None = None  # sent to an address the session roamed to, not yet answered
    challenge_addr: tuple | None = None
    challenge_at: float = -1e18


class HelloLimiter:
    """Memory only, and forgets an address as soon as its window passes."""

    def __init__(self, per_source=HELLO_PER_SOURCE, global_per_sec=HELLO_GLOBAL_PER_SEC):
        self.count, self.window = per_source
        self.global_per_sec = global_per_sec
        self._seen: dict[str, list[float]] = {}
        self._global: list[float] = []

    def allow(self, source: str, now: float) -> bool:
        self._global = [t for t in self._global if now - t < 1.0]
        if len(self._global) >= self.global_per_sec:
            return False
        if source not in self._seen and len(self._seen) >= LIMITER_MAX_SOURCES:
            self.prune(now)
            if len(self._seen) >= LIMITER_MAX_SOURCES:
                return False  # the table never grows past its bound
        times = [t for t in self._seen.get(source, ()) if now - t < self.window]
        if len(times) >= self.count:
            self._seen[source] = times
            return False
        times.append(now)
        self._seen[source] = times
        self._global.append(now)
        return True

    def retry_after(self, source: str, now: float) -> float:
        """Seconds until this address may say hello again (at least a little)."""
        times = [t for t in self._seen.get(source, ()) if now - t < self.window]
        wait = self.window - (now - times[0]) if len(times) >= self.count else 0.0
        return max(wait, 1.0 - (now - self._global[0]) if len(self._global) >= self.global_per_sec else 0.0, 0.25)

    def prune(self, now: float) -> None:
        for k in [k for k, v in self._seen.items() if not v or now - v[-1] >= self.window]:
            del self._seen[k]


class Node:
    def __init__(self, key: ElGamalPrivateKey, net: str, mtu: int):
        self.key = key
        self.net = ipaddress.IPv4Network(net)
        hosts = list(self.net.hosts())
        self.gateway = str(hosts[0])
        self.pool = [str(h) for h in hosts[1:]]
        self.mtu = mtu
        self.by_sid: dict[bytes, Session] = {}
        self.by_ip: dict[str, bytes] = {}
        self.limiter = HelloLimiter()
        # Memory only, new at every start: the key of the cookies this process hands out.
        self._cookie_key = os.urandom(32)
        # The host's own addresses: a client never reaches them through the tunnel.
        self.host_ips: frozenset[str] = frozenset()
        # Addresses ever given out, and those freed (oldest first) waiting to be clear for reuse.
        self._given: set[str] = set()
        self._freed: dict[str, float] = {}
        self._cleared: set[str] = set()
        self._ending: set[str] = set()  # freed, and its connections to a wallet node are not over
        self._cleared_lock = threading.Lock()
        # Called with each freed address (main: clear its kernel flows and pending lookups,
        # then cleared(ip)). None: nothing to clear (tests), so it is clear at once.
        self.on_free = None
        # With a wallet path, called at once with each freed address and its connections to a
        # wallet node (main: clear everything else of it); on_free follows when those are over.
        self.on_leave = None
        # None: the node does not bill (a private node); every session runs free.
        self.biller: Biller | None = None
        # What a session with no grace and no credit still reaches (None: nothing).
        self.wallet_path: WalletPath | None = None
        # A hello's answer, kept while its session is unconfirmed, so a hello sent again (its
        # answer was lost) gets the same answer, not a second session. Memory only.
        self._answers: dict[bytes, tuple[bytes, bytes]] = {}
        self._cookie_tokens = float(COOKIES_PER_SEC)
        self._cookie_refill = time.monotonic()

    # ---- cookies

    def cookie_for(self, addr: tuple[str, int], now: float, back: int = 0) -> bytes:
        epoch = int(now // COOKIE_EPOCH_SEC) - back
        msg = b"RPT3-COOKIE|" + socket.inet_aton(addr[0]) + struct.pack("!HQ", addr[1] & 0xFFFF, epoch)
        return hmac.new(self._cookie_key, msg, hashlib.sha256).digest()[:16]

    def cookie_ok(self, cookie: bytes, addr: tuple[str, int], now: float) -> bool:
        return any(hmac.compare_digest(cookie, self.cookie_for(addr, now, back)) for back in (0, 1))

    # ---- sessions

    def _free_ip(self, now: float | None = None) -> str | None:
        """An address never given out; else the one freed longest ago whose flows are cleared."""
        for ip in self.pool:
            if ip not in self._given:
                return ip
        now = time.monotonic() if now is None else now
        with self._cleared_lock:
            for ip, t in self._freed.items():
                if now - t >= REUSE_AFTER_SEC and ip in self._cleared:
                    return ip
        return None

    def _give(self, ip: str) -> None:
        self._given.add(ip)
        self._freed.pop(ip, None)
        with self._cleared_lock:
            self._cleared.discard(ip)

    def cleared(self, ip: str) -> None:
        """The kernel's flows and the resolver's pending answers for a freed address are gone."""
        with self._cleared_lock:
            self._cleared.add(ip)

    def drop(self, sid: bytes, now: float | None = None) -> None:
        s = self.by_sid.pop(sid, None)
        if s is not None:
            self.by_ip.pop(s.vpn_ip, None)
            self._forget_answer(s)
            now = time.monotonic() if now is None else now
            self._freed[s.vpn_ip] = now
            if self.wallet_path is None:
                self._clear(s.vpn_ip)
            else:
                left = self.wallet_path.gone(s.vpn_ip)
                self._ending.add(s.vpn_ip)
                if self.on_leave is not None:
                    self.on_leave(s.vpn_ip, left)

    def _clear(self, ip: str) -> None:
        if self.on_free is None:
            self.cleared(ip)
        else:
            self.on_free(ip)

    def _forget_answer(self, s: Session) -> None:
        if s.hello_key is not None:
            self._answers.pop(s.hello_key, None)
            s.hello_key = None

    def _unpaid(self, s: Session) -> bool:
        """A session that holds no paid credit (on a billing node)."""
        if self.biller is None or s.bill is None:
            return False
        return s.bill.credit is None or self.biller.store.balance(s.bill.credit) == 0

    def expire(self, now: float) -> None:
        # PINGs keep a paid session; an unpaid one is kept only by moving data, so free seats
        # cannot be held by pinging.
        for sid in [k for k, s in self.by_sid.items()
                    if now - s.last > (IDLE_SEC if s.confirmed else UNCONFIRMED_SEC)
                    or (self._unpaid(s) and now - s.data_last > IDLE_SEC)]:
            self.drop(sid, now)
        self.limiter.prune(now)
        if self.biller is not None:
            self.biller.grace.prune(now)
        if self.wallet_path is not None:
            self.wallet_path.prune(now)
        busy = self.wallet_path.busy(now) if self._ending else ()
        for ip in [ip for ip in self._ending if socket.inet_aton(ip) not in busy]:
            self._ending.remove(ip)
            self._clear(ip)

    def lookups_due(self, now: float, last: float) -> bool:
        """Every minute; every ten seconds while a wallet node's name was never found."""
        every = 10 if self.wallet_path is not None and self.wallet_path.missing() else 60
        return int(now) // every != int(last) // every

    def _make_room(self, now: float) -> bool:
        """A full node ends the unpaid session that has moved no data for longest, if that is
        at least EVICT_IDLE_SEC and no receipt of it waits for the chain; else the one that has
        been on the wallet path only for longest, if that is at least PATH_SEAT_SEC. True when
        a seat is free now."""
        unpaid = [(k, s) for k, s in self.by_sid.items()
                  if s.confirmed and self._unpaid(s)
                  and not (self.biller is not None and s.bill is not None and self.biller.waiting(s.bill, now))]
        go = [(s.data_last, k) for k, s in unpaid if now - s.data_last >= EVICT_IDLE_SEC] \
            or [(s.path_since, k) for k, s in unpaid if s.path_since is not None and now - s.path_since >= PATH_SEAT_SEC]
        if not go:
            return False
        self.drop(min(go)[1], now)
        return True

    def _cookie_allowed(self, now: float) -> bool:
        self._cookie_tokens = min(float(COOKIES_PER_SEC), self._cookie_tokens + (now - self._cookie_refill) * COOKIES_PER_SEC)
        self._cookie_refill = now
        if self._cookie_tokens < 1.0:
            return False
        self._cookie_tokens -= 1.0
        return True

    def may_reach(self, dst: str | None, proto: int | None = None, dport: int | None = None) -> bool:
        if dst is None:
            return False
        if dst == self.gateway:
            # The gateway is the node's resolver and nothing else.
            return proto in (6, 17) and dport == DNS_PORT
        if dst in self.host_ips:
            return False
        ip = ipaddress.IPv4Address(dst)
        return ip.is_global and not ip.is_multicast and ip not in self.net

    # ---- frames

    def on_udp(self, data: bytes, addr: tuple[str, int], send, tun_write) -> None:
        # Whatever one datagram does wrong, the node drops it and serves everyone else.
        try:
            self._on_udp(data, addr, send, tun_write)
        except Exception:
            pass

    def source_of(self, ip: str) -> str | None:
        """The source address of the session on a tunnel address (None: no session)."""
        sid = self.by_ip.get(ip)
        s = self.by_sid.get(sid) if sid is not None else None
        return s.addr[0] if s is not None else None

    def _sessions_of(self, host: str) -> int:
        return sum(1 for s in self.by_sid.values() if s.addr[0] == host)

    def on_chain(self, send) -> None:
        """Sends the answers to receipts whose chain lookup finished."""
        if self.biller is not None:
            try:
                self.biller.chain_done()
            except Exception:
                pass

    def _reply_to(self, sid: bytes, send):
        def reply(payload: bytes) -> None:
            sess = self.by_sid.get(sid)
            if sess is not None:  # a session gone meanwhile is told nothing
                send(sess.crypto.seal(MsgType.CREDIT, payload), sess.addr)
        return reply

    def _on_udp(self, data: bytes, addr: tuple[str, int], send, tun_write) -> None:
        kind = peek_type(data)
        if kind is None:
            return
        now = time.monotonic()
        if kind == MsgType.CLIENT_HELLO:
            # No work and no state for a bare hello: only a cookie for this address, which is
            # smaller than any hello, and only so many a second in all.
            if len(data) >= MIN_CLIENT_HELLO and self._cookie_allowed(now):
                send(pack_cookie(self.cookie_for(addr, now)), addr)
            return
        if kind == MsgType.HELLO_COOKIE:
            try:
                cookie, data = parse_hello_cookie(data)
            except WireError:
                return
            if peek_type(data) != MsgType.CLIENT_HELLO or not self.cookie_ok(cookie, addr, now):
                return
            key = hashlib.sha256(data).digest()[:16]
            kept = self._answers.get(key)
            if kept is not None:
                old = self.by_sid.get(kept[0])
                if old is not None and old.addr == addr and not old.confirmed:
                    send(kept[1], addr)  # the same answer again: no second session, no limiter
                    return
            def busy(wait: float) -> None:
                send(pack_busy(cookie, min(0xFFFF, max(1, int(wait * 1000)))), addr)

            if self._sessions_of(addr[0]) >= MAX_SESSIONS_PER_SOURCE:
                return busy(5.0)
            if not self.limiter.allow(addr[0], now):
                return busy(self.limiter.retry_after(addr[0], now))
            sid = os.urandom(8)
            while sid in self.by_sid:
                sid = os.urandom(8)
            ip = self._free_ip(now)
            try:
                # Checked before any seat is taken from anyone: only a real hello that passed
                # the limiter may make an idle unpaid session give way.
                res = node_complete_hello(self.key, data, sid, TunnelParams(ip or self.gateway, self.gateway, self.mtu))
            except (HandshakeError, ValueError):  # anything a stranger sends is a refusal, never a crash
                return
            if ip is None:
                # No address to give: ending someone's session would not give one either (a
                # freed address waits before it is given again), so nobody is pushed out.
                return busy(5.0)
            if len(self.by_sid) >= MAX_SESSIONS and not self._make_room(now):
                return busy(5.0)
            self._give(ip)
            sess = Session(res.crypto, addr, ip, now, hello_key=key)
            self._answers[key] = (sid, res.reply)
            self.by_sid[sid] = sess
            self.by_ip[ip] = sid
            send(res.reply, addr)
            if self.biller is not None:
                sess.bill = self.biller.open_session(addr, now)
                for part in self.biller.hello_bill(sess.bill):
                    send(sess.crypto.seal(MsgType.BILL_INFO, part), addr)
            return
        if len(data) < 13:
            return
        sess = self.by_sid.get(data[5:13])
        if sess is None:
            return
        opened = sess.crypto.open(data)
        if opened is None:
            return  # forged, altered or replayed: the session is not touched
        kind, payload = opened
        sess.last = now
        if not sess.confirmed:
            sess.confirmed = True
            self._forget_answer(sess)
        if tuple(addr) != tuple(sess.addr):
            # Roaming. A frame that opened shows the session is there, not that the address is
            # its own (the client may have forged it): the tunnel's traffic moves there only
            # once that address answers a challenge sent to it.
            if kind == MsgType.PONG and sess.challenge is not None and sess.challenge_addr == tuple(addr) \
                    and hmac.compare_digest(payload, sess.challenge):
                sess.addr = tuple(addr)
                sess.challenge = sess.challenge_addr = None
                return
            if sess.challenge_addr != tuple(addr) or now - sess.challenge_at >= CHALLENGE_EVERY:
                sess.challenge = os.urandom(8)
                sess.challenge_addr = tuple(addr)
                sess.challenge_at = now
                send(sess.crypto.seal(MsgType.PING, sess.challenge), addr)
        if kind == MsgType.DATA:
            # No spoofed source leaves the tunnel, and a client reaches only the internet
            # and the node's resolver: never another client, the host's own networks or
            # the cloud's metadata service.
            if _source_ip(payload) == sess.vpn_ip and self.may_reach(_dest_ip(payload), *_proto_port(payload)):
                if self.wallet_path is not None and sess.bill is not None and not self.wallet_path.let_out(sess.bill.tag, payload, now):
                    # Past its share of connections to a wallet node, or one that is over: it costs nothing.
                    if (told := self.wallet_path.answer(payload)) is not None:
                        send(sess.crypto.seal(MsgType.DATA, told), sess.addr)
                    return
                if self._charge(sess, payload, True, send, now):
                    if self.wallet_path is not None and sess.bill is not None:
                        self.wallet_path.went_out(sess.bill.tag, payload, now)
                    sess.data_last = now
                    tun_write(payload)
        elif kind == MsgType.PING:
            send(sess.crypto.seal(MsgType.PONG, b""), addr)
            if self.biller is not None and sess.bill is not None:
                meter = self.biller.meter(sess.bill)
                if meter is not None:
                    send(sess.crypto.seal(MsgType.CREDIT, meter), sess.addr)
        elif kind == MsgType.BYE:
            self.drop(sess.crypto.session_id)
        elif kind == MsgType.CREDIT_USE and self.biller is not None:
            replies = self.biller.on_credit_use(sess.bill, payload, addr)
            for part in replies[:-1]:
                send(sess.crypto.seal(MsgType.BILL_INFO, part), addr)
            if replies:
                send(sess.crypto.seal(MsgType.CREDIT, replies[-1]), addr)
        elif kind == MsgType.RECEIPT and self.biller is not None:
            answer = self.biller.on_receipt(sess.bill, payload, now, reply=self._reply_to(sess.crypto.session_id, send))
            if answer is not None:
                send(sess.crypto.seal(MsgType.CREDIT, answer), addr)

    def _charge(self, sess: Session, packet: bytes, up: bool, send, now: float) -> bool:
        """True when the session may move this packet (always, on a node that does not bill):
        out of its grace, then its credit, and with neither only on the wallet path."""
        if self.biller is None or sess.bill is None:
            return True
        if self.biller.charge(sess.bill, len(packet), now):
            sess.path_since = None
            return True
        if now - sess.bill.told_empty >= EMPTY_TELL_SEC:
            sess.bill.told_empty = now
            send(sess.crypto.seal(MsgType.CREDIT, self.biller.empty_notice(sess.bill)), sess.addr)
        if self.wallet_path is None or not self.wallet_path.carry(sess.bill.tag, packet, up, self.gateway, now):
            return False
        if sess.path_since is None:
            sess.path_since = now
        return True

    def from_host(self, packet: bytes) -> bool:
        """A packet the host itself sent toward a client, other than the resolver's answers and
        the gateway's ICMP errors: a local program never reaches a client, nor spends its credit."""
        src = _source_ip(packet)
        if src != self.gateway:
            return src in self.host_ips
        # The gateway is one of the host's own addresses (on the tunnel): its resolver's
        # answers and ICMP errors are the only packets of the host a client gets.
        proto, sport, _ = _ports(packet)
        if proto in (6, 17):
            return sport != DNS_PORT
        if proto == 1:
            ihl = (packet[0] & 0x0F) * 4
            return len(packet) <= ihl or packet[ihl] not in (3, 11)  # unreachable, time exceeded
        return True

    def on_tun(self, packet: bytes, send) -> None:
        dst = _dest_ip(packet)
        if dst is None or self.from_host(packet):
            return
        now = time.monotonic()
        if self.wallet_path is not None:
            self.wallet_path.came_back(packet, now)
        sid = self.by_ip.get(dst)
        if sid is None:
            return
        sess = self.by_sid[sid]
        if self._charge(sess, packet, False, send, now):
            sess.data_last = now
            send(sess.crypto.seal(MsgType.DATA, packet), sess.addr)


def _dest_ip(pkt: bytes) -> str | None:
    if len(pkt) < 20 or pkt[0] >> 4 != 4:
        return None
    return socket.inet_ntoa(pkt[16:20])


def _ports(pkt: bytes) -> tuple[int | None, int | None, int | None]:
    """The IPv4 protocol and, for TCP and UDP, the source and destination ports (first
    fragment only, and only behind a header of at least 20 bytes)."""
    if len(pkt) < 20 or pkt[0] >> 4 != 4:
        return None, None, None
    proto = pkt[9]
    ihl = (pkt[0] & 0x0F) * 4
    frag = struct.unpack("!H", pkt[6:8])[0] & 0x1FFF
    if proto in (6, 17) and frag == 0 and ihl >= 20 and len(pkt) >= ihl + 4:
        sport, dport = struct.unpack("!HH", pkt[ihl : ihl + 4])
        return proto, sport, dport
    return proto, None, None


def _proto_port(pkt: bytes) -> tuple[int | None, int | None]:
    """The IPv4 protocol and, for TCP and UDP, the destination port."""
    proto, _, dport = _ports(pkt)
    return proto, dport


class FlowClearer:
    """Clears the kernel's connection tracking (and so its NAT mappings) for a freed tunnel
    address, off the packet loop, then tells the node it may give the address out again.
    [before] runs first (main: the resolver aborts the address's connections and waits for
    them to close). The flows are cleared once at once and once more [again] seconds later,
    just before the address may be given out, so nothing that was still in flight at the
    first clear is carried to the next user. One that fails is tried again; until then the
    address is not given out."""

    def __init__(self, node: "Node", run=None, retry: float = 5.0, before=None, again: float = REUSE_AFTER_SEC):
        import queue

        self.node = node
        self.retry = retry
        self.again = again
        self._before = before
        self._run = run or self._flows
        self._q: "queue.Queue[tuple[str, int]]" = queue.Queue()
        threading.Thread(target=self._loop, name="spv-flow-clear", daemon=True).start()

    def clear(self, ip: str) -> None:
        self._q.put((ip, 1))

    def clear_others(self, ip: str, left: list[tuple[bytes, bytes]]) -> None:
        """At once, all but [left]."""
        self._q.put((ip, left))

    @staticmethod
    def _flows(ip: str) -> bool:
        flows.clear(ip)
        return True

    @staticmethod
    def _conntrack(ip: str) -> bool:
        """The same by commands, for a kernel older than flows needs."""
        for side in ("-s", "-d"):
            p = subprocess.run(["conntrack", "-D", side, ip], capture_output=True, text=True, timeout=10)
            if p.returncode != 0 and "0 flow entries" not in p.stderr:
                return False
        return True

    def _later(self, wait: float, item: tuple[str, int]) -> None:
        t = threading.Timer(wait, self._q.put, args=(item,))
        t.daemon = True
        t.start()

    def _loop(self) -> None:
        while True:
            ip, step = self._q.get()
            if isinstance(step, list):
                try:
                    for near, node in step:
                        flows.keep(near, node)
                    flows.clear(ip, kept=True)
                    ok = True
                except Exception:
                    ok = False
                if not ok and ip in self.node._ending:  # else it is cleared whole, and may be another's
                    self._later(self.retry, (ip, step))
                continue
            try:
                # Connections that are not closed yet keep the address back: tried again later,
                # so one slow address never holds up the others.
                ok = not (step == 1 and self._before is not None and self._before(ip) is False)
                ok = ok and self._run(ip)
            except Exception:  # whatever went wrong, the address waits and the clearer goes on
                ok = False
            if not ok:
                self._later(self.retry, (ip, step))
            elif step == 1:
                self._later(self.again, (ip, 2))
            else:
                self.node.cleared(ip)


def open_store(path: Path, init: bool, keep_blocks: int, chain, floor: int = 0) -> CreditStore:
    """The credit store. A new one (--billing-init, no store yet) starts at the chain's tip:
    no payment from before it is ever counted, so one made again after a loss, or by an init
    left in the config, counts nothing twice. Without the chain view no new store is made.
    [floor] (--billing-floor) is a height the operator knows the network has passed: the
    store never starts below it, even when this host's Sentinel is behind."""
    if init and not path.exists():
        try:
            floor = max(floor, chain.ready_tip())
        except OSError:
            # Started again by systemd a few seconds later: the helper may still be reading.
            raise SystemExit("spv-node: --billing-init needs the chain view, synced, to start the store at its tip") from None
    return CreditStore(path, init=init, keep_blocks=keep_blocks, floor=floor)


def clear_when_freed(node: "Node", dns, clearer: FlowClearer) -> None:
    def on_free(ip: str) -> None:
        dns.forget(ip)  # at once; the clearer waits for its connections to be gone
        clearer.clear(ip)

    def on_leave(ip: str, left: list[tuple[bytes, bytes]]) -> None:
        dns.forget(ip)
        clearer.clear_others(ip, left)

    node.on_free, node.on_leave = on_free, on_leave


def clear_all_or_stop(net: ipaddress.IPv4Network, run) -> None:
    """Before the first session: what the last run's sessions left in the kernel, for every tunnel
    address, as each may be given out at once."""
    try:
        ok = all(run(str(ip)) for ip in net.hosts())
    except (OSError, subprocess.SubprocessError):
        ok = False
    if not ok:
        raise SystemExit("spv-node: cannot clear the last run's connection tracking")


def clear_flows_or_stop(node: "Node", dns) -> None:
    """All that the kernel remembers of a tunnel address goes: now, and whenever one is freed."""
    run = conntrack_or_stop(path=node.wallet_path is not None)
    clear_all_or_stop(node.net, run)
    clear_when_freed(node, dns, FlowClearer(node, run=run, before=dns.forget_and_wait))


def conntrack_or_stop(which=None, works=None, path: bool = False):
    """How a freed address's flows are cleared: by the node itself, or by a command. A node that cannot
    does not start: the next user of the address would get the last one's traffic."""
    if (works or flows.works)():
        return FlowClearer._flows
    if path:
        raise SystemExit("spv-node: walletPath needs Linux 6.9 or later, and CAP_NET_ADMIN")
    if (which or shutil.which)("conntrack") is None:
        raise SystemExit("spv-node: conntrack is needed (the conntrack package)")
    return FlowClearer._conntrack


def read_host_ips(read=None) -> frozenset[str]:
    """Every IPv4 address on this host (from `ip -4 -o addr`)."""
    if read is None:
        def read():
            return subprocess.run(["ip", "-4", "-o", "addr", "show"], capture_output=True, text=True, timeout=5).stdout
    out = set()
    for line in read().splitlines():
        parts = line.split()
        if "inet" in parts:
            out.add(parts[parts.index("inet") + 1].split("/")[0])
    return frozenset(out)


def host_ips_or_stop(read=None) -> frozenset[str]:
    """The host's addresses at start. A node that cannot read them does not start: without
    them it could not keep clients off the host itself."""
    try:
        got = read_host_ips(read)
    except (OSError, subprocess.SubprocessError, ValueError):
        got = frozenset()
    if not got:
        raise SystemExit("cannot read this host's own addresses (ip -4 -o addr show)")
    return got


def refresh_host_ips(node: "Node", read=None) -> None:
    """Re-reads the host's addresses; when that fails the last set stays (never an empty one)."""
    try:
        node.host_ips = read_host_ips(read) or node.host_ips
    except (OSError, subprocess.SubprocessError, ValueError):
        pass


def refresh_lookups(node: "Node", now: float) -> None:
    """What the node reads again every minute, off the packet loop."""
    refresh_host_ips(node)
    if node.wallet_path is not None:
        node.wallet_path.refresh(now)


def _source_ip(pkt: bytes) -> str | None:
    if len(pkt) < 20 or pkt[0] >> 4 != 4:
        return None
    return socket.inet_ntoa(pkt[12:16])


def open_tun(name: str) -> int:
    import fcntl  # Linux only; the rest of the node is plain Python

    fd = os.open("/dev/net/tun", os.O_RDWR)
    fcntl.ioctl(fd, TUNSETIFF, struct.pack("16sH", name.encode("ascii"), IFF_TUN | IFF_NO_PI))
    return fd


def load_key(state: Path) -> ElGamalPrivateKey:
    state.mkdir(parents=True, exist_ok=True)
    os.chmod(state, 0o700)
    path = state / "node_elgamal.key"
    if path.exists():
        return ElGamalPrivateKey.import_bytes(path.read_bytes())
    key = generate_keypair()
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(key.export())
    return key


CONFIG_KEYS = {"payCodeFile", "rate", "graceBytes", "minConf", "keepBlocks", "chainView", "walletPath"}


def check_config(path: str, upstream: tuple[str, int]) -> int:
    """For the operator, before a restart: the unit throws the node's own output away, so a
    config it cannot use would only show as a node that keeps restarting. 0 when all is well."""
    try:
        cfg = BillingConfig.load(path)
        unknown = sorted(set(json.loads(Path(path).read_text(encoding="utf-8"))) - CONFIG_KEYS)
    except (OSError, ValueError, TypeError) as e:
        print(f"cannot be used: {e}")
        return 1
    for key in unknown:
        print(f"unknown setting, not read: {key}")
    if cfg.wallet_path is None:
        print("no wallet path: at zero credit everything is dropped")
        return int(bool(unknown))
    p, bad = cfg.wallet_path, bool(unknown)
    print(f"wallet path: {p.source_hour} bytes an hour and {p.source_sec} a second for each address, {p.exit_hour} an hour in all")
    print(f"connections to the nodes: {p.source_links} for each address, {p.exit_links} in all")
    version = re.match(r"(\d+)\.(\d+)", platform.release())  # not by trying: this runs without the node's rights
    if version is not None and tuple(map(int, version.groups())) < (6, 9):
        bad = True
        print("  walletPath needs Linux 6.9 or later: the node will not start")
    for name, port in p.nodes:
        try:
            print(f"  {name}:{port} is at {', '.join(lookup(name, upstream))}")
        except OSError as e:
            bad = True
            print(f"  {name}:{port} was not found ({e})")
    return int(bad)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Shear Privacy VPN node (RPT v3)")
    ap.add_argument("--listen", default="0.0.0.0:44044")
    ap.add_argument("--tun", default="spv0")
    ap.add_argument("--net", default="10.77.0.0/24")
    ap.add_argument("--mtu", type=int, default=1380)
    ap.add_argument("--state", default="/var/lib/shear-privacy-vpn")
    ap.add_argument("--dns-upstream", default="127.0.0.53:53")
    ap.add_argument("--billing", help="the runtime billing config (root-only; see docs/BILLING.md)")
    ap.add_argument("--billing-floor", type=int, default=0,
                    help="with --billing-init: a height the network has passed (the store never starts below it)")
    ap.add_argument("--billing-init", action="store_true",
                    help="start an empty credit store if there is none (first start only)")
    ap.add_argument("--print-public", action="store_true", help="print the node's public key (hex) and exit")
    ap.add_argument("--check", action="store_true",
                    help="read --billing, look its wallet nodes up, say what was found and exit; starts and changes nothing")
    a = ap.parse_args(argv)
    up_host, up_port = a.dns_upstream.rsplit(":", 1)
    upstream = (up_host, int(up_port))
    if a.check:
        return check_config(a.billing, upstream)

    key = load_key(Path(a.state))
    if a.print_public:
        print(key.public.export().hex())
        print("fingerprint", fingerprint_public(key.public), file=sys.stderr)
        return 0

    node = Node(key, a.net, a.mtu)
    node.host_ips = host_ips_or_stop()
    if a.billing:
        # A config that cannot be used stops the node: it never runs free by mistake.
        cfg = BillingConfig.load(a.billing)
        chain = ChainView(cfg.chain_view)
        store = open_store(Path(a.state) / "credit.json", a.billing_init, cfg.keep_blocks, chain, a.billing_floor)
        node.biller = Biller(cfg, store, chain)
        node.biller.start_chain_lookups()
        if cfg.wallet_path is not None:
            node.wallet_path = WalletPath(cfg.wallet_path, lambda name: lookup(name, upstream))
            # Off the loop: a resolver that is slow at boot holds up no paying session.
            threading.Thread(target=refresh_lookups, args=(node, time.monotonic()), name="spv-lookups", daemon=True).start()
    host, port = a.listen.rsplit(":", 1)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 << 20)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4 << 20)
    sock.bind((host, int(port)))
    sock.setblocking(False)
    tun = open_tun(a.tun)
    os.set_blocking(tun, False)
    dns = DnsForwarder(node.gateway, upstream, net=a.net)
    dns.owner_of = node.source_of
    clear_flows_or_stop(node, dns)

    def send(frame: bytes, addr) -> None:
        try:
            sock.sendto(frame, addr)
        except OSError:
            pass

    def tun_write(packet: bytes) -> None:
        try:
            os.write(tun, packet)
        except OSError:
            pass

    if node.wallet_path is not None:
        node.wallet_path.write = tun_write

    stop = []
    signal.signal(signal.SIGTERM, lambda *_: stop.append(1))
    signal.signal(signal.SIGINT, lambda *_: stop.append(1))
    last = time.monotonic()
    while not stop:
        try:
            wake = [node.biller.lookups.wake_fd()] if node.biller is not None and node.biller.lookups else []
            r, _, _ = select.select([sock, tun, *dns.fds(), *wake], [], [],
                                    1.0)
        except InterruptedError:
            continue
        if sock in r:
            for _ in range(256):
                try:
                    data, addr = sock.recvfrom(65535)
                except (BlockingIOError, InterruptedError):
                    break
                except OSError:
                    break
                node.on_udp(data, addr, send, tun_write)
        if tun in r:
            # Down as well as up, many packets a round: a flood of datagrams cannot starve
            # everyone's downlink.
            for _ in range(TUN_READS_PER_ROUND):
                try:
                    packet = os.read(tun, 65535)
                except (BlockingIOError, InterruptedError):
                    break
                except OSError:
                    break
                try:
                    node.on_tun(packet, send)
                except Exception:
                    pass
        if wake and wake[0] in r:
            node.on_chain(send)
        dns.handle([f for f in r if f is not sock and f is not tun and f not in wake])
        now = time.monotonic()
        if now - last >= 2.0:
            if node.lookups_due(now, last):
                # An address the host gains is never reachable either; read off the loop.
                threading.Thread(target=refresh_lookups, args=(node, now), name="spv-lookups", daemon=True).start()
            node.expire(now)
            dns.expire(now)
            if node.biller is not None:
                node.biller.store.maybe_flush(now)
            last = now
    # Forget every session at once; tell no client anything. What they had open at a wallet node
    # is ended, or the next start would count from nothing what the node still holds.
    if node.wallet_path is not None:
        if node.wallet_path.end_all(time.monotonic()):
            end = time.monotonic() + 0.5
            while (left := end - time.monotonic()) > 0 and select.select([tun], [], [], left)[0]:
                try:
                    node.wallet_path.came_back(os.read(tun, 65535), time.monotonic())
                except OSError:
                    break
    if node.biller is not None:
        node.biller.stop_chain_lookups()
        node.biller.store.flush()
    node.by_sid.clear()
    node.by_ip.clear()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
