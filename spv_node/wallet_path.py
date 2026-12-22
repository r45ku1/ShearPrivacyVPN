"""The wallet path (docs/BILLING.md): what a session with no grace and no credit still reaches.

All of a client's traffic goes into the tunnel, its Shear wallet's too. With everything
dropped at zero credit the wallet could not reach a node, so it could never pay, and the
credit stayed at zero. So such a session still reaches the wallet nodes the runtime config
names, on their TCP port only, and the exit's resolver for those names only.

It is no free tier: each source address has a rate and an hourly cap, and the whole exit has
a cap. What an address used is kept in memory only, under the grace book's keyed hash, and
deleted when its hour is up; nothing is written anywhere.

Connections to these nodes, and to nothing else, have a limit for each source address, whether
its traffic runs on grace, on credit or on the path, so that all who use a node share it.
"""

from __future__ import annotations

import re
import random
import socket
import struct
import threading
from dataclasses import dataclass, field

from .dns import wire_name

DEFAULT_SOURCE_HOUR = 64 << 20  # a wallet a week behind, and its payment (docs/BILLING.md)
DEFAULT_SOURCE_SEC = 512 << 10
DEFAULT_EXIT_HOUR = 4 << 30
WINDOW = 3600.0
MAX_SOURCES = 4096
MAX_NODES = 8
KEEP_ADDRESS = 3600.0  # an address a name no longer answers with stays this long (caches, open links)
MAX_ADDRESSES = 16  # of one name
# Connections to one node. Nobody's is ever ended for another's: that would show the node whose is
# whose. Instead each source may take only as many as would still be free, a quarter kept back, so
# whoever comes later finds some; the last ones go to those that hold fewer than SMALL.
DEFAULT_EXIT_LINKS = 120
DEFAULT_SOURCE_LINKS = 45  # a browser with six of its sites open (29), and some wallets (2 each)
SMALL = 2  # what a wallet needs
NEW_AT_ONCE, NEW_PER_SEC = 64, 2
# TAKEN: ended by the exit, or by the node's reset; a node that still speaks is told so again.
UNANSWERED, OPEN, CLOSED, TAKEN = range(4)
FIN, RST = 1, 4
# How long after its last packet each is kept (a closed one's last packets still pass). An open one
# is kept while its session lasts, as the node may keep it just as long.
QUIET = (30.0, float("inf"), 60.0, 30.0)
# An open one with no packet either way for this long is ended, at a random time of its own, whether
# its session goes on or not: so its end tells the node only that it was quiet, which it knows.
# What a session leaves open is answered when the node next speaks there, or ends like that.
IDLE_SEC = (600.0, 900.0)
ENDING_SEC = 3.0  # how long a node has to answer a reset
_random = random.SystemRandom()
MAX_LINKS = 8192  # past it the oldest that hold no place are forgotten first
QUERY_MAX = 512
PACKET = 1500
_LABEL = re.compile(r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?")
_KEYS = {"nodes", "sourceBytesPerHour", "sourceBytesPerSec", "exitBytesPerHour", "sourceConnections", "exitConnections"}
_OPT = b"\0\0\x29"  # the EDNS record: the root name, type 41


def _node(text) -> tuple[str, int]:
    host, _, port = text.rpartition(":") if isinstance(text, str) else ("", "", "")
    labels = host.lower().split(".")
    # A name, never an address: the last label of a name starts with a letter.
    if len(host) > 253 or len(labels) < 2 or not labels[-1][:1].isalpha() or not all(_LABEL.fullmatch(x) for x in labels):
        raise ValueError("billing config: walletPath: a node is <name>:<port>")
    if not re.fullmatch(r"[0-9]{1,5}", port) or not 1 <= int(port) <= 65535:
        raise ValueError("billing config: walletPath: bad port")
    return host.lower(), int(port)


@dataclass(frozen=True)
class WalletPathConfig:
    nodes: tuple[tuple[str, int], ...]
    source_hour: int = DEFAULT_SOURCE_HOUR
    source_sec: int = DEFAULT_SOURCE_SEC
    exit_hour: int = DEFAULT_EXIT_HOUR
    source_links: int = DEFAULT_SOURCE_LINKS
    exit_links: int = DEFAULT_EXIT_LINKS

    @classmethod
    def parse(cls, o) -> "WalletPathConfig":
        """{"nodes": ["<name>:<port>", ...], "sourceBytesPerHour": n?, "sourceBytesPerSec": n?,
        "exitBytesPerHour": n?, "sourceConnections": n?, "exitConnections": n?}. Refuses anything it cannot use, an unknown key too."""
        if not isinstance(o, dict) or not set(o) <= _KEYS:
            raise ValueError("billing config: bad walletPath")
        nodes = o.get("nodes")
        if not isinstance(nodes, list) or not 1 <= len(nodes) <= MAX_NODES:
            raise ValueError("billing config: walletPath: bad nodes")
        caps = []
        # A cap one whole packet could never pass is a mistake, not a cap.
        for key, default, low in (("sourceBytesPerHour", DEFAULT_SOURCE_HOUR, PACKET),
                                  ("sourceBytesPerSec", DEFAULT_SOURCE_SEC, 1), ("exitBytesPerHour", DEFAULT_EXIT_HOUR, 60 * PACKET),
                                  ("sourceConnections", DEFAULT_SOURCE_LINKS, 4), ("exitConnections", DEFAULT_EXIT_LINKS, 8)):
            v = o.get(key, default)
            if type(v) is not int or not low <= v < 1 << 63:
                raise ValueError(f"billing config: walletPath: bad {key}")
            caps.append(v)
        return cls(tuple(_node(n) for n in nodes), *caps)


class Bucket:
    """Bytes that may move now: at most [burst], refilled at [rate] a second."""

    def __init__(self, rate: float, burst: float, now: float):
        self.rate, self.burst, self.tokens, self.at = rate, burst, burst, now

    def has(self, n: int, now: float) -> bool:
        self.tokens = min(self.burst, self.tokens + max(0.0, now - self.at) * self.rate)
        self.at = now
        return self.tokens >= n


@dataclass(slots=True)
class Link:
    tag: bytes
    last: float
    seq: int  # the next byte the node expects of the client: what makes it take a reset
    state: int = UNANSWERED
    acked: int = -1  # the byte the client last said it expects of the node,
    sent: int = -1  # and the one after the last the node sent: a true reset has one of the two
    left: bool = False  # its session ended
    idle: float = field(default_factory=lambda: _random.uniform(*IDLE_SEC))

    def holds(self) -> bool:
        return self.state <= OPEN

    def quiet(self, now: float) -> bool:
        return now - self.last >= QUIET[self.state]


class Links(dict):
    """The connections to one node: the client's end -> Link. [held] has those that count, by
    source, so a new one costs the same however many are kept."""

    def __init__(self, now: float):
        super().__init__()
        self.held: dict[bytes, dict[bytes, Link]] = {}
        self.swept = now

    def holding(self) -> int:
        return sum(map(len, self.held.values()))

    def known(self, tag: bytes, ends: tuple[bytes, bytes, bytes], now: float) -> Link | None:
        """The connection this packet belongs to; None when it opens one."""
        e = self.get(ends[0])
        if e is None or e.tag != tag or e.quiet(now) or (e.state >= CLOSED and ends[2][13] & 2):
            return None
        return e

    def _free(self, near: bytes, e: Link) -> None:
        mine = self.held.get(e.tag, {})
        if mine.pop(near, None) is not None and not mine:
            del self.held[e.tag]

    def add(self, near: bytes, e: Link) -> None:
        if near in self:
            self.drop(near)
        elif len(self) >= MAX_LINKS:
            old = next((k for k, e in self.items() if not e.holds()), None)
            if old is not None:
                self.drop(old)
        self[near] = self.held.setdefault(e.tag, {})[near] = e

    def drop(self, near: bytes) -> Link:
        e = self.pop(near)
        self._free(near, e)
        return e

    def end(self, near: bytes, state: int, now: float) -> None:
        e = self[near]
        e.state, e.last = state, now
        self._free(near, e)

    def sweep(self, now: float) -> None:
        """Forgets what is over, at most once a second."""
        if now - self.swept >= 1:
            self.swept = now
            for k in [k for k, e in self.items() if e.quiet(now)]:
                self.drop(k)


def _reset(near: bytes, node: bytes, seq: int) -> bytes:
    """A TCP reset from one end of a connection to the other."""
    tcp = near[4:] + node[4:] + struct.pack("!IIBBHHH", seq, 0, 0x50, 4, 0, 0, 0)
    ip = struct.pack("!BBHHHBBH", 0x45, 0, 40, 0, 0x4000, 64, 6, 0) + near[:4] + node[:4]

    def check(data: bytes) -> bytes:
        n = sum(struct.unpack(f"!{len(data) // 2}H", data))
        n = (n & 0xFFFF) + (n >> 16)
        return struct.pack("!H", ~(n + (n >> 16)) & 0xFFFF)

    tcp = tcp[:16] + check(near[:4] + node[:4] + struct.pack("!HH", 6, 20) + tcp) + tcp[18:]
    return ip[:10] + check(ip) + ip[12:] + tcp


class WalletPath:
    def __init__(self, config: WalletPathConfig, resolve):
        self.config = config
        self._names = frozenset(wire_name(name) for name, _ in config.nodes)
        self._resolve = resolve
        self._last: dict[tuple[str, int], dict[str, float]] = {}  # node -> its addresses, and when it last gave each
        self._ends: frozenset[tuple[str, int]] = frozenset()
        self._refreshing = threading.Lock()
        self._used: dict[bytes, list] = {}  # keyed tag -> [hour's start, bytes, Bucket]
        self._wire: frozenset[bytes] = frozenset()  # _ends, as they are in a packet
        self._links: dict[bytes, Links] = {}  # node -> the client's end -> connection
        self.write = lambda packet: None  # main: to the tunnel's interface, as if a client sent it
        self._new: dict[bytes, Bucket] = {}  # keyed tag -> the new connections it may make now
        # A minute's worth at once and the rest over the hour: never more than the cap in any hour.
        burst = config.exit_hour / 60
        self._exit = Bucket((config.exit_hour - burst) / WINDOW, burst, float("-inf"))

    def refresh(self, now: float) -> None:
        """Looks the names up again (off the packet loop). A lookup that fails keeps the last
        addresses; one still running is not joined by another."""
        if not self._refreshing.acquire(blocking=False):
            return
        try:
            self._look_up(now)
        finally:
            self._refreshing.release()

    def _look_up(self, now: float) -> None:
        for node in self.config.nodes:
            try:
                got = self._resolve(node[0])
            except (OSError, UnicodeError):
                continue
            if not got:
                continue
            # Only a name that answered lets go of its old addresses, never another one's failure.
            seen = {**self._last.get(node, {}), **dict.fromkeys(got, now)}
            newest = sorted(seen.items(), key=lambda e: -e[1])[:MAX_ADDRESSES]
            self._last[node] = {ip: t for ip, t in newest if now - t < KEEP_ADDRESS}
            self._ends = frozenset((ip, port) for (_, port), ips in self._last.items() for ip in ips)
            self._wire = frozenset(socket.inet_aton(ip) + struct.pack("!H", port) for ip, port in self._ends)

    def missing(self) -> bool:
        """Whether a node's name was never found yet (the resolver was not up at boot)."""
        return len(self._last) < len(self.config.nodes)

    def used(self, tag: bytes) -> int:
        e = self._used.get(tag)
        return 0 if e is None else e[1]

    def carry(self, tag: bytes, pkt: bytes, up: bool, gateway: str, now: float) -> bool:
        """Whether this packet goes on the wallet path; counted when it does."""
        return self._fits(pkt, up, gateway) and self._take(tag, len(pkt), now)

    def prune(self, now: float) -> None:
        """Deletes what addresses used once their hour is up, and connections that count no more."""
        self._used = {k: e for k, e in self._used.items() if now - e[0] < WINDOW}
        for node, links in list(self._links.items()):
            for near in [k for k, e in links.items() if e.state == OPEN and now - e.last >= e.idle]:
                self._end(node, links, near, now)
            links.sweep(now)
            if not links:
                del self._links[node]
        self._new = {k: b for k, b in self._new.items() if not b.has(NEW_AT_ONCE, now)}

    # ---- connections to the nodes, whatever pays for them

    @staticmethod
    def _ends_of(pkt: bytes) -> tuple[bytes, bytes, bytes] | None:
        """A TCP packet's source and destination, as address and port, and its header."""
        # Only what the IP header says is there: the kernel sees no more, whatever a client sent.
        pkt = pkt[: int.from_bytes(pkt[2:4], "big")]
        if len(pkt) < 20:
            return None
        at = (pkt[0] & 0x0F) * 4
        if pkt[9] != 6 or pkt[6] & 0x1F or pkt[7] or at < 20 or len(pkt) < at + 4:
            return None  # a later fragment names no port, and opens nothing
        tcp = pkt[at : at + 20]  # one cut before its flags may open a connection: it counts as one that does
        return pkt[12:16] + pkt[at : at + 2], pkt[16:20] + pkt[at + 2 : at + 4], tcp if len(tcp) == 20 else tcp.ljust(20, b"\0")[:13] + b"\2" + bytes(6)

    def _end(self, node: bytes, links: Links, near: bytes, now: float) -> None:
        links.end(near, TAKEN, now)
        self.write(_reset(near, node, links[near].seq))

    def let_out(self, tag: bytes, pkt: bytes, now: float) -> bool:
        """False for a packet that would open a connection to a node past its source's share.
        Takes no place: went_out does, once the packet is paid for and really goes."""
        ends = self._ends_of(pkt)
        if ends is None or ends[1] not in self._wire:
            return True
        links = self._links.setdefault(ends[1], Links(now))
        e = links.known(tag, ends, now)
        if e is not None:
            return e.state != TAKEN
        if ends[2][13] & 7 in (FIN, RST, FIN | RST):
            return True  # the end of one no longer known: it opens nothing, and takes no place
        # Its first packet, or the middle of one not known (the kernel would take that up too).
        if tag not in self._new and len(self._new) >= MAX_SOURCES:
            return False
        rate = self._new.setdefault(tag, Bucket(NEW_PER_SEC, NEW_AT_ONCE, now))
        if not rate.has(1, now):
            return False
        rate.tokens -= 1
        links.sweep(now)
        return self._room(tag)

    def _room(self, tag: bytes) -> bool:
        """Whether this source may have one more, of all there are to every node together."""
        mine = sum(len(links.held.get(tag, ())) for links in self._links.values())
        total = self.config.exit_links
        free = total - sum(links.holding() for links in self._links.values())
        return mine < self.config.source_links and free > 0 and (mine < SMALL or mine < free - total // 4)

    def answer(self, pkt: bytes) -> bytes | None:
        """What the client is told of a packet let_out refused: a reset, for one of a connection
        that is over, however long ago (it would send again for a minute); nothing for a new one,
        which is tried again."""
        ends = self._ends_of(pkt)
        if ends is None or ends[2][13] & (2 | RST | 16) != 16:
            return None
        return _reset(ends[1], ends[0], int.from_bytes(ends[2][8:12], "big"))

    def went_out(self, tag: bytes, pkt: bytes, now: float) -> None:
        """The packet let_out allowed goes out: it takes its place."""
        ends = self._ends_of(pkt)
        if ends is None or ends[1] not in self._wire:
            return
        near, node, tcp = ends
        links = self._links.setdefault(node, Links(now))
        e = links.known(tag, ends, now)
        if e is not None:
            if e.holds() and tcp[13] & RST:
                # The node may not take the client's reset, but does take one with the right
                # number, and is told again until it does: so the place is free at once.
                self._end(node, links, near, now)
            elif e.state != TAKEN:
                e.last = now
                if tcp[13] & 16:
                    e.acked = int.from_bytes(tcp[8:12], "big")
            return
        if tcp[13] & 7 in (FIN, RST, FIN | RST):
            return
        acked = int.from_bytes(tcp[8:12], "big") if tcp[13] & 16 else -1
        links.add(near, Link(tag, now, (int.from_bytes(tcp[4:8], "big") + 1) & 0xFFFFFFFF, acked=acked))

    def came_back(self, pkt: bytes, now: float) -> None:
        """What a node sent back. Only the node's own word ends a connection: a client that
        says it closed one may still hold it there."""
        ends = self._ends_of(pkt)
        links = self._links.get(ends[0]) if ends is not None else None
        e = links.get(ends[1]) if links is not None else None
        if e is None or e.state == CLOSED:
            return
        node, near, tcp = ends
        seq = int.from_bytes(tcp[4:8], "big")
        if tcp[13] & RST:
            # One with a wrong number may be anybody's: the client's own kernel ignores it, and
            # asks the node, which sends the right one if it meant it.
            if e.state == UNANSWERED:
                links.end(near, TAKEN, now)
            elif e.state == OPEN and seq in (e.acked, e.sent):
                # It may send one and still keep a half-open connection, which a client may just
                # have completed: it is told too, nothing but a new SYN goes out after it, and
                # whatever else it says is answered with a reset.
                self._end(node, links, near, now)
            return
        if tcp[13] & 16:
            e.seq = int.from_bytes(tcp[8:12], "big")
        after = seq + max(0, len(pkt) - (pkt[0] & 0x0F) * 4 - (tcp[12] >> 4) * 4) + bool(tcp[13] & 2) + (tcp[13] & FIN)
        if e.sent < 0 or 0 < (after - e.sent) & 0xFFFFFFFF < 1 << 31:
            e.sent = after & 0xFFFFFFFF
        if e.left and e.holds():
            if after == seq:  # an ACK alone asks for no answer, and gets none
                return
            self._end(node, links, near, now)
        elif e.state == TAKEN:
            self.write(_reset(near, node, e.seq))  # it had not taken the reset: now it does
            if e.left:
                return  # however long a node goes on, nothing of a session is kept for it
        elif tcp[13] & FIN:
            links.end(near, CLOSED, now)
        else:
            e.state = OPEN
        e.last = now

    def gone(self, ip: str) -> list[tuple[bytes, bytes]]:
        """A session ended. Nothing is sent: what it had open goes on counting until it is over,
        and until then the kernel must know it (busy). Both ends of each."""
        at, left = socket.inet_aton(ip), []
        for node, links in self._links.items():
            for near, e in links.items():
                if near[:4] == at and e.state != CLOSED:
                    e.left = True
                    left.append((near, node))
        return left

    def busy(self, now: float) -> set[bytes]:
        """The tunnel addresses with a connection that is not over, or was ended just now: a node
        with data on its way ignores a reset until told again (came_back)."""
        return {near[:4] for links in self._links.values() for near, e in links.items()
                if e.holds() or (e.state == TAKEN and now - e.last < ENDING_SEC)}

    def end_all(self, now: float) -> bool:
        """The node stops: every connection ends, all clients' together. True when there were any."""
        held = [(node, links, near) for node, links in self._links.items() for near, e in links.items() if e.state != CLOSED]
        for node, links, near in held:
            if links[near].holds():
                self._end(node, links, near, now)
        return bool(held)

    # ---- what fits

    def _fits(self, pkt: bytes, up: bool, gateway: str) -> bool:
        # A plain header (no options: a source route could lead elsewhere), a whole packet (no
        # fragments: they name no port), and nothing behind it.
        if len(pkt) < 28 or pkt[0] != 0x45:
            return False
        total, _, frag = struct.unpack("!HHH", pkt[2:8])
        if total != len(pkt) or frag & 0x3FFF:
            return False
        far = socket.inet_ntoa(pkt[16:20] if up else pkt[12:16])
        sport, dport = struct.unpack("!HH", pkt[20:24])
        port = dport if up else sport
        if pkt[9] == 6:
            return len(pkt) >= 40 and (far, port) in self._ends
        if pkt[9] == 17 and far == gateway and port == 53:
            return struct.unpack("!H", pkt[24:26])[0] == len(pkt) - 20 and self._asks_a_node(pkt[28:], up)
        return False

    def _asks_a_node(self, msg: bytes, query: bool) -> bool:
        """One question, for the address (A, AAAA) of a wallet node's name. A query holds
        nothing else but a bare EDNS record, so it can carry no other traffic."""
        if len(msg) < 12 or (query and len(msg) > QUERY_MAX):
            return False
        flags, qd, an, ns, ar = struct.unpack("!HHHHH", msg[2:12])
        if qd != 1 or flags & 0x7800 or bool(flags & 0x8000) == query:
            return False
        # The name as it is on the wire, to its closing zero: one look, whatever was sent. (A
        # label's length is below 64, so lower() changes none.)
        at = msg.find(b"\0", 12, 12 + 255) + 1
        if msg[12:at].lower() not in self._names:
            return False
        kind, rest = msg[at : at + 4], msg[at + 4 :]
        if kind not in (b"\0\x01\0\x01", b"\0\x1c\0\x01"):
            return False
        if not query:
            return True
        bare = not rest if ar == 0 else ar == 1 and len(rest) == 11 and rest[:3] == _OPT and rest[9:] == b"\0\0"
        return an == ns == 0 and bare

    # ---- the caps

    def _take(self, tag: bytes, n: int, now: float) -> bool:
        e = self._used.get(tag)
        if e is None or now - e[0] >= WINDOW:
            if e is None and len(self._used) >= MAX_SOURCES:
                self.prune(now)
                if len(self._used) >= MAX_SOURCES:
                    return False  # the table never grows past its bound
            rate = self.config.source_sec
            e = self._used[tag] = [now, 0, Bucket(rate, max(2 * rate, 1 << 16), now)]
        if e[1] + n > self.config.source_hour or not e[2].has(n, now) or not self._exit.has(n, now):
            return False
        e[1] += n
        e[2].tokens -= n
        self._exit.tokens -= n
        return True
