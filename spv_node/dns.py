"""The node's resolver for tunnel clients: forwards DNS asked of the tunnel gateway.

Clients are given the gateway as their only resolver, so their DNS never leaves the
tunnel until it reaches the node. Nothing is kept here: no query, no name, no answer is
logged or cached (the host's own resolver, upstream, may cache names in its memory); a
pending query lives only until its answer or 5 seconds. Serves UDP and TCP (for answers
too big for UDP), only to tunnel clients, and each client only its share, so one client
cannot take the resolver from the others. A share is counted per source address (the
address the tunnel's datagrams come from, which holds up to a few tunnel addresses), and a
full pool gives way at the expense of whoever holds most of it.
"""

from __future__ import annotations

import contextlib
import ipaddress
import os
import socket
import struct
import threading
import time

PENDING_MAX = 512
PENDING_PER_CLIENT = 16  # UDP queries one client may have waiting
TIMEOUT = 5.0
TCP_WORKERS = 32  # TCP connections at once; a full pool gives way, as the UDP one does
TCP_PER_CLIENT = 4
FORGET_WAIT = 2.0  # how long a freed address's connections are waited for before trying again
TCP_DEADLINE = 10.0  # a whole TCP query and its answer, however slowly the client sends


class DnsForwarder:
    def __init__(self, listen_ip: str, upstream: tuple[str, int], port: int = 53, net: str | None = None):
        self.upstream = upstream
        self.net = ipaddress.IPv4Network(net) if net is not None else None
        self._slots = threading.BoundedSemaphore(TCP_WORKERS)
        self._lock = threading.Lock()
        self._tcp_of: dict[str, int] = {}
        self._pending_of: dict[str, int] = {}
        self._conns: dict[str, set[socket.socket]] = {}  # TCP connections open, by tunnel address
        self._up: dict[socket.socket, socket.socket] = {}  # each one's upstream connection
        self._since: dict[socket.socket, tuple[float, str]] = {}  # when each was accepted, and whose
        self._dead: set[socket.socket] = set()  # aborted: its worker stops at its next slice
        # Whose share a tunnel address counts against (main: the source address of its session).
        self.owner_of = lambda ip: ip
        self.udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.udp.bind((listen_ip, port))
        self.pending: dict[socket.socket, tuple[tuple[str, int], float]] = {}
        self._who: dict[socket.socket, str] = {}  # whose share each pending query counts against
        self.tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.tcp.bind((listen_ip, port))
        self.tcp.listen(64)
        threading.Thread(target=self._tcp_loop, name="spv-dns-tcp-accept", daemon=True).start()

    def close(self) -> None:
        for s in (self.tcp, self.udp, *self.pending):
            try:
                s.close()
            except OSError:
                pass

    def forget(self, ip: str) -> None:
        """A tunnel address was freed: nothing pending for it is ever answered to the next user.
        Its TCP connections are aborted (a reset, their unsent and unacknowledged answers
        thrown away), so nothing is sent to the address again, not even a retransmission."""
        for s in [s for s, (client, _) in list(self.pending.items()) if client[0] == ip]:
            self._unpend(s)
            s.close()
        self._abort(ip)

    def _abort(self, ip: str) -> None:
        with self._lock:
            conns = list(self._conns.get(ip, ()))
            ups = [self._up[c] for c in conns if c in self._up]
            self._dead.update(conns)
        for c in conns:
            _kill(c)
        for u in ups:
            try:
                u.shutdown(socket.SHUT_RDWR)  # a worker waiting on upstream wakes at once
            except OSError:
                pass

    def forget_and_wait(self, ip: str, timeout: float = FORGET_WAIT) -> bool:
        """Aborts ip's TCP connections (again: forget() did it at once, in the packet loop,
        which alone touches the UDP queries), then waits until they are closed; True when
        they are. Safe from any thread."""
        self._abort(ip)
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            with self._lock:
                if ip not in self._conns:
                    return True
            time.sleep(0.02)
        return False

    def fds(self) -> list:
        return [self.udp, *self.pending.keys()]

    def handle(self, ready: list) -> None:
        for s in ready:
            if s is self.udp:
                try:
                    query, client = self.udp.recvfrom(4096)
                except OSError:
                    continue
                if len(query) < 12 or not self._ours(client[0]):
                    continue
                who = self._owner(client[0])
                if self._pending_of.get(who, 0) >= PENDING_PER_CLIENT:
                    continue
                if len(self.pending) >= PENDING_MAX and not self._make_room(who):
                    continue
                up = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                try:
                    up.connect(self.upstream)
                    up.send(query)
                except OSError:
                    up.close()
                    continue
                self.pending[up] = (client, time.monotonic())
                self._who[up] = who
                self._pending_of[who] = self._pending_of.get(who, 0) + 1
            elif s in self.pending:
                client, _ = self._unpend(s)
                try:
                    answer = s.recv(65535)
                    self.udp.sendto(answer, client)
                except OSError:
                    pass
                s.close()

    def _owner(self, ip: str) -> str:
        try:
            return self.owner_of(ip) or ip
        except Exception:  # a session gone meanwhile: the address counts alone
            return ip

    def _make_room(self, who: str) -> bool:
        """A full pool: the oldest query of whoever holds most of it gives way, unless that is
        the asker (or no one holds more than the asker)."""
        if not self._pending_of:
            return False
        top = max(self._pending_of, key=self._pending_of.get)
        if top == who or self._pending_of[top] <= self._pending_of.get(who, 0) + 1:
            return False
        oldest = min((t, id(s), s) for s, (_, t) in self.pending.items() if self._who.get(s) == top)
        self._unpend(oldest[2])
        oldest[2].close()
        return True

    def _ours(self, ip: str) -> bool:
        try:
            return self.net is None or ipaddress.IPv4Address(ip) in self.net
        except ValueError:
            return False

    def _unpend(self, s):
        client, t = self.pending.pop(s)
        who = self._who.pop(s, client[0])
        n = self._pending_of.get(who, 1) - 1
        if n > 0:
            self._pending_of[who] = n
        else:
            self._pending_of.pop(who, None)
        return client, t

    def expire(self, now: float) -> None:
        for s in [s for s, (_, t) in self.pending.items() if now - t > TIMEOUT]:
            self._unpend(s)
            s.close()

    def _tcp_loop(self) -> None:
        # Accepted at once, never left in the listen queue, where a forget() could not see it.
        while True:
            try:
                conn, peer = self.tcp.accept()
            except OSError:
                return
            who = self._owner(peer[0])
            with self._lock:
                mine = self._tcp_of.get(who, 0)
                if not self._ours(peer[0]) or mine >= TCP_PER_CLIENT:
                    _kill(conn)
                    conn.close()
                    continue
                if not self._slots.acquire(blocking=False):
                    victim = self._tcp_give_way(who)
                    if victim is None:
                        _kill(conn)
                        conn.close()
                        continue
                    self._dead.add(victim)
                    _kill(victim)  # its thread closes it and frees its slot
                    threading.Thread(target=self._tcp_wait_slot, args=(conn, peer[0], who), daemon=True).start()
                    self._tcp_of[who] = mine + 1
                    self._conns.setdefault(peer[0], set()).add(conn)
                    self._since[conn] = (time.monotonic(), who)
                    continue
                self._tcp_of[who] = mine + 1
                # Known from the moment it is accepted, so a forget() never misses it.
                self._conns.setdefault(peer[0], set()).add(conn)
                self._since[conn] = (time.monotonic(), who)
            threading.Thread(target=self._tcp_slot, args=(conn, peer[0], who), name="spv-dns-tcp", daemon=True).start()

    def _tcp_give_way(self, who: str):
        """A full pool: the oldest connection of whoever holds most of it gives way, unless that
        is the asker (or no one holds more than the asker). Called with the lock held."""
        if not self._tcp_of:
            return None
        top = max(self._tcp_of, key=self._tcp_of.get)
        if top == who or self._tcp_of[top] <= self._tcp_of.get(who, 0) + 1:
            return None
        theirs = [(t, id(c), c) for c, (t, w) in self._since.items() if w == top]
        return min(theirs)[2] if theirs else None

    def _tcp_wait_slot(self, conn: socket.socket, ip: str, who: str) -> None:
        """A connection that took a seat given up: it starts once that one has closed."""
        if self._slots.acquire(timeout=TIMEOUT):
            return self._tcp_slot(conn, ip, who)
        _kill(conn)
        conn.close()
        with self._lock:
            self._drop_conn(conn, ip, who)

    def _drop_conn(self, conn: socket.socket, ip: str, who: str) -> None:
        mine = self._conns.get(ip)
        if mine is not None:
            mine.discard(conn)
            if not mine:
                del self._conns[ip]
        self._since.pop(conn, None)
        self._up.pop(conn, None)
        self._dead.discard(conn)
        n = self._tcp_of.get(who, 1) - 1
        if n > 0:
            self._tcp_of[who] = n
        else:
            self._tcp_of.pop(who, None)

    def _tcp_slot(self, conn: socket.socket, ip: str, who: str) -> None:
        try:
            self._tcp_one(conn)
        finally:
            with self._lock:
                self._drop_conn(conn, ip, who)
            self._slots.release()

    def _tcp_one(self, conn: socket.socket) -> None:
        end = time.monotonic() + TCP_DEADLINE
        conn.settimeout(TIMEOUT)
        try:
            with _reset_on_close(conn):  # every close of it a reset, the deadline's too
                alive = lambda: conn not in self._dead  # noqa: E731
                # The whole query first: a client that says nothing costs no upstream connection.
                head = _read(conn, 2, end, alive)
                n = int.from_bytes(head, "big")
                if not 12 <= n <= 65535:
                    return
                query = head + _read(conn, n, end, alive)
                up = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                with self._lock:
                    self._up[conn] = up  # a forget() wakes a worker waiting on upstream too
                with up:
                    up.settimeout(max(0.1, min(TIMEOUT, end - time.monotonic())))
                    up.connect(self.upstream)
                    up.settimeout(max(0.1, end - time.monotonic()))
                    _send(up, query, end, alive)
                    ahead = _read(up, 2, end, alive)
                    up_n = int.from_bytes(ahead, "big")
                    answer = ahead + _read(up, up_n, end, alive)
                _send(conn, answer, end, alive)
                # Kept, and still known to forget(), until the client has the whole answer and
                # closes its side: then closed with a reset, so the kernel keeps nothing that
                # could be sent again later, to whoever has the address by then.
                conn.shutdown(socket.SHUT_WR)
                try:
                    while time.monotonic() < end and alive() and _slice(conn, end).recv(512):
                        pass
                except OSError:
                    pass
        except OSError:
            pass


def wire_name(name: str) -> bytes:
    return b"".join(bytes([len(x)]) + x for x in name.encode("ascii").split(b".")) + b"\0"


def _past_name(msg: bytes, at: int) -> int:
    while msg[at]:
        if msg[at] >= 0xC0:
            return at + 2
        at += 1 + msg[at]
    return at + 1


def lookup(name: str, upstream: tuple[str, int], timeout: float = TIMEOUT) -> list[str]:
    """The IPv4 addresses of a name, asked of the resolver the clients' questions go to: the
    same answers they get, and nothing of the host's own name service is needed. OSError when
    it gives none."""
    query = os.urandom(2) + struct.pack("!HHHHH", 0x0100, 1, 0, 0, 0) + wire_name(name) + b"\0\x01\0\x01"
    end = time.monotonic() + timeout
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.connect(upstream)
        s.send(query)
        while (left := end - time.monotonic()) > 0:
            s.settimeout(left)
            msg = s.recv(4096)
            if len(msg) < len(query) or msg[:2] != query[:2] or not msg[2] & 0x80 or msg[12 : len(query)].lower() != query[12:].lower():
                continue  # not the answer to this question
            out, at = [], len(query)
            try:
                for _ in range(int.from_bytes(msg[6:8], "big")):
                    at = _past_name(msg, at)
                    kind, cls, _, size = struct.unpack("!HHIH", msg[at : at + 10])
                    if (kind, cls, size) == (1, 1, 4):
                        out.append(socket.inet_ntoa(msg[at + 10 : at + 14]))
                    at += 10 + size
            except (IndexError, struct.error):
                raise OSError("bad answer") from None
            if not out:
                raise OSError("no address")
            return out
    raise socket.timeout("no answer")


@contextlib.contextmanager
def _reset_on_close(c: socket.socket):
    try:
        yield c
    finally:
        _kill(c)
        c.close()


SLICE = 0.25  # a worker looks whether its connection was aborted at least this often


def _kill(c: socket.socket) -> None:
    """No FIN: a reset at close, and a thread reading it wakes at once (one sending sees the
    abort at its next slice)."""
    try:
        c.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        c.shutdown(socket.SHUT_RD)
    except OSError:
        pass


def _slice(s: socket.socket, end: float) -> socket.socket:
    left = end - time.monotonic()
    if left <= 0:
        raise socket.timeout("deadline")
    s.settimeout(min(SLICE, left))
    return s


def _send(s: socket.socket, data: bytes, end: float, alive) -> None:
    """All of [data] by [end], in slices, stopping at once when the connection was aborted."""
    view = memoryview(data)
    while view:
        if not alive():
            raise OSError("aborted")
        try:
            sent = _slice(s, end).send(view)
        except socket.timeout:
            continue
        view = view[sent:]


def _read(s: socket.socket, n: int, end: float | None = None, alive=None) -> bytes:
    """n bytes, all of them by [end] (monotonic), not only each within the socket's timeout;
    with [alive], in slices, stopping at once when the connection was aborted."""
    out = b""
    while len(out) < n:
        if alive is not None and not alive():
            raise OSError("aborted")
        if end is not None:
            left = end - time.monotonic()
            if left <= 0:
                raise socket.timeout("deadline")
            s.settimeout(min(SLICE if alive is not None else TIMEOUT, left))
        try:
            chunk = s.recv(n - len(out))
        except socket.timeout:
            if alive is None:
                raise
            continue
        if not chunk:
            raise OSError("closed")
        out += chunk
    return out
