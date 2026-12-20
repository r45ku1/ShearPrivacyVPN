"""The node's resolver for tunnel clients: forwards DNS asked of the tunnel gateway.

Clients are given the gateway as their only resolver, so their DNS never leaves the
tunnel until it reaches the node. Nothing is kept: no query, no name, no answer is
logged or cached; a pending query lives only until its answer or 5 seconds.
Serves UDP and TCP (for answers too big for UDP).
"""

from __future__ import annotations

import socket
import threading
import time

PENDING_MAX = 512
TIMEOUT = 5.0


class DnsForwarder:
    def __init__(self, listen_ip: str, upstream: tuple[str, int]):
        self.upstream = upstream
        self.udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.udp.bind((listen_ip, 53))
        self.pending: dict[socket.socket, tuple[tuple[str, int], float]] = {}
        self.tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.tcp.bind((listen_ip, 53))
        self.tcp.listen(32)
        threading.Thread(target=self._tcp_loop, daemon=True).start()

    def fds(self) -> list:
        return [self.udp, *self.pending.keys()]

    def handle(self, ready: list) -> None:
        for s in ready:
            if s is self.udp:
                try:
                    query, client = self.udp.recvfrom(4096)
                except OSError:
                    continue
                if len(self.pending) >= PENDING_MAX or len(query) < 12:
                    continue
                up = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                try:
                    up.connect(self.upstream)
                    up.send(query)
                except OSError:
                    up.close()
                    continue
                self.pending[up] = (client, time.monotonic())
            elif s in self.pending:
                client, _ = self.pending.pop(s)
                try:
                    answer = s.recv(65535)
                    self.udp.sendto(answer, client)
                except OSError:
                    pass
                s.close()

    def expire(self, now: float) -> None:
        for s in [s for s, (_, t) in self.pending.items() if now - t > TIMEOUT]:
            self.pending.pop(s, None)
            s.close()

    def _tcp_loop(self) -> None:
        while True:
            try:
                conn, _ = self.tcp.accept()
            except OSError:
                return
            threading.Thread(target=self._tcp_one, args=(conn,), daemon=True).start()

    def _tcp_one(self, conn: socket.socket) -> None:
        conn.settimeout(TIMEOUT)
        try:
            with conn, socket.create_connection(self.upstream, timeout=TIMEOUT) as up:
                head = _read(conn, 2)
                n = int.from_bytes(head, "big")
                if not 12 <= n <= 65535:
                    return
                up.sendall(head + _read(conn, n))
                ahead = _read(up, 2)
                up_n = int.from_bytes(ahead, "big")
                conn.sendall(ahead + _read(up, up_n))
        except OSError:
            return


def _read(s: socket.socket, n: int) -> bytes:
    out = b""
    while len(out) < n:
        chunk = s.recv(n - len(out))
        if not chunk:
            raise OSError("closed")
        out += chunk
    return out
