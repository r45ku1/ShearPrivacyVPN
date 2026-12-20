"""Shear Privacy VPN node: one RPT v3 relay.

Keeps nothing about its users. There is no log of any kind: no connection log, no
traffic log, no per-session counters, no list of devices (each session uses a
fresh device key). A session lives in memory only, and is forgotten on BYE, on
idle, or when the process stops. The only file the node writes is its own
ElGamal key.

The tunnel interface, its address and the exit NAT are set up by spv-node-net
(run by the systemd unit before and after this process); this process only
attaches to the interface.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import ipaddress
import os
import select
import signal
import socket
import struct
import subprocess
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path

from spv.elgamal import ElGamalPrivateKey, fingerprint_public, generate_keypair
from spv.handshake import HandshakeError, TunnelParams, node_complete_hello
from spv.session import SessionCrypto
from spv.wire import MsgType, WireError, pack_cookie, parse_hello_cookie, peek_type

from .dns import DnsForwarder

TUNSETIFF = 0x400454CA
IFF_TUN = 0x0001
IFF_NO_PI = 0x1000

IDLE_SEC = 180.0
UNCONFIRMED_SEC = 10.0  # a session no sealed frame has confirmed yet
MAX_SESSIONS = 250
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

    # ---- cookies

    def cookie_for(self, addr: tuple[str, int], now: float, back: int = 0) -> bytes:
        epoch = int(now // COOKIE_EPOCH_SEC) - back
        msg = b"RPT3-COOKIE|" + socket.inet_aton(addr[0]) + struct.pack("!HQ", addr[1] & 0xFFFF, epoch)
        return hmac.new(self._cookie_key, msg, hashlib.sha256).digest()[:16]

    def cookie_ok(self, cookie: bytes, addr: tuple[str, int], now: float) -> bool:
        return any(hmac.compare_digest(cookie, self.cookie_for(addr, now, back)) for back in (0, 1))

    # ---- sessions

    def _free_ip(self) -> str | None:
        for ip in self.pool:
            if ip not in self.by_ip:
                return ip
        return None

    def drop(self, sid: bytes) -> None:
        s = self.by_sid.pop(sid, None)
        if s is not None:
            self.by_ip.pop(s.vpn_ip, None)

    def expire(self, now: float) -> None:
        for sid in [k for k, s in self.by_sid.items()
                    if now - s.last > (IDLE_SEC if s.confirmed else UNCONFIRMED_SEC)]:
            self.drop(sid)
        self.limiter.prune(now)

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
        kind = peek_type(data)
        if kind is None:
            return
        now = time.monotonic()
        if kind == MsgType.CLIENT_HELLO:
            # No work and no state for a bare hello: only a cookie for this address.
            send(pack_cookie(self.cookie_for(addr, now)), addr)
            return
        if kind == MsgType.HELLO_COOKIE:
            try:
                cookie, data = parse_hello_cookie(data)
            except WireError:
                return
            if peek_type(data) != MsgType.CLIENT_HELLO or not self.cookie_ok(cookie, addr, now):
                return
            if len(self.by_sid) >= MAX_SESSIONS or not self.limiter.allow(addr[0], now):
                return
            ip = self._free_ip()
            if ip is None:
                return
            sid = os.urandom(8)
            while sid in self.by_sid:
                sid = os.urandom(8)
            try:
                res = node_complete_hello(self.key, data, sid, TunnelParams(ip, self.gateway, self.mtu))
            except (HandshakeError, ValueError):  # anything a stranger sends is a refusal, never a crash
                return
            self.by_sid[sid] = Session(res.crypto, addr, ip, now)
            self.by_ip[ip] = sid
            send(res.reply, addr)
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
        # Only a frame that opened may move the session to a new address (roaming).
        sess.addr = addr
        sess.last = now
        sess.confirmed = True
        if kind == MsgType.DATA:
            # No spoofed source leaves the tunnel, and a client reaches only the internet
            # and the node's resolver: never another client, the host's own networks or
            # the cloud's metadata service.
            if _source_ip(payload) == sess.vpn_ip and self.may_reach(_dest_ip(payload), *_proto_port(payload)):
                tun_write(payload)
        elif kind == MsgType.PING:
            send(sess.crypto.seal(MsgType.PONG, b""), addr)
        elif kind == MsgType.BYE:
            self.drop(sess.crypto.session_id)

    def on_tun(self, packet: bytes, send) -> None:
        dst = _dest_ip(packet)
        sid = self.by_ip.get(dst) if dst else None
        if sid is None:
            return
        sess = self.by_sid[sid]
        send(sess.crypto.seal(MsgType.DATA, packet), sess.addr)


def _dest_ip(pkt: bytes) -> str | None:
    if len(pkt) < 20 or pkt[0] >> 4 != 4:
        return None
    return socket.inet_ntoa(pkt[16:20])


def _proto_port(pkt: bytes) -> tuple[int | None, int | None]:
    """The IPv4 protocol and, for TCP and UDP, the destination port (first fragment only)."""
    if len(pkt) < 20 or pkt[0] >> 4 != 4:
        return None, None
    proto = pkt[9]
    ihl = (pkt[0] & 0x0F) * 4
    frag = struct.unpack("!H", pkt[6:8])[0] & 0x1FFF
    if proto in (6, 17) and frag == 0 and len(pkt) >= ihl + 4:
        return proto, struct.unpack("!H", pkt[ihl + 2 : ihl + 4])[0]
    return proto, None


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


def refresh_host_ips(node: "Node", read=None) -> None:
    """Re-reads the host's addresses; when that fails the last set stays (never an empty one)."""
    try:
        node.host_ips = read_host_ips(read) or node.host_ips
    except (OSError, subprocess.SubprocessError, ValueError):
        pass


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


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Shear Privacy VPN node (RPT v3)")
    ap.add_argument("--listen", default="0.0.0.0:44044")
    ap.add_argument("--tun", default="spv0")
    ap.add_argument("--net", default="10.77.0.0/24")
    ap.add_argument("--mtu", type=int, default=1380)
    ap.add_argument("--state", default="/var/lib/shear-privacy-vpn")
    ap.add_argument("--dns-upstream", default="127.0.0.53:53")
    ap.add_argument("--print-public", action="store_true", help="print the node's public key (hex) and exit")
    a = ap.parse_args(argv)

    key = load_key(Path(a.state))
    if a.print_public:
        print(key.public.export().hex())
        print("fingerprint", fingerprint_public(key.public), file=sys.stderr)
        return 0

    node = Node(key, a.net, a.mtu)
    node.host_ips = read_host_ips()
    host, port = a.listen.rsplit(":", 1)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 << 20)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4 << 20)
    sock.bind((host, int(port)))
    sock.setblocking(False)
    tun = open_tun(a.tun)
    up_host, up_port = a.dns_upstream.rsplit(":", 1)
    dns = DnsForwarder(node.gateway, (up_host, int(up_port)))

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

    stop = []
    signal.signal(signal.SIGTERM, lambda *_: stop.append(1))
    signal.signal(signal.SIGINT, lambda *_: stop.append(1))
    last = time.monotonic()
    while not stop:
        try:
            r, _, _ = select.select([sock, tun, *dns.fds()], [], [], 1.0)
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
            try:
                node.on_tun(os.read(tun, 65535), send)
            except OSError:
                pass
        dns.handle([f for f in r if f is not sock and f is not tun])
        now = time.monotonic()
        if now - last >= 2.0:
            if int(now) // 60 != int(last) // 60:
                refresh_host_ips(node)  # an address the host gains is never reachable either
            node.expire(now)
            dns.expire(now)
            last = now
    # Forget every session at once; tell nobody anything.
    node.by_sid.clear()
    node.by_ip.clear()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
