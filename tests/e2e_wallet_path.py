"""End-to-end check of the wallet path (docs/BILLING.md) on a Linux test host.

Run as root, with nft and conntrack:  python3 -s -B tests/e2e_wallet_path.py <scratch dir> [crowd|leave]

With "crowd": two clients on grace, of whom one opens all the connections it can.
With "leave": one that does so and ends its session, over and over.

The real node process, its real network script and a real TCP stack, in three network
namespaces of its own (the exit, "the internet" with a wallet node and another host, and a
client whose only way out is the tunnel). Nothing leaves the host and nothing of it is
changed. Grace is 0 and there is no credit, so only the wallet path carries anything until
the client pays through it.
"""

from __future__ import annotations

import json
import os
import select
import signal
import socket
import struct
import subprocess
import sys
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from spv import billing as b  # noqa: E402
from spv.handshake import build_client_hello, client_finish_hello  # noqa: E402
from spv.elgamal import ElGamalPrivateKey, generate_keypair  # noqa: E402
from spv.wire import MsgType, pack_hello_cookie, parse_cookie, peek_type  # noqa: E402
from spv_node.server import open_tun  # noqa: E402
from tests.test_billing import V, opening  # noqa: E402

NAME, WALLET, OTHER, GW = "wallet-node.example", "9.9.9.9", "1.1.1.1", "10.77.0.1"
def _reset(near: bytes, node: bytes, seq: int) -> bytes:
    from spv_node.wallet_path import _reset as made

    return made(near, node, seq)


X, N, C, C2 = "spvwp-exit", "spvwp-net", "spvwp-client", "spvwp-client2"
HAND_IN = 540_000  # one spend's bytes (docs/BILLING.md)
CATCH_UP = 8_000_000  # a fresh wallet's read of mainnet on 22 Dec 2026


def sh(cmd: str, check: bool = True) -> subprocess.CompletedProcess:
    p = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=30, cwd=ROOT)
    if check and p.returncode:
        raise SystemExit(f"{cmd}: {p.stderr}")
    return p


class In:
    """The calling thread's network namespace, for the sockets made inside."""

    home = os.open("/proc/self/ns/net", os.O_RDONLY)

    def __init__(self, ns: str):
        self.fd = os.open(f"/run/netns/{ns}", os.O_RDONLY)

    def __enter__(self):
        os.setns(self.fd, os.CLONE_NEWNET)

    def __exit__(self, *_):
        os.setns(self.home, os.CLONE_NEWNET)
        os.close(self.fd)


def query(name: str, qid: int = 7) -> bytes:
    return struct.pack("!HHHHHH", qid, 0x0100, 1, 0, 0, 0) + b"".join(
        bytes([len(x)]) + x.encode() for x in name.split(".")) + b"\0\0\x01\0\x01"


def serve_dns(s: socket.socket, deaf: int) -> None:
    """The exit's upstream resolver: every name is the wallet node (so an answer that comes
    back for another name would show). The first [deaf] questions go unanswered, as at a boot
    before the resolver is up: the node must ask again by itself."""
    for _ in range(deaf):
        s.recvfrom(2048)
    while True:
        q, who = s.recvfrom(2048)
        end = q.index(b"\0", 12) + 5
        a = b"\xc0\x0c\0\x01\0\x01" + struct.pack("!IH", 60, 4) + socket.inet_aton(WALLET)
        is_a = q[end - 4 : end - 2] == b"\0\x01"
        s.sendto(q[:2] + struct.pack("!HHHHH", 0x8180, 1, int(is_a), 0, 0) + q[12:end] + (a if is_a else b""), who)


EDGE = 128  # connections the wallet node here takes from one address; more are closed at once


def serve_tcp(lsn: socket.socket) -> None:
    """Reads a line "<up> <down>", then that many bytes, then sends that many."""
    seats = threading.BoundedSemaphore(EDGE)

    def one(c: socket.socket) -> None:
        try:
            with c, c.makefile("rwb") as f:
                up, down = map(int, f.readline().split())
                got = len(f.read(up))
                f.write(b"%d\n" % got + b"d" * down)
                f.flush()
        except (OSError, ValueError):
            pass
        finally:
            seats.release()
    while True:
        c = lsn.accept()[0]
        if seats.acquire(blocking=False):
            threading.Thread(target=one, args=(c,), daemon=True).start()
        else:
            c.close()


def serve_echo(s: socket.socket) -> None:
    while True:
        d, who = s.recvfrom(2048)
        s.sendto(d, who)


def serve_chain(path: str, heights: dict) -> None:
    s = socket.socket(socket.AF_UNIX)
    s.bind(path)
    s.listen(8)
    while True:
        c, _ = s.accept()
        with c:
            cm = json.loads(c.recv(512))["cm"]
            c.sendall(json.dumps({"height": heights.get(cm), "tip": 100, "ready": True, "synced": 50}).encode() + b"\n")


def bind(kind: int, addr: tuple[str, int]) -> socket.socket:
    s = socket.socket(socket.AF_INET, kind)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(addr)
    if kind == socket.SOCK_STREAM:
        s.listen(512)  # as a real front has: a burst of new connections is taken
    return s


class Client:
    """One session of the VPN client: the tunnel's packets and the billing frames."""

    def __init__(self, public, ns: str = C, source: str = "127.0.0.1"):
        with In(X):
            self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            self.sock.bind((source, 0))
            self.sock.connect(("127.0.0.1", 44044))
        self.sock.settimeout(5)
        p = build_client_hello(public)
        self.sock.send(p.frame)
        self.sock.send(pack_hello_cookie(parse_cookie(self.sock.recv(2048)), p.frame))
        while peek_type(hello := self.sock.recv(4096)) != MsgType.SERVER_HELLO:
            pass
        self.crypto, self.params = client_finish_hello(p, hello)
        with In(ns):
            self.tun = open_tun("spvc")
            sh(f"ip netns exec {ns} sh -c 'ip addr add {self.params.vpn_ip}/32 dev spvc; ip link set spvc mtu 1380 up; "
               "ip route add default dev spvc'")
        self.credits: list = []
        self.over = False
        self.cut = 0  # above 0: its packets to the wallet node go in two pieces
        self.lock = threading.Lock()
        threading.Thread(target=self._pump, daemon=True).start()

    def bye(self) -> None:
        """Ends the session at once, and with it the tunnel's interface."""
        self.over = True
        self.send(MsgType.BYE, b"")
        time.sleep(0.1)
        os.close(self.tun)

    def send(self, kind, payload: bytes) -> None:
        with self.lock:
            self.sock.send(self.crypto.seal(kind, payload))

    def _pump(self) -> None:
        while not self.over:
            for fd in select.select([self.sock, self.tun], [], [], 0.05)[0]:
                if self.over:
                    return
                if fd == self.tun:
                    pkt = os.read(self.tun, 65535)
                    self.cut += bool(self.cut)
                    for piece in in_two(pkt, self.cut) if self.cut else [pkt]:
                        self.send(MsgType.DATA, piece)
                    continue
                try:
                    got = self.crypto.open(self.sock.recv(65535))
                except ConnectionRefusedError:
                    return  # the node stopped
                if got and got[0] == MsgType.DATA:
                    os.write(self.tun, got[1])
                elif got and got[0] == MsgType.CREDIT:
                    self.credits.append(b.parse_credit(got[1]))


def tcp(host: str, port: int, up: int = 10, down: int = 10, timeout: float = 1.5, ns: str = C) -> float | None:
    """Seconds an exchange took, or None when it did not go through."""
    with In(ns):
        s = socket.socket()
    s.settimeout(timeout)
    t = time.monotonic()
    try:
        with s, s.makefile("rb") as f:
            s.connect((host, port))
            s.sendall(b"%d %d\n" % (up, down) + b"u" * up)
            if f.readline() != b"%d\n" % up or len(f.read(down)) != down:
                return None
        return time.monotonic() - t
    except OSError:
        return None


def in_two(pkt: bytes, n: int) -> list[bytes]:
    """A TCP packet to the wallet node as two fragments, the first with bytes past the length
    it names that would read as the end of a connection."""
    if pkt[9] != 6 or pkt[16:20] != socket.inet_aton(WALLET) or pkt[0] != 0x45:
        return [pkt]

    def piece(length: int, at: int, body: bytes) -> bytes:
        ip = pkt[:2] + struct.pack("!HHH", length, n & 0xFFFF, at) + pkt[8:10] + b"\0\0" + pkt[12:20]
        total = sum(struct.unpack("!10H", ip))
        total = (total & 0xFFFF) + (total >> 16)
        return ip[:10] + struct.pack("!H", ~(total + (total >> 16)) & 0xFFFF) + ip[12:] + body
    return [piece(28, 0x2000, pkt[20:33] + b"\1" + pkt[34:40]), piece(len(pkt) - 8, 1, pkt[28:])]


def udp(host: str, port: int, body: bytes) -> bytes | None:
    with In(C):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    with s:
        s.settimeout(1.5)
        s.sendto(body, (host, port))
        try:
            return s.recv(2048)
        except OSError:
            return None


def hold(host: str, count: int, ns: str = C) -> list[socket.socket]:
    """That many connections opened at once and held, saying nothing."""
    out = []
    with In(ns):
        for _ in range(count):
            s = socket.socket()
            s.setblocking(False)
            s.connect_ex((host, 443))
            out.append(s)
    time.sleep(4)
    return out


def unmasked(found: list) -> None:
    """Every packet that reaches the net with a tunnel address still on it."""
    with In(N):
        s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0800))
    while True:
        p = s.recv(2048)[14:]
        if p[12:15] == socket.inet_aton(GW)[:3]:
            found.append(p)


def crowd(public, results: dict) -> None:
    """Two clients on grace: one opens all the connections to the wallet node it can."""
    a, b_ = Client(public), Client(public, C2, "127.0.0.2")
    found: list = []
    threading.Thread(target=unmasked, args=(found,), daemon=True).start()
    many = hold(WALLET, 300)
    held = len(sh(f"ip netns exec {N} ss -Htn state established src {WALLET}:443").stdout.splitlines())
    results["connections the node holds for the first client"] = held
    results["that is its share, and all of it"] = held == 45
    results["a second client reaches the wallet node, 20 times of 20"] = \
        sum(tcp(WALLET, 443, ns=C2) is not None for _ in range(20)) == 20
    mine = [s for s in many if connected(s)]
    more = hold(WALLET, 20, C2)
    held = len(sh(f"ip netns exec {N} ss -Htn state established src {WALLET}:443").stdout.splitlines())
    results["it gets 20, and none of the first one's is ended for it"] = held == 65 and all(map(connected, mine))
    for s in more:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        s.close()
    more = hold(WALLET, 45, C2)
    results["those it ended with a reset count no more"] = \
        len(sh(f"ip netns exec {N} ss -Htn state established src {WALLET}:443").stdout.splitlines()) == 45 + 23
    results["the first one reaches another host as often as it likes"] = \
        sum(tcp(OTHER, 443) is not None for _ in range(100)) == 100
    for i in range(20):  # resets of connections the kernel does not know
        a.send(MsgType.DATA, _reset(socket.inet_aton(a.params.vpn_ip) + struct.pack("!H", 700 + i),
                                    socket.inet_aton(WALLET) + struct.pack("!H", 443), 1))
    time.sleep(1)
    results["nothing leaves with a tunnel address on it"] = not found
    for s in many + more:
        s.close()
    time.sleep(2)
    results["and the wallet node again, once it lets go"] = tcp(WALLET, 443, timeout=4) is not None
    b_.cut = 1
    many = hold(WALLET, 100, C2)
    results["connections of packets cut in two, with an end written behind them"] = held = at_node()
    results["they count like any other"] = 0 < held <= 45
    results["and the first client reaches the node meanwhile"] = tcp(WALLET, 443, timeout=4) is not None


def connected(s: socket.socket) -> bool:
    try:
        s.getpeername()
    except OSError:
        return False
    return True


def at_node() -> int:
    return len(sh(f"ip netns exec {N} ss -Htn state established src {WALLET}:443").stdout.splitlines())


def leave(public, results: dict, node) -> None:
    """One client that opens all it can and leaves with data on its way, again and again."""
    sh(f"ip netns exec {N} tc qdisc add dev spvwp1 root netem delay 50ms")
    # As on a host whose own firewall drops what belongs to no connection it knows.
    sh(f"ip netns exec {X} nft 'table ip strict {{ chain input {{ type filter hook input priority 0; "
       "iifname \"spvwp0\" ct state != established,related drop; }; }'")
    for turn, source in (("it leaves", "127.0.0.1"), ("it resets them with a wrong number and leaves", "127.0.0.3")):
        a = Client(public, source=source)  # each with its own share of new connections
        tried = hold(WALLET, 60)
        many = [s for s in tried if connected(s)]
        results[f"{turn}: it held 45"] = at_node() == 45
        for s in many:
            s.send(b"x" * 900)
        time.sleep(0.02)  # sent, and not answered yet
        if "resets" in turn:
            for s in many:
                a.send(MsgType.DATA, _reset(socket.inet_aton(a.params.vpn_ip) + struct.pack("!H", s.getsockname()[1]),
                                            socket.inet_aton(WALLET) + struct.pack("!H", 443), 1))
        tcp(OTHER, 443)
        udp(WALLET, 443, b"x")
        with In(C):  # and to very many places, one by a protocol no tool here has a name for
            u, esp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM), socket.socket(socket.AF_INET, socket.SOCK_RAW, 50)
        esp.sendto(bytes(8), (OTHER, 0))
        for i in range(2000):
            u.sendto(b"x", (OTHER, 1000 + i))
            if i % 100 == 0:
                time.sleep(0.05)
        time.sleep(0.5)
        many_known = len(sh(f"ip netns exec {X} conntrack -L -s {a.params.vpn_ip}").stdout.splitlines()) > 1800
        known = lambda: {next(w for w in x.split() if w.startswith("dst="))[4:] + " " + x.split()[0]  # noqa: E731
                         for x in sh(f"ip netns exec {X} conntrack -L -s {a.params.vpn_ip}").stdout.splitlines()}
        before = known()
        a.bye()
        for s in tried:
            s.close()
        left = []
        for _ in range(40):
            left.append(at_node())
            time.sleep(0.5)
            if len(left) == 2:
                after = known()
            elif len(left) > 2 and not left[-1] and not known():
                break
        results[f"{turn}: only those are still known to the kernel"] = \
            many_known and before == {f"{WALLET} tcp", f"{WALLET} udp", f"{OTHER} tcp", f"{OTHER} udp", f"{OTHER} unknown"} and after == {f"{WALLET} tcp"}
        results[f"{turn}: and then nothing"] = known() == set()
        if "resets" not in turn:
            results["the node is told nothing at first, and then sees them end one by one"] = \
                left[1] == 45 and max(x - y for x, y in zip(left, left[1:])) < 40
        results[f"{turn}: then none stays"] = at_node() == 0
    Client(public, C2, "127.0.0.2")
    results["another client reaches the node, 10 times of 10"] = \
        sum(tcp(WALLET, 443, ns=C2) is not None for _ in range(10)) == 10
    last = hold(WALLET, 20, C2)
    results["it holds 20"] = at_node() == 20
    for s in last:
        s.send(b"x" * 900)
    time.sleep(0.02)  # sent, and not answered yet
    node.terminate()
    node.wait(10)
    time.sleep(1)
    results["a node that stops leaves none open"] = at_node() == 0
    for s in last:
        s.close()


def main() -> int:
    signal.signal(signal.SIGTERM, lambda *_: sys.exit("stopped"))  # what was set up is still taken down
    scratch, mode = Path(sys.argv[1]), (sys.argv[2:] or [""])[0]
    crowded = mode in ("crowd", "leave")
    scratch.mkdir(parents=True, exist_ok=True, mode=0o755)
    (scratch / "pay.txt").write_text(V["payCode"])
    (scratch / "resolv.conf").write_text("nameserver 127.0.0.1\n")
    (scratch / "nsswitch.conf").write_text("hosts: files dns\n")
    chain = str(scratch / "chain.sock")
    (scratch / "billing.json").write_text(json.dumps({
        "payCodeFile": str(scratch / "pay.txt"), "rate": 10**9, "graceBytes": 32 << 20 if crowded else 0, "chainView": chain,
        "walletPath": {"nodes": [f"{NAME}:443"]}}))
    state = scratch / "state"
    state.mkdir(mode=0o700)
    key = generate_keypair()
    (state / "node_elgamal.key").write_bytes(key.export())
    env = f"SPV_RUN={scratch}/run SPV_PORT=44044 SPV_USER=root"
    value, rho, r, cm = opening(3)
    heights: dict = {}
    node = None
    results: dict[str, object] = {}
    try:
        for ns in (X, N, C, C2):
            sh(f"ip netns add {ns} && ip -n {ns} link set lo up")
        sh(f"ip link add spvwp0 netns {X} type veth peer name spvwp1 netns {N}")
        sh(f"ip -n {X} addr add 5.5.5.1/24 dev spvwp0 && ip -n {X} link set spvwp0 up")
        sh(f"ip -n {N} addr add 5.5.5.2/24 dev spvwp1 && ip -n {N} link set spvwp1 up")
        sh(f"ip -n {N} addr add {WALLET}/32 dev lo && ip -n {N} addr add {OTHER}/32 dev lo")
        sh(f"ip -n {X} route add default via 5.5.5.2")
        with In(N):
            for addr in ((WALLET, 443), (WALLET, 80), (OTHER, 443)):
                threading.Thread(target=serve_tcp, args=(bind(socket.SOCK_STREAM, addr),), daemon=True).start()
            threading.Thread(target=serve_echo, args=(bind(socket.SOCK_DGRAM, (WALLET, 443)),), daemon=True).start()
        with In(X):
            threading.Thread(target=serve_dns, args=(bind(socket.SOCK_DGRAM, ("127.0.0.1", 53)), int(not crowded)), daemon=True).start()
        threading.Thread(target=serve_chain, args=(chain, heights), daemon=True).start()
        sh(f"ip netns exec {X} env {env} sh {ROOT}/deploy/spv-node-net up")
        # What a node before this one left in the kernel, killed with sessions open.
        old = [f"10.77.0.{i}" for i in (2, 3, 254)]
        for ip in old:
            sh(f"ip netns exec {X} conntrack -I -p udp -s {ip} -d {OTHER} --sport 9 --dport 9 -t 600")
            sh(f"ip netns exec {X} conntrack -I -p udp -s {OTHER} -d {ip} --sport 10 --dport 10 -t 600")
        run = "-m spv_node"
        if mode == "leave":  # what takes fifteen minutes takes ten seconds here
            run = "-c 'import spv_node.wallet_path as w; w.IDLE_SEC = (6.0, 10.0); from spv_node.server import main; raise SystemExit(main())'"
        node = subprocess.Popen(
            ["ip", "netns", "exec", X, "unshare", "-m", "sh", "-c",
             f"mount --bind {scratch}/resolv.conf /etc/resolv.conf && mount --bind {scratch}/nsswitch.conf /etc/nsswitch.conf && "
             f"exec {sys.executable} -s -B {run} --state {state} --billing {scratch}/billing.json --billing-init "
             "--dns-upstream 127.0.0.1:53"], cwd=ROOT)
        time.sleep(2)
        results["nothing a node before it left is still known to the kernel"] = not any(
            sh(f"ip netns exec {X} conntrack -L {side} {ip}").stdout for ip in old for side in ("-s", "-d"))
        results["the check command finds the setting good"] = sh(
            f"ip netns exec {X} {sys.executable} -s -B -m spv_node --check --billing {scratch}/billing.json --dns-upstream 127.0.0.1:53",
            check=False).returncode == 0
        public = ElGamalPrivateKey.import_bytes((state / "node_elgamal.key").read_bytes()).public
        if crowded:
            if mode == "crowd":
                crowd(public, results)
            else:
                leave(public, results, node)
            return report(results)
        c = Client(public)
        secret = os.urandom(32)
        c.send(MsgType.CREDIT_USE, b.pack_credit_use(secret))

        def refused() -> dict:
            return {
                "another host": tcp(OTHER, 443),
                "another port of the node": tcp(WALLET, 80),
                "UDP to the node": udp(WALLET, 443, b"quic"),
                "another name": udp(GW, 53, query("other.example")),
                "DNS over TCP": tcp(GW, 53),
            }

        t = time.monotonic()
        while tcp(WALLET, 443, timeout=1) is None and time.monotonic() - t < 15:
            time.sleep(0.5)
        results["nothing else is reached"] = not any(refused().values())
        answer = udp(GW, 53, query(NAME))
        results["the node's name resolves"] = answer is not None and answer.endswith(socket.inet_aton(WALLET))
        results["the wallet node is reached"] = tcp(WALLET, 443) is not None
        reached = results["the wallet node is reached"]
        results["one hand-in, seconds"] = reached and tcp(WALLET, 443, up=HAND_IN, timeout=10)
        results["a fresh restore's bytes, seconds"] = reached and tcp(WALLET, 443, down=CATCH_UP, timeout=30)
        results["still nothing else is reached"] = not any(refused().values())
        heights[cm.hex()] = 60  # above the store's first tip, and confirmed
        c.send(MsgType.RECEIPT, b.pack_receipt(b.credit_id(secret), value, rho, r))
        time.sleep(1)
        results["the payment is counted"] = ("ok", 10 << 30, None) in c.credits
        results["paid: another host is reached"] = tcp(OTHER, 443) is not None
        results["paid: any name resolves"] = udp(GW, 53, query("other.example")) is not None
        results["paid: a fresh restore's bytes, seconds"] = tcp(WALLET, 443, down=CATCH_UP, timeout=40)
        results["the node still runs"] = node.poll() is None
    finally:
        if node is not None:
            node.terminate()
            node.wait(10)
        sh(f"ip netns exec {X} env {env} sh {ROOT}/deploy/spv-node-net down", check=False)
        for ns in (X, N, C, C2):
            sh(f"ip netns del {ns}", check=False)
    return report(results)


def report(results: dict) -> int:
    results["PASS"] = all(v is not None and v is not False for v in results.values())
    print(json.dumps(results, indent=1))
    return 0 if results["PASS"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
