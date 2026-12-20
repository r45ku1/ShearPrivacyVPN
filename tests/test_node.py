import ipaddress
import os
import socket
import struct
import threading
import time
import unittest

from spv.elgamal import G, P, ElGamalCiphertext, decrypt, generate_keypair
from spv.handshake import HandshakeError, build_client_hello, client_finish_hello, open_hybrid
from spv.wire import MAGIC, MsgType, pack_hello_cookie, parse_cookie, peek_type
from spv_node import server
from spv_node.server import HelloLimiter, Node

KEY = generate_keypair()


def undecodable(m: int = 1) -> ElGamalCiphertext:
    """A ciphertext that opens to the integer m, which is no encoded message (decode raises)."""
    k = 12345
    return ElGamalCiphertext(pow(G, k, P), (m * pow(KEY.public.y, k, P)) % P)


def ipv4(src: str, dst: str, body: bytes | None = None, proto: int = 17, dport: int = 9) -> bytes:
    if body is None:
        body = struct.pack("!HH", 40000, dport) + b"x" * 16
    total = 20 + len(body)
    return struct.pack("!BBHHHBBH4s4s", 0x45, 0, total, 0, 0, 64, proto, 0,
                       ipaddress.IPv4Address(src).packed, ipaddress.IPv4Address(dst).packed) + body


class Harness:
    def __init__(self):
        self.node = Node(KEY, "10.77.0.0/24", 1380)
        self.sent: list[tuple[bytes, tuple]] = []
        self.tun: list[bytes] = []

    def udp(self, frame, addr=("198.51.100.7", 5000)):
        self.node.on_udp(frame, addr, lambda f, a: self.sent.append((f, a)), self.tun.append)

    def cookie(self, frame, addr=("198.51.100.7", 5000)):
        self.udp(frame, addr)
        reply = self.sent[-1][0]
        assert peek_type(reply) == MsgType.COOKIE, reply[:5]
        return parse_cookie(reply)

    def join(self, addr=("198.51.100.7", 5000)):
        p = build_client_hello(KEY.public)
        c = self.cookie(p.frame, addr)
        self.udp(pack_hello_cookie(c, p.frame), addr)
        crypto, params = client_finish_hello(p, self.sent[-1][0])
        return crypto, params


class NodeTests(unittest.TestCase):
    def test_data_reaches_tun_and_back(self):
        h = Harness()
        c, params = h.join()
        pkt = ipv4(params.vpn_ip, "9.9.9.9")
        h.udp(c.seal(MsgType.DATA, pkt))
        self.assertEqual(h.tun, [pkt])
        reply = ipv4("9.9.9.9", params.vpn_ip)
        h.node.on_tun(reply, lambda f, a: h.sent.append((f, a)))
        self.assertEqual(c.open(h.sent[-1][0]), (MsgType.DATA, reply))

    def test_spoofed_source_and_private_destinations_never_leave(self):
        h = Harness()
        c, params = h.join()
        for src, dst in [("10.77.0.99", "9.9.9.9"), (params.vpn_ip, "10.77.0.3"),
                         (params.vpn_ip, "169.254.169.254"), (params.vpn_ip, "127.0.0.1"),
                         (params.vpn_ip, "192.168.1.1"), (params.vpn_ip, "224.0.0.1")]:
            h.udp(c.seal(MsgType.DATA, ipv4(src, dst)))
        self.assertEqual(h.tun, [])
        h.udp(c.seal(MsgType.DATA, ipv4(params.vpn_ip, "10.77.0.1", dport=53)))  # the resolver is allowed
        self.assertEqual(len(h.tun), 1)

    def test_forged_frame_cannot_move_or_close_a_session(self):
        h = Harness()
        c, params = h.join()
        sid = c.session_id
        frame = c.seal(MsgType.PING, b"")
        bad = bytearray(frame)
        bad[-1] ^= 1
        h.udp(bytes(bad), ("192.0.2.66", 1))
        self.assertEqual(h.node.by_sid[sid].addr, ("198.51.100.7", 5000))
        # A replay from elsewhere does not move it either.
        h.udp(frame)
        h.udp(frame, ("192.0.2.66", 1))
        self.assertEqual(h.node.by_sid[sid].addr, ("198.51.100.7", 5000))

    def test_roaming_after_a_real_frame(self):
        h = Harness()
        c, _ = h.join()
        h.udp(c.seal(MsgType.PING, b""), ("192.0.2.10", 7000))
        self.assertEqual(h.node.by_sid[c.session_id].addr, ("192.0.2.10", 7000))
        self.assertEqual(h.sent[-1][1], ("192.0.2.10", 7000))
        self.assertEqual(c.open(h.sent[-1][0])[0], MsgType.PONG)

    def test_bye_forgets_the_session(self):
        h = Harness()
        c, params = h.join()
        h.udp(c.seal(MsgType.BYE, b""))
        self.assertEqual(h.node.by_sid, {})
        self.assertEqual(h.node.by_ip, {})

    def test_idle_sessions_are_forgotten(self):
        h = Harness()
        c, _ = h.join()
        h.udp(c.seal(MsgType.PING, b""))
        h.node.expire(now=10**9)
        self.assertEqual(h.node.by_sid, {})

    def test_hello_rate_limit(self):
        lim = HelloLimiter(per_source=(2, 10.0), global_per_sec=100)
        self.assertTrue(lim.allow("a", 0.0))
        self.assertTrue(lim.allow("a", 1.0))
        self.assertFalse(lim.allow("a", 2.0))
        self.assertTrue(lim.allow("b", 2.0))
        self.assertTrue(lim.allow("a", 11.5))
        lim.prune(1000.0)
        self.assertEqual(lim._seen, {})

    def test_node_keeps_no_record_of_devices(self):
        h = Harness()
        for i in range(3):
            c, _ = h.join(("198.51.100.%d" % (i + 1), 4000))
            h.udp(c.seal(MsgType.BYE, b""), ("198.51.100.%d" % (i + 1), 4000))
        self.assertEqual(h.node.by_sid, {})
        # No 32-byte value but the node's own cookie key (made at start, about no device).
        self.assertFalse(any(isinstance(v, (bytes, bytearray)) and len(v) == 32
                             for k, v in vars(h.node).items() if k != "_cookie_key"))


class C1231Node(unittest.TestCase):
    """Malformed hellos, the cookie, unconfirmed sessions, what the tunnel reaches, bounded DNS."""

    # ---- a malformed hello never takes the node down

    def test_a_wrapped_key_that_does_not_decode_is_a_handshake_error(self):
        # A plaintext that is not an encoded message makes decode_message raise ValueError;
        # open_hybrid must turn that into HandshakeError.
        for m in (1, 2, 255, 0x0500):  # each claims more bytes than it carries
            ct = undecodable(m)
            with self.assertRaises(ValueError):
                decrypt(KEY, ct)
            with self.assertRaises(HandshakeError):
                open_hybrid(KEY, ct.export() + os.urandom(12) + os.urandom(48))

    def test_malformed_hellos_leave_the_node_up(self):
        h = Harness()
        good = build_client_hello(KEY.public).frame
        frames = [MAGIC + b"\x01", MAGIC + b"\x01" + b"\x00" * 10, good[:-1], good + b"\x00", good[:400]]
        for m in (1, 2, 255):
            bad = bytearray(good)
            # the hybrid blob starts after header 5 + pub 32 + commit 256 + u32 4
            bad[297:297 + 512] = undecodable(m).export()
            frames.append(bytes(bad))
        for i, f in enumerate(frames):
            addr = ("198.51.100.%d" % (i + 20), 5000)  # one each, below the per-address limit
            c = h.cookie(f, addr)  # a cookie is only MAC work
            h.udp(pack_hello_cookie(c, f), addr)  # must not raise
        self.assertEqual(h.node.by_sid, {})
        h.join()  # and it still serves

    # ---- the cookie, the unconfirmed timeout, a bounded limiter

    def test_a_bare_hello_gets_only_a_small_cookie_and_no_work(self):
        h = Harness()
        calls = []
        real = server.node_complete_hello
        server.node_complete_hello = lambda *a: calls.append(1) or real(*a)
        try:
            p = build_client_hello(KEY.public)
            h.udp(p.frame)
        finally:
            server.node_complete_hello = real
        self.assertEqual(calls, [])
        self.assertEqual(h.node.by_sid, {})
        reply = h.sent[-1][0]
        self.assertEqual(peek_type(reply), MsgType.COOKIE)
        self.assertLess(len(reply), len(p.frame) // 10)  # no amplification

    def test_a_cookie_works_only_for_its_own_address_and_only_for_a_while(self):
        h = Harness()
        p = build_client_hello(KEY.public)
        c = h.cookie(p.frame, ("198.51.100.7", 5000))
        h.udp(pack_hello_cookie(c, p.frame), ("198.51.100.8", 5000))
        h.udp(pack_hello_cookie(c, p.frame), ("198.51.100.7", 5001))
        h.udp(pack_hello_cookie(bytes(16), p.frame), ("198.51.100.7", 5000))
        self.assertEqual(h.node.by_sid, {})
        real = server.time.monotonic
        server.time.monotonic = lambda: real() + 3 * server.COOKIE_EPOCH_SEC
        try:
            h.udp(pack_hello_cookie(c, p.frame), ("198.51.100.7", 5000))
        finally:
            server.time.monotonic = real
        self.assertEqual(h.node.by_sid, {})
        h.udp(pack_hello_cookie(c, p.frame), ("198.51.100.7", 5000))
        self.assertEqual(len(h.node.by_sid), 1)

    def test_a_session_nobody_confirms_is_dropped_after_ten_seconds(self):
        h = Harness()
        c1, _ = h.join(("198.51.100.1", 1))
        c2, _ = h.join(("198.51.100.2", 1))
        h.udp(c2.seal(MsgType.PING, b""), ("198.51.100.2", 1))
        now = time.monotonic()
        h.node.expire(now + 5)
        self.assertEqual(len(h.node.by_sid), 2)
        h.node.expire(now + server.UNCONFIRMED_SEC + 1)
        self.assertEqual(set(h.node.by_sid), {c2.session_id})
        self.assertNotIn(c1.session_id, h.node.by_sid)

    def test_the_limiter_tracks_a_bounded_number_of_addresses(self):
        lim = HelloLimiter(per_source=(4, 10.0), global_per_sec=10**9)
        for i in range(server.LIMITER_MAX_SOURCES + 500):
            lim.allow(f"src{i}", 1.0)
        self.assertLessEqual(len(lim._seen), server.LIMITER_MAX_SOURCES)

    # ---- the gateway answers DNS only; the host is not reachable

    def test_the_gateway_is_reachable_on_port_53_only(self):
        h = Harness()
        c, params = h.join()
        ok = [ipv4(params.vpn_ip, "10.77.0.1", proto=17, dport=53), ipv4(params.vpn_ip, "10.77.0.1", proto=6, dport=53)]
        bad = [ipv4(params.vpn_ip, "10.77.0.1", proto=6, dport=22), ipv4(params.vpn_ip, "10.77.0.1", proto=17, dport=123),
               ipv4(params.vpn_ip, "10.77.0.1", body=b"\x08\x00" + b"x" * 30, proto=1)]
        for pkt in bad + ok:
            h.udp(c.seal(MsgType.DATA, pkt))
        self.assertEqual(h.tun, ok)

    def test_the_hosts_own_addresses_are_not_reachable(self):
        h = Harness()
        h.node.host_ips = frozenset({"9.9.9.10"})
        c, params = h.join()
        h.udp(c.seal(MsgType.DATA, ipv4(params.vpn_ip, "9.9.9.10", proto=6, dport=22)))
        h.udp(c.seal(MsgType.DATA, ipv4(params.vpn_ip, "9.9.9.11", proto=6, dport=443)))
        self.assertEqual([p[16:20] for p in h.tun], [ipaddress.IPv4Address("9.9.9.11").packed])

    def test_host_addresses_are_read_from_the_system(self):
        ips = server.read_host_ips(lambda: "1: lo    inet 127.0.0.1/8 scope host lo\n2: eth0    inet 9.9.9.10/32 scope global eth0\n")
        self.assertEqual(ips, frozenset({"127.0.0.1", "9.9.9.10"}))

    def test_a_failed_refresh_keeps_the_last_host_addresses(self):
        node = server.Node(KEY, "10.77.0.0/24", 1380)
        node.host_ips = frozenset({"9.9.9.10"})

        def broken():
            raise OSError("ip is gone")

        server.refresh_host_ips(node, broken)
        self.assertEqual(node.host_ips, frozenset({"9.9.9.10"}))  # never an empty set: that would open them
        server.refresh_host_ips(node, lambda: "2: eth0    inet 9.9.9.12/32 scope global eth0\n")
        self.assertEqual(node.host_ips, frozenset({"9.9.9.12"}))

    # ---- the TCP DNS forwarder runs a bounded number of threads

    def test_tcp_dns_is_bounded(self):
        from spv_node import dns

        up = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        up.bind(("127.0.0.1", 0))
        up.listen(200)  # never answers
        f = dns.DnsForwarder("127.0.0.1", up.getsockname(), port=0)
        port = f.tcp.getsockname()[1]
        conns = []
        try:
            for _ in range(dns.TCP_WORKERS + 20):
                s = socket.create_connection(("127.0.0.1", port), timeout=2)
                s.sendall(b"\x00\x0c" + b"q" * 12)
                conns.append(s)
            time.sleep(0.5)
            busy = [t for t in threading.enumerate() if t.name.startswith("spv-dns-tcp")]
            self.assertLessEqual(len(busy), dns.TCP_WORKERS + 1)  # the workers and the accept loop
        finally:
            for s in conns:
                s.close()
            f.close()
            up.close()


if __name__ == "__main__":
    unittest.main()
