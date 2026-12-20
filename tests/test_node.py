import ipaddress
import os
import socket
import struct
import unittest

from spv.elgamal import generate_keypair
from spv.handshake import build_client_hello, client_finish_hello
from spv.wire import MsgType

try:
    from spv_node.server import HelloLimiter, Node
except ImportError as exc:  # fcntl is POSIX only
    raise unittest.SkipTest(f"node runs on Linux ({exc})")

KEY = generate_keypair()


def ipv4(src: str, dst: str, body: bytes = b"x" * 8) -> bytes:
    total = 20 + len(body)
    return struct.pack("!BBHHHBBH4s4s", 0x45, 0, total, 0, 0, 64, 17, 0,
                       ipaddress.IPv4Address(src).packed, ipaddress.IPv4Address(dst).packed) + body


class Harness:
    def __init__(self):
        self.node = Node(KEY, "10.77.0.0/24", 1380)
        self.sent: list[tuple[bytes, tuple]] = []
        self.tun: list[bytes] = []

    def udp(self, frame, addr=("198.51.100.7", 5000)):
        self.node.on_udp(frame, addr, lambda f, a: self.sent.append((f, a)), self.tun.append)

    def join(self, addr=("198.51.100.7", 5000)):
        p = build_client_hello(KEY.public)
        self.udp(p.frame, addr)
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
        h.udp(c.seal(MsgType.DATA, ipv4(params.vpn_ip, "10.77.0.1")))  # the resolver is allowed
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
        h.join()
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
        self.assertFalse(any(isinstance(v, (bytes, bytearray)) and len(v) == 32 for v in vars(h.node).values()))


if __name__ == "__main__":
    unittest.main()
