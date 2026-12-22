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
        mark = len(self.sent)
        self.udp(pack_hello_cookie(c, p.frame), addr)
        hello = next(f for f, _ in self.sent[mark:] if peek_type(f) == MsgType.SERVER_HELLO)
        crypto, params = client_finish_hello(p, hello)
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
        got = [c.open(f) for f, a in h.sent if a == ("192.0.2.10", 7000)]
        self.assertEqual([k for k, _ in got], [MsgType.PING, MsgType.PONG])  # a challenge, then the answer
        h.udp(c.seal(MsgType.PONG, got[0][1]), ("192.0.2.10", 7000))
        self.assertEqual(h.node.by_sid[c.session_id].addr, ("192.0.2.10", 7000))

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
            c = h.node.cookie_for(addr, time.monotonic())  # a frame too short gets no cookie; use a real one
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
            for i in range(dns.TCP_WORKERS + 20):
                try:
                    s = socket.create_connection(("127.0.0.1", port), timeout=2)
                    conns.append(s)
                    s.sendall(b"\x00\x0c" + b"q" * 12)
                except ConnectionError:
                    # Past its share: reset at once (even before connect() returns), never left
                    # waiting in the listen queue. Within its share no connection is refused.
                    self.assertGreaterEqual(i, dns.TCP_PER_CLIENT)
            time.sleep(0.5)
            busy = [t for t in threading.enumerate() if t.name.startswith("spv-dns-tcp")]
            self.assertLessEqual(len(busy), dns.TCP_WORKERS + 1)  # the workers and the accept loop
        finally:
            for s in conns:
                s.close()
            f.close()
            up.close()


class NodeFreedAddress(unittest.TestCase):
    """On the node: a freed address carries nothing of its last user to
    the next; nothing on the host sends into the tunnel; a full node gives a seat away only to
    a real hello that passed the limiter; TCP DNS has a whole deadline."""

    def setUp(self):
        self.h = Harness()
        self.h.node.limiter = HelloLimiter(per_source=(1000, 10.0), global_per_sec=1000)

    def small(self):
        self.h.node = Node(KEY, "10.77.0.0/29", 1380)  # five client addresses
        self.h.node.limiter = HelloLimiter(per_source=(1000, 10.0), global_per_sec=1000)
        freed = []
        self.h.node.on_free = freed.append
        return freed

    def try_join(self, addr):
        from spv.wire import MsgType as M

        p = build_client_hello(KEY.public)
        c = self.h.cookie(p.frame, addr)
        mark = len(self.h.sent)
        self.h.udp(pack_hello_cookie(c, p.frame), addr)
        got = [peek_type(f) for f, _ in self.h.sent[mark:]]
        return M.SERVER_HELLO in got, p, mark

    def test_a_freed_address_goes_to_nobody_until_its_flows_are_cleared_and_a_while_has_passed(self):
        freed = self.small()
        sessions = [self.h.join((f"198.51.100.{i}", 5000)) for i in range(1, 6)]
        c, params = sessions[0]
        self.h.udp(c.seal(MsgType.BYE, b""), ("198.51.100.1", 5000))
        self.assertEqual(freed, [params.vpn_ip], "the freed address is handed to be cleared")
        self.assertFalse(self.try_join(("198.51.100.9", 5000))[0], "not cleared yet")
        self.h.node.cleared(params.vpn_ip)
        self.assertFalse(self.try_join(("198.51.100.9", 5001))[0], "cleared, but only just freed")
        self.h.node._freed[params.vpn_ip] -= server.REUSE_AFTER_SEC
        ok, _, _ = self.try_join(("198.51.100.9", 5002))
        self.assertTrue(ok)
        self.assertIn(params.vpn_ip, self.h.node.by_ip)

    def test_the_address_freed_longest_ago_is_given_out_first(self):
        self.small()
        sessions = [self.h.join((f"198.51.100.{i}", 5000)) for i in range(1, 6)]
        for i in (2, 1):  # the second session's address is freed first
            c, params = sessions[i]
            self.h.udp(c.seal(MsgType.BYE, b""), (f"198.51.100.{i + 1}", 5000))
            self.h.node.cleared(params.vpn_ip)
        for ip in list(self.h.node._freed):
            self.h.node._freed[ip] -= server.REUSE_AFTER_SEC
        self.assertEqual(self.h.node._free_ip(), sessions[2][1].vpn_ip)

    def test_a_freed_address_whose_flows_cannot_be_cleared_is_tried_again(self):
        node = Node(KEY, "10.77.0.0/29", 1380)
        tries = []

        def run(ip):
            tries.append(ip)
            return len(tries) > 1

        cl = server.FlowClearer(node, run=run, retry=0.05, again=0.05)
        cl.clear("10.77.0.2")
        end = time.monotonic() + 3
        while "10.77.0.2" not in node._cleared and time.monotonic() < end:
            time.sleep(0.02)
        self.assertEqual(tries, ["10.77.0.2"] * 3)  # failed, cleared, cleared again before reuse
        self.assertIn("10.77.0.2", node._cleared)

    def test_a_start_clears_what_the_last_run_left_or_stops(self):
        did = []
        net = Node(KEY, "10.77.0.0/29", 1380).net
        server.clear_all_or_stop(net, lambda ip: did.append(ip) or True)
        self.assertEqual(did, [f"10.77.0.{i}" for i in range(1, 7)])
        with self.assertRaises(SystemExit):
            server.clear_all_or_stop(net, lambda ip: False)

        def broken(ip):
            raise OSError("no")
        with self.assertRaises(SystemExit):
            server.clear_all_or_stop(net, broken)

    def test_a_node_that_cannot_clear_flows_does_not_start(self):
        with self.assertRaises(SystemExit):
            server.conntrack_or_stop(lambda name: None, lambda: False)
        self.assertEqual(server.conntrack_or_stop(lambda name: "/usr/sbin/conntrack", lambda: False), server.FlowClearer._conntrack)
        with self.assertRaises(SystemExit):  # a command would show who used the path, and how long
            server.conntrack_or_stop(lambda name: "/usr/sbin/conntrack", lambda: False, path=True)
        self.assertEqual(server.conntrack_or_stop(lambda name: None, lambda: True, path=True), server.FlowClearer._flows)

    def test_what_a_node_does_on_an_older_kernel(self):
        from unittest import mock

        ran = []
        node = Node(KEY, "10.77.0.0/29", 1380)
        dns = mock.Mock()
        with mock.patch.object(server.flows, "works", lambda: False), mock.patch.object(server.shutil, "which", lambda name: name), \
                mock.patch.object(server.FlowClearer, "_conntrack", lambda ip: ran.append(ip) or True), \
                mock.patch.object(server.flows, "clear", side_effect=AssertionError("it cannot")):
            server.clear_flows_or_stop(node, dns)
            self.assertEqual(ran, [f"10.77.0.{i}" for i in range(1, 7)])
            node.on_free("10.77.0.2")
            end = time.monotonic() + 3
            while len(ran) < 7 and time.monotonic() < end:
                time.sleep(0.01)
            self.assertEqual(ran[6:], ["10.77.0.2"])
            dns.forget_and_wait.assert_called_with("10.77.0.2")  # first: its lookups are closed
            node.wallet_path = object()
            with self.assertRaises(SystemExit):
                server.clear_flows_or_stop(node, dns)
        self.assertEqual(len(ran), 7)

    def test_the_kernels_refusal_is_heard(self):
        import errno
        from unittest import mock

        from spv_node import flows

        code = [0]

        class Netlink:
            def __init__(self, *a): pass
            def __enter__(self): return self
            def __exit__(self, *a): pass
            def settimeout(self, t): pass
            def send(self, msg): pass
            def recv(self, n): return struct.pack("=IHHIIi", 36, 2, 0, 1, 0, -code[0]) + bytes(16)

        with mock.patch.object(flows.socket, "socket", Netlink), mock.patch.object(flows.socket, "AF_NETLINK", 16, create=True):
            flows.keep(bytes(6), bytes(6))
            self.assertTrue(flows.works())
            code[0] = errno.ENOENT  # the kernel forgot that one already
            flows.keep(bytes(6), bytes(6))
            for code[0] in (errno.EINVAL, errno.EPERM):
                self.assertFalse(flows.works())
                with self.assertRaises(OSError):
                    flows.keep(bytes(6), bytes(6))
                with self.assertRaises(OSError):
                    flows.clear("10.77.0.2")

    def test_nothing_from_the_host_reaches_a_client_but_the_resolvers_answers(self):
        c, params = self.h.join()
        gw = self.h.node.gateway
        # As a real host reads them: the gateway is one of its addresses (on the tunnel).
        self.h.node.host_ips = server.read_host_ips(
            lambda: f"2: eth0    inet 203.0.113.5/32 scope global eth0\n10: spv0    inet {gw}/24 scope global spv0\n")
        self.assertIn(gw, self.h.node.host_ips)
        to = params.vpn_ip

        def icmp(src, kind):
            pkt = bytearray(ipv4(src, to, body=bytes([kind, 0]) + bytes(26), proto=1))
            return bytes(pkt)

        def udp_from(src, sport):
            return ipv4(src, to, body=struct.pack("!HH", sport, 40000) + b"x" * 16)

        cases = [
            (udp_from(gw, 53), True),
            (ipv4(gw, to, body=struct.pack("!HH", 53, 40000) + b"x" * 16, proto=6), True),
            (icmp(gw, 3), True),
            (icmp(gw, 11), True),
            (udp_from(gw, 9999), False),
            (icmp(gw, 8), False),
            (udp_from("203.0.113.5", 53), False),
            (udp_from("9.9.9.9", 443), True),
        ]
        for pkt, passes in cases:
            mark = len(self.h.sent)
            self.h.node.on_tun(pkt, lambda f, a: self.h.sent.append((f, a)))
            self.assertEqual(len(self.h.sent) > mark, passes, pkt[:24].hex())

    def test_a_header_shorter_than_twenty_bytes_names_no_port(self):
        pkt = bytearray(ipv4("10.77.0.2", "10.77.0.1", dport=53))
        pkt[0] = 0x44  # ihl 16
        self.assertEqual(server._ports(bytes(pkt))[1:], (None, None))

    def test_a_full_node_gives_no_seat_away_to_a_hello_that_fails_or_is_limited(self):
        old = server.MAX_SESSIONS
        server.MAX_SESSIONS = 1
        self.addCleanup(setattr, server, "MAX_SESSIONS", old)
        self.h.join(("198.51.100.1", 5000))
        idle = next(iter(self.h.node.by_sid.values()))
        idle.confirmed = True
        idle.data_last -= server.EVICT_IDLE_SEC + 1
        self.h.node._unpaid = lambda s: True  # every session counts as unpaid
        p = build_client_hello(KEY.public)
        bad = p.frame[:-1] + bytes([p.frame[-1] ^ 1])
        c = self.h.cookie(bad, ("198.51.100.2", 5000))
        self.h.udp(pack_hello_cookie(c, bad), ("198.51.100.2", 5000))
        self.assertIn(idle, self.h.node.by_sid.values(), "a hello that does not check takes no seat")
        self.h.node.limiter = HelloLimiter(per_source=(0, 10.0), global_per_sec=1000)
        p = build_client_hello(KEY.public)
        c = self.h.cookie(p.frame, ("198.51.100.3", 5000))
        self.h.udp(pack_hello_cookie(c, p.frame), ("198.51.100.3", 5000))
        self.assertIn(idle, self.h.node.by_sid.values(), "a limited hello takes no seat")


class DnsFreedAddressAndDeadline(unittest.TestCase):
    def test_a_freed_address_gets_none_of_its_last_users_pending_answers(self):
        t = DnsLimits()
        t.setUp()
        self.addCleanup(t.doCleanups)
        t.ask(3, "127.0.0.1")
        self.assertEqual(len(t.fwd.pending), 3)
        t.fwd.forget("127.0.0.1")
        self.assertEqual(len(t.fwd.pending), 0)

    def test_a_tcp_query_sent_a_byte_at_a_time_is_cut_off_at_the_deadline(self):
        from spv_node import dns
        from spv_node.dns import DnsForwarder

        old = dns.TCP_DEADLINE
        dns.TCP_DEADLINE = 1.0
        self.addCleanup(setattr, dns, "TCP_DEADLINE", old)
        fwd = DnsForwarder("127.0.0.1", ("127.0.0.1", 9), port=0, net="127.0.0.0/8")
        self.addCleanup(fwd.close)
        c = socket.create_connection(fwd.tcp.getsockname())
        self.addCleanup(c.close)
        c.sendall(b"\x00\x40")
        start = time.monotonic()
        closed = False
        try:
            while time.monotonic() - start < 4:
                c.sendall(b"x")
                time.sleep(0.3)
        except OSError:
            closed = True
        if not closed:
            c.settimeout(1)
            try:
                closed = c.recv(1) == b""
            except OSError:
                closed = True
        self.assertTrue(closed)
        self.assertLess(time.monotonic() - start, 3.5)



class BilledNode(unittest.TestCase):
    """The node meters traffic and sells it per GiB (docs/BILLING.md)."""

    def setUp(self):
        import tempfile
        from pathlib import Path

        from tests.test_billing import FakeChain, make_biller

        self.td = tempfile.TemporaryDirectory(dir=Path(__file__).parent)
        self.addCleanup(self.td.cleanup)
        self.chain = FakeChain()
        self.biller = make_biller(self.td.name, self.chain, grace=100)
        self.h = Harness()
        self.h.node.biller = self.biller

    def frames(self, c, since=0):
        out = []
        for f, _ in self.h.sent[since:]:
            o = c.open(f)
            if o is not None:
                out.append(o)
        return out

    def test_bill_info_follows_the_server_hello(self):
        from spv import billing as b

        c, params = self.h.join()
        got = b.BillInfoAssembler()
        info = None
        for kind, payload in self.frames(c):
            self.assertEqual(kind, MsgType.BILL_INFO)
            info = got.add(payload)
        self.assertIsNotNone(info)
        self.assertEqual(info.rate, 10**9)

    def test_traffic_stops_when_grace_and_credit_run_out_and_the_client_is_told(self):
        from spv import billing as b

        c, params = self.h.join()
        mark = len(self.h.sent)
        pkt = ipv4(params.vpn_ip, "9.9.9.9", body=struct.pack("!HH", 40000, 9) + b"x" * 36)  # 60 bytes
        self.h.udp(c.seal(MsgType.DATA, pkt))
        self.h.udp(c.seal(MsgType.DATA, pkt))  # 120 > 100: refused
        self.assertEqual(len(self.h.tun), 1)
        told = [b.parse_credit(p) for k, p in self.frames(c, mark) if k == MsgType.CREDIT]
        self.assertEqual(told[-1][0], "empty")
        # The way back is metered too.
        self.h.node.on_tun(ipv4("9.9.9.9", params.vpn_ip, body=b"\x00\x35\x9c\x40" + b"y" * 36), lambda f, a: self.h.sent.append((f, a)))
        self.assertFalse(any(k == MsgType.DATA for k, _ in self.frames(c, mark)))

    def test_a_receipt_inside_the_session_buys_traffic(self):
        from spv import billing as b
        from tests.test_billing import opening

        c, params = self.h.join()
        secret = os.urandom(32)
        self.h.udp(c.seal(MsgType.CREDIT_USE, b.pack_credit_use(secret)))
        value, rho, r, cm = opening(3)
        self.chain.heights[cm] = 1
        mark = len(self.h.sent)
        self.h.udp(c.seal(MsgType.RECEIPT, b.pack_receipt(b.credit_id(secret), value, rho, r)))
        told = [b.parse_credit(p) for k, p in self.frames(c, mark) if k == MsgType.CREDIT]
        self.assertEqual(told, [("ok", 10 << 30, None)])
        pkt = ipv4(params.vpn_ip, "9.9.9.9", body=b"\x9c\x40\x00\x09" + b"x" * 200)
        self.h.udp(c.seal(MsgType.DATA, pkt))
        self.assertEqual(self.h.tun, [pkt])
        self.assertEqual(self.biller.store.balance(b.credit_id(secret)), (10 << 30) - (len(pkt) - 100))

    def test_a_node_without_billing_sends_no_bill_and_meters_nothing(self):
        h = Harness()
        c, params = h.join()
        self.assertEqual(self.frames_of(h, c), [])
        pkt = ipv4(params.vpn_ip, "9.9.9.9", body=b"\x9c\x40\x00\x09" + b"x" * 2000)
        for _ in range(3):
            h.udp(c.seal(MsgType.DATA, pkt))
        self.assertEqual(len(h.tun), 3)

    @staticmethod
    def frames_of(h, c):
        return [o for o in (c.open(f) for f, _ in h.sent) if o is not None]


class HelloStalls(unittest.TestCase):
    """The 21.7 s Windows connect: a hello the node does not answer costs the client a 5 s timeout."""

    def test_the_same_hello_again_gets_the_same_answer_and_no_second_session(self):
        h = Harness()
        p = build_client_hello(KEY.public)
        c = h.cookie(p.frame)
        frame = pack_hello_cookie(c, p.frame)
        h.udp(frame)
        first = [f for f, _ in h.sent if peek_type(f) == MsgType.SERVER_HELLO]
        h.udp(frame)  # the first answer was lost: the client sends its hello again
        again = [f for f, _ in h.sent if peek_type(f) == MsgType.SERVER_HELLO]
        self.assertEqual(len(again), 2)
        self.assertEqual(again[1], first[0])
        self.assertEqual(len(h.node.by_sid), 1)
        self.assertEqual(len(h.node.limiter._seen["198.51.100.7"]), 1)

    def test_a_refused_hello_is_told_busy_with_when_to_try_again(self):
        from spv.wire import parse_busy

        h = Harness()
        h.node.limiter = HelloLimiter(per_source=(1, 10.0), global_per_sec=100)
        h.join()
        p = build_client_hello(KEY.public)
        c = h.cookie(p.frame)
        h.udp(pack_hello_cookie(c, p.frame))
        reply = h.sent[-1][0]
        self.assertEqual(peek_type(reply), MsgType.BUSY)
        cookie, wait_ms = parse_busy(reply)
        self.assertEqual(cookie, c)  # only the real path sees the cookie, so only it can say busy
        self.assertTrue(0 < wait_ms <= 10_000)
        self.assertLessEqual(len(reply), 32)

    def test_a_hello_with_a_bad_cookie_gets_nothing(self):
        h = Harness()
        p = build_client_hello(KEY.public)
        h.udp(pack_hello_cookie(bytes(16), p.frame))
        self.assertEqual(h.sent, [])

    def test_the_answers_kept_for_repeats_go_with_their_sessions(self):
        h = Harness()
        c, params = h.join()
        self.assertEqual(len(h.node._answers), 1)
        h.udp(c.seal(MsgType.PING, b""))  # confirmed: no hello will come again
        self.assertEqual(h.node._answers, {})


class BilledNodeRobust(unittest.TestCase):
    """On the billed node: no datagram can stop it, no session can be
    turned into an amplifier, one address cannot hold every seat, and a receipt never stalls
    the tunnels while the chain is asked."""

    def setUp(self):
        import tempfile
        from pathlib import Path

        from tests.test_billing import FakeChain, make_biller

        self.td = tempfile.TemporaryDirectory(dir=Path(__file__).parent)
        self.addCleanup(self.td.cleanup)
        self.chain = FakeChain()
        self.biller = make_biller(self.td.name, self.chain, grace=100)
        self.h = Harness()
        self.h.node.biller = self.biller

    def opened(self, c, since=0):
        return [o for o in (c.open(f) for f, _ in self.h.sent[since:]) if o is not None]

    def test_a_credit_with_spaces_in_its_hex_is_refused_and_the_node_stays_up(self):
        from spv import billing as b

        c, _ = self.h.join()
        mark = len(self.h.sent)
        self.h.udp(c.seal(MsgType.CREDIT_USE, b'{"credit":"' + b"00" * 31 + b'  ","v":1}'))
        told = [b.parse_credit(p) for k, p in self.opened(c, mark) if k == MsgType.CREDIT]
        self.assertEqual(told, [("rejected", 0, "malformed")])

    def test_no_datagram_can_end_the_node(self):
        from spv import billing as b

        c, _ = self.h.join()

        def boom(*a, **k):
            raise RuntimeError("a fault the node did not foresee")

        self.biller.on_credit_use = boom
        self.h.udp(c.seal(MsgType.CREDIT_USE, b.pack_credit_use(os.urandom(32))))  # does not raise
        self.h.udp(c.seal(MsgType.PING, b""))
        self.assertEqual(self.opened(c)[-1][0], MsgType.PONG)

    def test_credit_use_cannot_be_used_to_amplify(self):
        from spv import billing as b

        c, _ = self.h.join()
        sent_in = 0
        for _ in range(40):
            f = c.seal(MsgType.CREDIT_USE, b.pack_credit_use(None))
            sent_in += len(f)
            self.h.udp(f, ("203.0.113.9", 7000))  # the session roams to an address it may not own
        to_victim = sum(len(f) for f, a in self.h.sent if a == ("203.0.113.9", 7000))
        self.assertLessEqual(to_victim, 3 * sent_in)
        bills = sum(1 for k, _ in self.opened(c) if k == MsgType.BILL_INFO)
        self.assertLessEqual(bills, 3 * len(self.biller.bill_info()))

    def test_a_receipt_does_not_stall_the_node_while_the_chain_is_asked(self):
        from spv import billing as b
        from tests.test_billing import opening

        gate = threading.Event()
        slow = self.chain.height_of

        def blocked(cm):
            gate.wait(5)
            return slow(cm)

        self.chain.height_of = blocked
        self.biller.start_chain_lookups()
        self.addCleanup(self.biller.stop_chain_lookups)
        c, params = self.h.join()
        secret = os.urandom(32)
        self.h.udp(c.seal(MsgType.CREDIT_USE, b.pack_credit_use(secret)))
        value, rho, r, cm = opening(3)
        self.chain.heights[cm] = 1
        mark = len(self.h.sent)
        t0 = time.monotonic()
        self.h.udp(c.seal(MsgType.RECEIPT, b.pack_receipt(b.credit_id(secret), value, rho, r)))
        self.h.udp(c.seal(MsgType.PING, b""))
        self.assertLess(time.monotonic() - t0, 0.5)
        self.assertEqual(len(self.h.sent), mark + 2)  # the PONG and the meter, and no answer yet
        gate.set()
        end = time.monotonic() + 5
        while time.monotonic() < end and len(self.h.sent) == mark + 2:
            self.h.node.on_chain(lambda f, a: self.h.sent.append((f, a)))
            time.sleep(0.02)
        got = self.opened(c, mark)  # each frame opened once: a second open is a replay
        self.assertEqual([k for k, _ in got], [MsgType.PONG, MsgType.CREDIT, MsgType.CREDIT])
        self.assertEqual(b.credit_re(got[1][1]), "meter")
        self.assertEqual(b.parse_credit(got[2][1]), ("ok", 10 << 30, None))


class NodeCreditAnswers(unittest.TestCase):
    """On the node: the credit answers name the credit and the meter
    is reported, old and stranded payments, hello amplification, held seats, roaming."""

    setUp = BilledNodeRobust.setUp
    opened = BilledNodeRobust.opened

    def fields(self, payload):
        from spv import billing as b

        return b.credit_fields(payload)

    def test_the_answer_to_credit_use_names_the_credit_and_each_ping_gets_the_meter(self):
        from spv import billing as b

        c, _ = self.h.join()
        secret = os.urandom(32)
        self.biller.store.redeem(b"\x09" * 48, b.credit_id(secret), 5 << 30)
        mark = len(self.h.sent)
        self.h.udp(c.seal(MsgType.PING, b""))
        self.assertEqual([k for k, _ in self.opened(c, mark)], [MsgType.PONG], "no credit attached: no meter")
        self.h.udp(c.seal(MsgType.CREDIT_USE, b.pack_credit_use(secret)))
        use = [p for k, p in self.opened(c, mark) if k == MsgType.CREDIT][-1]
        self.assertEqual(self.fields(use)["creditId"], b.credit_id(secret))
        vpn_ip = next(iter(self.h.node.by_sid.values())).vpn_ip
        for _ in range(4):  # past the grace (100 bytes here), so the credit pays
            self.h.udp(c.seal(MsgType.DATA, ipv4(vpn_ip, "9.9.9.9")))
        mark = len(self.h.sent)
        self.h.udp(c.seal(MsgType.PING, b""))
        got = self.opened(c, mark)
        self.assertEqual([k for k, _ in got], [MsgType.PONG, MsgType.CREDIT])
        self.assertEqual(b.credit_re(got[1][1]), "meter")
        self.assertEqual(self.fields(got[1][1])["creditId"], b.credit_id(secret))
        self.assertLess(b.parse_credit(got[1][1])[1], 5 << 30, "the meter shows what was used")

    def test_a_receipt_answer_carries_the_receipts_tag(self):
        from spv import billing as b
        from tests.test_billing import opening

        c, _ = self.h.join()
        value, rho, r, cm = opening(3)
        self.chain.heights[cm] = 1
        tag = os.urandom(8)
        mark = len(self.h.sent)
        self.h.udp(c.seal(MsgType.RECEIPT, b.pack_receipt(b.credit_id(os.urandom(32)), value, rho, r, tag=tag)))
        got = [p for k, p in self.opened(c, mark) if k == MsgType.CREDIT]
        self.assertEqual(self.fields(got[0])["tag"], tag)

    def test_a_payment_older_than_the_kept_window_is_refused_not_paid_again(self):
        from spv import billing as b
        from tests.test_billing import opening

        value, rho, r, cm = opening(3)
        sb = self.biller.open_session(("198.51.100.7", 5000))
        self.chain.heights[cm] = 1
        self.chain.tip = 1 + self.biller.store.keep_blocks
        got = b.parse_credit(self.biller.on_receipt(sb, b.pack_receipt(b.credit_id(os.urandom(32)), value, rho, r), now=0.0))
        self.assertEqual(got, ("rejected", 0, "old"))
        self.assertFalse(self.biller.store.is_redeemed(cm))

    def test_a_disk_that_fails_strands_no_payment_and_counts_nothing(self):
        from spv import billing as b
        from tests.test_billing import opening

        sb = self.biller.open_session(("198.51.100.7", 5000))
        value, rho, r, cm = opening(3)
        self.chain.heights[cm] = 1
        cid = b.credit_id(os.urandom(32))
        real = self.biller.store.flush

        def full():
            raise OSError(28, "No space left on device")

        self.biller.store.flush = full
        got = b.parse_credit(self.biller.on_receipt(sb, b.pack_receipt(cid, value, rho, r), now=0.0))
        self.assertEqual(got[0], "pending")
        self.assertEqual(got[2], "store")
        self.assertFalse(self.biller.store.is_redeemed(cm))
        self.assertEqual(self.biller.store.balance(cid), 0)
        self.biller.store.maybe_flush(1e9)  # a failing flush in the loop does not raise either
        self.biller.store.flush = real
        got = b.parse_credit(self.biller.on_receipt(sb, b.pack_receipt(cid, value, rho, r), now=5.0))
        self.assertEqual(got[0], "ok")

    def test_one_waiter_that_fails_does_not_strand_the_others(self):
        from spv import billing as b
        from tests.test_billing import opening

        self.biller.start_chain_lookups()
        self.addCleanup(self.biller.stop_chain_lookups)
        value, rho, r, cm = opening(3)
        self.chain.heights[cm] = 1
        answers = []

        def bad(_):
            raise RuntimeError("a session that went wrong")

        sbs = [self.biller.open_session(("198.51.100.7", 5000 + i)) for i in range(2)]
        cid = b.credit_id(os.urandom(32))
        self.assertIsNone(self.biller.on_receipt(sbs[0], b.pack_receipt(cid, value, rho, r), now=0.0, reply=bad))
        self.assertIsNone(self.biller.on_receipt(sbs[1], b.pack_receipt(cid, value, rho, r), now=0.0, reply=answers.append))
        end = time.monotonic() + 5
        while not answers and time.monotonic() < end:
            try:
                self.biller.chain_done()
            except Exception:
                pass
            time.sleep(0.02)
        self.assertEqual(len(answers), 1)
        self.assertEqual(self.biller._waiting, {})

    def test_a_bare_hello_too_short_to_be_one_gets_nothing(self):
        mark = len(self.h.sent)
        self.h.udp(MAGIC + bytes([MsgType.CLIENT_HELLO]) + b"\x00" * 30)
        self.assertEqual(len(self.h.sent), mark)

    def test_cookies_are_given_at_a_bounded_rate(self):
        p = build_client_hello(KEY.public)
        mark = len(self.h.sent)
        start = time.monotonic()
        for i in range(3 * server.COOKIES_PER_SEC):
            self.h.udp(p.frame, ("198.51.100.%d" % (i % 250 + 1), 5000 + i))
        took = time.monotonic() - start
        # A bucket of one second's cookies, refilled at COOKIES_PER_SEC while the loop ran.
        self.assertLessEqual(len(self.h.sent) - mark, server.COOKIES_PER_SEC * (1 + took) + 1)
        self.assertLess(took, 1.0, "the bound only means something if the burst is quick")

    def test_one_address_holds_at_most_four_sessions(self):
        from spv.wire import parse_busy

        self.h.node.limiter = HelloLimiter(per_source=(1000, 10.0), global_per_sec=1000)
        for port in range(4):
            self.h.join(("198.51.100.7", 6000 + port))
        p = build_client_hello(KEY.public)
        c = self.h.cookie(p.frame, ("198.51.100.7", 6100))
        self.h.udp(pack_hello_cookie(c, p.frame), ("198.51.100.7", 6100))
        self.assertEqual(peek_type(self.h.sent[-1][0]), MsgType.BUSY)
        self.assertEqual(parse_busy(self.h.sent[-1][0])[0], c)

    def test_pings_do_not_keep_an_unpaid_session(self):
        c, params = self.h.join()
        sid = next(iter(self.h.node.by_sid))
        s = self.h.node.by_sid[sid]
        self.h.udp(c.seal(MsgType.PING, b""))
        s.data_last -= server.IDLE_SEC + 1  # no DATA for longer than the idle time; PINGs only
        self.h.node.expire(time.monotonic())
        self.assertNotIn(sid, self.h.node.by_sid)

    def test_a_full_node_makes_room_by_ending_an_idle_unpaid_session(self):
        self.h.node.limiter = HelloLimiter(per_source=(1000, 10.0), global_per_sec=1000)
        old = server.MAX_SESSIONS
        server.MAX_SESSIONS = 2
        self.addCleanup(setattr, server, "MAX_SESSIONS", old)
        c1, _ = self.h.join(("198.51.100.1", 5000))
        self.h.udp(c1.seal(MsgType.PING, b""), ("198.51.100.1", 5000))
        self.h.join(("198.51.100.2", 5000))
        idle = next(s for s in self.h.node.by_sid.values() if s.addr[0] == "198.51.100.1")
        idle.data_last -= server.EVICT_IDLE_SEC + 1
        self.h.join(("198.51.100.3", 5000))  # gets in: the idle unpaid one gave way
        self.assertNotIn(idle, self.h.node.by_sid.values())
        self.assertEqual(len(self.h.node.by_sid), 2)

    def test_tunnel_traffic_follows_a_roam_only_once_the_new_address_answers(self):
        self.h.node.biller = None  # roaming alone: no meter in the way
        c, params = self.h.join()
        home = ("198.51.100.7", 5000)
        new = ("203.0.113.9", 7000)
        self.h.udp(c.seal(MsgType.PING, b""), home)
        mark = len(self.h.sent)
        self.h.udp(c.seal(MsgType.DATA, ipv4(params.vpn_ip, "9.9.9.9")), new)  # roamed, or forged by the client
        challenges = [(k, p) for k, p in self.opened(c, mark) if k == MsgType.PING]
        self.assertEqual(len(challenges), 1)
        self.assertEqual(len(challenges[0][1]), 8)
        self.assertEqual([a for f, a in self.h.sent[mark:]], [new])
        down = ipv4("9.9.9.9", params.vpn_ip)
        self.h.node.on_tun(down, lambda f, a: self.h.sent.append((f, a)))
        self.assertEqual(self.h.sent[-1][1], home, "downlink stays on the proved address")
        self.h.udp(c.seal(MsgType.PONG, os.urandom(8)), new)  # a wrong answer proves nothing
        self.h.node.on_tun(down, lambda f, a: self.h.sent.append((f, a)))
        self.assertEqual(self.h.sent[-1][1], home)
        self.h.udp(c.seal(MsgType.PONG, challenges[0][1]), new)
        self.h.node.on_tun(down, lambda f, a: self.h.sent.append((f, a)))
        self.assertEqual(self.h.sent[-1][1], new)

    def test_a_node_that_cannot_read_its_own_addresses_does_not_start(self):
        with self.assertRaises(SystemExit):
            server.host_ips_or_stop(lambda: "")


class DnsLimits(unittest.TestCase):
    """The node's resolver is shared: one tunnel client cannot take it from the others, and
    nobody outside the tunnel may use it."""

    def setUp(self):
        from spv_node.dns import DnsForwarder

        self.up = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)  # an upstream that never answers
        self.up.bind(("127.0.0.1", 0))
        self.addCleanup(self.up.close)
        self.fwd = DnsForwarder("127.0.0.1", self.up.getsockname(), port=0, net="127.0.0.0/8")
        self.addCleanup(self.fwd.close)
        self.port = self.fwd.udp.getsockname()[1]

    def ask(self, n, src):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.bind((src, 0))
        self.addCleanup(s.close)
        for _ in range(n):
            s.sendto(b"\x00" * 12 + b"q", ("127.0.0.1", self.port))
        end = time.monotonic() + 2
        seen = 0
        while time.monotonic() < end and seen < n:
            import select

            r, _, _ = select.select([self.fwd.udp], [], [], 0.2)
            if r:
                self.fwd.handle(r)
                seen += 1
        return s

    def test_one_client_holds_at_most_its_share_of_pending_queries(self):
        from spv_node import dns

        self.ask(dns.PENDING_PER_CLIENT + 10, "127.0.0.1")
        self.assertEqual(len(self.fwd.pending), dns.PENDING_PER_CLIENT)
        self.ask(1, "127.0.0.2")  # another client still gets one
        self.assertEqual(len(self.fwd.pending), dns.PENDING_PER_CLIENT + 1)

    def test_nobody_outside_the_tunnel_is_served(self):
        from spv_node.dns import DnsForwarder

        fwd = DnsForwarder("127.0.0.1", self.up.getsockname(), port=0, net="10.77.0.0/24")
        self.addCleanup(fwd.close)
        self.fwd, self.port = fwd, fwd.udp.getsockname()[1]
        self.ask(3, "127.0.0.1")
        self.assertEqual(len(fwd.pending), 0)

    def test_a_tcp_client_that_says_nothing_never_reaches_upstream(self):
        lsn = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        lsn.bind(("127.0.0.1", 0))
        lsn.listen(8)
        lsn.settimeout(0.5)
        self.addCleanup(lsn.close)
        from spv_node.dns import DnsForwarder

        fwd = DnsForwarder("127.0.0.1", lsn.getsockname(), port=0, net="127.0.0.0/8")
        self.addCleanup(fwd.close)
        c = socket.create_connection(fwd.tcp.getsockname())
        self.addCleanup(c.close)
        with self.assertRaises(socket.timeout):
            lsn.accept()  # the query is read before upstream is dialled


class NodeFreedAddressAndShares(unittest.TestCase):
    """A freed address's TCP lookups are reset, not closed; no seat is taken from anyone when
    no address can be given; the resolver's shares count per source address; the config is
    trusted only from root."""

    def test_a_freed_addresses_tcp_lookup_is_reset_so_nothing_is_sent_to_it_again(self):
        from spv_node.dns import DnsForwarder

        fwd = DnsForwarder("127.0.0.1", ("127.0.0.1", 9), port=0, net="127.0.0.0/8")
        self.addCleanup(fwd.close)
        c = socket.create_connection(fwd.tcp.getsockname())
        self.addCleanup(c.close)
        end = time.monotonic() + 3
        while "127.0.0.1" not in fwd._conns and time.monotonic() < end:
            time.sleep(0.01)
        self.assertIn("127.0.0.1", fwd._conns, "known from the moment it is accepted")
        fwd.forget("127.0.0.1")
        c.settimeout(8)
        with self.assertRaises(ConnectionResetError):
            while c.recv(1):  # a FIN (b"") would mean a graceful close, unsent data still sent
                pass
            raise AssertionError("closed with a FIN, not reset")
        self.assertTrue(fwd.forget_and_wait("127.0.0.1", timeout=8))

    def _forwarder_with_silent_upstream(self):
        from spv_node.dns import DnsForwarder

        up = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        up.bind(("127.0.0.1", 0))
        up.listen(50)  # takes the query, never answers
        self.addCleanup(up.close)
        fwd = DnsForwarder("127.0.0.1", up.getsockname(), port=0, net="127.0.0.0/8")
        self.addCleanup(fwd.close)
        return fwd

    def test_a_lookup_waiting_on_upstream_is_ended_at_once_when_its_address_is_freed(self):
        fwd = self._forwarder_with_silent_upstream()
        c = socket.create_connection(fwd.tcp.getsockname())
        self.addCleanup(c.close)
        c.sendall(b"\x00\x0c" + b"q" * 12)
        end = time.monotonic() + 3
        while not fwd._up and time.monotonic() < end:
            time.sleep(0.01)
        self.assertTrue(fwd._up, "the query went upstream")
        t0 = time.monotonic()
        fwd.forget("127.0.0.1")
        self.assertTrue(fwd.forget_and_wait("127.0.0.1", timeout=3))
        self.assertLess(time.monotonic() - t0, 1.5, "the clearer is not held for the whole deadline")

    def test_a_lookup_that_runs_out_of_time_ends_with_a_reset_not_a_fin(self):
        from spv_node import dns

        old = dns.TCP_DEADLINE
        dns.TCP_DEADLINE = 0.6
        self.addCleanup(setattr, dns, "TCP_DEADLINE", old)
        fwd = self._forwarder_with_silent_upstream()
        c = socket.create_connection(fwd.tcp.getsockname())
        self.addCleanup(c.close)
        c.sendall(b"\x00\x0c" + b"q" * 12)
        c.settimeout(5)
        # A FIN would leave the kernel to send any unacknowledged answer again, later, to
        # whoever has the address by then: the worker's own close is a reset too.
        with self.assertRaises(ConnectionResetError):
            while c.recv(1):
                pass
            raise AssertionError("closed with a FIN, not reset")

    def test_connections_not_closed_in_time_keep_the_address_back(self):
        node = Node(KEY, "10.77.0.0/29", 1380)
        seen = []
        cl = server.FlowClearer(node, run=lambda ip: True, retry=0.05,
                                before=lambda ip: seen.append(ip) or len(seen) > 2, again=0.01)
        cl.clear("10.77.0.2")
        end = time.monotonic() + 3
        while "10.77.0.2" not in node._cleared and time.monotonic() < end:
            time.sleep(0.02)
        self.assertEqual(len(seen), 3, "tried again until its connections were closed")
        self.assertIn("10.77.0.2", node._cleared)

    def test_the_clearer_goes_on_after_any_failure(self):
        node = Node(KEY, "10.77.0.0/29", 1380)
        calls = []

        def run(ip):
            calls.append(ip)
            if len(calls) == 1:
                raise ValueError("anything")
            return True
        cl = server.FlowClearer(node, run=run, retry=0.05, again=0.01)
        cl.clear("10.77.0.2")
        end = time.monotonic() + 3
        while "10.77.0.2" not in node._cleared and time.monotonic() < end:
            time.sleep(0.02)
        self.assertIn("10.77.0.2", node._cleared)

    def test_a_full_tcp_pool_gives_way_at_the_expense_of_whoever_holds_most(self):
        from spv_node import dns

        fwd = self._forwarder_with_silent_upstream()
        heavy = [f"127.0.{k}.1" for k in range(8)]
        fwd.owner_of = lambda ip: "heavy" if ip in heavy else ip
        old = dns.TCP_PER_CLIENT
        dns.TCP_PER_CLIENT = dns.TCP_WORKERS  # one holder may fill the pool
        self.addCleanup(setattr, dns, "TCP_PER_CLIENT", old)
        held = []
        for k in range(dns.TCP_WORKERS):
            s = socket.socket()
            s.bind((heavy[k % 8], 0))
            s.connect(fwd.tcp.getsockname())
            held.append(s)
            self.addCleanup(s.close)
        end = time.monotonic() + 3
        while fwd._tcp_of.get("heavy", 0) < dns.TCP_WORKERS and time.monotonic() < end:
            time.sleep(0.01)
        self.assertEqual(fwd._tcp_of.get("heavy"), dns.TCP_WORKERS)
        light = socket.socket()
        light.bind(("127.0.9.1", 0))
        light.connect(fwd.tcp.getsockname())
        self.addCleanup(light.close)
        end = time.monotonic() + 3
        while "127.0.9.1" not in fwd._conns and time.monotonic() < end:
            time.sleep(0.01)
        self.assertIn("127.0.9.1", fwd._conns, "a newcomer gets a seat")
        end = time.monotonic() + 3
        while fwd._tcp_of.get("heavy", 0) >= dns.TCP_WORKERS and time.monotonic() < end:
            time.sleep(0.01)
        self.assertLess(fwd._tcp_of.get("heavy", 0), dns.TCP_WORKERS, "the heaviest holder gave one up")

    def test_a_freed_address_is_cleared_twice_and_only_then_given_again(self):
        node = Node(KEY, "10.77.0.0/29", 1380)
        steps = []
        cl = server.FlowClearer(node, run=lambda ip: steps.append(("run", ip)) or True, retry=0.05,
                                before=lambda ip: steps.append(("before", ip)), again=0.2)
        cl.clear("10.77.0.2")
        time.sleep(0.1)
        self.assertNotIn("10.77.0.2", node._cleared, "not yet: the second clear is still to come")
        end = time.monotonic() + 3
        while "10.77.0.2" not in node._cleared and time.monotonic() < end:
            time.sleep(0.02)
        self.assertEqual(steps, [("before", "10.77.0.2"), ("run", "10.77.0.2"), ("run", "10.77.0.2")])

    def _full_pool(self):
        h = Harness()
        h.node = Node(KEY, "10.77.0.0/29", 1380)  # five addresses
        h.node.limiter = HelloLimiter(per_source=(1000, 10.0), global_per_sec=1000)
        h.node._unpaid = lambda s: True
        for i in range(len(h.node.pool)):
            h.join((f"198.51.100.{i + 1}", 5000))
        for sess in h.node.by_sid.values():
            sess.confirmed = True
            sess.data_last -= server.EVICT_IDLE_SEC + 1
        return h

    def test_no_seat_is_taken_from_anyone_when_no_address_could_be_given(self):
        h = self._full_pool()
        before = set(h.node.by_sid)
        mark = len(h.sent)
        p = build_client_hello(KEY.public)
        c = h.cookie(p.frame, ("203.0.113.1", 5000))
        h.udp(pack_hello_cookie(c, p.frame), ("203.0.113.1", 5000))
        self.assertEqual(set(h.node.by_sid), before, "every waiting session is still there")
        self.assertIn(MsgType.BUSY, [peek_type(f) for f, _ in h.sent[mark:]])

    def test_a_session_whose_receipt_waits_for_the_chain_is_not_pushed_out(self):
        h = self._full_pool()
        old = server.MAX_SESSIONS
        server.MAX_SESSIONS = len(h.node.by_sid)
        self.addCleanup(setattr, server, "MAX_SESSIONS", old)
        h.node.pool.append("10.77.0.7")  # an address is free, the seats are not
        waiting = {id(sess) for sess in h.node.by_sid.values()}

        class Biller:
            def waiting(self, sb, now=None):
                return True

        for sess in h.node.by_sid.values():
            sess.bill = object()
        h.node.biller = Biller()
        self.assertFalse(h.node._make_room(time.monotonic()))
        self.assertEqual({id(sess) for sess in h.node.by_sid.values()}, waiting)

    def test_the_resolvers_share_counts_per_source_address(self):
        from spv_node import dns

        t = DnsLimits()
        t.setUp()
        self.addCleanup(t.doCleanups)
        t.fwd.owner_of = lambda ip: "198.51.100.1"  # four tunnel addresses of one source
        for src in ("127.0.0.2", "127.0.0.3", "127.0.0.4", "127.0.0.5"):
            t.ask(dns.PENDING_PER_CLIENT, src)
        self.assertEqual(len(t.fwd.pending), dns.PENDING_PER_CLIENT)

    def test_a_full_resolver_makes_room_from_whoever_holds_most(self):
        from spv_node import dns

        old = dns.PENDING_MAX
        dns.PENDING_MAX = 20
        self.addCleanup(setattr, dns, "PENDING_MAX", old)
        t = DnsLimits()
        t.setUp()
        self.addCleanup(t.doCleanups)
        t.ask(dns.PENDING_PER_CLIENT, "127.0.0.2")
        t.ask(4, "127.0.0.3")
        self.assertEqual(len(t.fwd.pending), 20)
        t.ask(1, "127.0.0.4")  # a newcomer still gets an answer
        self.assertEqual(t.fwd._pending_of.get("127.0.0.4"), 1)
        self.assertEqual(t.fwd._pending_of.get("127.0.0.2"), dns.PENDING_PER_CLIENT - 1)
        self.assertEqual(t.fwd._pending_of.get("127.0.0.3"), 4)

    def test_the_billing_config_is_trusted_only_from_root(self):
        from spv_node import billing

        self.assertEqual(billing.TRUSTED_OWNERS, frozenset({0}))


if __name__ == "__main__":
    unittest.main()
