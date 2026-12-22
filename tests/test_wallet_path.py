"""The wallet path (docs/BILLING.md): with no grace and no credit a session still reaches the
wallet nodes of the runtime config, so that the wallet behind it can pay, and nothing else."""

import json
import os
import socket
import struct
import tempfile
import threading
import unittest
import unittest.mock
from pathlib import Path

from spv import billing as b
from spv.wire import MsgType
from tests.test_billing import RATE, FakeChain, make_biller, opening
from tests.test_billing import V, setUpModule, tearDownModule  # noqa: F401  (the config's trusted owner)
from tests.test_node import Harness, ipv4

NODE_IP = "9.9.9.9"
NAME = "wallet-node.example"
GW = "10.77.0.1"
CFG = {"nodes": [f"{NAME}:443"]}


def tcp(src, dst, sport, dport, body=b""):
    return ipv4(src, dst, struct.pack("!HHIIBBHHH", sport, dport, 1, 1, 0x50, 0x18, 65535, 0, 0) + body, proto=6)


def udp(src, dst, sport, dport, body=b""):
    return ipv4(src, dst, struct.pack("!HHHH", sport, dport, 8 + len(body), 0) + body)


def question(name=NAME, qtype=1, flags=0x0100, counts=(1, 0, 0, 0), tail=b""):
    labels = b"".join(bytes([len(x)]) + x.encode() for x in name.split("."))
    return struct.pack("!HHHHHH", 7, flags, *counts) + labels + b"\0" + struct.pack("!HH", qtype, 1) + tail


OPT = b"\0" + struct.pack("!HHIH", 41, 1232, 0, 0)


def set_header(pkt, at, fmt, value):
    out = bytearray(pkt)
    struct.pack_into(fmt, out, at, value)
    return bytes(out)


class Base(unittest.TestCase):
    grace = 0

    def setUp(self):
        self.td = tempfile.TemporaryDirectory(dir=Path(__file__).parent)
        self.addCleanup(self.td.cleanup)
        self.chain = FakeChain()
        self.h = Harness()
        self.h.node.biller = make_biller(self.td.name, self.chain, grace=self.grace)
        self.path()
        self.c, params = self.h.join()
        self.ip = params.vpn_ip

    def path(self, **more):
        from spv_node.wallet_path import WalletPath, WalletPathConfig

        self.answers = {NAME: [NODE_IP]}
        self.wp = WalletPath(WalletPathConfig.parse({**CFG, **more}), resolve=self.find)
        self.wp.refresh(0.0)
        self.h.node.wallet_path = self.wp

    def find(self, name):
        if name not in self.answers:
            raise OSError("no address")
        return self.answers[name]

    def up(self, pkt, c=None, addr=("198.51.100.7", 5000)):
        """Whether the exit lets a packet of the session out."""
        n = len(self.h.tun)
        self.h.udp((c or self.c).seal(MsgType.DATA, pkt), addr)
        return len(self.h.tun) > n

    def down(self, pkt):
        """Whether the exit hands a packet from the internet to the session."""
        sent = []
        self.h.node.on_tun(pkt, lambda f, a: sent.append(f))
        return any((self.c.open(f) or (None,))[0] == MsgType.DATA for f in sent)


class NoCreditNoGrace(Base):
    def test_the_wallet_node_is_reached_and_answers(self):
        self.assertTrue(self.up(tcp(self.ip, NODE_IP, 40000, 443)))
        self.assertTrue(self.down(tcp(NODE_IP, self.ip, 443, 40000, b"x" * 1300)))

    def test_its_name_is_resolved_with_and_without_edns_in_any_case(self):
        for q in (question(), question(qtype=28), question(NAME.upper()), question(counts=(1, 0, 0, 1), tail=OPT)):
            self.assertTrue(self.up(udp(self.ip, GW, 40000, 53, q)))
        self.assertTrue(self.down(udp(GW, self.ip, 53, 40000, question(flags=0x8180, counts=(1, 1, 0, 0), tail=b"\xc0\x0c" + b"\0" * 14))))

    def test_the_session_pays_over_it_and_then_reaches_everything(self):
        secret = os.urandom(32)
        self.h.udp(self.c.seal(MsgType.CREDIT_USE, b.pack_credit_use(secret)))
        other = tcp(self.ip, "1.1.1.1", 40000, 443)
        self.assertFalse(self.up(other))
        spend = [self.up(tcp(self.ip, NODE_IP, 40000, 443, b"s" * 1300)) for _ in range(400)]  # one hand-in
        self.assertTrue(all(spend))
        value, rho, r, cm = opening(3)
        self.chain.heights[cm] = 1
        self.h.udp(self.c.seal(MsgType.RECEIPT, b.pack_receipt(b.credit_id(secret), value, rho, r)))
        self.assertTrue(self.up(other))

    def test_nothing_else_is_reached(self):
        s = self.ip
        refused = {
            "another host": tcp(s, "1.1.1.1", 40000, 443),
            "another port": tcp(s, NODE_IP, 40000, 80),
            "ssh on the node": tcp(s, NODE_IP, 40000, 22),
            "from port 443 to another port": tcp(s, NODE_IP, 443, 8443),
            "UDP to the node": udp(s, NODE_IP, 40000, 443, b"quic"),
            "ICMP to the node": ipv4(s, NODE_IP, b"\x08\0\0\0" + b"p" * 16, proto=1),
            "IPv6": b"\x60" + b"\0" * 59,
            "another name": udp(s, GW, 40000, 53, question("other.example")),
            "a name under it": udp(s, GW, 40000, 53, question("data." + NAME)),
            "a name ending in it": udp(s, GW, 40000, 53, question("x" + NAME)),
            "the name with its labels run together": udp(s, GW, 40000, 53, question().replace(
                b"\x0bwallet-node\x07example", b"\x13wallet-node.example")),
            "TXT of the name": udp(s, GW, 40000, 53, question(qtype=16)),
            "ANY of the name": udp(s, GW, 40000, 53, question(qtype=255)),
            "two questions": udp(s, GW, 40000, 53, question(counts=(2, 0, 0, 0), tail=question("other.example")[12:])),
            "bytes after the question": udp(s, GW, 40000, 53, question(tail=b"carried")),
            "options in the EDNS record": udp(s, GW, 40000, 53, question(
                counts=(1, 0, 0, 1), tail=b"\0" + struct.pack("!HHIH", 41, 1232, 0, 7) + b"carried")),
            "an answer sent as a question": udp(s, GW, 40000, 53, question(flags=0x8180)),
            "an update": udp(s, GW, 40000, 53, question(flags=0x2800)),
            "an answer inside a question": udp(s, GW, 40000, 53, question(counts=(1, 1, 0, 0))),
            "an authority inside a question": udp(s, GW, 40000, 53, question(counts=(1, 0, 1, 0))),
            "no question": udp(s, GW, 40000, 53, question(counts=(0, 0, 0, 0))),
            "another class": udp(s, GW, 40000, 53, question()[:-1] + b"\3"),
            "a long question": udp(s, GW, 40000, 53, question(tail=b"\0" * 600)),
            "a datagram that gives another length": set_header(udp(s, GW, 40000, 53, question()), 24, "!H", 8),
            "a cut TCP header": ipv4(s, NODE_IP, struct.pack("!HHI", 40000, 443, 1), proto=6),
            "a cut question": udp(s, GW, 40000, 53, question()[:-3]),
            "DNS over TCP": tcp(s, GW, 40000, 53, b"\0\x20" + question()),
            "another resolver": udp(s, "1.1.1.1", 40000, 53, question()),
            "a fragment": set_header(tcp(s, NODE_IP, 40000, 443), 6, "!H", 0x2000),
            "a later fragment": set_header(tcp(s, NODE_IP, 40000, 443), 6, "!H", 0x0004),
            "bytes after the packet": tcp(s, NODE_IP, 40000, 443) + b"tail",
            "bytes after the datagram": set_header(udp(s, GW, 40000, 53, question() + b"tail"), 24, "!H", 8 + len(question())),
            "IP options (a source route)": bytes([0x46]) + tcp(s, NODE_IP, 40000, 443)[1:],
        }
        for what, pkt in refused.items():
            with self.subTest(what):
                self.assertFalse(self.up(pkt))

    def test_nothing_else_comes_back(self):
        s = self.ip
        for what, pkt in {
            "another host": tcp("1.1.1.1", s, 443, 40000),
            "another port of the node": tcp(NODE_IP, s, 80, 40000),
            "UDP from the node": udp(NODE_IP, s, 443, 40000),
            "an answer for another name": udp(GW, s, 53, 40000, question("other.example", flags=0x8180)),
        }.items():
            with self.subTest(what):
                self.assertFalse(self.down(pkt))

    def test_the_client_is_still_told_it_is_empty(self):
        mark = len(self.h.sent)
        self.assertTrue(self.up(tcp(self.ip, NODE_IP, 40000, 443)))
        told = [b.parse_credit(o[1]) for o in (self.c.open(f) for f, _ in self.h.sent[mark:]) if o and o[0] == MsgType.CREDIT]
        self.assertEqual([t[0] for t in told], ["empty"])

    def test_the_hosts_own_address_is_never_reached_even_under_the_nodes_name(self):
        self.h.node.host_ips = frozenset({NODE_IP})
        self.assertFalse(self.up(tcp(self.ip, NODE_IP, 40000, 443)))
        for private in ("127.0.0.1", "10.77.0.9", "192.168.1.1", GW):
            self.answers[NAME] = [private]
            self.wp.refresh(0.0)
            self.assertFalse(self.up(tcp(self.ip, private, 40000, 443)), private)

    def test_without_the_setting_everything_is_dropped_as_before(self):
        self.h.node.wallet_path = None
        self.assertFalse(self.up(tcp(self.ip, NODE_IP, 40000, 443)))
        self.assertFalse(self.up(udp(self.ip, GW, 40000, 53, question())))
        self.assertFalse(self.down(tcp(NODE_IP, self.ip, 443, 40000)))


class GraceAndCreditAreUnchanged(Base):
    grace = 1000

    def test_grace_is_spent_first_and_the_path_takes_none_of_its_caps_meanwhile(self):
        pkt = tcp(self.ip, NODE_IP, 40000, 443, b"x" * 460)  # 500 bytes
        self.assertTrue(self.up(pkt) and self.up(pkt))
        self.assertEqual(self.wp.used(self.h.node.by_sid[self.c.session_id].bill.tag), 0)
        self.assertTrue(self.up(pkt))
        self.assertEqual(self.wp.used(self.h.node.by_sid[self.c.session_id].bill.tag), 500)

    def test_a_paid_session_pays_for_wallet_traffic_as_for_any_other(self):
        secret = os.urandom(32)
        cid = b.credit_id(secret)
        self.h.node.biller.store.redeem(b"\1" * 48, cid, 5000)
        self.h.udp(self.c.seal(MsgType.CREDIT_USE, b.pack_credit_use(secret)))
        for dst in (NODE_IP, "1.1.1.1"):
            self.assertTrue(self.up(tcp(self.ip, dst, 40000, 443, b"x" * 960)))
        self.assertEqual(self.h.node.biller.store.balance(cid), 5000 - 1000)
        self.assertEqual(self.wp.used(self.h.node.by_sid[self.c.session_id].bill.tag), 0)


class Caps(Base):
    PKT = 1000

    def pkt(self, ip=None):
        return tcp(ip or self.ip, NODE_IP, 40000, 443, b"x" * (self.PKT - 40))

    def carried(self, tag, now, n=10_000):
        """How many packets of n the path carries for this source at one moment."""
        got = 0
        while got < n and self.wp.carry(tag, self.pkt(), True, GW, now):
            got += 1
        return got

    def test_one_address_has_a_rate_and_an_hourly_cap(self):
        self.path(sourceBytesPerHour=300_000, sourceBytesPerSec=50_000)
        self.assertEqual(self.carried(b"a", 0.0), 100)  # the burst: two seconds' worth
        self.assertEqual(self.carried(b"a", 1.0), 50)
        self.assertEqual(self.carried(b"a", 100.0), 100)
        self.assertEqual(self.carried(b"a", 200.0), 50)  # 300,000 bytes this hour
        self.assertEqual(self.carried(b"a", 3599.0), 0)
        self.assertEqual(self.carried(b"b", 3599.0), 100)  # another address has its own
        self.assertEqual(self.carried(b"a", 3600.0), 100)

    def test_a_small_rate_still_passes_whole_packets(self):
        self.path(sourceBytesPerSec=1)
        self.assertEqual(self.carried(b"a", 0.0), 65)

    def test_a_reconnect_or_a_second_session_does_not_renew_the_cap(self):
        self.path(sourceBytesPerHour=3000)
        self.assertTrue(self.up(self.pkt()) and self.up(self.pkt()))
        c2, p2 = self.h.join(("198.51.100.7", 5001))
        self.assertTrue(self.up(self.pkt(p2.vpn_ip), c2, ("198.51.100.7", 5001)))
        self.assertFalse(self.up(self.pkt(p2.vpn_ip), c2, ("198.51.100.7", 5001)))
        self.h.udp(self.c.seal(MsgType.BYE, b""))
        c3, p3 = self.h.join(("198.51.100.7", 5002))
        self.assertFalse(self.up(self.pkt(p3.vpn_ip), c3, ("198.51.100.7", 5002)))

    def test_what_comes_back_counts_too(self):
        self.path(sourceBytesPerHour=2000)
        self.assertTrue(self.down(tcp(NODE_IP, self.ip, 443, 40000, b"x" * 960)))
        self.assertTrue(self.up(self.pkt()))
        self.assertFalse(self.down(tcp(NODE_IP, self.ip, 443, 40000)))

    def test_the_whole_exit_never_carries_more_than_its_cap_in_an_hour_and_recovers(self):
        self.path(exitBytesPerHour=6_000_000, sourceBytesPerHour=10**9, sourceBytesPerSec=10**9)
        total = first = self.carried(b"a", 0.0)
        self.assertEqual(first, 100)  # a minute's worth at once
        for t in range(1, 3600):
            total += self.carried(b"%d" % t, float(t))
        self.assertLessEqual(total * self.PKT, 6_000_000)
        self.assertGreater(total * self.PKT, 5_900_000)

    def test_a_packet_one_cap_refuses_is_taken_from_none(self):
        self.path(exitBytesPerHour=60 * 65536, sourceBytesPerHour=10**9, sourceBytesPerSec=10**9)
        self.carried(b"a", 0.0)
        used = self.wp.used(b"b")
        self.assertEqual(self.carried(b"b", 0.0), 0)
        self.assertEqual(self.wp.used(b"b"), used)

    def test_the_table_is_bounded_holds_no_address_and_forgets_after_the_hour(self):
        from spv_node import wallet_path

        self.assertTrue(self.up(self.pkt()))
        self.assertNotIn("198.51.100.7", repr(vars(self.wp)))
        self.assertNotIn(socket.inet_aton("198.51.100.7"), b"".join(self.wp._used))
        for i in range(wallet_path.MAX_SOURCES + 5):
            self.wp.carry(b"s%d" % i, self.pkt(), True, GW, 10.0)
        self.assertEqual(len(self.wp._used), wallet_path.MAX_SOURCES)
        self.assertFalse(self.wp.carry(b"late", self.pkt(), True, GW, 11.0))
        self.assertTrue(self.wp.carry(b"late", self.pkt(), True, GW, 10**6))
        self.assertEqual(len(self.wp._used), 1)


class Connections(Base):
    """Connections to a wallet node are shared: whoever pays, each source has a limit."""

    grace = 10**9
    FIN, SYN, RST, ACK = 1, 2, 4, 16

    def setUp(self):
        super().setUp()
        self.n = 0

    def seg(self, sport, flags=SYN, dst=NODE_IP, dport=443, back=False, ip=None, seq=None, data=b""):
        if seq is None:
            seq = 2 if back and flags & self.RST else 1  # the node's SYN has 1, so its reset has 2
        a, b = (dst, dport), (ip or self.ip, sport)
        (src, sp), (to, dp) = (a, b) if back else (b, a)
        return ipv4(src, to, struct.pack("!HHIIBBHHH", sp, dp, seq, 1, 0x50, flags, 65535, 0, 0) + data, proto=6)

    def goes(self, tag, pkt, now):
        if not self.wp.let_out(tag, pkt, now):
            return False
        getattr(self.wp, "went_out", lambda *_: None)(tag, pkt, now)
        return True

    def test_a_packet_that_is_dropped_takes_no_place_and_ends_nobodys(self):
        out = []
        self.wp.write = out.append
        self.h.node.biller.grace.grace = 0  # no grace and no credit: the path only
        now = __import__("time").monotonic()
        for k in range(120):
            self.open(1, b"s%d" % k, now)
        for i in range(60):  # each with an IP option: never on the path
            pkt = self.seg(3000 + i)
            pkt = b"\x46" + pkt[1:2] + struct.pack("!H", len(pkt) + 4) + pkt[4:20] + b"\1\1\1\1" + pkt[20:]
            self.assertFalse(self.up(pkt))
        self.wp._used[self.h.node.by_sid[self.c.session_id].bill.tag] = [now, 64 << 20, None]
        self.assertFalse(self.up(self.seg(4000)))  # its hour's bytes are used up
        self.assertEqual((out, len(self.links())), ([], 120))

    def test_one_closed_late_or_ended_by_the_client_does_not_go_on_counting(self):
        out = []
        self.wp.write = out.append
        self.open(29)
        for i in range(1, 30):
            self.wp.came_back(self.seg(1024 + i, self.FIN | self.ACK, back=True), 1.0)
        self.wp.prune(9.0)
        for i in range(1, 30):  # its own end, 9 s after the node's: nothing is opened
            self.assertTrue(self.goes(b"a", self.seg(1024 + i, self.FIN | self.ACK), 10.0))
            self.wp.came_back(self.seg(1024 + i, self.ACK, back=True), 10.0)
        self.assertEqual((self.held(b"a"), out), (0, []))
        self.open(29, now=40.0)
        for i in range(30, 59):
            self.assertTrue(self.goes(b"a", self.seg(1024 + i, self.RST), 41.0))
        self.assertEqual((self.held(b"a"), len(out)), (0, 29))
        self.wp.came_back(set_header(self.seg(1024 + 30, self.ACK, back=True), 28, "!I", 5), 41.0)
        self.assertEqual(struct.unpack("!I", out[-1][24:28])[0], 5)  # it had not taken it

    def test_the_end_of_an_unknown_one_ends_nobodys_when_all_are_taken(self):
        out = []
        for k in range(120):
            self.open(1, b"s%d" % k)
        self.wp.write = out.append
        for flags in (self.FIN | self.ACK, self.RST, self.RST | self.ACK):
            self.assertTrue(self.goes(b"late", self.seg(9000, flags), 0.0))
        self.assertEqual((out, len(self.links())), ([], 120))

    def test_a_port_used_again_or_a_header_cut_in_two_is_a_new_connection(self):
        self.open(45)
        for i in range(1, 4):
            self.wp.came_back(self.seg(1024 + i, self.RST, back=True), 0.0)
            self.wp.came_back(self.seg(1024 + i, self.ACK, back=True), 0.0)  # a late one opens nothing
        self.assertEqual((self.held(b"a"), self.open(2)), (42, 2))
        self.assertTrue(self.goes(b"a", self.seg(1025), 0.0))
        self.assertFalse(self.goes(b"a", self.seg(1026), 0.0))
        first = set_header(self.seg(1027)[:28], 6, "!H", 0x2000)  # the ports, and no flags
        self.assertFalse(self.goes(b"a", first, 0.0))

    def test_what_lies_past_the_length_a_packet_names_is_not_read(self):
        # The kernel cuts a packet to that length: of a header in two pieces it takes the flags
        # from the second, not what the first has where they would be.
        self.open(45)
        for flags in (self.FIN, self.RST, self.FIN | self.ACK):
            whole = self.seg(1027 + 1000, flags)
            for length, more in ((28, 0x2000), (32, 0x2000), (33, 0x2000), (28, 0)):
                first = set_header(set_header(whole, 6, "!H", more), 2, "!H", length)
                self.assertFalse(self.goes(b"a", first, 0.0), (flags, length))
        self.assertEqual(self.held(b"a"), 45)
        for length in (0, 19, 20, 23):  # nothing the kernel would send on
            self.goes(b"a", set_header(self.seg(3000), 2, "!H", length), 0.0)
            self.wp.came_back(set_header(self.seg(1025, self.RST, back=True), 2, "!H", length), 0.0)
        self.assertEqual(self.held(b"a"), 45)

    def test_the_nodes_reset_is_answered_so_none_stays_there_uncounted(self):
        # The client may have completed a half-open one while the node's reset was on its way.
        out = []
        self.wp.write = out.append
        self.open(1)
        self.wp.came_back(self.seg(1025, self.RST, back=True), 0.0)
        self.assertEqual((self.held(b"a"), len(out)), (0, 1))
        self.assertEqual(struct.unpack("!HHI", out[0][20:28]), (1025, 443, 1))
        self.wp.came_back(self.seg(1025, self.RST, back=True), 0.1)  # and once only
        self.assertEqual(len(out), 1)

    def test_a_tunnel_port_of_another_source_is_a_new_connection(self):
        self.open(1, b"b")
        self.open(45)
        self.assertFalse(self.goes(b"a", self.seg(1025, self.ACK), 0.0))

    def test_the_rate_outlives_the_nodes_tick(self):
        self.open(45)
        for i in range(1, 46):
            self.wp.came_back(self.seg(1024 + i, self.RST, back=True), 0.0)
        self.assertEqual(self.open(19), 19)
        self.wp.prune(1.0)
        self.assertEqual(self.open(30, now=1.0), 2)

    def test_the_tables_have_a_bound(self):
        from unittest import mock

        with mock.patch("spv_node.wallet_path.MAX_SOURCES", 3):
            self.assertEqual([self.open(1, b"s%d" % k) for k in range(5)], [1, 1, 1, 0, 0])
        self.wp._links.clear()
        with mock.patch("spv_node.wallet_path.MAX_LINKS", 5):
            self.assertEqual(self.open(4, b"s0"), 4)
            for _ in range(20):  # what is closed is forgotten first, and nobody is refused
                self.assertEqual(self.open(1, b"s1"), 1)
                self.wp.came_back(self.seg(1024 + self.n, self.RST, back=True), 0.0)
            self.assertEqual((self.held(b"s0"), len(self.links())), (4, 5))

    def test_the_reset_of_an_unanswered_one_has_the_byte_after_its_first(self):
        out = []
        self.wp.write = out.append
        syn = set_header(self.seg(500), 24, "!I", 0xFFFFFFFF)
        self.goes(b"a", syn, 0.0)
        self.goes(b"a", self.seg(500, self.RST), 0.0)
        self.assertEqual(struct.unpack("!I", out[0][24:28])[0], 0)

    def test_a_new_connection_costs_the_same_however_many_are_kept(self):
        import time

        def cost(n):
            self.path()
            for i in range(n):
                self.open(1, b"t%d" % (i % 3000), now=0.0)
                self.wp.came_back(self.seg(1024 + self.n, self.RST, back=True), 0.0)
            t = time.process_time()
            for i in range(60):
                self.open(1, b"x", now=0.5)
                self.wp.came_back(self.seg(1024 + self.n, self.RST, back=True), 0.5)
            return time.process_time() - t

        few = min(cost(50) for _ in range(3))
        self.assertLess(min(cost(6000) for _ in range(3)), 5 * few)

    def open(self, count, tag=b"a", now=0.0, answered=True, ip=None):
        """How many of [count] new connections of one source go out."""
        got = 0
        for _ in range(count):
            self.n += 1
            if self.goes(tag, self.seg(1024 + self.n, ip=ip), now):
                got += 1
                if answered:
                    self.wp.came_back(self.seg(1024 + self.n, self.SYN | self.ACK, back=True, ip=ip), now)
        return got

    def test_one_source_has_a_limit_and_another_still_has_room(self):
        self.assertEqual(self.open(500), 45)
        self.assertEqual(self.open(29, b"b"), 23)
        self.wp._links.clear()
        self.assertEqual(self.open(29, b"b"), 29)  # a browser with six of the node's sites open

    def test_a_wallet_still_gets_its_two_after_fifteen_who_took_all_they_could(self):
        out = []
        self.wp.write = out.append
        took = [self.open(500, b"flood%d" % k) for k in range(15)]
        self.assertEqual(took[:3], [45, 23, 11])
        self.assertEqual(self.open(2, b"wallet"), 2)
        for k in range(100):
            self.open(500, b"more%d" % k)
        self.assertEqual(sum(e.holds() for e in self.links()), 120)
        self.assertEqual(self.open(1, b"late"), 0)
        self.wp.prune(599.0)  # and nobody's is ended for another, however quiet it is
        self.assertEqual(self.open(1, b"flood0", now=599.0), 0)
        self.assertEqual((out, self.held(b"flood0"), self.held(b"wallet")), ([], 45, 2))

    def test_a_source_past_two_leaves_a_quarter_free(self):
        for k in range(45):
            self.open(2, b"s%d" % k)
        self.assertEqual((self.open(1, b"s0"), self.open(3, b"new")), (0, 2))

    def leave(self):
        self.h.udp(self.c.seal(MsgType.BYE, b""))
        return __import__("time").monotonic()

    def at(self, out):
        return [struct.unpack("!H", p[20:22])[0] for p in out]

    def test_a_session_that_ends_tells_the_node_nothing(self):
        out, node, left = [], self.h.node, []
        self.wp.write = out.append
        node.on_leave = lambda ip, ends: left.append(ends)
        now = __import__("time").monotonic()
        for i in range(31):
            self.assertTrue(self.up(self.seg(2000 + i)))
            self.wp.came_back(self.seg(2000 + i, self.SYN | self.ACK, back=True), now)
        now = self.leave()
        tag = node.biller.grace.tag("198.51.100.7")
        for i in range(31):  # what the client sent last is still acknowledged: no answer is asked for
            node.on_tun(self.seg(2000 + i, self.ACK, back=True, seq=2), None)
        self.wp.prune(now + 595)
        self.assertEqual((out, self.held(tag), left), ([], 31, [[(socket.inet_aton(self.ip) + struct.pack("!H", 2000 + i), socket.inet_aton(NODE_IP) + b"\1\xbb") for i in range(31)]]))
        self.assertEqual(self.open(20, tag, now + 595, ip="10.77.0.98"), 14)  # they count until they are over
        # The node speaks on one, and closes another: each is answered then, and only that one.
        node.on_tun(set_header(self.seg(2005, self.ACK, back=True, seq=2, data=b"x"), 28, "!I", 4242), None)
        node.on_tun(self.seg(2009, self.FIN | self.ACK, back=True, seq=2), None)
        self.assertEqual((self.at(out), self.held(tag)), ([2005, 2009], 43))
        self.assertEqual([len(k) for k in left], [31])
        sport, dport, seq, _, _, flags = struct.unpack("!HHIIBB", out[0][20:34])
        self.assertEqual((out[0][12:20], dport, seq, flags),
                         (socket.inet_aton(self.ip) + socket.inet_aton(NODE_IP), 443, 4242, self.RST))
        for data in (out[0][:20], out[0][12:20] + b"\0\x06\0\x14" + out[0][20:]):  # both checksums are right
            n = sum(struct.unpack(f"!{len(data) // 2}H", data))
            self.assertEqual((n & 0xFFFF) + (n >> 16), 0xFFFF)
        # One it never speaks on ends at its own time, in no order, when it was quiet for 10 to 15 minutes.
        when = {}
        for t in range(595, 906):
            before = len(out)
            for e in self.links():
                if not e.left:
                    e.last = now + t
            self.wp.prune(now + t)
            when.update(dict.fromkeys(self.at(out)[before:], t))
        self.assertEqual(sorted(when), sorted({*range(2000, 2031)} - {2005, 2009}))
        self.assertNotEqual(list(when), sorted(when))
        self.assertGreater(max(when.values()) - min(when.values()), 150)
        self.assertEqual(self.held(tag), 14)

    def test_a_quiet_one_ends_whether_its_session_goes_on_or_not(self):
        def ends(leaves):
            out = []
            self.wp._links.clear()
            self.n = 0
            self.wp.write = out.append
            self.open(20)
            self.wp.came_back(self.seg(1025, self.ACK, back=True), 500.0)  # the node's packet counts
            self.assertTrue(self.goes(b"a", self.seg(1026, self.ACK), 500.0))  # and the client's
            if leaves:
                self.assertEqual(len(self.wp.gone(self.ip)), 20)
            got = {}
            for t in range(0, 1402):
                before = len(out)
                self.wp.prune(float(t))
                got.update(dict.fromkeys(self.at(out)[before:], t))
            return got
        stays, left = ends(False), ends(True)
        for got in (stays, left):
            self.assertEqual(len(got), 20)
            self.assertTrue(all(1100 <= got[p] <= 1400 for p in (1025, 1026)))
            self.assertTrue(all(600 <= t <= 900 for p, t in got.items() if p > 1026))
        self.assertNotEqual(stays, left)

        import random
        from spv_node import wallet_path
        self.assertIsInstance(wallet_path._random, random.SystemRandom)

    def test_the_client_of_a_quiet_one_is_told(self):
        self.open(1)
        self.wp.prune(901.0)
        told = self.seg(1025, self.ACK)
        self.assertFalse(self.goes(b"a", told, 902.0))
        self.assertEqual(self.wp.answer(told)[33], self.RST)

    def test_the_client_of_a_quiet_one_is_told_however_late_and_when_all_is_full(self):
        self.open(1)
        self.wp.prune(901.0)
        self.assertEqual(self.open(45, now=940.0), 45)
        late = set_header(self.seg(1025, self.ACK), 28, "!I", 777)
        self.assertFalse(self.goes(b"a", late, 940.0))
        told = self.wp.answer(late)
        self.assertEqual((told[12:20], struct.unpack("!HHI", told[20:28]), told[33]),
                         (socket.inet_aton(NODE_IP) + socket.inet_aton(self.ip), (443, 1025, 777), self.RST))
        for flags in (self.SYN, self.SYN | self.ACK, self.RST, self.RST | self.ACK, 0):
            self.assertIsNone(self.wp.answer(self.seg(1025, flags)), flags)

    def test_a_node_that_only_acknowledges_does_not_prolong_what_a_session_left(self):
        out = []
        self.wp.write = out.append
        self.open(2)
        self.wp.gone(self.ip)
        self.open(1, b"b", ip="10.77.0.99")
        for t in range(0, 901, 60):  # as it does to a client whose window was shut
            for i in (1, 2):
                self.wp.came_back(self.seg(1024 + i, self.ACK, back=True), float(t))
            self.wp.came_back(self.seg(1027, self.ACK, back=True, ip="10.77.0.99"), float(t))
        self.wp.prune(901.0)
        self.assertEqual((sorted(self.at(out)), self.held(b"b")), ([1025, 1026], 1))

    def test_a_node_that_goes_on_sending_does_not_keep_what_a_session_left(self):
        import time

        # Whatever it sends, every two seconds and on every state: gone within 15 minutes and half
        # a one, and half a minute after the first thing that ends it.
        kinds = {"ack": dict(flags=self.ACK, seq=2), "probe": dict(flags=self.ACK, seq=1),
                 "data": dict(flags=self.ACK, seq=2, data=b"x"), "fin": dict(flags=self.FIN | self.ACK, seq=2),
                 "syn": dict(flags=self.SYN | self.ACK, seq=1), "reset": dict(flags=self.RST, seq=2),
                 "wrong reset": dict(flags=self.RST | self.ACK, seq=999)}
        ends = ("data", "fin", "syn", "reset")
        for state in ("open", "unanswered", "closed", "over"):
            for name, kind in kinds.items():
                self.wp._links.clear()
                self.n = 0
                self.wp.write = lambda pkt: None
                self.open(1, answered=state != "unanswered")
                if state == "closed":
                    self.wp.came_back(self.seg(1025, self.FIN | self.ACK, back=True, seq=2), 0.0)
                if state == "over":
                    self.goes(b"a", self.seg(1025, self.RST), 0.0)
                self.wp.gone(self.ip)
                over = next(t for t in range(0, 5000, 2) if
                            self.wp.came_back(self.seg(1025, back=True, **kind), float(t)) or self.wp.prune(float(t)) or not self.wp._links)
                most = 932 if state == "open" and name not in ends else 62
                self.assertLessEqual(over, most, (state, name))

        node = self.h.node
        self.assertTrue(self.up(self.seg(2000)))
        now = time.monotonic()
        self.wp.came_back(self.seg(2000, self.SYN | self.ACK, back=True), now)
        self.leave()
        for t in range(300, 340, 2):  # it takes no reset
            self.wp.came_back(self.seg(2000, self.ACK, back=True, seq=2, data=b"x"), now + t)
            node.expire(now + t)
            self.assertEqual(self.ip in node._cleared, t >= 304, t)
        self.assertEqual((self.wp._links, node._ending), ({}, set()))

    def test_the_kernels_records_are_cleared_without_a_word(self):
        import contextlib
        import io
        from unittest import mock

        from spv_node import flows

        said, asked = io.StringIO(), []
        with contextlib.redirect_stdout(said), contextlib.redirect_stderr(said), \
                mock.patch.object(flows, "_ask", lambda kind, body: asked.append((kind, body))):
            flows.keep(socket.inet_aton(self.ip) + b"\7\xd0", socket.inet_aton(NODE_IP) + b"\1\xbb")
            flows.clear(self.ip, kept=True)
            flows.clear(self.ip)
        self.assertEqual((said.getvalue(), [k for k, _ in asked]), ("", [0x100] + [0x102] * 4))
        for _, body in asked:
            self.assertIn(socket.inet_aton(self.ip), body)
        self.assertTrue(all((struct.pack("!I", flows.KEEP_MARK) in body) == (i < 3) for i, (_, body) in enumerate(asked)))

    def test_one_reset_just_before_the_end_is_still_known_to_the_kernel(self):
        self.open(1)
        self.goes(b"a", self.seg(1025, self.RST), 1.0)
        self.open(1)
        self.wp.came_back(self.seg(1026, self.FIN | self.ACK, back=True), 1.0)
        self.assertEqual([int.from_bytes(near[4:], "big") for near, _ in self.wp.gone(self.ip)], [1025])

    def test_a_node_that_takes_no_reset_is_told_as_long_as_the_session_lasts(self):
        out = []
        self.open(1)
        self.goes(b"a", self.seg(1025, self.RST), 0.0)
        self.wp.write = out.append
        for t in range(0, 200, 20):
            self.wp.came_back(self.seg(1025, self.ACK, back=True, seq=2, data=b"x"), float(t))
            self.wp.prune(float(t))
        self.assertEqual(len(out), 10)

    def test_one_sessions_end_touches_no_other(self):
        import time

        out, now = [], time.monotonic()
        self.wp.write = out.append
        self.assertTrue(self.up(self.seg(2000)))
        self.open(3, b"other", now, ip="10.77.0.99")
        self.leave()
        for i in range(1, 4):
            self.wp.came_back(self.seg(1024 + i, self.ACK, back=True, ip="10.77.0.99", seq=2, data=b"x"), now)
        self.assertEqual((out, self.held(b"other")), ([], 3))
        self.wp.came_back(self.seg(2000, self.SYN | self.ACK, back=True), now)  # answered after its end
        self.assertEqual(self.at(out), [2000])

    def test_a_smaller_limit_in_the_config_holds(self):
        self.path(nodes=[f"{NAME}:443"], sourceConnections=10)
        self.assertEqual(self.open(30), 10)

    def test_the_limits_are_of_all_nodes_together(self):
        self.path(nodes=[f"{NAME}:443", "b.example:443"])
        self.answers["b.example"] = ["8.8.8.8"]
        self.wp.refresh(60.0)
        took = [0, 0]
        for i in range(30):
            for n, dst in enumerate((NODE_IP, "8.8.8.8")):
                took[n] += self.goes(b"a", self.seg(1000 + i, dst=dst), 0.0)
        self.assertEqual(took, [23, 22])
        for k in range(200):
            self.goes(b"s%d" % k, self.seg(2000 + k, dst=(NODE_IP, "8.8.8.8")[k % 2]), 0.0)
        self.assertEqual(sum(e.holds() for e in self.links()), 120)

    def test_the_tunnel_address_waits_until_they_are_over_and_no_longer(self):
        import time

        out, node = [], self.h.node
        self.wp.write = out.append
        self.assertTrue(self.up(self.seg(2000)))
        self.wp.came_back(self.seg(2000, self.SYN | self.ACK, back=True), time.monotonic())
        self.leave()
        node.expire(time.monotonic() + 590)
        self.assertNotIn(self.ip, node._cleared)
        node.on_tun(self.seg(2000, self.FIN | self.ACK, back=True, seq=2), None)
        node.on_tun(set_header(self.seg(2000, self.ACK, back=True), 28, "!I", 4242), None)  # it had not taken that
        self.assertEqual((len(out), struct.unpack("!I", out[-1][24:28])[0]), (2, 4242))
        now = time.monotonic()
        node.expire(now + 2.5)
        self.assertNotIn(self.ip, node._cleared)
        node.expire(now + 3.5)
        self.assertIn(self.ip, node._cleared)
        self.assertEqual(node._ending, set())
        node.expire(now + 700)
        self.assertEqual((self.wp._links, self.wp._new), ({}, {}))

    def test_one_never_answered_keeps_the_address_half_a_minute(self):
        self.assertTrue(self.up(self.seg(2000)))
        now = self.leave()
        self.h.node.expire(now + 29)
        self.assertNotIn(self.ip, self.h.node._cleared)
        self.h.node.expire(now + 31)
        self.assertIn(self.ip, self.h.node._cleared)

    def test_a_session_that_ends_leaves_none_at_any_node(self):
        self.path(nodes=[f"{NAME}:443", "b.example:443"])
        self.answers["b.example"] = ["8.8.8.8"]
        self.wp.refresh(60.0)
        out = []
        self.wp.write = out.append
        self.assertTrue(self.up(self.seg(2000)))
        self.assertTrue(self.up(self.seg(2001, dst="8.8.8.8")))
        now = self.leave()
        self.wp.came_back(self.seg(2000, self.SYN | self.ACK, back=True), now)
        self.wp.came_back(self.seg(2001, self.SYN | self.ACK, back=True, dst="8.8.8.8"), now)
        self.assertEqual({socket.inet_ntoa(p[16:20]) for p in out}, {NODE_IP, "8.8.8.8"})

    def test_all_else_of_it_is_cleared_at_once_and_no_command_shows_it(self):
        import contextlib
        import io
        import time
        from types import SimpleNamespace as R
        from unittest import mock

        from spv_node import flows, server

        did, fails = [], [True]
        def keep(near, node):
            did.append(("keep", near, node))
            if fails[0]:
                raise OSError("no")
        def wait(n):
            end = time.monotonic() + 5
            while len(did) < n and time.monotonic() < end:
                time.sleep(0.005)
        node, forgot, said = self.h.node, [], io.StringIO()
        kept = ("keep", socket.inet_aton(self.ip) + struct.pack("!H", 2000), socket.inet_aton(NODE_IP) + b"\1\xbb")
        cl = server.FlowClearer(node, retry=0.05, again=0.05)
        server.clear_when_freed(node, R(forget=forgot.append), cl)
        self.assertTrue(self.up(self.seg(2000)))
        self.assertTrue(self.up(self.seg(2001, dst="1.1.1.1")))
        with mock.patch.object(flows, "keep", keep), mock.patch.object(flows, "clear", lambda ip, kept=False: did.append((ip, kept))), \
                mock.patch("subprocess.run", side_effect=AssertionError("ran a command")), \
                contextlib.redirect_stdout(said), contextlib.redirect_stderr(said):
            now = self.leave()
            self.assertEqual(forgot, [self.ip])
            wait(3)  # tried again until it goes: what is open at the node is never cleared with the rest
            self.assertEqual(did[:3], [kept] * 3)
            fails[0] = False
            wait(len(did) + 2)
            time.sleep(0.2)
            self.assertEqual((did[-2:], sum(x == (self.ip, True) for x in did)), ([kept, (self.ip, True)], 1))
            did.clear()
            node.expire(now + 40)  # never answered, so over by now
            wait(2)
            self.assertEqual(did, [(self.ip, False)] * 2)
            did.clear()
            fails[0] = True  # it was cleared whole meanwhile: not again, it may be another's
            cl.clear_others(self.ip, [kept[1:]])
            time.sleep(0.3)
            self.assertEqual(len(did), 1)
        self.assertEqual(said.getvalue(), "")

    def links(self):
        return [e for links in self.wp._links.values() for e in links.values()]

    def held(self, tag):
        return sum(e.holds() and e.tag == tag for e in self.links())

    def test_a_node_that_stops_ends_them_all(self):
        out = []
        self.open(3)
        self.wp.gone(self.ip)
        self.open(2, b"b", ip="10.77.0.99")
        self.wp.write = out.append
        self.assertTrue(self.wp.end_all(1.0))
        self.assertEqual((len(out), self.held(b"a"), self.held(b"b")), (5, 0, 0))

    def test_a_session_with_none_open_there_is_cleared_at_once(self):
        left = []
        self.h.node.on_leave = lambda *a: left.append(a)
        self.assertTrue(self.up(self.seg(2000, dst="1.1.1.1")))
        now = self.leave()
        self.assertEqual(left, [(self.ip, [])])
        self.h.node.expire(now)
        self.assertIn(self.ip, self.h.node._cleared)

    def test_the_client_is_told_at_its_next_packet_that_one_is_over(self):
        now = __import__("time").monotonic()
        tag = self.h.node.by_sid[self.c.session_id].bill.tag
        self.h.join(("198.51.100.7", 5001))  # another session, at the same address: it hears nothing
        def told(pkt):
            mark = len(self.h.sent)
            before = list(self.h.node.biller.grace._used[tag])
            self.assertFalse(self.up(pkt))
            self.assertEqual(self.h.node.biller.grace._used[tag], before)  # and it is free
            self.assertLessEqual({a for _, a in self.h.sent[mark:]}, {("198.51.100.7", 5000)})
            self.assertLessEqual(len(self.h.sent) - mark, 1)
            return [o[1] for o in (self.c.open(f) for f, _ in self.h.sent[mark:]) if o and o[0] == MsgType.DATA]
        self.assertTrue(self.up(self.seg(2000)))
        self.wp.came_back(self.seg(2000, self.RST, back=True), now)
        [pkt] = told(set_header(self.seg(2000, self.ACK), 28, "!I", 777))
        sport, dport, seq, _, _, flags = struct.unpack("!HHIIBB", pkt[20:34])
        self.assertEqual((pkt[12:20], sport, dport, seq, flags),
                         (socket.inet_aton(NODE_IP) + socket.inet_aton(self.ip), 443, 2000, 777, self.RST))
        self.assertEqual(told(self.seg(2000, self.RST | self.ACK)), [])  # a reset is never answered
        self.assertEqual(sum(self.up(self.seg(3000 + i)) for i in range(45)), 45)
        self.assertEqual(told(self.seg(4000)), [])  # nor a new one past the limit, which is tried again
        self.assertTrue(self.up(self.seg(4001, self.FIN | self.ACK)))  # the end of an unknown one still goes

    def test_a_reset_with_a_wrong_number_ends_nothing(self):
        def back(*a, **k):
            self.wp.came_back(self.seg(1025, *a, back=True, **k), 1.0)
        for right in (2, 1002, 777, 0):  # after its SYN, after its data, as the client last said
            self.wp._links.clear()
            self.n = 0
            self.open(1)
            if right != 2:
                back(self.ACK, seq=2, data=b"x" * 1000)
                back(self.ACK, seq=2, data=b"x" * 10)  # an old one again moves nothing back
            if right == 777:
                self.goes(b"a", set_header(self.seg(1025, self.ACK), 28, "!I", 777), 1.0)
            if right == 0:  # past the end of the numbers
                back(self.ACK, seq=0x7FFFFFFF)
                back(self.ACK, seq=0xEFFFFFFF)
                back(self.ACK, seq=0xFFFFFFFE, data=b"xx")
            for wrong in (right + 1000, right + 1, 5):
                back(self.RST, seq=wrong)
                back(self.RST | self.ACK, seq=wrong)
            self.assertEqual(self.held(b"a"), 1, right)
            self.assertTrue(self.goes(b"a", set_header(self.seg(1025, self.ACK), 28, "!I", 777 if right == 777 else 5), 1.0))
            back(self.RST, seq=right)
            self.assertEqual(self.held(b"a"), 0, right)
        self.open(1)  # never answered: refused, whatever the number
        self.goes(b"a", self.seg(900), 1.0)
        self.wp.came_back(self.seg(900, self.RST | self.ACK, back=True, seq=0), 1.0)
        self.assertEqual(self.held(b"a"), 1)

    def test_one_the_client_reset_just_before_it_left_is_still_ended(self):
        out, node = [], self.h.node
        self.wp.write = out.append
        self.assertTrue(self.up(self.seg(2000)))
        self.assertTrue(self.up(self.seg(2000, self.RST)))
        self.h.udp(self.c.seal(MsgType.BYE, b""))
        self.assertNotIn(self.ip, node._cleared)
        node.on_tun(set_header(self.seg(2000, self.ACK, back=True), 28, "!I", 4242), None)
        self.assertEqual(struct.unpack("!HHI", out[-1][20:28]), (2000, 443, 4242))

    def test_after_the_nodes_reset_only_a_new_connection_goes_out(self):
        # A handshake's ACK with a wrong number: a node resets that, and keeps the half-open one.
        out = []
        self.wp.write = out.append
        self.open(1)
        self.wp.came_back(self.seg(1025, self.RST, back=True), 0.0)
        self.assertEqual((self.held(b"a"), len(out)), (0, 1))
        self.assertFalse(self.goes(b"a", self.seg(1025, self.ACK), 0.0))
        self.wp.came_back(self.seg(1025, self.SYN | self.ACK, back=True), 1.0)  # it still has it
        self.assertEqual((self.held(b"a"), len(out)), (0, 2))
        self.assertTrue(self.goes(b"a", self.seg(1025), 1.0))
        self.assertEqual(self.held(b"a"), 1)

    def test_one_the_node_closed_can_still_send_for_as_long_as_it_does(self):
        self.open(45)
        self.wp.came_back(self.seg(1025, self.FIN | self.ACK, back=True), 0.0)
        self.assertEqual(self.open(1), 1)
        for t in range(0, 300, 30):
            self.wp.prune(float(t))
            self.assertTrue(self.goes(b"a", self.seg(1025, self.ACK), float(t)), t)
        self.assertEqual(self.held(b"a"), 45)

    def test_nothing_is_printed_or_written_and_no_address_is_kept(self):
        import contextlib
        import io
        from unittest import mock

        said = io.StringIO()
        with contextlib.redirect_stdout(said), contextlib.redirect_stderr(said), \
                mock.patch("builtins.open", side_effect=AssertionError("opened a file")), \
                mock.patch("os.open", side_effect=AssertionError("opened a file")):
            now = __import__("time").monotonic()
            for i in range(60):
                self.up(self.seg(2000 + i))
                self.wp.came_back(self.seg(2000 + i, self.SYN | self.ACK, back=True), now)
            self.wp.came_back(self.seg(2000, self.FIN | self.ACK, back=True), now)
            self.wp.came_back(self.seg(2001, self.RST, back=True), now)
            self.assertFalse(self.up(self.seg(2001, self.ACK)))
            tags = {e.tag for e in self.links()}
            self.h.udp(self.c.seal(MsgType.BYE, b""))
            for i in range(30):  # the node still speaks after it
                self.h.node.on_tun(self.seg(2000 + i, self.ACK, back=True, seq=2, data=b"x"), None)
            self.wp.prune(now + 901)
        self.assertEqual(said.getvalue(), "")
        self.assertEqual(tags, {self.h.node.biller.grace.tag("198.51.100.7")})

    def test_the_share_holds_for_sessions_on_grace_and_on_credit(self):
        got = sum(self.up(self.seg(2000 + i)) for i in range(100))
        self.assertEqual(got, 45)
        secret = os.urandom(32)
        self.h.node.biller.store.redeem(b"\1" * 48, b.credit_id(secret), 10**9)
        self.h.udp(self.c.seal(MsgType.CREDIT_USE, b.pack_credit_use(secret)))
        grace = self.h.node.biller.grace
        grace.take(self.h.node.by_sid[self.c.session_id].bill.tag, 10**9, __import__("time").monotonic())
        before = self.h.node.biller.store.balance(b.credit_id(secret))
        self.assertFalse(self.up(self.seg(3000)))
        self.assertEqual(self.h.node.biller.store.balance(b.credit_id(secret)), before)  # and costs nothing
        self.assertTrue(self.up(self.seg(2000, self.ACK)))  # those it has go on

    def test_no_other_host_port_or_protocol_has_a_limit(self):
        for i in range(500):
            self.assertTrue(self.goes(b"a", self.seg(2000 + i, dst="1.1.1.1"), 0.0))
            self.assertTrue(self.goes(b"a", self.seg(2000 + i, dport=80), 0.0))
            self.assertTrue(self.goes(b"a", udp(self.ip, NODE_IP, 2000 + i, 443), 0.0))
        self.assertEqual(self.open(45), 45)

    def test_a_connection_the_node_closed_makes_room_and_one_only_the_client_closed_does_not(self):
        self.assertEqual(self.open(60, now=0.0), 45)
        for i in range(1, 46):
            self.assertTrue(self.goes(b"a", self.seg(1024 + i, self.FIN | self.ACK), 60.0))
        self.assertEqual(self.open(5, now=60.0), 0)
        self.wp.came_back(self.seg(1025, self.FIN | self.ACK, back=True), 60.0)
        self.wp.came_back(self.seg(1026, self.RST, back=True), 60.0)
        self.assertTrue(self.goes(b"a", self.seg(1025, self.ACK), 60.0))  # its last word still goes out
        self.assertEqual(self.open(5, now=60.0), 2)

    def test_new_connections_have_a_rate_however_short_they_are(self):
        got = 0
        for i in range(500):
            if self.goes(b"a", self.seg(2000 + i), 0.0):
                got += 1
                self.wp.came_back(self.seg(2000 + i, self.RST, back=True), 0.0)
        self.assertEqual(got, 64)
        self.assertEqual(self.open(5, now=1.0), 2)
        self.assertEqual(self.open(44, b"b", now=1.0), 44)

    def test_the_middle_of_an_unknown_connection_counts_as_a_new_one(self):
        self.open(45)
        self.assertFalse(self.goes(b"a", self.seg(9000, self.ACK), 0.0))

    def test_wallets_that_retry_and_a_browser_at_one_address_never_meet_it(self):
        # Three devices: each wallet holds two links and dials twice more every ten seconds, the
        # dials unanswered (a node that stalls), and a browser opens 29.
        self.assertEqual(self.open(6 + 29), 35)
        for t in range(0, 600, 10):
            for i in range(1, 36):
                self.goes(b"a", self.seg(1024 + i, self.ACK), float(t))
            for _ in range(6):
                self.n += 1
                self.assertTrue(self.goes(b"a", self.seg(1024 + self.n), float(t)), t)
                self.wp.came_back(self.seg(1024 + self.n, self.SYN | self.ACK, back=True), t)
                self.wp.came_back(self.seg(1024 + self.n, self.FIN | self.ACK, back=True), t + 5.0)

    def test_what_is_kept_goes(self):
        self.open(100)
        self.assertEqual(self.open(1, b"b", answered=False), 1)
        for i in range(1, 46):
            self.wp.came_back(self.seg(1024 + i, self.FIN | self.ACK, back=True), 0.0)
        self.wp.prune(59.0)
        self.assertEqual(len(self.links()), 45)
        self.wp.prune(60.0)
        self.assertEqual((sum(map(len, self.wp._links.values())), self.wp._new), (0, {}))
        self.assertNotIn("198.51.100.7", repr(vars(self.wp)))


class NothingIsKept(Base):
    def test_what_an_address_used_is_deleted_when_its_hour_is_up(self):
        for i in range(3):
            self.wp.carry(b"s%d" % i, tcp(self.ip, NODE_IP, 40000, 443), True, GW, 0.0)
        self.wp.prune(3599.0)
        self.assertEqual(len(self.wp._used), 3)
        self.wp.prune(3600.0)
        self.assertEqual(self.wp._used, {})

    def test_the_grace_used_is_deleted_when_its_hour_is_up(self):
        g = self.h.node.biller.grace
        g.take(g.tag("198.51.100.7"), 5, 0.0)
        g.prune(3599.0)
        self.assertEqual(len(g._used), 1)
        g.prune(3600.0)
        self.assertEqual(g._used, {})

    def test_the_nodes_own_tick_deletes_both(self):
        self.up(tcp(self.ip, NODE_IP, 40000, 443))
        self.h.node.biller.grace.take(b"t", 5, 0.0)
        self.h.node.expire(10**9)
        self.assertEqual((self.wp._used, self.h.node.biller.grace._used), ({}, {}))

    def test_the_tag_cannot_be_made_without_this_process_key(self):
        from spv_node.billing import GraceBook

        self.assertNotEqual(GraceBook(1).tag("198.51.100.7"), GraceBook(1).tag("198.51.100.7"))

    def test_the_path_writes_nothing_anywhere(self):
        import contextlib
        import io
        from unittest import mock

        def refuse(*a, **k):
            raise AssertionError("the wallet path wrote or opened something")

        said = io.StringIO()
        with contextlib.redirect_stdout(said), contextlib.redirect_stderr(said), \
                mock.patch("builtins.open", refuse), mock.patch("os.open", refuse), mock.patch("os.write", refuse):
            got = [self.wp.carry(b"a", tcp(self.ip, NODE_IP, 40000, 443), True, GW, 0.0),
                   self.wp.carry(b"a", tcp(NODE_IP, self.ip, 443, 40000), False, GW, 0.0),
                   self.wp.carry(b"a", udp(self.ip, GW, 40000, 53, question()), True, GW, 0.0),
                   self.wp.carry(b"a", tcp(self.ip, "1.1.1.1", 40000, 443), True, GW, 0.0)]
            self.answers.clear()
            self.wp.refresh(60.0)
            self.wp.prune(10**6)
        self.assertEqual(got, [True, True, True, False])
        self.assertEqual(said.getvalue(), "")


class Seats(Base):
    """A session on the path stays, long enough to pay, and does not hold a full node for ever."""

    def at(self, now, pkt=None):
        with unittest.mock.patch("spv_node.server.time.monotonic", return_value=now):
            return self.up(pkt or tcp(self.ip, NODE_IP, 40000, 443))

    def setUp(self):
        super().setUp()
        import time

        self.t = float(int(time.monotonic()) + 1)  # whole, so that adding to it is exact
        self.sid = self.c.session_id

    def test_a_session_on_the_path_stays_and_one_that_is_only_refused_goes(self):
        node = self.h.node
        for i in range(1, 31):
            now = self.t + 20 * i
            self.assertTrue(self.at(now))
            node.expire(now)
            self.assertIn(self.sid, node.by_sid)
            self.assertFalse(node._make_room(now + 19))
        for i in range(1, 11):
            self.at(now + 20 * i, tcp(self.ip, "1.1.1.1", 40000, 443))
            node.expire(now + 20 * i)
        self.assertNotIn(self.sid, node.by_sid)

    def test_a_full_node_ends_a_session_that_only_used_the_path_for_too_long(self):
        from spv_node.server import PATH_SEAT_SEC

        for i in range(0, int(PATH_SEAT_SEC) + 1, 20):
            self.at(self.t + i)
        self.assertFalse(self.h.node._make_room(self.t + PATH_SEAT_SEC - 1))
        self.assertTrue(self.h.node._make_room(self.t + PATH_SEAT_SEC))
        self.assertNotIn(self.sid, self.h.node.by_sid)

    def test_a_payment_that_is_confirming_keeps_the_seat(self):
        from spv_node.server import PATH_SEAT_SEC

        for i in range(0, int(PATH_SEAT_SEC) + 1, 20):
            self.at(self.t + i)
        self.h.node.by_sid[self.sid].bill.confirming_since = self.t + PATH_SEAT_SEC
        self.assertFalse(self.h.node._make_room(self.t + PATH_SEAT_SEC))

    def test_traffic_that_is_paid_ends_its_time_on_the_path(self):
        self.at(self.t)
        self.assertEqual(self.h.node.by_sid[self.sid].path_since, self.t)
        self.h.node.biller.grace.grace = 10**9
        self.at(self.t + 1)
        self.assertIsNone(self.h.node.by_sid[self.sid].path_since)

    def test_the_client_is_told_empty_at_most_every_five_seconds(self):
        mark = len(self.h.sent)
        for i in range(20):
            self.assertTrue(self.at(self.t + 10 + i / 5))
        self.at(self.t + 15)
        told = [o for o in (self.c.open(f) for f, _ in self.h.sent[mark:]) if o and o[0] == MsgType.CREDIT]
        self.assertEqual(len(told), 2)


class Lookup(unittest.TestCase):
    """The node asks its own upstream resolver, the one its clients' questions go to."""

    def ask(self, reply, timeout=0.3):
        from spv_node.dns import lookup

        up = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.addCleanup(up.close)
        up.bind(("127.0.0.1", 0))
        up.settimeout(2)

        def serve():
            q, who = up.recvfrom(2048)
            for out in reply(q):
                up.sendto(out, who)

        t = threading.Thread(target=serve, daemon=True)
        t.start()
        try:
            return lookup(NAME, up.getsockname(), timeout)
        finally:
            t.join(2)

    @staticmethod
    def rr(kind, data, name=b"\xc0\x0c"):
        return name + struct.pack("!HHIH", kind, 1, 60, len(data)) + data

    def answer(self, q, *rrs, flags=0x8180):
        return q[:2] + struct.pack("!HHHHH", flags, 1, len(rrs), 0, 0) + q[12:] + b"".join(rrs)

    def test_an_answer_to_another_question_is_not_taken(self):
        good, bad = self.rr(1, bytes([9, 9, 9, 9])), self.rr(1, bytes([8, 8, 8, 8]))
        def other_id(q):
            return [bytes([q[0] ^ 1]) + self.answer(q, bad)[1:], self.answer(q, good)]
        def other_name(q):
            return [self.answer(q, bad).replace(b"example", b"exemple"), self.answer(q, good)]
        for reply in (other_id, other_name):
            self.assertEqual(self.ask(reply), ["9.9.9.9"])

    def test_every_address_is_read_behind_an_alias_too(self):
        alias = b"\x01e\x07example\0"
        got = self.ask(lambda q: [self.answer(q, self.rr(5, alias), self.rr(1, bytes([9, 9, 9, 9]), alias), self.rr(1, bytes([8, 8, 8, 8]), alias))])
        self.assertEqual(got, ["9.9.9.9", "8.8.8.8"])

    def test_an_answer_to_something_else_is_passed_over(self):
        good = self.rr(1, bytes([9, 9, 9, 9]))
        self.assertEqual(self.ask(lambda q: [b"\0" * 5, bytes([q[0] ^ 1]) + self.answer(q, good)[1:], self.answer(q, good)]), ["9.9.9.9"])

    def test_no_name_no_answer_and_junk_are_errors(self):
        for reply in (lambda q: [self.answer(q, flags=0x8183)], lambda q: [], lambda q: [self.answer(q)],
                      lambda q: [self.answer(q, b"\xc0\x0c\0\x01")], lambda q: [self.answer(q, self.rr(1, b"\x09"))]):
            with self.assertRaises(OSError):
                self.ask(reply)


class EveryMinute(Base):
    def test_when_the_names_are_looked_up_again(self):
        due = self.h.node.lookups_due
        self.assertFalse(due(59.0, 57.0))
        self.assertTrue(due(60.0, 58.0))
        self.assertFalse(due(30.0, 28.0))
        self.wp._last.clear()  # not found yet (the resolver was not up at boot): sooner
        self.assertTrue(due(30.0, 28.0))
        self.assertFalse(due(32.0, 30.0))
        self.h.node.wallet_path = None
        self.assertFalse(due(30.0, 28.0))
        self.assertTrue(due(60.0, 58.0))

    def test_a_name_found_is_used_while_the_next_one_is_still_looked_up(self):
        self.path(nodes=[f"{NAME}:443", "b.example:443"])
        seen = []
        self.wp._resolve = lambda n: ["8.8.8.8"] if n == NAME else seen.append(self.up(tcp(self.ip, "8.8.8.8", 40000, 443))) or ["1.1.1.1"]
        self.wp.refresh(60.0)
        self.assertEqual(seen, [True])

    def test_the_nodes_and_the_hosts_own_addresses_are_read_again(self):
        from spv_node import server

        self.answers[NAME] = ["8.8.8.8"]
        with unittest.mock.patch.object(server, "read_host_ips", lambda read=None: frozenset({"203.0.113.9"})):
            server.refresh_lookups(self.h.node, 60.0)
        self.assertEqual(self.h.node.host_ips, frozenset({"203.0.113.9"}))
        self.assertTrue(self.up(tcp(self.ip, "8.8.8.8", 40000, 443)))


class Names(Base):
    def test_a_name_that_moves_is_followed_and_the_old_address_stays_an_hour(self):
        self.answers[NAME] = ["8.8.8.8"]
        self.wp.refresh(60.0)
        new, old = tcp(self.ip, "8.8.8.8", 40000, 443), tcp(self.ip, NODE_IP, 40000, 443)
        self.assertTrue(self.up(new) and self.up(old))
        self.wp.refresh(3700.0)
        self.assertTrue(self.up(new))
        self.assertFalse(self.up(old))

    def test_a_lookup_that_fails_keeps_the_last_addresses(self):
        def fail(name):
            raise OSError("no resolver")

        self.wp._resolve = fail
        self.wp.refresh(10**6)
        self.assertTrue(self.up(tcp(self.ip, NODE_IP, 40000, 443)))

    def test_a_slow_lookup_is_not_joined_by_another(self):
        asked = []

        def slow(name):
            asked.append(name)
            self.wp.refresh(60.0)  # the next minute's, while this one still runs
            return [NODE_IP]

        self.wp._resolve = slow
        self.wp.refresh(0.0)
        self.assertEqual(asked, [NAME])

    def test_a_node_whose_lookup_fails_keeps_its_address_while_another_answers(self):
        self.path(nodes=[f"{NAME}:443", "b.example:443"])
        self.answers["b.example"] = ["8.8.8.8"]
        self.wp.refresh(0.0)
        del self.answers[NAME]
        for minute in range(1, 122):
            self.wp.refresh(60.0 * minute)
        self.assertTrue(self.up(tcp(self.ip, NODE_IP, 40000, 443)))
        self.assertTrue(self.up(tcp(self.ip, "8.8.8.8", 40001, 443)))

    def test_one_name_with_many_addresses_pushes_no_other_out(self):
        from spv_node.wallet_path import MAX_ADDRESSES

        self.path(nodes=[f"{NAME}:443", "b.example:443"])
        self.answers["b.example"] = [f"8.8.{i}.8" for i in range(200)]
        self.wp.refresh(60.0)
        self.assertTrue(self.up(tcp(self.ip, NODE_IP, 40000, 443)))
        self.assertEqual(len(self.wp._ends), 1 + MAX_ADDRESSES)

    def test_an_empty_answer_keeps_the_last_addresses(self):
        self.answers[NAME] = []
        self.wp.refresh(10**6)
        self.assertTrue(self.up(tcp(self.ip, NODE_IP, 40000, 443)))

    def test_a_lookup_that_breaks_does_not_stop_the_next(self):
        find, self.wp._resolve = self.wp._resolve, lambda name: 1 // 0
        with self.assertRaises(ZeroDivisionError):
            self.wp.refresh(60.0)
        self.answers[NAME] = ["8.8.8.8"]
        self.wp._resolve = find
        self.wp.refresh(120.0)
        self.assertTrue(self.up(tcp(self.ip, "8.8.8.8", 40000, 443)))

    def test_a_port_belongs_to_its_own_name(self):
        from spv_node.wallet_path import WalletPath, WalletPathConfig

        cfg = WalletPathConfig.parse({"nodes": ["a.example:443", "b.example:444"]})
        wp = WalletPath(cfg, resolve=lambda n: {"a.example": ["9.9.9.9"], "b.example": ["8.8.8.8"]}[n])
        wp.refresh(0.0)
        for ip, port, ok in (("9.9.9.9", 443, True), ("8.8.8.8", 444, True), ("9.9.9.9", 444, False), ("8.8.8.8", 443, False)):
            self.assertEqual(wp.carry(b"a", tcp(self.ip, ip, 40000, port), True, GW, 0.0), ok, (ip, port))


class Config(unittest.TestCase):
    def load(self, path):
        from spv_node.billing import BillingConfig

        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as td:
            pay, cfg = Path(td) / "pay.txt", Path(td) / "billing.json"
            pay.write_text(V["payCode"])
            o = {"payCodeFile": str(pay), "rate": RATE, "chainView": "/run/x.sock"}
            cfg.write_text(json.dumps(o if path is None else {**o, "walletPath": path}))
            return BillingConfig.load(cfg).wallet_path

    def test_no_setting_is_no_path(self):
        self.assertIsNone(self.load(None))

    def test_the_setting_is_read(self):
        got = self.load({"nodes": ["Wallet-Node.example:443"], "sourceBytesPerHour": 5000, "sourceBytesPerSec": 6, "exitBytesPerHour": 90000,
                         "sourceConnections": 9, "exitConnections": 10})
        self.assertEqual((got.nodes, got.source_hour, got.source_sec, got.exit_hour), ((("wallet-node.example", 443),), 5000, 6, 90000))
        self.assertEqual((got.source_links, got.exit_links), (9, 10))
        self.assertTrue(self.load(CFG).source_hour > 0)

    def test_the_check_command_says_what_the_node_would_do_and_starts_nothing(self):
        import contextlib
        import io

        from spv_node import server

        def check(o, find=lambda name, upstream: ["9.9.9.9"]):
            with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as td:
                pay, cfg, state = Path(td) / "pay.txt", Path(td) / "billing.json", Path(td) / "state"
                pay.write_text(V["payCode"])
                cfg.write_text(json.dumps({"payCodeFile": str(pay), "rate": RATE, "chainView": "/run/x.sock", **o}))
                said = io.StringIO()
                with contextlib.redirect_stdout(said), unittest.mock.patch.object(server, "lookup", find):
                    rc = server.main(["--check", "--billing", str(cfg), "--state", str(state)])
                self.assertFalse(state.exists())
                return rc, said.getvalue()

        rc, said = check({"walletPath": CFG})
        self.assertEqual(rc, 0)
        self.assertIn(f"{NAME}:443", said)
        self.assertEqual(check({})[0], 0)
        self.assertIn("no wallet path", check({})[1])
        self.assertIn("walletpath", check({"walletpath": CFG})[1])  # a misspelt key is named
        self.assertEqual(check({"walletpath": CFG})[0], 1)
        self.assertEqual(check({"walletPath": {"nodes": []}})[0], 1)

        def fails(name, upstream):
            raise OSError("no resolver")

        self.assertEqual(check({"walletPath": CFG}, fails)[0], 1)
        for release, bad in (("6.8.12-generic", 1), ("5.15.0", 1), ("6.9.0", 0), ("6.12.1+deb13-amd64", 0), ("7.0.0-1", 0), ("10.1", 0)):
            with unittest.mock.patch("platform.release", return_value=release):
                rc, said = check({"walletPath": CFG})
                self.assertEqual((rc, "Linux 6.9" in said), (bad, bool(bad)), release)
                self.assertEqual(check({})[0], 0)  # without one any kernel will do

    def test_a_setting_that_cannot_be_used_stops_the_node(self):
        for bad in ([], "x", {}, {"nodes": []}, {"nodes": "a.example:443"}, {"nodes": ["a.example"]}, {"nodes": ["a.example:0"]},
                    {"nodes": ["a.example:65536"]}, {"nodes": ["a.example:x"]}, {"nodes": ["9.9.9.9:443"]}, {"nodes": ["9.9.9.0x9:443"]}, {"nodes": ["localhost:443"]},
                    {"nodes": ["*.example:443"]}, {"nodes": ["-a.example:443"]}, {"nodes": ["a..example:443"]}, {"nodes": [443]},
                    {"nodes": ["a.example:443"] * 9}, {**CFG, "sourceBytesPerHour": 0}, {**CFG, "exitBytesPerHour": "1"}, {**CFG, "exitBytesPerHour": 80000}, {**CFG, "sourceBytesPerHour": 1000},
                    {**CFG, "sourceBytesPerSec": True}, {**CFG, "sourceConnections": 1}, {**CFG, "exitConnections": 0}, {**CFG, "sourceBytesPerHuor": 1}, None):
            with self.subTest(bad), self.assertRaises(ValueError):
                self.load(bad) if bad is not None else self.load_null()

    def load_null(self):
        from spv_node.wallet_path import WalletPathConfig

        return WalletPathConfig.parse(None)


if __name__ == "__main__":
    unittest.main()
