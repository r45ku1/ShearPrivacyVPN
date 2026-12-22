"""The engine against a node in memory: a failed network setup, a lost link, a clean stop."""

import json
import os
import socket
import threading
import time
import unittest
from pathlib import Path

from spv.elgamal import generate_keypair
from spv.nodes import NodeEntry
from spv.wire import MsgType, peek_type
from spv_engine.core import Engine
from spv_node.server import Node

KEY = generate_keypair()
NODE = NodeEntry("FI", "ShearVPN", "node.test", 44044, KEY.public.export().hex())


class MemorySocket:
    """A UDP socket whose far end is a real node (spv_node.server.Node) in memory."""

    def __init__(self, answer=True, biller=None, drop=None):
        self.answer = answer
        self.drop = list(drop or [])  # frame types to lose once each, in order
        self.node = Node(KEY, "10.77.0.0/24", 1380)
        self.node.biller = biller
        self.inbox: list[bytes] = []
        self.timeout = None
        self.closed = False
        self.sent: list[int] = []
        self.addr = ("192.0.2.1", 40000)

    def connect(self, addr):
        pass

    def settimeout(self, t):
        self.timeout = t

    def send(self, frame):
        self.sent.append(peek_type(frame))
        if self.drop and peek_type(frame) == self.drop[0]:
            self.drop.pop(0)
            return len(frame)
        if self.answer:
            self.node.on_udp(frame, self.addr, lambda f, a: self.inbox.append(f), lambda p: None)
        return len(frame)

    def recv(self, n):
        if self.closed:
            raise OSError("closed")
        if self.inbox:
            return self.inbox.pop(0)
        time.sleep(min(self.timeout or 0.05, 0.05))
        raise socket.timeout()

    def close(self):
        self.closed = True


class Tun:
    def read(self, timeout):
        time.sleep(0.02)
        return None

    def write(self, b):
        pass


class Net:
    def __init__(self, fail_apply=False):
        self.fail_apply = fail_apply
        self.calls: list[str] = []
        self.tun = Tun()

    def apply(self, params, ip, port, kill_switch):
        self.calls.append("apply")
        if self.fail_apply:
            raise OSError("netsh failed: the adapter is busy")

    def drop_session(self):
        self.calls.append("drop")

    def revert(self):
        self.calls.append("revert")


def wait_for(engine, states, t=5.0):
    end = time.monotonic() + t
    while time.monotonic() < end:
        if engine.snapshot()["state"] in states:
            return engine.snapshot()
        time.sleep(0.02)
    return engine.snapshot()


def make(net, **kw):
    return Engine(net, catalog=[NODE], resolve=lambda h: "192.0.2.1", make_socket=lambda: MemorySocket(**kw))


class EngineRun(unittest.TestCase):
    def setUp(self):
        self.crashes = []
        self._hook = threading.excepthook
        threading.excepthook = lambda a: self.crashes.append(a.exc_value)

    def tearDown(self):
        threading.excepthook = self._hook

    def test_connect_then_disconnect_puts_everything_back(self):
        net = Net()
        e = make(net)
        e.connect("FI")
        st = wait_for(e, {"on"})
        self.assertEqual((st["state"], st["dns"], st["ipv6"]), ("on", "tunnel only", "blocked"))
        self.assertEqual(e.disconnect()["state"], "off")
        self.assertEqual(net.calls[0], "apply")
        self.assertEqual(net.calls[-1], "revert")
        self.assertEqual(self.crashes, [])

    def test_a_failed_setup_is_an_error_with_everything_put_back(self):
        net = Net(fail_apply=True)
        e = make(net)
        e.connect("FI")
        st = wait_for(e, {"error", "off"})
        e.disconnect()
        self.assertEqual(st["state"], "error")
        self.assertEqual(st["error"], "This device's network could not be set up for the tunnel. Nothing was left changed.")
        self.assertIn("revert", net.calls)
        self.assertEqual(self.crashes, [])

    def test_no_answer_is_an_error_and_nothing_was_changed(self):
        net = Net()
        e = make(net, answer=False)
        import spv_engine.core as core

        old = core.HELLO_TIMEOUT
        core.HELLO_TIMEOUT = 0.05
        try:
            e.connect("FI")
            st = wait_for(e, {"error"})
        finally:
            core.HELLO_TIMEOUT = old
        self.assertEqual(st["error"], "The ShearVPN node did not answer.")
        self.assertEqual(net.calls, [])

    def test_the_client_answers_the_cookie_with_the_same_hello(self):
        socks = []

        def mk():
            socks.append(MemorySocket())
            return socks[-1]

        net = Net()
        e = Engine(net, catalog=[NODE], resolve=lambda h: "192.0.2.1", make_socket=mk)
        e.connect("FI")
        self.assertEqual(wait_for(e, {"on"})["state"], "on")
        e.disconnect()
        self.assertEqual(socks[0].sent[:2], [MsgType.CLIENT_HELLO, MsgType.HELLO_COOKIE])

    def test_only_shearvpn(self):
        self.assertEqual(make(Net()).connect("SE")["state"], "error")


class HelloStalls(unittest.TestCase):
    """The 21.7 s Windows connect: one lost hello cost a 5 s timeout."""

    def test_a_lost_hello_is_sent_again_within_about_a_second(self):
        socks = []

        def mk():
            socks.append(MemorySocket(drop=[MsgType.HELLO_COOKIE]))
            return socks[-1]

        e = Engine(Net(), catalog=[NODE], resolve=lambda h: "192.0.2.1", make_socket=mk)
        t0 = time.monotonic()
        e.connect("FI")
        st = wait_for(e, {"on", "error"}, t=10)
        took = time.monotonic() - t0
        e.disconnect()
        self.assertEqual(st["state"], "on")
        self.assertLess(took, 2.5)
        self.assertEqual(len(socks), 1)
        self.assertEqual(socks[0].sent[:3], [MsgType.CLIENT_HELLO, MsgType.HELLO_COOKIE, MsgType.HELLO_COOKIE])

    def test_a_busy_node_is_waited_for_as_long_as_it_says(self):
        from spv_node.server import HelloLimiter

        sock = MemorySocket()
        sock.node.limiter = HelloLimiter(per_source=(1, 1.5), global_per_sec=100)
        sock.node.limiter.allow("192.0.2.1", time.monotonic())  # someone else at this address just connected
        e = Engine(Net(), catalog=[NODE], resolve=lambda h: "192.0.2.1", make_socket=lambda: sock)
        t0 = time.monotonic()
        e.connect("FI")
        st = wait_for(e, {"on", "error"}, t=10)
        took = time.monotonic() - t0
        e.disconnect()
        self.assertEqual(st["state"], "on")
        self.assertLess(took, 3.5)
        self.assertIn(MsgType.HELLO_COOKIE, sock.sent)


class EngineBilling(unittest.TestCase):
    """The engine shows the node's bill, hands it the credit and forwards receipts."""

    def setUp(self):
        import tempfile
        from pathlib import Path

        from tests.test_billing import FakeChain, make_biller

        self.td = tempfile.TemporaryDirectory(dir=Path(__file__).parent)
        self.addCleanup(self.td.cleanup)
        self.chain = FakeChain()
        self.biller = make_biller(self.td.name, self.chain)
        self.engine = Engine(Net(), catalog=[NODE], resolve=lambda h: "192.0.2.1",
                             make_socket=lambda: MemorySocket(biller=self.biller))
        self.addCleanup(self.engine.disconnect)

    def billing(self, want=lambda b: b is not None, t=5.0):
        end = time.monotonic() + t
        while time.monotonic() < end:
            b = self.engine.snapshot().get("billing")
            if want(b):
                return b
            time.sleep(0.02)
        return self.engine.snapshot().get("billing")

    def test_the_status_shows_the_nodes_rate_and_pay_code(self):
        from tests.test_billing import V

        self.engine.connect("FI")
        b = self.billing(lambda b: b is not None and b["payCode"] is not None)
        self.assertEqual((b["rate"], b["payCode"], b["minConf"], b["state"], b["bytesLeft"], b["rateChanged"]),
                         (10**9, V["payCode"], 9, "none", 0, False))

    def test_a_credit_handed_over_is_shown_to_the_node_and_its_bytes_shown_here(self):
        from spv import billing as bl

        secret = os.urandom(32)
        self.biller.store.redeem(b"\x01" * 48, bl.credit_id(secret), 5 << 30)
        self.engine.connect("FI")
        wait_for(self.engine, {"on"})
        self.engine.set_credit(secret)
        b = self.billing(lambda b: b is not None and b["state"] == "ok")
        self.assertEqual((b["state"], b["bytesLeft"]), ("ok", 5 << 30))
        self.assertNotIn(secret.hex(), json.dumps(self.engine.snapshot()))

    def test_a_credit_set_before_connecting_is_used_once_connected(self):
        from spv import billing as bl

        secret = os.urandom(32)
        self.biller.store.redeem(b"\x02" * 48, bl.credit_id(secret), 1 << 30)
        self.engine.set_credit(secret)
        self.engine.connect("FI")
        self.assertEqual(self.billing(lambda b: b is not None and b["state"] == "ok")["bytesLeft"], 1 << 30)

    def test_a_receipt_is_forwarded_and_the_nodes_answer_returned(self):
        from spv import billing as bl
        from tests.test_billing import opening

        secret = os.urandom(32)
        self.engine.connect("FI")
        wait_for(self.engine, {"on"})
        self.engine.set_credit(secret)
        value, rho, r, cm = opening(3)
        self.chain.heights[cm] = 1
        got = self.engine.receipt(bl.credit_id(secret), value, rho, r)
        self.assertEqual((got["state"], got["bytesLeft"]), ("ok", 10 << 30))
        self.assertEqual(self.billing(lambda b: b["bytesLeft"] == 10 << 30)["state"], "ok")

    def test_a_receipt_while_off_is_pending_offline(self):
        from spv import billing as bl
        from tests.test_billing import opening

        value, rho, r, _ = opening(3)
        got = self.engine.receipt(bl.credit_id(os.urandom(32)), value, rho, r)
        self.assertEqual((got["state"], got["reason"]), ("pending", "offline"))

    def test_a_rate_above_the_consented_one_is_flagged(self):
        self.engine.set_credit(os.urandom(32), consented_rate=10**9 - 1)
        self.engine.connect("FI")
        self.assertTrue(self.billing(lambda b: b is not None and b["rate"] is not None)["rateChanged"])
        self.engine.set_credit(os.urandom(32), consented_rate=10**9)
        self.assertFalse(self.engine.snapshot()["billing"]["rateChanged"])

    def test_a_node_that_does_not_bill_shows_no_bill(self):
        e = make(Net())
        e.connect("FI")
        wait_for(e, {"on"})
        time.sleep(0.2)
        self.assertIsNone(e.snapshot()["billing"])
        e.disconnect()


class SlowNet(Net):
    """A network whose revert takes a while (netsh on a busy PC), and that notes what the
    socket had sent by the time apply ran."""

    def __init__(self, revert_for=0.0, apply_for=0.0, sock_box=None):
        super().__init__()
        self.revert_for = revert_for
        self.apply_for = apply_for
        self.sock_box = sock_box
        self.sent_before_apply = None

    def apply(self, params, ip, port, kill_switch):
        if self.sock_box:
            self.sent_before_apply = list(self.sock_box[0].sent)
        time.sleep(self.apply_for)
        super().apply(params, ip, port, kill_switch)

    def revert(self):
        time.sleep(self.revert_for)
        super().revert()


class EngineOneRunAtATime(unittest.TestCase):
    """One run at a time; the session confirmed before the network is set up; answers about
    another credit make this one's known state lapse."""

    def test_a_connect_while_the_last_run_still_puts_the_network_back_is_refused(self):
        from spv_engine.core import STILL_STOPPING

        net = SlowNet(revert_for=1.0)
        e = make(net)
        e.connect("FI")
        wait_for(e, {"on"})
        e.disconnect(wait=0.05)  # returns before the revert is done
        st = e.connect("FI")
        self.assertEqual(st.get("error"), STILL_STOPPING)
        end = time.monotonic() + 5.0
        while e._worker.is_alive() and time.monotonic() < end:
            time.sleep(0.02)
        self.assertFalse(e._worker.is_alive())
        self.assertEqual(net.calls.count("revert"), 1)
        self.assertEqual(e.connect("FI")["state"], "connecting")
        self.assertEqual(wait_for(e, {"on"})["state"], "on")
        time.sleep(0.3)
        self.assertEqual(e.snapshot()["state"], "on", "no old run turns the new one off")
        self.assertEqual(net.calls.count("revert"), 1, "no old run reverts the new run's network")
        e.disconnect()

    def test_a_connect_for_another_country_leaves_a_running_tunnel_alone(self):
        e = make(Net())
        e.connect("FI")
        wait_for(e, {"on"})
        self.addCleanup(e.disconnect)
        self.assertEqual(e.connect("SE")["state"], "on")
        self.assertEqual(e.snapshot()["state"], "on")

    def test_the_session_is_confirmed_to_the_node_before_the_network_is_set_up(self):
        box = []

        def sock():
            box.append(MemorySocket())
            return box[-1]

        net = SlowNet(sock_box=box)
        e = Engine(net, catalog=[NODE], resolve=lambda h: "192.0.2.1", make_socket=sock)
        e.connect("FI")
        wait_for(e, {"on"})
        e.disconnect()
        self.assertIn(MsgType.PING, net.sent_before_apply, "a sealed frame went out before apply")

    def test_an_answer_naming_another_credit_makes_this_one_be_shown_again(self):
        from spv import billing as bl
        from spv_engine.core import ClientBilling

        c = ClientBilling()
        c.new_session()
        c.secret = os.urandom(32)
        c.on_frame(MsgType.CREDIT, bl.pack_credit("ok", 3 << 30, None, "use", credit_id=bl.credit_id(c.secret)))
        self.assertTrue(c.use_answered)
        c.on_frame(MsgType.CREDIT, bl.pack_credit("ok", 9 << 30, None, "meter", credit_id=bl.credit_id(os.urandom(32))))
        self.assertFalse(c.use_answered, "the node bills another credit now: ours is shown again")

    def test_only_ipv4_goes_up_the_tunnel(self):
        from spv_engine.core import _Session

        sent = []
        sess = _Session.__new__(_Session)
        sess.stop = threading.Event()
        sess._dead = threading.Event()
        sess._send = lambda kind, payload: sent.append(payload)
        packets = [bytes([0x60]) + bytes(39), bytes([0x45]) + bytes(19), None]

        class OneTun:
            def read(self, timeout):
                if packets:
                    return packets.pop(0)
                sess.stop.set()
                return None

        sess._uplink(OneTun())
        self.assertEqual(sent, [bytes([0x45]) + bytes(19)])


class EngineSecondRunAndRevert(unittest.TestCase):
    """A second engine never touches the running one; a revert that fails still ends the run
    and says so; an ICMP unreachable is not the end of a session."""

    def test_a_second_engine_finds_the_port_taken_and_leaves_the_running_ones_guard_alone(self):
        import tempfile

        from spv_engine import __main__ as m
        from spv_engine.control import new_pairing_code

        held = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.addCleanup(held.close)
        held.bind(("127.0.0.1", 0))
        held.listen(1)
        port = held.getsockname()[1]
        calls = []

        class Guarded(Net):
            def cleanup_stale(self):
                calls.append("cleanup_stale")

        with tempfile.TemporaryDirectory() as td:
            f = Path(td) / "pairing.txt"
            f.write_text(new_pairing_code(), encoding="utf-8")
            old = m._net
            m._net = lambda: Guarded()
            try:
                rc = m.main(["serve", "--pairing-file", str(f), "--port", str(port)])
            finally:
                m._net = old
        self.assertEqual(rc, 3)
        self.assertEqual(calls, [], "the running engine's guard was not touched")

    def test_a_revert_that_fails_still_ends_the_run_and_says_so(self):
        from spv_engine.core import REVERT_FAILED

        class Stuck(Net):
            def revert(self):
                super().revert()
                raise OSError("nft: not found")

        e = make(Stuck())
        e.connect("FI")
        wait_for(e, {"on"})
        st = e.disconnect()
        end = time.monotonic() + 5
        while e.snapshot()["state"] == "on" and time.monotonic() < end:
            time.sleep(0.02)
        self.assertEqual((e.snapshot()["state"], e.snapshot()["error"]), ("error", REVERT_FAILED))
        self.assertFalse(e._want, "the engine is not stuck: a new connect is tried")
        self.assertIn(st["state"], ("off", "error"))

    def test_a_missing_tool_is_no_answer_when_its_answer_does_not_matter(self):
        from spv_engine import linux_net

        self.assertEqual(linux_net.run("spv-no-such-tool-anywhere", check=False), "")
        with self.assertRaises(OSError):
            linux_net.run("spv-no-such-tool-anywhere")

    def test_the_session_is_confirmed_twice_and_an_icmp_unreachable_does_not_end_it(self):
        box = []

        class Unreachable(MemorySocket):
            def __init__(self):
                super().__init__()
                self.resets = 3

            def recv(self, n):
                if self.resets and self.node.by_sid:
                    self.resets -= 1
                    raise ConnectionResetError(10054, "an ICMP port unreachable")
                return super().recv(n)

        def sock():
            box.append(Unreachable())
            return box[-1]

        e = Engine(Net(), catalog=[NODE], resolve=lambda h: "192.0.2.1", make_socket=sock)
        e.connect("FI")
        self.assertEqual(wait_for(e, {"on"})["state"], "on")
        time.sleep(0.3)
        self.assertEqual(e.snapshot()["state"], "on")
        self.assertEqual(len(box), 1, "the same session: no reconnect")
        sent = box[0].sent
        first = sent.index(MsgType.PING)
        self.assertEqual(sent[first:first + 2], [MsgType.PING, MsgType.PING])
        e.disconnect()


if __name__ == "__main__":
    unittest.main()


class EngineBillingResends(unittest.TestCase):
    """On the engine: a lost CREDIT_USE is sent again, a receipt's answer
    goes to its own receipt, a stray hello datagram is passed over, BUSY waits are bounded,
    and there is no bill while there is no session."""

    setUp = EngineBilling.setUp
    billing = EngineBilling.billing

    def fast_pings(self):
        from spv_engine import core

        old = core.PING_EVERY
        core.PING_EVERY = 0.2
        self.addCleanup(setattr, core, "PING_EVERY", old)

    def test_a_lost_credit_use_is_sent_again_until_the_node_answers_it(self):
        from spv import billing as bl

        self.fast_pings()
        secret = os.urandom(32)
        self.biller.store.redeem(b"\x07" * 48, bl.credit_id(secret), 3 << 30)
        self.engine = Engine(Net(), catalog=[NODE], resolve=lambda h: "192.0.2.1",
                             make_socket=lambda: MemorySocket(biller=self.biller, drop=[MsgType.CREDIT_USE]))
        self.addCleanup(self.engine.disconnect)
        self.engine.set_credit(secret)
        self.engine.connect("FI")
        b = self.billing(lambda b: b is not None and b["state"] == "ok", t=5.0)
        self.assertEqual((b["state"], b["bytesLeft"]), ("ok", 3 << 30))

    def test_only_the_awaited_receipt_answer_is_taken_and_a_receipt_never_sets_the_status(self):
        from spv import billing as bl
        from spv_engine.core import ClientBilling

        c = ClientBilling()
        c.secret = os.urandom(32)
        mine, other = os.urandom(8), os.urandom(8)
        c.on_frame(MsgType.CREDIT, bl.pack_credit("ok", 9, None, "receipt", tag=mine))  # late, nobody waits
        c.expect_answer(mine)
        self.assertIsNone(c.wait_answer(0.05))
        c.expect_answer(mine)
        c.on_frame(MsgType.CREDIT, bl.pack_credit("ok", 7, None, "receipt", tag=other))  # another receipt's
        c.on_frame(MsgType.CREDIT, bl.pack_credit("ok", 50, None, "receipt", tag=mine))
        self.assertEqual(c.wait_answer(0.05), ("ok", 50, None))
        self.assertEqual((c.state, c.bytes_left, c.use_answered), ("none", 0, False), "only use and meter answers set the status")

    def test_a_stray_hello_reply_is_passed_over(self):
        from spv.wire import MAGIC

        junk_cookie = MAGIC + bytes([MsgType.COOKIE]) + b"short"
        junk_hello = MAGIC + bytes([MsgType.SERVER_HELLO]) + os.urandom(400)

        class Strays(MemorySocket):
            def send(self, frame):
                kind = peek_type(frame)
                if kind == MsgType.CLIENT_HELLO:
                    self.inbox.append(junk_cookie)
                if kind == MsgType.HELLO_COOKIE:
                    self.inbox.append(junk_hello)
                return super().send(frame)

        eng = Engine(Net(), catalog=[NODE], resolve=lambda h: "192.0.2.1", make_socket=lambda: Strays(biller=self.biller))
        self.addCleanup(eng.disconnect)
        t = time.monotonic()
        eng.connect("FI")
        self.assertEqual(wait_for(eng, {"on", "error"})["state"], "on")
        self.assertLess(time.monotonic() - t, 3.0)

    def test_busy_waits_are_bounded_in_all(self):
        from spv.wire import pack_busy
        from spv_engine import core

        class AlwaysBusy:
            def __init__(self):
                self.t = None

            def settimeout(self, t):
                self.t = t

            def send(self, frame):
                self.reply = pack_busy(b"c" * 16, 150)

            def recv(self, n):
                r, self.reply = getattr(self, "reply", None), None
                if r is None:
                    time.sleep(min(self.t or 0.01, 0.01))
                    raise socket.timeout()
                return r

        for name, v in (("HELLO_TIMEOUT", 0.3), ("BUSY_MAX", 0.4), ("RESEND_EVERY", 0.1)):
            self.addCleanup(setattr, core, name, getattr(core, name))
            setattr(core, name, v)
        t = time.monotonic()
        done = []
        th = threading.Thread(target=lambda: done.append(core._exchange(AlwaysBusy(), b"x", (MsgType.SERVER_HELLO,), threading.Event(), cookie=b"c" * 16)), daemon=True)
        th.start()
        th.join(3)
        self.assertEqual(done, [None])
        took = time.monotonic() - t
        self.assertGreaterEqual(took, 0.4, "the BUSY waits were waited")
        self.assertLess(took, 0.3 + 0.4 + 0.5)

    def test_there_is_no_bill_while_there_is_no_session_and_connect_says_it(self):
        self.assertIn("billing", self.engine.connect("FI"))
        self.billing()
        wait_for(self.engine, {"on"})
        self.engine.disconnect()
        self.assertIsNone(self.engine.snapshot()["billing"])
        self.assertIn("billing", self.engine.disconnect())


class EngineCreditStatus(unittest.TestCase):
    """The status says which credit it is about and whether this session's
    node has answered for it; the meter keeps it current; answers are matched to their question."""

    setUp = EngineBilling.setUp
    billing = EngineBilling.billing
    fast_pings = EngineBillingResends.fast_pings

    def test_the_status_names_its_credit_and_says_when_the_node_has_answered_for_it(self):
        from spv import billing as bl

        self.fast_pings()
        secret = os.urandom(32)
        self.biller.store.redeem(b"\x0a" * 48, bl.credit_id(secret), 8 << 30)
        self.engine = Engine(Net(), catalog=[NODE], resolve=lambda h: "192.0.2.1",
                             make_socket=lambda: MemorySocket(biller=self.biller, drop=[MsgType.CREDIT_USE]))
        self.addCleanup(self.engine.disconnect)
        self.engine.set_credit(secret)
        self.engine.connect("FI")
        first = self.billing(lambda b: b is not None)
        if first["known"] is False:
            self.assertEqual(first["creditId"], bl.credit_id(secret).hex())
        b = self.billing(lambda b: b is not None and b["known"], t=5.0)
        self.assertEqual((b["state"], b["bytesLeft"], b["creditId"]), ("ok", 8 << 30, bl.credit_id(secret).hex()))

    def test_a_new_session_shows_no_bill_until_its_own_has_come(self):
        from spv import billing as bl
        from spv_engine.core import ClientBilling

        c = ClientBilling()
        for p in bl.pack_bill_info(10**9, 1, 9, json.loads((Path(__file__).parent / "vectors" / "billing.json").read_text())["payCode"]):
            c.on_frame(MsgType.BILL_INFO, p)
        c.new_session()
        self.assertIsNone(c.as_json(), "the last session's bill is not this one's")

    def test_an_answer_about_another_credit_changes_nothing(self):
        from spv import billing as bl
        from spv_engine.core import ClientBilling

        c = ClientBilling()
        c.new_session()
        c.secret = os.urandom(32)
        c.on_frame(MsgType.CREDIT, bl.pack_credit("ok", 9 << 30, None, "use", credit_id=bl.credit_id(os.urandom(32))))
        self.assertEqual((c.state, c.use_answered), ("none", False))
        c.on_frame(MsgType.CREDIT, bl.pack_credit("ok", 3 << 30, None, "meter", credit_id=bl.credit_id(c.secret)))
        self.assertEqual((c.state, c.bytes_left, c.use_answered), ("ok", 3 << 30, True))

    def test_the_meter_keeps_the_bytes_left_current_during_a_session(self):
        from spv import billing as bl

        self.fast_pings()
        secret = os.urandom(32)
        cid = bl.credit_id(secret)
        self.biller.store.redeem(b"\x0b" * 48, cid, 8 << 30)
        self.engine.set_credit(secret)
        self.engine.connect("FI")
        self.billing(lambda b: b is not None and b["known"])
        self.biller.store.debit(cid, 5 << 30)  # used meanwhile
        b = self.billing(lambda b: b is not None and b["bytesLeft"] == 3 << 30, t=3.0)
        self.assertEqual(b["bytesLeft"], 3 << 30)

    def test_the_same_credit_handed_over_again_is_not_sent_again(self):
        from spv import billing as bl

        secret = os.urandom(32)
        self.biller.store.redeem(b"\x0c" * 48, bl.credit_id(secret), 1 << 30)
        socks = []
        self.engine = Engine(Net(), catalog=[NODE], resolve=lambda h: "192.0.2.1",
                             make_socket=lambda: socks.append(MemorySocket(biller=self.biller)) or socks[-1])
        self.addCleanup(self.engine.disconnect)
        self.engine.set_credit(secret)
        self.engine.connect("FI")
        self.billing(lambda b: b is not None and b["known"])
        n = socks[-1].sent.count(MsgType.CREDIT_USE)
        for _ in range(5):
            self.engine.set_credit(secret)
        self.assertEqual(socks[-1].sent.count(MsgType.CREDIT_USE), n)

    def test_the_engine_answers_the_nodes_roaming_challenge(self):
        self.fast_pings()
        socks = []
        self.engine = Engine(Net(), catalog=[NODE], resolve=lambda h: "192.0.2.1",
                             make_socket=lambda: socks.append(MemorySocket(biller=self.biller)) or socks[-1])
        self.addCleanup(self.engine.disconnect)
        self.engine.connect("FI")
        wait_for(self.engine, {"on"})
        sock = socks[-1]
        sock.addr = ("198.51.100.20", 41000)  # the NAT moved us
        end = time.monotonic() + 3
        sess = None
        while time.monotonic() < end:
            sess = next(iter(sock.node.by_sid.values()), None)
            if sess is not None and sess.addr == sock.addr:
                break
            time.sleep(0.05)
        self.assertEqual(sess.addr, sock.addr)

    def test_a_second_cookie_during_the_hello_does_not_replace_the_first(self):
        from spv.wire import pack_cookie

        class SecondCookie(MemorySocket):
            def send(self, frame):
                got = super().send(frame)
                if peek_type(frame) == MsgType.HELLO_COOKIE:
                    self.inbox.insert(0, pack_cookie(os.urandom(16)))  # forged, ahead of the real answer
                return got

        eng = Engine(Net(), catalog=[NODE], resolve=lambda h: "192.0.2.1", make_socket=lambda: SecondCookie(biller=self.biller))
        self.addCleanup(eng.disconnect)
        eng.connect("FI")
        self.assertEqual(wait_for(eng, {"on", "error"})["state"], "on")
