"""The engine against a node in memory: a failed network setup, a lost link, a clean stop."""

import os
import socket
import threading
import time
import unittest

from spv.elgamal import generate_keypair
from spv.nodes import NodeEntry
from spv.wire import MsgType, peek_type
from spv_engine.core import Engine
from spv_node.server import Node

KEY = generate_keypair()
NODE = NodeEntry("FI", "Finland", "node.test", 44044, KEY.public.export().hex())


class MemorySocket:
    """A UDP socket whose far end is a real node (spv_node.server.Node) in memory."""

    def __init__(self, answer=True):
        self.answer = answer
        self.node = Node(KEY, "10.77.0.0/24", 1380)
        self.inbox: list[bytes] = []
        self.timeout = None
        self.closed = False
        self.sent: list[int] = []

    def connect(self, addr):
        pass

    def settimeout(self, t):
        self.timeout = t

    def send(self, frame):
        self.sent.append(peek_type(frame))
        if self.answer:
            self.node.on_udp(frame, ("192.0.2.1", 40000), lambda f, a: self.inbox.append(f), lambda p: None)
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
        self.assertEqual(st["error"], "The Finland node did not answer.")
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

    def test_only_finland(self):
        self.assertEqual(make(Net()).connect("SE")["state"], "error")


if __name__ == "__main__":
    unittest.main()
