import os
import unittest

from spv.elgamal import generate_keypair
from spv.handshake import HandshakeError, TunnelParams, build_client_hello, client_finish_hello, node_complete_hello
from spv.session import ReplayWindow
from spv.wire import MsgType, WireError, pack_session, parse_client_hello

KEY = generate_keypair()
OTHER = generate_keypair()
PARAMS = TunnelParams("10.77.0.2", "10.77.0.1", 1380)


def pair():
    p = build_client_hello(KEY.public)
    r = node_complete_hello(KEY, p.frame, os.urandom(8), PARAMS)
    c, params = client_finish_hello(p, r.reply)
    return c, r.crypto, params


class Handshake(unittest.TestCase):
    def test_round_trip_both_ways(self):
        c, n, params = pair()
        self.assertEqual(params, PARAMS)
        self.assertEqual(n.open(c.seal(MsgType.DATA, b"up")), (MsgType.DATA, b"up"))
        self.assertEqual(c.open(n.seal(MsgType.DATA, b"down")), (MsgType.DATA, b"down"))

    def test_hello_to_another_node_fails(self):
        p = build_client_hello(OTHER.public)
        with self.assertRaises(HandshakeError):
            node_complete_hello(KEY, p.frame, os.urandom(8), PARAMS)

    def test_impostor_reply_is_refused(self):
        p = build_client_hello(KEY.public)
        # An impostor cannot read the hello, so it answers a hello of its own making.
        q = build_client_hello(OTHER.public)
        fake = node_complete_hello(OTHER, q.frame, os.urandom(8), PARAMS)
        with self.assertRaises(HandshakeError):
            client_finish_hello(p, fake.reply)

    def test_tampered_hello_is_refused(self):
        p = build_client_hello(KEY.public)
        bad = bytearray(p.frame)
        bad[40] ^= 1
        with self.assertRaises(HandshakeError):
            node_complete_hello(KEY, bytes(bad), os.urandom(8), PARAMS)

    def test_trailing_bytes_are_refused(self):
        p = build_client_hello(KEY.public)
        with self.assertRaises(WireError):
            parse_client_hello(p.frame + b"x")

    def test_device_key_is_fresh_each_session(self):
        a = build_client_hello(KEY.public)
        b = build_client_hello(KEY.public)
        self.assertNotEqual(a.client_pub, b.client_pub)

    def test_forward_secrecy_keys_differ_per_session(self):
        c1, _, _ = pair()
        c2, _, _ = pair()
        self.assertNotEqual(c1.seal(MsgType.DATA, b"x")[5:13], c2.seal(MsgType.DATA, b"x")[5:13])


class Sessions(unittest.TestCase):
    def test_replay_is_refused(self):
        c, n, _ = pair()
        f = c.seal(MsgType.DATA, b"once")
        self.assertIsNotNone(n.open(f))
        self.assertIsNone(n.open(f))

    def test_reflection_is_refused(self):
        c, _, _ = pair()
        # A frame the client sent, bounced back at it, does not open (one key per direction).
        self.assertIsNone(c.open(c.seal(MsgType.DATA, b"mine")))

    def test_type_is_bound(self):
        c, n, _ = pair()
        f = bytearray(c.seal(MsgType.PING, b""))
        f[4] = MsgType.BYE
        self.assertIsNone(n.open(bytes(f)))

    def test_unsealed_frame_is_refused(self):
        _, n, _ = pair()
        forged = pack_session(MsgType.BYE, n.session_id, 99, os.urandom(12), os.urandom(16))
        self.assertIsNone(n.open(forged))

    def test_out_of_order_inside_window_opens(self):
        c, n, _ = pair()
        frames = [c.seal(MsgType.DATA, bytes([i])) for i in range(10)]
        for f in reversed(frames):
            self.assertIsNotNone(n.open(f))


class Window(unittest.TestCase):
    def test_window(self):
        w = ReplayWindow(size=8)
        for c in (1, 3, 2, 10):
            self.assertTrue(w.check(c))
            w.record(c)
        self.assertFalse(w.check(3))
        self.assertFalse(w.check(2))  # 10 - 2 = 8: outside the window
        self.assertTrue(w.check(5))
        self.assertFalse(w.check(0))
        w.record(100)
        self.assertFalse(w.check(10))
        self.assertTrue(w.check(99))


if __name__ == "__main__":
    unittest.main()
