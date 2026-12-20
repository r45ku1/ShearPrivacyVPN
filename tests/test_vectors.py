import json
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from spv.elgamal import ElGamalPrivateKey
from spv.handshake import ClientPending, client_finish_hello, open_hybrid
from spv.session import SessionCrypto
from spv.wire import MsgType, parse_client_hello

V = json.loads((Path(__file__).parent / "vectors" / "rpt3.json").read_text())
h = bytes.fromhex


class Vectors(unittest.TestCase):
    def test_node_opens_the_recorded_hello(self):
        key = ElGamalPrivateKey.import_bytes(h(V["node_private"]))
        _, _, hybrid, _ = parse_client_hello(h(V["client_hello"]))
        self.assertEqual(open_hybrid(key, hybrid)[:32], h(V["client_nonce"]))

    def test_client_finishes_to_the_recorded_keys(self):
        pending = ClientPending(h(V["client_hello"]), h(V["client_nonce"]), h(V["client_pub"]),
                                X25519PrivateKey.from_private_bytes(h(V["client_eph_private"])))
        c, params = client_finish_hello(pending, h(V["server_hello"]))
        self.assertEqual((c.key_out.hex(), c.key_in.hex()), (V["key_c2n"], V["key_n2c"]))
        self.assertEqual((params.vpn_ip, params.gateway_ip, params.mtu), (V["vpn_ip"], V["gateway_ip"], V["mtu"]))

    def test_recorded_frames_open(self):
        sid = h(V["session_id"])
        node = SessionCrypto(sid, key_out=h(V["key_n2c"]), key_in=h(V["key_c2n"]))
        client = SessionCrypto(sid, key_out=h(V["key_c2n"]), key_in=h(V["key_n2c"]))
        self.assertEqual(node.open(h(V["data_c2n"])), (MsgType.DATA, h(V["data_c2n_payload"])))
        self.assertEqual(node.open(h(V["ping_c2n"])), (MsgType.PING, b""))
        self.assertEqual(client.open(h(V["pong_n2c"])), (MsgType.PONG, b""))
        self.assertEqual(client.open(h(V["data_n2c"])), (MsgType.DATA, h(V["data_n2c_payload"])))


if __name__ == "__main__":
    unittest.main()
