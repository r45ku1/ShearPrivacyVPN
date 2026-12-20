"""Writes tests/vectors/rpt3.json: one recorded RPT v3 exchange for other ports to check against.

  python tools/make_vectors.py
"""

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from spv import handshake as hs  # noqa: E402
from spv.elgamal import generate_keypair  # noqa: E402
from spv.wire import MsgType  # noqa: E402

k = generate_keypair()
p = hs.build_client_hello(k.public)
r = hs.node_complete_hello(k, p.frame, bytes.fromhex("0102030405060708"), hs.TunnelParams("10.77.0.2", "10.77.0.1", 1380))
c, params = hs.client_finish_hello(p, r.reply)
v = {
    "about": "One recorded RPT v3 exchange (docs/PROTOCOL.md). A port checks: as a node, node_private opens "
             "client_hello and finds client_nonce; as a client, client_nonce + client_pub + client_eph_private "
             "finish server_hello to key_c2n / key_n2c and the tunnel parameters; key_c2n opens data_c2n and "
             "ping_c2n, key_n2c opens pong_n2c and data_n2c.",
    "node_private": k.export().hex(),
    "node_public": k.public.export().hex(),
    "client_hello": p.frame.hex(),
    "client_nonce": p.client_nonce.hex(),
    "client_pub": p.client_pub.hex(),
    "client_eph_private": p.eph.private_bytes_raw().hex(),
    "server_hello": r.reply.hex(),
    "session_id": c.session_id.hex(),
    "key_c2n": c.key_out.hex(),
    "key_n2c": c.key_in.hex(),
    "vpn_ip": params.vpn_ip, "gateway_ip": params.gateway_ip, "mtu": params.mtu,
    "data_c2n": c.seal(MsgType.DATA, bytes.fromhex("4500001c0000000040110000")).hex(),
    "data_c2n_payload": "4500001c0000000040110000",
    "ping_c2n": c.seal(MsgType.PING, b"").hex(),
    "pong_n2c": r.crypto.seal(MsgType.PONG, b"").hex(),
    "data_n2c": r.crypto.seal(MsgType.DATA, bytes.fromhex("45000014")).hex(),
    "data_n2c_payload": "45000014",
}
out = Path(__file__).resolve().parents[1] / "tests" / "vectors" / "rpt3.json"
out.write_text(json.dumps(v, indent=1) + "\n", encoding="utf-8", newline="\n")
print("wrote", out)
