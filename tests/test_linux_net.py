"""The Linux leak guard and network steps, with a recording runner (no root, no nft)."""

import tempfile
import unittest
from pathlib import Path

from spv.handshake import TunnelParams
from spv_engine import linux_net as ln
from spv_engine import leaks

NODE, PORT = "198.51.100.20", 44044
PARAMS = TunnelParams("10.77.0.2", "10.77.0.1", 1380)


class Rec:
    def __init__(self):
        self.calls = []

    def __call__(self, *args, check=True, input=None):
        self.calls.append((list(args), input))
        if args[:4] == ("ip", "-4", "route", "get"):
            return f"{args[4]} via 192.0.2.1 dev eth0 src 192.0.2.9"
        return ""

    def nft_loads(self):
        return [inp for a, inp in self.calls if a[:2] == ["nft", "-f"]]

    def deletes(self):
        return [a for a, _ in self.calls if a[:3] == ["nft", "delete", "table"]]


class FakeTun:
    def close(self):
        pass


def make(tmp, rec):
    resolv = Path(tmp) / "resolv.conf"
    resolv.write_text("nameserver 192.0.2.53\n")
    net = ln.LinuxNet(resolv=resolv, state=Path(tmp) / "state", runner=rec, open_tun=lambda name: FakeTun())
    return net, resolv


class Guard(unittest.TestCase):
    def test_reconnect_with_the_same_guard_does_not_reload_it(self):
        with tempfile.TemporaryDirectory() as tmp:
            rec = Rec()
            net, _ = make(tmp, rec)
            net.apply(PARAMS, NODE, PORT, False)
            net.apply(PARAMS, NODE, PORT, False)
            self.assertEqual(len(rec.nft_loads()), 1)
            self.assertEqual(rec.deletes(), [])

    def test_a_changed_guard_is_replaced_in_one_transaction(self):
        with tempfile.TemporaryDirectory() as tmp:
            rec = Rec()
            net, _ = make(tmp, rec)
            net.apply(PARAMS, NODE, PORT, False)
            net.apply(PARAMS, NODE, PORT, True)
            loads = rec.nft_loads()
            self.assertEqual(len(loads), 2)
            self.assertEqual(rec.deletes(), [])  # never a moment without the guard
            for text in loads:
                lines = text.splitlines()
                self.assertEqual(lines[0], f"add table inet {ln.TABLE}")
                self.assertEqual(lines[1], f"flush table inet {ln.TABLE}")
                self.assertTrue(lines[2].startswith(f"table inet {ln.TABLE} {{"))
            self.assertIn("    drop", loads[1].splitlines())

    def test_a_failed_dns_put_back_still_takes_down_the_device_and_the_guard(self):
        with tempfile.TemporaryDirectory() as tmp:
            rec = Rec()
            net, _ = make(tmp, rec)
            net.apply(PARAMS, NODE, PORT, True)
            def broken():
                raise OSError("read-only file system")
            net._dns_down = broken
            with self.assertRaises(OSError):
                net.revert()  # the failure is still said
            self.assertIn(["ip", "link", "del", net.tun_name], [a for a, _ in rec.calls])
            self.assertEqual(rec.deletes(), [["nft", "delete", "table", "inet", ln.TABLE]])
            self.assertIsNone(net.tun)

    def test_cleanup_stale_takes_back_what_a_crash_left(self):
        with tempfile.TemporaryDirectory() as tmp:
            rec = Rec()
            net, resolv = make(tmp, rec)
            net.apply(PARAMS, NODE, PORT, True)  # file-mode DNS on this fake system
            self.assertIn("10.77.0.1", resolv.read_text())
            # The process dies here. A new one starts:
            rec2 = Rec()
            fresh, _ = ln.LinuxNet(resolv=resolv, state=Path(tmp) / "state", runner=rec2), None
            fresh.cleanup_stale()
            self.assertEqual(rec2.deletes(), [["nft", "delete", "table", "inet", ln.TABLE]])
            self.assertIn(["ip", "link", "del", "spvc0"], [a for a, _ in rec2.calls])
            self.assertEqual(resolv.read_text(), "nameserver 192.0.2.53\n")

    def test_doh_mdns_and_llmnr_cannot_leave_outside_the_tunnel(self):
        rules = ln.LinuxNet(runner=Rec()).guard_rules(NODE, PORT, False)
        tun_accept = rules.index('oifname "spvc0" accept')
        for proto in ("tcp", "udp"):
            line = f"ip daddr {{ {', '.join(leaks.DOH_RESOLVERS_V4)} }} {proto} dport 443 drop"
            self.assertIn(line, rules)
            self.assertGreater(rules.index(line), tun_accept)  # DoH inside the tunnel is fine
        self.assertIn("udp dport { 5353, 5355 } drop", rules)
        self.assertIn("1.1.1.1", leaks.DOH_RESOLVERS_V4)
        self.assertIn("8.8.8.8", leaks.DOH_RESOLVERS_V4)
        self.assertIn("9.9.9.9", leaks.DOH_RESOLVERS_V4)


if __name__ == "__main__":
    unittest.main()
