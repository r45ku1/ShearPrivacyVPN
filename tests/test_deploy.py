"""The node's network script (deploy/spv-node-net): what it opens, and that down takes it back."""

import re
import unittest
from pathlib import Path

SCRIPT = (Path(__file__).resolve().parent.parent / "deploy" / "spv-node-net").read_text(encoding="utf-8")


def section(name: str) -> str:
    m = re.search(rf"^{name}\)\n(.*?)^  ;;", SCRIPT, re.S | re.M)
    assert m, name
    return m.group(1)


class NodeNet(unittest.TestCase):
    def test_the_tunnel_is_never_a_trusted_interface(self):
        self.assertNotIn("trusted", SCRIPT)

    def test_from_the_tunnel_the_host_answers_dns_on_the_gateway_and_nothing_else(self):
        up = section("up")
        for branch in up.split("else"):
            self.assertIn('iifname "$TUN" ip daddr $GWIP udp dport 53 accept', branch)
            self.assertIn('iifname "$TUN" ip daddr $GWIP tcp dport 53 accept', branch)
            self.assertIn('iifname "$TUN" drop', branch)
            # A tunnel address arriving on any other interface is forged.
            self.assertIn('iifname != "$TUN" ip saddr $NET drop', branch)

    def test_down_takes_back_every_firewalld_change(self):
        up, down = section("up"), section("down")
        added = re.findall(r"--add-([a-z-]+)=(\"[^\"]*\"|\S+)", up)
        removed = re.findall(r"--remove-([a-z-]+)=(\"[^\"]*\"|\S+)", down)
        self.assertTrue(added)
        self.assertEqual(sorted(added), sorted(removed))
        self.assertIn("nft delete table inet shear_privacy_vpn_guard", down)
        self.assertNotIn("--permanent", SCRIPT)


if __name__ == "__main__":
    unittest.main()
