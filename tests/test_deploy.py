"""The node's network script (deploy/spv-node-net): what it opens, and that down takes it back."""

import os
import re
import shutil
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = (ROOT / "deploy" / "spv-node-net").read_text(encoding="utf-8")


def section(name: str) -> str:
    m = re.search(rf"^{name}\)\n(.*?)^  ;;", SCRIPT, re.S | re.M)
    assert m, name
    return m.group(1)


class NodeNet(unittest.TestCase):
    def test_the_tunnel_is_never_a_trusted_interface(self):
        self.assertNotIn("trusted", SCRIPT)

    def test_from_the_tunnel_the_host_answers_dns_on_the_gateway_and_nothing_else(self):
        up = section("up")
        branches = [up.split(t, 1)[1].split("NFT", 1)[0] for t in ("table inet shear_privacy_vpn_guard", "table ip shear_privacy_vpn {")]
        for branch in branches:
            self.assertIn('iifname "$TUN" ip daddr $GWIP udp dport 53 accept', branch)
            self.assertIn('iifname "$TUN" ip daddr $GWIP tcp dport 53 accept', branch)
            self.assertIn('iifname "$TUN" drop', branch)
            # A tunnel address arriving on any other interface is forged.
            self.assertIn('iifname != "$TUN" ip saddr $NET drop', branch)
            # Nobody else uses the gateway's resolver, and nothing outside opens a connection
            # into the tunnel (it would cost the client its credit).
            self.assertIn('iifname != "$TUN" ip daddr $GWIP drop', branch)
            self.assertIn('oifname "$TUN" ct state established,related accept', branch)
            self.assertIn('oifname "$TUN" drop', branch)

    def test_down_takes_back_every_firewalld_change(self):
        up, down = section("up"), section("down")
        added = re.findall(r"--add-([a-z-]+)=(\"[^\"]*\"|\S+)", up)
        removed = re.findall(r"--remove-([a-z-]+)=(\"[^\"]*\"|\S+)", down)
        self.assertTrue(added)
        self.assertEqual(sorted(added), sorted(removed))
        self.assertIn("nft delete table inet shear_privacy_vpn_guard", down)
        self.assertNotIn("--permanent", SCRIPT)


DEPLOY = Path(__file__).resolve().parent.parent / "deploy"


def unit(name: str) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for line in (DEPLOY / name).read_text(encoding="utf-8").splitlines():
        if "=" in line and not line.startswith("#"):
            k, v = line.split("=", 1)
            out.setdefault(k.strip(), []).append(v.strip())
    return out


class Billing(unittest.TestCase):
    """The node bills from a runtime config that is never in the repo."""

    def test_the_node_bills_from_its_runtime_config_and_starts_after_the_chain_view(self):
        u = unit("shear-privacy-vpn-node.service")
        self.assertIn("--billing /etc/shear-privacy-vpn/billing.json", u["ExecStart"][0])
        self.assertIn("shear-privacy-vpn-chain-view.service", " ".join(u["After"]))

    def test_the_chain_view_writes_nothing_logs_nothing_and_its_socket_is_the_nodes_only(self):
        u = unit("shear-privacy-vpn-chain-view.service")
        self.assertIn("chain_view.mjs --config ${CREDENTIALS_DIRECTORY}/chain-view.json", u["ExecStart"][0])
        self.assertIn("chain-view.json:/etc/shear-privacy-vpn/chain-view.json", u["LoadCredential"])
        self.assertEqual(u["ProtectSystem"], ["strict"])
        self.assertEqual(u["StandardOutput"], ["null"])
        # Its own user; the folder and socket are shared with the node by group only.
        self.assertEqual((u["User"], u["Group"]), (["spv-chain"], ["spv-chain"]))
        self.assertEqual(u["RuntimeDirectoryMode"], ["0750"])
        self.assertEqual(unit("shear-privacy-vpn-node.service")["SupplementaryGroups"], ["spv-chain"])
        self.assertNotIn("StateDirectory", u)
        self.assertNotIn("ReadWritePaths", u)
        self.assertNotIn("WantedBy", u)  # started with the node, not on its own at boot

    def test_both_units_are_confined_as_far_as_they_can_be(self):
        common = {"ProtectKernelLogs": ["yes"], "LockPersonality": ["yes"], "RestrictNamespaces": ["yes"],
                  "RestrictRealtime": ["yes"], "RestrictSUIDSGID": ["yes"], "SystemCallArchitectures": ["native"],
                  "NoNewPrivileges": ["yes"], "ProtectKernelModules": ["yes"], "ProtectControlGroups": ["yes"]}
        node = unit("shear-privacy-vpn-node.service")
        view = unit("shear-privacy-vpn-chain-view.service")
        for name, u in (("node", node), ("chain view", view)):
            for k, v in common.items():
                self.assertEqual(u.get(k), v, f"{name}: {k}")
        self.assertEqual(node["CapabilityBoundingSet"], ["CAP_NET_ADMIN CAP_NET_BIND_SERVICE"])  # the TUN, and DNS on 53
        self.assertEqual(node["RestrictAddressFamilies"], ["AF_UNIX AF_INET AF_NETLINK"])  # netlink: ip -4 addr
        for name, u in (("node", node), ("chain view", view)):
            for k, v in {"ProtectKernelTunables": ["yes"], "SystemCallFilter": ["@system-service"],
                         "ProtectProc": ["invisible"], "ProtectClock": ["yes"], "ProtectHostname": ["yes"]}.items():
                self.assertEqual(u.get(k), v, f"{name}: {k}")
        self.assertEqual(view["CapabilityBoundingSet"], [""])
        self.assertEqual(view["ProtectHome"], ["yes"])  # it reads its own copy of the Shear code under /opt
        self.assertNotIn("MemoryDenyWriteExecute", view)  # Node.js compiles code at run time

    def test_the_examples_hold_no_pay_code_address_or_private_path(self):
        import json
        import re

        for name in ("billing.example.json", "chain-view.example.json"):
            text = (DEPLOY / name).read_text(encoding="utf-8")
            json.loads(text)
            self.assertNotRegex(text, r"she1[02-9ac-hj-np-z]{20}")
            self.assertNotRegex(text, r"\b\d{1,3}(\.\d{1,3}){3}\b")
            self.assertNotIn("/root", text)
        cv = json.loads((DEPLOY / "chain-view.example.json").read_text(encoding="utf-8"))
        bl = json.loads((DEPLOY / "billing.example.json").read_text(encoding="utf-8"))
        self.assertEqual(bl["chainView"], cv["socket"])
        self.assertTrue(cv["socket"].startswith("/run/shear-privacy-vpn-chain/"))
        self.assertEqual(bl["rate"], 10**9)  # 0.01 SHE per GiB


def sh_path(p: Path) -> str:
    """[p] as the POSIX shell names it (C:\\x is /c/x in Git Bash)."""
    if p.drive and len(p.drive) == 2:
        return "/" + p.drive[0].lower() + p.as_posix()[2:]
    return str(p)


class NodeNetDownTakesBackWhatUpDid(unittest.TestCase):
    """down takes back the interface, port and rules up made, even when node.env changed in
    between (a restart after an edit leaves nothing behind)."""

    def test_up_records_its_names_before_anything_changes(self):
        up, down = section("up"), section("down")
        self.assertLess(up.index('> "$RUN/used"'), up.index("ip tuntap add"))
        # down reads what up used before node.env's names are checked or anything is taken back
        self.assertLess(SCRIPT.index('< "$RUN/used"'), SCRIPT.index("names_ok() {"))
        self.assertIn("names_ok || NAMES=no", down)
        self.assertLess(down.index("names_ok || NAMES=no"), down.index("nft delete"))

    @unittest.skipUnless(shutil.which("sh"), "a POSIX shell")
    def test_down_after_node_env_changed_takes_back_the_old_names(self):
        import subprocess
        import tempfile

        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            fake = tdp / "bin"
            fake.mkdir()
            log = tdp / "log"
            for tool in ("id", "ip", "sysctl", "nft", "firewall-cmd"):
                f = fake / tool
                body = 'echo "$0 $*" >> "$SPV_TEST_LOG"\n'
                if tool == "sysctl":
                    body += '[ "$1" = -n ] && echo 1\n'
                if tool == "ip":
                    body += '[ "$2" = show ] && exit 0\n'
                f.write_text("#!/bin/sh\n" + body + "exit 0\n", encoding="utf-8", newline="\n")
                f.chmod(0o755)
            sh = shutil.which("sh")

            def run(action, tun, port):
                env = dict(os.environ, PATH=str(fake) + os.pathsep + os.environ.get("PATH", ""),
                           SPV_TEST_LOG=str(log), SPV_RUN=sh_path(tdp / "run"), SPV_TUN=tun, SPV_PORT=port)
                return subprocess.run([sh, str(ROOT / "deploy" / "spv-node-net"), action], env=env,
                                      capture_output=True, text=True, timeout=60)

            self.assertEqual(run("up", "spvold", "44044").returncode, 0)
            log.write_text("", encoding="utf-8")
            r = run("down", "spvnew", "5555")
            self.assertEqual(r.returncode, 0, r.stderr)
            text = log.read_text(encoding="utf-8")
            self.assertIn("link del spvold", text)
            self.assertIn("--remove-port=44044/udp", text)
            self.assertIn("--remove-interface=spvold", text)
            self.assertNotIn("spvnew", text)
            self.assertNotIn("5555", text)

            # node.env is broken by the time the node stops: down still takes back what up did.
            self.assertEqual(run("up", "spvold", "44044").returncode, 0)
            log.write_text("", encoding="utf-8")
            r = run("down", "bad name!", "not-a-port")
            self.assertEqual(r.returncode, 0, r.stderr)
            text = log.read_text(encoding="utf-8")
            self.assertIn("link del spvold", text)
            self.assertIn("net.ipv4.ip_forward=1", text, "forwarding put back as it was")
            self.assertFalse((tdp / "run").exists())

            # A record a down never took back is kept: forwarding is put back as it was first.
            (tdp / "run").mkdir()
            (tdp / "run" / "ip_forward").write_text("0\n", encoding="utf-8")
            self.assertEqual(run("up", "spvold", "44044").returncode, 0)
            self.assertEqual((tdp / "run" / "ip_forward").read_text(encoding="utf-8").strip(), "0")
            log.write_text("", encoding="utf-8")
            self.assertEqual(run("down", "spvold", "44044").returncode, 0)
            self.assertIn("net.ipv4.ip_forward=0", log.read_text(encoding="utf-8"))

    def test_the_run_folder_down_removes_is_a_plain_absolute_path(self):
        # Checked in the script's text only: never by running a removal on a real path.
        self.assertIn('case "$RUN" in /?*) ;; *) echo "spv-node-net: bad SPV_RUN" >&2; exit 2 ;; esac', SCRIPT)
        self.assertIn('case "$RUN" in *[!A-Za-z0-9/_.-]*|*..*) echo "spv-node-net: bad SPV_RUN" >&2; exit 2 ;; esac', SCRIPT)
        self.assertLess(SCRIPT.index("bad SPV_RUN"), SCRIPT.index('rm -rf "$RUN"'))

    def test_the_first_start_makes_the_store_as_the_nodes_user_and_later_ones_never(self):
        u = unit("shear-privacy-vpn-node.service")
        cmd = u["ExecStart"][0]
        self.assertTrue(cmd.endswith(" $SPV_BILLING_INIT"), "unbraced: unset, it is no argument")
        self.assertNotIn("--billing-init", cmd)
        self.assertNotIn("SPV_BILLING_INIT", u["Environment"][0])

    def test_names_that_are_not_names_are_refused(self):
        self.assertIn("bad SPV_TUN", SCRIPT)
        self.assertIn("bad SPV_PORT", SCRIPT)


class ChainViewCopy(unittest.TestCase):
    """The chain view loads its own copy of the Shear code, owned and writable by root only."""

    def test_the_copy_is_roots_only_and_leaves_the_checkout_alone(self):
        script = (DEPLOY / "install-shear-copy").read_text(encoding="utf-8")
        self.assertIn('DST="${2:-/opt/shear-privacy-vpn/shear}"', script)
        self.assertIn("chown -R root:root", script)
        self.assertIn("go-w", script)
        self.assertIn("-type l", script)  # no symlinks in the copy
        self.assertNotRegex(script, r'(chown|chmod|rm)[^\n]*"\$SRC')  # the operator's checkout is only read
        cfg = (DEPLOY / "chain-view.example.json").read_text(encoding="utf-8")
        self.assertIn('"/opt/shear-privacy-vpn/shear"', cfg)


class NodeNetGuards(unittest.TestCase):
    """Nothing on the host sends into the tunnel but the resolver; the tunnel never reaches a
    private network; forwarding opens for the tunnel only; down undoes a part-way up."""

    def test_only_the_resolvers_answers_leave_the_host_into_the_tunnel(self):
        up = section("up")
        for table in ("table inet shear_privacy_vpn_guard", "table ip shear_privacy_vpn"):
            body = up.split(table, 1)[1].split("NFT", 1)[0]
            out = body.split("chain output", 1)[1].split("}", 2)
            text = "}".join(out[:2])
            self.assertIn("type filter hook output", text, table)
            self.assertIn('oifname "$TUN" ip saddr $GWIP udp sport 53 accept', text)
            self.assertIn('oifname "$TUN" ip saddr $GWIP tcp sport 53 accept', text)
            self.assertIn('oifname "$TUN" drop', text)
            fwd = body.split("chain forward", 1)[1].split("chain output", 1)[0]
            self.assertIn('iifname "$TUN" ip daddr $PRIVATE drop', fwd)
            self.assertIn('iifname "$TUN" ct state invalid drop', fwd)
            self.assertIn("$OTHERS", fwd)
            if "iifname \"$TUN\" accept" in fwd:
                self.assertLess(fwd.index("$PRIVATE drop"), fwd.index('iifname "$TUN" accept'))
        for net in ("10.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "127.0.0.0/8"):
            self.assertIn(net, SCRIPT)
        self.assertIn('OTHERS="iifname != \\"$TUN\\" oifname != \\"$TUN\\" drop"', SCRIPT)

    def test_what_to_take_back_is_written_before_anything_changes_and_down_takes_back_all(self):
        up, down = section("up"), section("down")
        self.assertLess(up.index('> "$RUN/backend"'), up.index("ip tuntap add"))
        self.assertLess(up.index('> "$RUN/backend"'), up.index("sysctl -q -w"))
        self.assertIn("nft delete table inet shear_privacy_vpn_guard", down)
        self.assertIn("nft delete table ip shear_privacy_vpn", down)
        self.assertNotIn("else", down.split("ip link del", 1)[0].split("if [", 1)[0])

    def test_the_gateway_is_the_nodes_and_the_tun_is_the_node_users(self):
        self.assertNotIn("SPV_GW", SCRIPT)
        self.assertIn('ip tuntap add dev "$TUN" mode tun user "$NODE_USER"', SCRIPT)
        u = unit("shear-privacy-vpn-node.service")
        cmd = u["ExecStart"][0]
        for flag in ("--tun ${SPV_TUN}", "--net ${SPV_NET}", "--mtu ${SPV_MTU}"):
            self.assertIn(flag, cmd)
        self.assertIn("SPV_NET=10.77.0.0/24", u["Environment"][0])

    def test_the_node_runs_as_its_own_user(self):
        u = unit("shear-privacy-vpn-node.service")
        self.assertEqual((u["User"], u["Group"]), (["spv-node"], ["spv-node"]))
        self.assertEqual(u["AmbientCapabilities"], ["CAP_NET_ADMIN CAP_NET_BIND_SERVICE"])
        self.assertEqual(u["UMask"], ["0077"])


if __name__ == "__main__":
    unittest.main()
