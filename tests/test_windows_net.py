"""Windows network control, tested without admin and without touching the system: the
command builders are pure, and WindowsNet runs against a fake runner, adapter and route finder."""

import ipaddress
import re
import sys
import threading
import time
import unittest
from pathlib import Path

from spv.handshake import TunnelParams
from spv_engine import windows_net as wn

NODE = "203.0.113.10"           # documentation address
PORT = 44044
VIA = ("192.0.2.1", 7)          # documentation address, physical interface 7
TUN_IF = 42
PARAMS = TunnelParams("10.77.0.2", "10.77.0.1", 1380)
VPN = PARAMS.vpn_ip


def spec(argv, key):
    for a in argv:
        if a.startswith(key + "="):
            return a.split("=", 1)[1]
    return None


def covers(ranges_text, ip):
    a = ipaddress.ip_address(ip)
    for part in ranges_text.split(","):
        lo, _, hi = part.partition("-")
        lo = ipaddress.ip_address(lo)
        hi = ipaddress.ip_address(hi) if hi else lo
        if lo.version == a.version and lo <= a <= hi:
            return True
    return False


def size(ranges_text, version):
    n = 0
    for part in ranges_text.split(","):
        lo, _, hi = part.partition("-")
        lo = ipaddress.ip_address(lo)
        hi = ipaddress.ip_address(hi) if hi else lo
        if lo.version == version:
            n += int(hi) - int(lo) + 1
    return n


def rule(cmds, name):
    found = [c for c in cmds if spec(c, "description") == name]
    return found[0] if found else None


class Log:
    def __init__(self):
        self.lines = []
        self.lock = threading.Lock()

    def add(self, item):
        with self.lock:
            self.lines.append(item)


class FakeRunner:
    def __init__(self, log, fail_on=None):
        self.log = log
        self.fail_on = fail_on

    def __call__(self, argv, check=True):
        self.log.add(("cmd", list(argv)))
        if self.fail_on and self.fail_on in " ".join(argv):
            if check:
                raise OSError(f"{argv[0]} failed")
            return 1
        return 0


class FakeTun:
    def __init__(self, log, created=True):
        self.log = log
        self.if_index = TUN_IF
        self.created = created
        self.closed = False

    def start_session(self):
        self.log.add(("tun", "start"))

    def close(self):
        self.closed = True
        self.log.add(("tun", "close"))


class FakeRoutes:
    def __init__(self, log, via=VIA):
        self.log = log
        self.via = via
        self.calls = 0

    def __call__(self, node_ip, tunnel_if):
        self.calls += 1
        self.log.add(("find", node_ip, tunnel_if))
        if self.via is None:
            raise OSError("no route")
        return self.via


def make(fail_on=None, created=True, via=VIA, repin_every=60.0, firewall=True, addresses=None):
    log = Log()
    tuns = []

    def open_tun():
        t = FakeTun(log, created)
        tuns.append(t)
        log.add(("tun", "open"))
        return t

    routes = FakeRoutes(log, via)
    net = wn.WindowsNet(runner=FakeRunner(log, fail_on), open_tun=open_tun, find_route=routes,
                        repin_every=repin_every, firewall_on=lambda: firewall,
                        addresses=lambda: list(addresses or [("192.168.1.20", 7)]))
    return net, log, tuns, routes


def cmds(log):
    return [x[1] for x in log.lines if x[0] == "cmd"]


def first(log, pred):
    for i, x in enumerate(log.lines):
        if pred(x):
            return i
    return None


def is_cmd(prefix):
    return lambda x: x[0] == "cmd" and " ".join(x[1]).startswith(prefix)


class Ranges(unittest.TestCase):
    def test_ranges_excluding(self):
        self.assertEqual(wn.ranges_excluding((0, 9), [(3, 4)]), [(0, 2), (5, 9)])
        self.assertEqual(wn.ranges_excluding((0, 9), [(0, 0), (9, 9)]), [(1, 8)])
        self.assertEqual(wn.ranges_excluding((0, 9), [(5, 7), (2, 6)]), [(0, 1), (8, 9)])
        self.assertEqual(wn.ranges_excluding((0, 9), [(0, 9)]), [])

    def test_ipv4_except_gateway_is_exact(self):
        text = wn.ipv4_except("10.77.0.1/32")
        self.assertEqual(text, "0.0.0.0-10.77.0.0,10.77.0.2-255.255.255.255")
        self.assertEqual(size(text, 4), 2**32 - 1)

    def test_ports_except(self):
        self.assertEqual(wn.ports_except(44044), "0-44043,44045-65535")
        self.assertEqual(wn.ports_except(0), "1-65535")
        self.assertEqual(wn.ports_except(65535), "0-65534")

    def test_dword_round_trip(self):
        self.assertEqual(wn.dword_to_ip(wn.ip_to_dword("192.0.2.33")), "192.0.2.33")
        self.assertEqual(wn.ip_to_dword("1.0.0.0"), 1)  # network byte order in memory


class Guard(unittest.TestCase):
    def test_all_rules_are_outbound_blocks_with_the_prefix(self):
        for ks in (False, True):
            for c in wn.guard_commands(NODE, PORT, ks, VPN):
                self.assertEqual(c[:5], ["netsh", "advfirewall", "firewall", "add", "rule"])
                # One shared name, so one netsh call removes the whole guard; each rule says what it is.
                self.assertEqual(spec(c, "name"), "Shear Privacy VPN")
                self.assertEqual(spec(c, "dir"), "out")
                self.assertEqual(spec(c, "action"), "block")
                self.assertEqual(spec(c, "profile"), "any")
                self.assertIn(spec(c, "description"), wn.ALL_RULES)

    def test_dns_blocked_everywhere_but_the_gateway(self):
        g = wn.guard_commands(NODE, PORT, False, VPN)
        for name, proto in ((wn.RULE_DNS_UDP, "udp"), (wn.RULE_DNS_TCP, "tcp")):
            r = rule(g, name)
            self.assertEqual(spec(r, "protocol"), proto)
            self.assertEqual(spec(r, "remoteport"), "53,853")
            remote = spec(r, "remoteip")
            self.assertFalse(covers(remote, "10.77.0.1"))
            for ip in ("0.0.0.0", "10.77.0.0", "10.77.0.2", "8.8.8.8", "192.168.1.1", "255.255.255.255",
                       "2001:db8::53", "fe80::1"):
                self.assertTrue(covers(remote, ip), ip)
            self.assertEqual(size(remote, 4), 2**32 - 1)
            self.assertTrue(remote.startswith("0.0.0.0-10.77.0.0,10.77.0.2-255.255.255.255,"))

    def test_dns_to_the_gateway_only_from_the_tunnel(self):
        g = wn.guard_commands(NODE, PORT, False, VPN)
        for name in (wn.RULE_DNS_GW_UDP, wn.RULE_DNS_GW_TCP):
            r = rule(g, name)
            self.assertEqual(spec(r, "remoteip"), "10.77.0.1")
            local = spec(r, "localip")
            self.assertFalse(covers(local, VPN))
            # Only this tunnel's own address is the tunnel: another
            # interface with a 10.77.0.x address is outside it.
            self.assertTrue(covers(local, "10.77.0.254"))
            self.assertTrue(covers(local, "192.168.1.20"))

    def test_ipv6_blocked_but_link_local(self):
        r = rule(wn.guard_commands(NODE, PORT, False, VPN), wn.RULE_IPV6)
        self.assertIsNotNone(r)
        self.assertEqual(spec(r, "protocol"), "any")
        remote = spec(r, "remoteip")
        for ip in ("2001:db8::1", "2606:4700::1111", "fc00::1", "fec0::1", "ff05::2", "ff0e::1", "::ffff:8.8.8.8"):
            self.assertTrue(covers(remote, ip), ip)
        for ip in ("fe80::1", "febf:ffff::1", "ff02::1", "ff02::1:ff00:1", "::1"):
            self.assertFalse(covers(remote, ip), ip)
        self.assertNotIn(".", remote.replace("::ffff", ""))  # IPv6 only

    def test_kill_switch_off_adds_no_strict_rules(self):
        names = {spec(c, "description") for c in wn.guard_commands(NODE, PORT, False, VPN)}
        self.assertFalse(names & {wn.RULE_KS_IPV4, wn.RULE_KS_NODE_TCP, wn.RULE_KS_NODE_UDP})

    def test_kill_switch_on_is_strict(self):
        g = wn.guard_commands(NODE, PORT, True, VPN)
        r = rule(g, wn.RULE_KS_IPV4)
        self.assertEqual(spec(r, "protocol"), "any")
        remote, local = spec(r, "remoteip"), spec(r, "localip")
        for ip in (NODE, "10.77.0.1", "127.0.0.1", "127.255.255.254"):
            self.assertFalse(covers(remote, ip), ip)
        for ip in ("192.168.1.1", "10.0.0.1", "172.16.0.1", "203.0.113.9", "203.0.113.11", "8.8.8.8",
                   "255.255.255.255", "224.0.0.251", "10.77.0.200"):
            self.assertTrue(covers(remote, ip), ip)  # the LAN is not allowed, nor the rest of 10.77.0.0/24
        self.assertFalse(covers(local, VPN))
        self.assertTrue(covers(local, "10.77.0.3"))
        self.assertTrue(covers(local, "192.168.1.20"))
        tcp = rule(g, wn.RULE_KS_NODE_TCP)
        self.assertEqual((spec(tcp, "protocol"), spec(tcp, "remoteip")), ("tcp", NODE))
        udp = rule(g, wn.RULE_KS_NODE_UDP)
        self.assertEqual((spec(udp, "protocol"), spec(udp, "remoteip")), ("udp", NODE))
        self.assertEqual(spec(udp, "remoteport"), "0-44043,44045-65535")
        icmp = rule(g, wn.RULE_KS_NODE_ICMP)
        self.assertEqual((spec(icmp, "protocol"), spec(icmp, "remoteip")), ("icmpv4", NODE))
        for r in (tcp, udp, icmp):
            self.assertFalse(covers(spec(r, "localip"), VPN))
        self.assertEqual(len(g), len(wn.guard_commands(NODE, PORT, False, VPN)) + 4)

    def test_bad_node_refused(self):
        for ip in ("10.77.0.9", "127.0.0.1"):
            with self.assertRaises(OSError):
                wn.guard_commands(ip, PORT, False, VPN)
        with self.assertRaises(OSError):
            wn.guard_commands(NODE, 0, False, VPN)

    def test_guard_down_deletes_both_rule_sets_by_name(self):
        self.assertEqual(wn.guard_down_commands(),
                         [["netsh", "advfirewall", "firewall", "delete", "rule", "name=Shear Privacy VPN"],
                          ["netsh", "advfirewall", "firewall", "delete", "rule", "name=Shear Privacy VPN 2"]])

    def test_doh_mdns_and_llmnr_are_blocked(self):
        from spv_engine import leaks

        for ks in (False, True):
            g = wn.guard_commands(NODE, PORT, ks, VPN)
            for name, proto in ((wn.RULE_DOH_TCP, "tcp"), (wn.RULE_DOH_UDP, "udp")):
                r = rule(g, name)
                self.assertEqual((spec(r, "protocol"), spec(r, "remoteport")), (proto, "443"))
                self.assertEqual(spec(r, "remoteip"), ",".join(leaks.DOH_RESOLVERS_V4))
                self.assertFalse(covers(spec(r, "localip"), VPN))  # DoH inside the tunnel is fine
            r = rule(g, wn.RULE_LOCAL_NAMES)
            self.assertEqual((spec(r, "protocol"), spec(r, "remoteport")), ("udp", "5353,5355"))
            self.assertIsNone(spec(r, "remoteip"))  # IPv4 and IPv6 (ff02::fb, ff02::1:3) alike

    def test_rules_name_their_tunnel_address(self):
        with self.assertRaises(OSError):
            wn.guard_commands(NODE, PORT, False, "192.168.1.5")

    def test_no_powershell_anywhere(self):
        # PowerShell's firewall cmdlets took 5 to 20 s per call on a real laptop.
        everything = (wn.guard_commands(NODE, PORT, True, VPN) + wn.guard_down_commands()
                      + wn.revert_commands(TUN_IF, [["route", "delete", "a"]], True))
        self.assertFalse([c for c in everything if c[0].lower().startswith("powershell")])
        self.assertFalse(hasattr(wn, "prepare_guard_command"))

    def test_firewall_on_reads_the_policy_before_the_local_setting(self):
        base = "SYSTEM\\CurrentControlSet\\Services\\SharedAccess\\Parameters\\FirewallPolicy\\"
        pol = "SOFTWARE\\Policies\\Microsoft\\WindowsFirewall\\"
        on = {base + p: 1 for p in ("DomainProfile", "StandardProfile", "PublicProfile")}
        self.assertTrue(wn.firewall_enabled(on.get))
        self.assertFalse(wn.firewall_enabled({**on, base + "PublicProfile": 0}.get))
        # A policy that turns a profile off wins over the local setting, and one that turns it on too.
        self.assertFalse(wn.firewall_enabled({**on, pol + "StandardProfile": 0}.get))
        self.assertTrue(wn.firewall_enabled({**on, base + "PublicProfile": 0, pol + "PublicProfile": 1}.get))
        # Nothing readable: not known to be on, so not on.
        self.assertFalse(wn.firewall_enabled({}.get))


class Commands(unittest.TestCase):
    def test_adapter_commands(self):
        a = wn.adapter_commands(TUN_IF, "10.77.0.2", 1380)
        joined = [" ".join(c) for c in a]
        self.assertIn("address=10.77.0.2", joined[0])
        self.assertIn("mask=255.255.255.255", joined[0])
        self.assertIn("gateway=none", joined[0])
        self.assertIn("mtu=1380", joined[1])
        self.assertIn("metric=1", joined[2])
        for c in a:
            self.assertIn("store=active", c)
            self.assertTrue(any(x.endswith(f"={TUN_IF}") for x in c))

    def test_dns_points_at_the_gateway_only(self):
        d = wn.dns_commands(TUN_IF)
        self.assertEqual(len(d), 1)
        self.assertEqual(spec(d[0], "address"), "10.77.0.1")
        self.assertEqual(spec(d[0], "source"), "static")
        self.assertEqual(spec(d[0], "validate"), "no")
        self.assertEqual(spec(d[0], "register"), "none")
        self.assertEqual(wn.dns_revert_commands(TUN_IF)[-1], ["ipconfig", "/flushdns"])

    def test_routes(self):
        r = wn.route_commands(TUN_IF, NODE, VIA)
        self.assertEqual(r[0], ["route", "add", NODE, "mask", "255.255.255.255", "192.0.2.1", "metric", "1", "IF", "7"])
        self.assertEqual(r[1:], [
            ["route", "add", "10.77.0.0", "mask", "255.255.255.0", "0.0.0.0", "metric", "5", "IF", "42"],
            ["route", "add", "0.0.0.0", "mask", "128.0.0.0", "0.0.0.0", "metric", "5", "IF", "42"],
            ["route", "add", "128.0.0.0", "mask", "128.0.0.0", "0.0.0.0", "metric", "5", "IF", "42"],
        ])
        for c in r:
            self.assertNotIn("-p", c)  # runtime only

    def test_pick_default_route(self):
        rows = [("0.0.0.0", "0.0.0.0", "192.0.2.1", 7, 35), ("0.0.0.0", "0.0.0.0", "198.51.100.1", 9, 25),
                ("0.0.0.0", "128.0.0.0", "0.0.0.0", TUN_IF, 6), ("0.0.0.0", "0.0.0.0", "0.0.0.0", TUN_IF, 1)]
        self.assertEqual(wn.pick_default_route(rows, TUN_IF), ("198.51.100.1", 9))
        self.assertIsNone(wn.pick_default_route(rows[2:], TUN_IF))
        self.assertEqual(wn.on_link("0.0.0.0", NODE), "0.0.0.0")
        self.assertEqual(wn.on_link(NODE, NODE), "0.0.0.0")
        self.assertEqual(wn.on_link("192.0.2.1", NODE), "192.0.2.1")

    def test_params_checked(self):
        wn.check_params(PARAMS)
        for p in (TunnelParams("10.77.0.2", "10.77.0.9", 1380), TunnelParams("10.88.0.2", "10.77.0.1", 1380),
                  TunnelParams("10.77.0.1", "10.77.0.1", 1380), TunnelParams("10.77.0.255", "10.77.0.1", 1380),
                  TunnelParams("10.77.0.2", "10.77.0.1", 9000), TunnelParams("x", "10.77.0.1", 1380)):
            with self.assertRaises(OSError):
                wn.check_params(p)

    def test_revert_commands_order(self):
        undo = [["route", "delete", "a"], ["route", "delete", "b"]]
        r = wn.revert_commands(TUN_IF, undo, True)
        self.assertEqual(r[:2], [["route", "delete", "b"], ["route", "delete", "a"]])
        self.assertEqual(r[2:4], wn.dns_revert_commands(TUN_IF))
        self.assertEqual(r[4:], wn.guard_down_commands())


class Apply(unittest.TestCase):
    def test_refuses_while_the_firewall_is_off(self):
        net, log, tuns, routes = make(firewall=False)
        with self.assertRaises(OSError) as cm:
            net.apply(PARAMS, NODE, PORT, False)
        self.assertIn("Windows Firewall is off", str(cm.exception))
        self.assertFalse([c for c in cmds(log) if c[3:5] == ["add", "rule"]])
        self.assertEqual(tuns, [])

    def test_order_guard_first_then_adapter_dns_routes(self):
        net, log, tuns, routes = make()
        net.apply(PARAMS, NODE, PORT, True)
        prep = first(log, lambda x: x[0] == "cmd" and x[1][3:5] == ["delete", "rule"])
        guard = [i for i, x in enumerate(log.lines) if x[0] == "cmd" and x[1][3:5] == ["add", "rule"]]
        find = first(log, lambda x: x[0] == "find")
        opened = first(log, lambda x: x == ("tun", "open"))
        addr = first(log, is_cmd("netsh interface ipv4 set address"))
        start = first(log, lambda x: x == ("tun", "start"))
        dns = first(log, is_cmd("netsh interface ipv4 set dnsservers"))
        route_adds = [i for i, x in enumerate(log.lines) if x[0] == "cmd" and x[1][:2] == ["route", "add"]]
        self.assertEqual(len(guard), len(wn.guard_commands(NODE, PORT, True, VPN)))
        self.assertLess(prep, guard[0])
        self.assertLess(guard[-1], opened)
        self.assertLess(max(guard[-1], find), route_adds[0])  # guard and node route found before routes move
        self.assertLess(addr, start)                           # rings open after netsh resets the adapter
        self.assertLess(start, route_adds[0])
        self.assertLess(dns, route_adds[0])
        self.assertEqual(len(route_adds), 4)
        self.assertEqual(log.lines[route_adds[0]][1][2], NODE)  # node host route before the catch-alls
        self.assertEqual(cmds(log)[-1], ["ipconfig", "/flushdns"])
        self.assertIs(net.tun, tuns[0])
        self.assertEqual(routes.calls, 1)
        self.assertEqual(log.lines[find], ("find", NODE, TUN_IF))

    def test_apply_again_is_idempotent(self):
        net, log, tuns, _ = make()
        net.apply(PARAMS, NODE, PORT, False)
        n = len(log.lines)
        net.drop_session()
        net.apply(PARAMS, NODE, PORT, False)
        again = [x[1] for x in log.lines[n:] if x[0] == "cmd"]
        self.assertEqual(again, [["ipconfig", "/flushdns"]])
        self.assertEqual(len(tuns), 1)
        self.assertNotIn(("tun", "start"), log.lines[n:])
        net.revert()

    def test_new_tunnel_address_on_retry(self):
        net, log, tuns, _ = make()
        net.apply(PARAMS, NODE, PORT, False)
        n = len(log.lines)
        net.apply(TunnelParams("10.77.0.7", "10.77.0.1", 1380), NODE, PORT, False)
        tail = log.lines[n:]
        self.assertTrue(any(x[0] == "cmd" and "address=10.77.0.7" in x[1] for x in tail))
        self.assertIn(("tun", "start"), tail)
        self.assertFalse(any(x[0] == "cmd" and x[1][:2] == ["route", "add"] for x in tail))
        # The rules name the tunnel address, so they move with it: the new set
        # under the other name, then the old set goes (no gap; see the swap test).
        added = [x[1] for x in tail if x[0] == "cmd" and x[1][3:5] == ["add", "rule"]]
        self.assertTrue(added)
        self.assertTrue(all(spec(c, "name") == "Shear Privacy VPN 2" for c in added))
        net.revert()

    def test_retry_follows_a_new_network(self):
        net, log, _, routes = make()
        net.apply(PARAMS, NODE, PORT, False)
        routes.via = ("198.51.100.1", 9)
        n = len(log.lines)
        net.apply(PARAMS, NODE, PORT, False)
        tail = [x[1] for x in log.lines[n:] if x[0] == "cmd"]
        self.assertIn(["route", "delete", NODE, "mask", "255.255.255.255", "192.0.2.1", "IF", "7"], tail)
        self.assertIn(["route", "add", NODE, "mask", "255.255.255.255", "198.51.100.1", "metric", "1", "IF", "9"], tail)
        n = len(log.lines)
        net.revert()
        deletes = [x[1] for x in log.lines[n:] if x[0] == "cmd" and x[1][:2] == ["route", "delete"]]
        self.assertEqual(len(deletes), 4)
        self.assertEqual(deletes[-1][5], "198.51.100.1")

    def test_retry_without_a_route_keeps_the_old_one(self):
        net, log, _, routes = make()
        net.apply(PARAMS, NODE, PORT, False)
        routes.via = None
        net.apply(PARAMS, NODE, PORT, False)
        self.assertIsNotNone(net.tun)
        net.revert()

    def test_first_apply_without_a_route_fails_and_undoes(self):
        net, log, tuns, _ = make(via=None)
        with self.assertRaises(OSError):
            net.apply(PARAMS, NODE, PORT, False)
        self.assertIsNone(net.tun)
        self.assertTrue(tuns[0].closed)
        self.assertEqual(cmds(log)[-len(wn.guard_down_commands()):], wn.guard_down_commands())

    def test_drop_session_changes_nothing(self):
        net, log, _, _ = make()
        net.apply(PARAMS, NODE, PORT, True)
        n = len(log.lines)
        net.drop_session()
        self.assertEqual(log.lines[n:], [])
        self.assertIsNotNone(net.tun)
        net.revert()

    def test_lost_link_repins_the_node_route_only(self):
        net, log, _, routes = make(repin_every=0.01)
        net.apply(PARAMS, NODE, PORT, True)
        n = len(log.lines)
        routes.via = ("198.51.100.1", 9)
        net.drop_session()
        deadline = time.monotonic() + 5
        want = ["route", "add", NODE, "mask", "255.255.255.255", "198.51.100.1", "metric", "1", "IF", "9"]
        while time.monotonic() < deadline and want not in [x[1] for x in log.lines[n:] if x[0] == "cmd"]:
            time.sleep(0.01)
        net.revert()
        tail = [x[1] for x in log.lines[n:] if x[0] == "cmd"]
        self.assertIn(want, tail)
        before_revert = tail[:tail.index(want) + 1]
        self.assertFalse(any("rule" in c or "dnsservers" in c or "128.0.0.0" in c for c in before_revert))

    def test_bad_params_change_nothing(self):
        net, log, tuns, _ = make()
        with self.assertRaises(OSError):
            net.apply(TunnelParams("10.77.0.2", "10.77.0.9", 1380), NODE, PORT, False)
        self.assertEqual(log.lines, [])
        self.assertEqual(tuns, [])

    def test_reused_adapter_loses_stale_routes_first(self):
        net, log, _, _ = make(created=False)
        net.apply(PARAMS, NODE, PORT, False)
        opened = first(log, lambda x: x == ("tun", "open"))
        stale = first(log, lambda x: x[0] == "cmd" and x[1][:3] == ["route", "delete", "0.0.0.0"])
        add = first(log, lambda x: x[0] == "cmd" and x[1][:3] == ["route", "add", "0.0.0.0"])
        self.assertLess(opened, stale)
        self.assertLess(stale, add)
        net.revert()


class Revert(unittest.TestCase):
    def test_order_routes_dns_adapter_guard(self):
        net, log, tuns, _ = make()
        net.apply(PARAMS, NODE, PORT, True)
        n = len(log.lines)
        net.revert()
        tail = log.lines[n:]
        kinds = []
        for x in tail:
            if x[0] == "tun":
                kinds.append("adapter")
            elif x[1][:2] == ["route", "delete"]:
                kinds.append("route")
            elif "dnsservers" in x[1] or x[1][0] == "ipconfig":
                kinds.append("dns")
            else:
                kinds.append("guard")
        order = [k for i, k in enumerate(kinds) if i == 0 or kinds[i - 1] != k]
        self.assertEqual(order, ["route", "dns", "adapter", "guard"])
        self.assertTrue(tuns[0].closed)
        self.assertIsNone(net.tun)
        tail_cmds = [x[1] for x in tail if x[0] == "cmd"]
        self.assertEqual(tail_cmds, wn.revert_commands(TUN_IF, [
            ["route", "delete", NODE, "mask", "255.255.255.255", "192.0.2.1", "IF", "7"],
            ["route", "delete", "10.77.0.0", "mask", "255.255.255.0", "0.0.0.0", "IF", "42"],
            ["route", "delete", "0.0.0.0", "mask", "128.0.0.0", "0.0.0.0", "IF", "42"],
            ["route", "delete", "128.0.0.0", "mask", "128.0.0.0", "0.0.0.0", "IF", "42"],
        ], True))
        self.assertEqual(tail_cmds[0][2], "128.0.0.0")   # catch-alls out first,
        self.assertEqual(tail_cmds[3][2], NODE)          # the node's host route last

    def test_twice_is_safe(self):
        net, log, _, _ = make()
        net.apply(PARAMS, NODE, PORT, False)
        net.revert()
        n = len(log.lines)
        net.revert()
        self.assertEqual(log.lines[n:], [])

    def test_revert_without_apply_does_nothing(self):
        net, log, _, _ = make()
        net.revert()
        self.assertEqual(log.lines, [])

    def test_partial_failure_is_undone(self):
        net, log, tuns, _ = make(fail_on="route add 0.0.0.0")
        with self.assertRaises(OSError):
            net.apply(PARAMS, NODE, PORT, True)
        c = cmds(log)
        fail = max(i for i, x in enumerate(c) if " ".join(x).startswith("route add 0.0.0.0"))
        undone = c[fail + 1:]
        self.assertIn(["route", "delete", "10.77.0.0", "mask", "255.255.255.0", "0.0.0.0", "IF", "42"], undone)
        self.assertIn(["route", "delete", NODE, "mask", "255.255.255.255", "192.0.2.1", "IF", "7"], undone)
        self.assertNotIn(["route", "delete", "0.0.0.0", "mask", "128.0.0.0", "0.0.0.0", "IF", "42"], undone)
        self.assertEqual(undone[-len(wn.guard_down_commands()):], wn.guard_down_commands())
        self.assertTrue(tuns[0].closed)
        n = len(log.lines)
        net.revert()
        self.assertEqual(log.lines[n:], [])

    def test_guard_failure_midway_takes_the_guard_down(self):
        net, log, tuns, _ = make(fail_on="description=Shear Privacy VPN - IPv6")
        with self.assertRaises(OSError):
            net.apply(PARAMS, NODE, PORT, False)
        self.assertEqual(cmds(log)[-len(wn.guard_down_commands()):], wn.guard_down_commands())
        self.assertEqual(tuns, [])

    def test_cleanup_stale(self):
        net, log, _, _ = make()
        net.cleanup_stale()
        self.assertEqual(cmds(log), wn.guard_down_commands())

    def test_a_new_tunnel_address_swaps_rule_sets_without_a_gap(self):
        net, log, _, _ = make()
        net.apply(PARAMS, NODE, PORT, True)
        n0 = len(log.lines)
        net.apply(TunnelParams("10.77.0.9", "10.77.0.1", 1380), NODE, PORT, True)
        after = cmds(log)[n0 - len([x for x in log.lines[:n0] if x[0] != "cmd"]):]
        adds = [i for i, c in enumerate(after) if c[3:5] == ["add", "rule"]]
        dels = [i for i, c in enumerate(after) if c[3:5] == ["delete", "rule"]]
        self.assertTrue(adds and dels)
        self.assertLess(max(adds), min(dels))  # the new set is up before the old one goes
        self.assertEqual({spec(after[i], "name") for i in adds}, {"Shear Privacy VPN 2"})
        self.assertEqual([spec(after[i], "name") for i in dels], ["Shear Privacy VPN"])

    def test_refuses_when_another_interface_uses_the_tunnel_net(self):
        net, log, tuns, _ = make(addresses=[("192.168.1.20", 7), ("10.77.0.5", 9)])
        with self.assertRaises(OSError) as cm:
            net.apply(PARAMS, NODE, PORT, False)
        self.assertIn("10.77.0.", str(cm.exception))
        self.assertFalse([c for c in cmds(log) if c[:2] == ["route", "add"]])
        # Its own adapter holding the tunnel address is fine.
        ok, _, _, _ = make(addresses=[("192.168.1.20", 7), (VPN, TUN_IF)])
        ok.apply(PARAMS, NODE, PORT, False)


class System(unittest.TestCase):
    def test_runner_hides_windows_and_discards_output(self):
        import subprocess

        seen = {}

        def fake_run(argv, **kw):
            seen.update(kw)
            seen["argv"] = argv
            return subprocess.CompletedProcess(argv, 0)

        real = subprocess.run
        subprocess.run = fake_run
        try:
            wn.run(["route", "print"])
        finally:
            subprocess.run = real
        self.assertEqual(seen["stdout"], subprocess.DEVNULL)
        self.assertEqual(seen["stderr"], subprocess.DEVNULL)
        self.assertEqual(seen["stdin"], subprocess.DEVNULL)
        self.assertIn("timeout", seen)
        if sys.platform == "win32":
            self.assertEqual(seen["creationflags"], 0x08000000)
        # Elevated: only the system's own tools, by their full System32 path.
        self.assertEqual(seen["argv"][0], str(wn.system_dir() / "route.exe"))
        self.assertEqual(seen["argv"][1:], ["print"])

    def test_runner_refuses_any_other_program(self):
        with self.assertRaises(OSError):
            wn.run(["powershell", "-Command", "x"])
        with self.assertRaises(OSError):
            wn.run(["C:\\Temp\\netsh.exe", "x"])

    def test_system_dlls_are_loaded_by_full_path(self):
        src = Path(wn.__file__).read_text(encoding="utf-8")
        self.assertEqual(re.findall(r'WinDLL\("(?:iphlpapi|wintrust)', src), [])

    def test_wintun_pins_match_the_fetch_tool(self):
        import importlib.util

        spec_ = importlib.util.spec_from_file_location("fw", Path(wn.__file__).parent.parent / "tools" / "fetch_wintun.py")
        fw = importlib.util.module_from_spec(spec_)
        spec_.loader.exec_module(fw)
        self.assertEqual(wn.WINTUN_SHA256, fw.DLL_SHA256)

    @unittest.skipUnless(sys.platform == "win32", "Windows")
    def test_a_changed_wintun_dll_is_never_loaded(self):
        import shutil
        import tempfile

        try:
            real = wn.wintun_dll_path()
        except OSError:
            self.skipTest("wintun.dll not fetched (tools/fetch_wintun.py)")
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "wintun.dll"
            shutil.copy2(real, bad)
            data = bytearray(bad.read_bytes())
            data[-100] ^= 0xFF
            bad.write_bytes(bytes(data))
            loads = []
            real_windll = wn.ctypes.WinDLL
            wn.ctypes.WinDLL = lambda path, *a, **k: loads.append(path) or real_windll(path, *a, **k)
            try:
                with self.assertRaises(OSError) as cm:
                    wn.load_wintun(bad)
            finally:
                wn.ctypes.WinDLL = real_windll
            self.assertIn("not the Wintun build", str(cm.exception))
            self.assertNotIn(str(bad), [str(x) for x in loads])

    @unittest.skipUnless(sys.platform == "win32", "Windows")
    def test_the_real_wintun_dll_passes_hash_and_signature(self):
        try:
            path = wn.wintun_dll_path()
        except OSError:
            self.skipTest("wintun.dll not fetched (tools/fetch_wintun.py)")
        self.assertTrue(wn.authenticode_valid(path))
        api = wn.load_wintun(path)
        self.assertEqual(set(api), set(wn.WINTUN_API))

    def test_only_the_wintun_h_api_is_used(self):
        allowed = set(wn.WINTUN_API) | {"WintunDeleteDriver"}
        src = Path(wn.__file__).read_text(encoding="utf-8")
        used = set(re.findall(r"\bWintun[A-Z]\w*", src))
        self.assertTrue(used, "no Wintun calls found")
        self.assertLessEqual(used - {"WintunTun"}, allowed)
        self.assertNotIn("WintunSetLogger", src)  # no driver log is ever collected

    def test_no_download_and_no_files(self):
        src = Path(wn.__file__).read_text(encoding="utf-8")
        for word in ("urllib", "http://", "https://", "requests", "write_text", "write_bytes", "logging",
                     "print("):
            self.assertNotIn(word, src, word)
        self.assertIsNone(re.search(r"(?<![\w.])(?<!def )open\(", src))  # the builtin: no file is opened

    def test_dll_location(self):
        frozen = wn.wintun_dll_candidates(frozen=True, executable=str(Path("C:/App/ShearPrivacyVPN.exe")))
        self.assertEqual(frozen[0].name, "wintun.dll")
        self.assertEqual(frozen[0].parent.name, "App")
        repo = Path(wn.__file__).resolve().parent.parent
        for arch in ("amd64", "arm64"):
            self.assertEqual(wn.wintun_dll_candidates(frozen=False, arch=arch),
                             [repo / "third_party" / "wintun" / arch / "wintun.dll"])

    def test_guid_constant(self):
        import uuid

        self.assertEqual(str(uuid.UUID(wn.ADAPTER_GUID)).upper(), wn.ADAPTER_GUID.strip("{}"))
        if sys.platform == "win32":
            g = wn._GUID.parse(wn.ADAPTER_GUID)
            self.assertEqual(g.Data1, 0x1200F1F6)
            self.assertEqual(bytes(g.Data4), bytes.fromhex("94E0BA3E029FAFDC"))

    @unittest.skipUnless(sys.platform == "win32", "Wintun is Windows only")
    def test_bundled_dll_binds(self):
        try:
            path = wn.wintun_dll_path()
        except OSError:
            self.skipTest("wintun.dll not in third_party/wintun yet")
        api = wn.load_wintun(path)  # loads and binds; creates nothing
        self.assertEqual(sorted(api), sorted(wn.WINTUN_API))


if __name__ == "__main__":
    unittest.main()
