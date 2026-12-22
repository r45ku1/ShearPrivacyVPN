"""Live end-to-end check on Windows, against the ShearVPN node (run elevated).

    python -B tests/e2e_windows.py RESULT.json NODE_WHOAMI

NODE_WHOAMI is what the node's own resolver answers for whoami.akamai.net, comma-separated
(read on the node). The result holds pass/fail and country codes only: no address is written.
"""

from __future__ import annotations

import json
import socket
import ssl
import subprocess
import sys
import time
import urllib.request

sys.path.insert(0, __file__.rsplit("tests", 1)[0])

from spv_engine.core import Engine  # noqa: E402
from spv_engine import windows_net  # noqa: E402
from spv_engine.windows_net import WindowsNet  # noqa: E402

STEPS: list = []


def timed_run(argv, check=True):
    """windows_net.run, with the time each step took (tool and verb only, never an address)."""
    t = time.monotonic()
    rc = None
    try:
        rc = windows_net.run(argv, check=check)
        return rc
    finally:
        words = [w for w in argv[:6] if w.isalpha() or w.startswith("-")][:4]
        STEPS.append({"step": " ".join([argv[0].rsplit("\\", 1)[-1]] + words[1:]), "s": round(time.monotonic() - t, 2), "rc": rc})

CTX = ssl.create_default_context()


def country():
    out = {}
    for name, url, key in (("country.is", "https://api.country.is/", "country"), ("ipinfo", "https://ipinfo.io/json", "country")):
        try:
            with urllib.request.urlopen(url, timeout=15, context=CTX) as r:
                out[name] = json.loads(r.read()).get(key)
        except Exception as exc:  # noqa: BLE001
            out[name] = f"fail: {exc.__class__.__name__}"
    return out


def exit_ip():
    try:
        with urllib.request.urlopen("https://api.country.is/", timeout=15, context=CTX) as r:
            return json.loads(r.read()).get("ip")
    except Exception:  # noqa: BLE001
        return None


def timeline(engine, until, t):
    seen, end, t0 = [], time.monotonic() + t, time.monotonic()
    while time.monotonic() < end:
        st = engine.snapshot()["state"]
        if not seen or seen[-1][0] != st:
            seen.append((st, round(time.monotonic() - t0, 1)))
        if st in until:
            break
        time.sleep(0.1)
    return seen


def whoami():
    """The addresses the resolver in use shows for itself (empty when the name does not resolve)."""
    try:
        return frozenset(i[4][0] for i in socket.getaddrinfo("whoami.akamai.net", None))
    except OSError:
        return frozenset()


def dns_query(server, port=53, tcp=False, timeout=3.0):
    """A raw A query for example.com; True when any answer comes back."""
    q = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01"
    fam = socket.AF_INET6 if ":" in server else socket.AF_INET
    try:
        if tcp:
            with socket.create_connection((server, port), timeout=timeout) as s:
                s.sendall(len(q).to_bytes(2, "big") + q)
                return len(s.recv(512)) > 0
        with socket.socket(fam, socket.SOCK_DGRAM) as s:
            s.settimeout(timeout)
            s.sendto(q, (server, port))
            return len(s.recvfrom(512)[0]) > 0
    except OSError:
        return False


def tcp_ok(host, port, source=None, fam=socket.AF_INET, timeout=4.0):
    try:
        with socket.socket(fam, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            if source:
                s.bind((source, 0))
            s.connect((host, port))
            return True
    except OSError:
        return False


def isp_resolvers():
    ps = ("Get-DnsClientServerAddress -AddressFamily IPv4 | Where-Object {$_.InterfaceAlias -notlike 'Shear*' -and $_.ServerAddresses} "
          "| ForEach-Object {$_.ServerAddresses} | Sort-Object -Unique")
    out = subprocess.run(["powershell", "-NoProfile", "-Command", ps], capture_output=True, text=True).stdout
    return [x.strip() for x in out.split() if x.strip()]


def local_ip():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.connect(("1.1.1.1", 9))
        return s.getsockname()[0]


def has_ipv6():
    return tcp_ok("2606:4700:4700::1111", 443, fam=socket.AF_INET6)


def guard_rules():
    out = subprocess.run(["netsh", "advfirewall", "firewall", "show", "rule", "name=all"], capture_output=True, text=True).stdout
    import re

    return len(re.findall(r"(?m)^Rule Name:\s+Shear Privacy VPN( 2)?\s*$", out))


def ping_ok(host):
    return subprocess.run(["ping", "-n", "1", "-w", "2000", host], capture_output=True).returncode == 0


def adapter_present():
    ps = "if (Get-NetAdapter -Name 'Shear Privacy VPN' -ErrorAction SilentlyContinue) { 'yes' } else { 'no' }"
    return subprocess.run(["powershell", "-NoProfile", "-Command", ps], capture_output=True, text=True).stdout.strip() == "yes"


def wait(engine, states, t=30.0):
    end = time.monotonic() + t
    while time.monotonic() < end:
        st = engine.snapshot()
        if st["state"] in states:
            return st
        time.sleep(0.2)
    return engine.snapshot()


def speed():
    """10 MB from Hetzner's Helsinki speed-test file."""
    req = urllib.request.Request("https://hel1-speed.hetzner.com/100MB.bin", headers={"User-Agent": "spv-e2e"})
    t = time.monotonic()
    with urllib.request.urlopen(req, timeout=60, context=CTX) as r:
        n = len(r.read(10_000_000))
    return round(n * 8 / (time.monotonic() - t) / 1e6, 1)


def main():
    out_path, node_whoami = sys.argv[1], frozenset(sys.argv[2].split(","))
    R: dict = {}
    isp = isp_resolvers()
    lip = local_ip()
    pre_ip, pre_who = exit_ip(), whoami()
    R["before"] = {"country": country(), "isp_dns_answers": all(dns_query(x) for x in isp) if isp else None,
                   "ipv6_network": has_ipv6(), "guard_rules": guard_rules()}

    for ks in (False, True):
        tag = "kill_switch" if ks else "plain"
        STEPS.clear()
        e = Engine(WindowsNet(runner=timed_run))
        t0 = time.monotonic()
        e.connect("FI", kill_switch=ks)
        tl = timeline(e, {"on", "error"}, 120.0)
        st = e.snapshot()
        r = {"state": st["state"], "error": st.get("error"), "connect_s": round(time.monotonic() - t0, 1),
             "timeline": tl, "connect_steps": list(STEPS)}
        STEPS.clear()
        if st["state"] == "on":
            time.sleep(1.0)
            r["exit_country"] = country()
            ip = exit_ip()
            r["exit_is_not_host"] = ip is not None and ip != pre_ip
            who = whoami()
            r["dns_exits_via_node_resolver"] = bool(who & node_whoami)
            r["tunnel_resolver_answers"] = dns_query("10.77.0.1")
            r["dns_not_isp_resolver"] = bool(who) and not (who & pre_who)
            r["dns_to_isp_resolver_blocked"] = not any(dns_query(x) for x in isp) if isp else None
            r["dns_to_public_udp53_blocked"] = not dns_query("1.1.1.1") and not dns_query("8.8.8.8")
            r["dns_to_public_tcp53_blocked"] = not dns_query("1.1.1.1", tcp=True)
            r["dot_853_blocked"] = not tcp_ok("1.1.1.1", 853)
            r["dns_over_ipv6_blocked"] = not dns_query("2606:4700:4700::1111")
            r["ipv6_leaves"] = has_ipv6()
            r["guard_rules"] = guard_rules()
            r["adapter_present"] = adapter_present()
            r["web_ok"] = tcp_ok("example.com", 443)
            r["bypass_from_physical_source"] = tcp_ok("1.1.1.1", 443, source=lip)
            # DoH outside the tunnel is blocked in both modes, plain
            # web outside it only with the kill switch, and ICMP to the node with it.
            r["doh_from_physical_blocked"] = not tcp_ok("1.1.1.1", 443, source=lip) and not tcp_ok("8.8.8.8", 443, source=lip)
            r["web_from_physical_source"] = tcp_ok("example.com", 443, source=lip)
            node_ip = e._session.sock.getpeername()[0]
            r["node_answers_ping"] = ping_ok(node_ip)
            r["guard_rules_expected"] = len(windows_net.guard_commands(node_ip, 44044, ks, e._session.params.vpn_ip))
            try:
                r["mbit_s"] = speed()
            except Exception as exc:  # noqa: BLE001
                r["mbit_s"] = f"fail: {exc.__class__.__name__}"
        t1 = time.monotonic()
        d = e.disconnect(wait=90.0)
        r["disconnect_s"] = round(time.monotonic() - t1, 1)
        r["disconnect_steps"] = list(STEPS)
        time.sleep(1.0)
        r["after"] = {
            "state": d["state"],
            "guard_gone": guard_rules() == 0,
            "adapter_gone": not adapter_present(),
            "isp_dns_answers_again": all(dns_query(x) for x in isp) if isp else None,
            "dns_back_to_isp": bool(whoami() & pre_who),
            "exit_country": country(),
            "exit_is_host_again": exit_ip() == pre_ip,
        }
        R[tag] = r
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(R, f, indent=1)


if __name__ == "__main__":
    try:
        main()
    except BaseException:  # noqa: BLE001 - an elevated run has no console: keep the reason
        import traceback

        with open(sys.argv[1] + ".crash.txt", "w", encoding="utf-8") as f:
            traceback.print_exc(file=f)
        raise
