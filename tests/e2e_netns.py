"""Live end-to-end check of the Linux engine against the ShearVPN node.

Run as root on a Linux test host:
  python3 -s -B tests/e2e_netns.py <scratch dir> <whoami.akamai.net answer read on the node>

The engine's outer UDP socket is made in the host's network; everything else (the
TUN, the routes, DNS, the leak guard and the programs that test them) runs in a
network namespace of its own that has no other way out. So every byte those programs
send must cross the tunnel to ShearVPN, and nothing of the host is changed: the
namespace and the scratch dir are removed at the end.

Checks:
  1. the engine comes up (state on) through a real handshake with the pinned node;
  2. the exit country seen by the internet is FI, and the exit address is not the host's;
  3. DNS: the namespace's resolver is the tunnel gateway, names resolve, and the
     upstream resolver the internet sees is the ShearVPN node's own;
  4. IPv6 does not leave;
  5. clean disconnect: the node forgets the session (a sealed ping with the old
     session gets no answer), the TUN, the guard and resolv.conf are gone/restored.
"""

from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from spv.wire import MsgType  # noqa: E402
from spv_engine.core import Engine  # noqa: E402
from spv_engine.linux_net import TABLE, LinuxNet  # noqa: E402

NS = "spv-e2e"
# Services the node host runs (ssh, web, others): none may answer from the tunnel.
HOST_PORTS = (22, 80, 443, 5355, 9478, 30303)
CLONE_NEWNET = 0x40000000


def sh(cmd: list[str], timeout: float = 20) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)


def in_ns(scratch: Path, cmd: str, timeout: float = 25) -> subprocess.CompletedProcess:
    # A private mount namespace puts the namespace's resolv.conf over /etc/resolv.conf
    # for this one command only; the host's file is never touched.
    inner = f"mount --bind {scratch}/resolv.conf /etc/resolv.conf && {cmd}"
    return sh(["ip", "netns", "exec", NS, "unshare", "-m", "sh", "-c", inner], timeout)


def main() -> int:
    scratch = Path(sys.argv[1])
    scratch.mkdir(parents=True, exist_ok=True)
    (scratch / "resolv.conf").write_text("# no resolver until the tunnel is up\n")
    results: dict[str, object] = {}
    host_ns = os.open("/proc/self/ns/net", os.O_RDONLY)
    host_exit = sh(["curl", "-s", "-4", "-m", "10", "https://api.country.is/"]).stdout
    host_ip = json.loads(host_exit)["ip"] if host_exit else ""
    sh(["ip", "netns", "add", NS])
    ns_fd = os.open(f"/run/netns/{NS}", os.O_RDONLY)
    ok = False
    try:
        os.setns(ns_fd, CLONE_NEWNET)
        sh(["ip", "link", "set", "lo", "up"])

        def host_socket() -> socket.socket:
            os.setns(host_ns, CLONE_NEWNET)
            try:
                return socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            finally:
                os.setns(ns_fd, CLONE_NEWNET)

        def host_resolve(name: str) -> str:
            os.setns(host_ns, CLONE_NEWNET)
            try:
                return socket.getaddrinfo(name, None, socket.AF_INET)[0][4][0]
            finally:
                os.setns(ns_fd, CLONE_NEWNET)

        net = LinuxNet(resolv=scratch / "resolv.conf", state=scratch / "state", node_route=False)
        engine = Engine(net, resolve=host_resolve, make_socket=host_socket)
        t0 = time.monotonic()
        engine.connect("FI")
        while engine.snapshot()["state"] == "connecting" and time.monotonic() - t0 < 30:
            time.sleep(0.2)
        st = engine.snapshot()
        results["connect_state"] = st["state"]
        results["connect_seconds"] = round(time.monotonic() - t0, 2)
        if st["state"] != "on":
            results["error"] = st.get("error")
            return report(results, False)

        r = in_ns(scratch, "curl -s -4 -m 15 https://api.country.is/")
        exit_info = json.loads(r.stdout) if r.stdout.strip().startswith("{") else {}
        results["exit_country"] = exit_info.get("country")
        results["exit_is_not_host"] = bool(exit_info.get("ip")) and exit_info.get("ip") != host_ip
        r2 = in_ns(scratch, "curl -s -4 -m 15 https://ipinfo.io/country")
        results["exit_country_second_source"] = r2.stdout.strip()

        results["resolver"] = (scratch / "resolv.conf").read_text().split()[-1]
        r = in_ns(scratch, "getent ahostsv4 shear.digital | head -1")
        results["name_resolves_in_tunnel"] = bool(r.stdout.strip())
        # The resolver the internet sees for our queries (Akamai's whoami answers with it).
        # It must be the resolver the ShearVPN node itself uses (passed in as argv[2],
        # read on the node): then DNS left through the node, not from this host.
        seen = in_ns(scratch, "getent ahosts whoami.akamai.net | cut -d' ' -f1 | sort -u | head -1").stdout.strip()
        node_seen = sys.argv[2] if len(sys.argv) > 2 else ""
        results["dns_exits_via_node_resolver"] = bool(seen) and seen == node_seen
        # Anything to port 53 that does not go into the tunnel is dropped by the guard:
        # here the namespace has no other way out, so check the guard's rule is in place.
        rules = sh(["nft", "list", "table", "inet", TABLE]).stdout
        results["guard_blocks_dns_outside_tunnel"] = "udp dport 53 drop" in rules and "tcp dport 53 drop" in rules
        results["guard_blocks_ipv6"] = "meta nfproto ipv6 drop" in rules
        r = in_ns(scratch, "curl -s -6 -m 5 https://api64.ipify.org || echo blocked")
        results["ipv6_leaves"] = r.stdout.strip() not in ("", "blocked")

        # From the tunnel the node host answers DNS on the gateway and nothing else: none
        # of the host's own services, on the gateway or on its public address.
        node_public = engine._session.sock.getpeername()[0] if engine._session else ""
        reach = []
        for addr in ("10.77.0.1", node_public):
            for port in HOST_PORTS:
                r = in_ns(scratch, f"timeout 4 bash -c '</dev/tcp/{addr}/{port}' 2>/dev/null && echo open || echo closed", 10)
                reach.append(r.stdout.strip() == "open")
        results["host_services_unreachable_from_tunnel"] = bool(node_public) and not any(reach)
        # The control: the same probe sees the resolver's TCP port open, so "closed" means closed.
        r = in_ns(scratch, "timeout 4 bash -c '</dev/tcp/10.77.0.1/53' 2>/dev/null && echo open || echo closed", 10)
        results["probe_sees_gateway_dns_tcp"] = r.stdout.strip() == "open"
        results["guard_blocks_doh_mdns_llmnr"] = "tcp dport 443 drop" in rules and "udp dport { 5353, 5355 } drop" in rules

        # Throughput, small: 5 MB through the tunnel.
        r = in_ns(scratch, "curl -s -4 -m 60 -o /dev/null -w '%{speed_download}' https://speed.cloudflare.com/__down?bytes=5000000", 70)
        try:
            results["download_mbit_s"] = round(float(r.stdout) * 8 / 1e6, 1)
        except ValueError:
            results["download_mbit_s"] = None

        sess = engine._session
        old = (sess.crypto, sess.sock.getpeername()) if sess else None
        engine.disconnect()
        st = engine.snapshot()
        results["disconnect_state"] = st["state"]
        results["tun_gone"] = sh(["ip", "link", "show", "spvc0"]).returncode != 0
        results["guard_gone"] = sh(["nft", "list", "table", "inet", TABLE]).returncode != 0
        results["resolv_restored"] = (scratch / "resolv.conf").read_text().startswith("# no resolver")
        if old:
            crypto, peer = old
            s = host_socket()
            s.settimeout(3)
            s.connect(peer)
            s.send(crypto.seal(MsgType.PING, b""))
            try:
                s.recv(2048)
                results["node_forgot_session"] = False
            except socket.timeout:
                results["node_forgot_session"] = True
            s.close()
        ok = (
            results.get("exit_country") == "FI"
            and results.get("exit_country_second_source") == "FI"
            and results.get("exit_is_not_host")
            and results.get("resolver") == "10.77.0.1"
            and results.get("name_resolves_in_tunnel")
            and results.get("dns_exits_via_node_resolver")
            and results.get("guard_blocks_dns_outside_tunnel")
            and results.get("guard_blocks_ipv6")
            and not results.get("ipv6_leaves")
            and results.get("host_services_unreachable_from_tunnel")
            and results.get("probe_sees_gateway_dns_tcp")
            and results.get("guard_blocks_doh_mdns_llmnr")
            and results.get("disconnect_state") == "off"
            and results.get("tun_gone")
            and results.get("guard_gone")
            and results.get("resolv_restored")
            and results.get("node_forgot_session")
        )
        return report(results, bool(ok))
    finally:
        os.setns(host_ns, CLONE_NEWNET)
        sh(["ip", "netns", "del", NS])


def report(results: dict, ok: bool) -> int:
    results["PASS"] = ok
    print(json.dumps(results, indent=1))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
