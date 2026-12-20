"""Linux network control for the engine: TUN, routes, DNS and the leak guard.

The leak guard is an nftables table of the engine's own (inet shear_privacy_vpn_client).
While it is up:
  - DNS (port 53, UDP and TCP) may only go into the tunnel;
  - IPv6 may not leave the machine at all (the tunnel is IPv4), except the
    neighbour-discovery messages a link needs;
  - with the kill switch on, nothing at all leaves except into the tunnel and to the
    Finland node itself.
The guard is put up before the routes move and taken down after they move back, and
it stays up while a lost link is retried. Every change is runtime only.
"""

from __future__ import annotations

import fcntl
import os
import select
import shutil
import struct
import subprocess
from pathlib import Path

TUNSETIFF = 0x400454CA
IFF_TUN = 0x0001
IFF_NO_PI = 0x1000
TABLE = "shear_privacy_vpn_client"


def run(*args: str, check: bool = True, input: str | None = None) -> str:
    p = subprocess.run(list(args), capture_output=True, text=True, input=input)
    if check and p.returncode != 0:
        raise OSError(f"{args[0]} failed")
    return p.stdout


class LinuxTun:
    def __init__(self, name: str):
        self.fd = os.open("/dev/net/tun", os.O_RDWR)
        fcntl.ioctl(self.fd, TUNSETIFF, struct.pack("16sH", name.encode("ascii"), IFF_TUN | IFF_NO_PI))
        self.name = name

    def read(self, timeout: float) -> bytes | None:
        r, _, _ = select.select([self.fd], [], [], timeout)
        return os.read(self.fd, 65535) if r else None

    def write(self, packet: bytes) -> None:
        os.write(self.fd, packet)

    def close(self) -> None:
        try:
            os.close(self.fd)
        except OSError:
            pass


class LinuxNet:
    def __init__(self, tun_name: str = "spvc0", resolv: Path = Path("/etc/resolv.conf"), state: Path | None = None,
                 node_route: bool = True):
        self.tun_name = tun_name
        self.node_route = node_route
        self.tun: LinuxTun | None = None
        self.resolv = resolv
        self.state = state or Path("/run/shear-privacy-vpn-client")
        self._routes: list[list[str]] = []
        self._dns_mode: str | None = None
        self._guard = False

    # ---- guard

    def guard_rules(self, node_ip: str, node_port: int, kill_switch: bool) -> str:
        tun = self.tun_name
        lines = [
            f"table inet {TABLE} {{",
            "  chain out {",
            "    type filter hook output priority -5; policy accept;",
            '    oifname "lo" accept',
            f'    oifname "{tun}" accept',
            f"    ip daddr {node_ip} udp dport {node_port} accept",
            "    udp dport 53 drop",
            "    tcp dport 53 drop",
            "    udp dport 853 drop",
            "    tcp dport 853 drop",
            "    meta nfproto ipv6 icmpv6 type { nd-router-solicit, nd-neighbor-solicit, nd-neighbor-advert } accept",
            "    meta nfproto ipv6 drop",
        ]
        if kill_switch:
            lines.append("    drop")
        lines += ["  }", "}"]
        return "\n".join(lines) + "\n"

    def _guard_up(self, node_ip: str, node_port: int, kill_switch: bool) -> None:
        if self._guard:
            run("nft", "delete", "table", "inet", TABLE, check=False)
        run("nft", "-f", "-", input=self.guard_rules(node_ip, node_port, kill_switch))
        self._guard = True

    def _guard_down(self) -> None:
        run("nft", "delete", "table", "inet", TABLE, check=False)
        self._guard = False

    # ---- session

    def apply(self, params, node_ip: str, node_port: int, kill_switch: bool) -> None:
        """Guard first, then the tunnel, routes and DNS. Called again after a lost link."""
        self._guard_up(node_ip, node_port, kill_switch)
        if self.tun is None:
            self.tun = LinuxTun(self.tun_name)
        t = self.tun_name
        run("ip", "addr", "flush", "dev", t)
        run("ip", "addr", "add", f"{params.vpn_ip}/32", "peer", params.gateway_ip, "dev", t)
        run("ip", "link", "set", t, "mtu", str(params.mtu), "up")
        if self.node_route:
            via = _route_to(node_ip)
            self._route(["ip", "route", "replace", f"{node_ip}/32", *via])
        self._route(["ip", "route", "replace", "0.0.0.0/1", "dev", t])
        self._route(["ip", "route", "replace", "128.0.0.0/1", "dev", t])
        self._dns_up(params.gateway_ip)

    def _route(self, cmd: list[str]) -> None:
        run(*cmd)
        undo = ["ip", "route", "del", cmd[3]]
        if undo not in self._routes:
            self._routes.append(undo)

    def drop_session(self) -> None:
        """A session ended but the user still wants the tunnel: everything stays as it is,
        so traffic waits on the quiet tunnel instead of leaving outside it (fail closed)."""

    def revert(self) -> None:
        for cmd in reversed(self._routes):
            run(*cmd, check=False)
        self._routes.clear()
        self._dns_down()
        if self.tun is not None:
            self.tun.close()
            self.tun = None
        run("ip", "link", "del", self.tun_name, check=False)
        self._guard_down()

    # ---- DNS

    def _dns_up(self, gateway: str) -> None:
        if self._dns_mode:
            return
        if shutil.which("resolvectl") and "127.0.0.53" in _read(self.resolv):
            run("resolvectl", "dns", self.tun_name, gateway)
            run("resolvectl", "domain", self.tun_name, "~.")
            run("resolvectl", "default-route", self.tun_name, "true")
            run("resolvectl", "flush-caches", check=False)
            self._dns_mode = "resolved"
        else:
            self.state.mkdir(parents=True, exist_ok=True)
            os.chmod(self.state, 0o700)
            backup = self.state / "resolv.conf.before"
            if not backup.exists():
                backup.write_bytes(self.resolv.read_bytes() if self.resolv.exists() else b"")
            self.resolv.write_text(f"# Shear Privacy VPN: DNS goes into the tunnel\nnameserver {gateway}\n")
            self._dns_mode = "file"

    def _dns_down(self) -> None:
        if self._dns_mode == "resolved":
            run("resolvectl", "revert", self.tun_name, check=False)
        elif self._dns_mode == "file":
            backup = self.state / "resolv.conf.before"
            if backup.exists():
                self.resolv.write_bytes(backup.read_bytes())
                backup.unlink()
        self._dns_mode = None


def _read(p: Path) -> str:
    try:
        return p.read_text()
    except OSError:
        return ""


def _route_to(ip: str) -> list[str]:
    """How the node is reached now, before the default moves into the tunnel."""
    words = run("ip", "-4", "route", "get", ip).split()
    out: list[str] = []
    if "via" in words:
        out += ["via", words[words.index("via") + 1]]
    if "dev" in words:
        out += ["dev", words[words.index("dev") + 1]]
    if not out:
        raise OSError("no route to the node")
    return out
