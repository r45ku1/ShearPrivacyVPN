"""Linux network control for the engine: TUN, routes, DNS and the leak guard.

The leak guard is an nftables table of the engine's own (inet shear_privacy_vpn_client).
While it is up:
  - DNS (port 53, UDP and TCP) may only go into the tunnel;
  - IPv6 may not leave the machine at all (the tunnel is IPv4), except the
    neighbour-discovery messages a link needs;
  - DNS over HTTPS to the large public resolvers, mDNS and LLMNR may not leave outside
    the tunnel (spv_engine/leaks.py);
  - with the kill switch on, nothing at all leaves except into the tunnel and to the
    ShearVPN node itself.
The guard is put up before the routes move and taken down after they move back, and
it stays up while a lost link is retried. A change to it is one nftables transaction
(the table is never missing in between), and a guard a crashed run left is taken back
by cleanup_stale() when the engine starts. Every change is runtime only.
"""

from __future__ import annotations

import os
import select
import shutil
import struct
import subprocess
from pathlib import Path

from .leaks import DOH_PORT, DOH_RESOLVERS_V4, LOCAL_NAME_PORTS

TUNSETIFF = 0x400454CA
IFF_TUN = 0x0001
IFF_NO_PI = 0x1000
TABLE = "shear_privacy_vpn_client"


def run(*args: str, check: bool = True, input: str | None = None) -> str:
    try:
        p = subprocess.run(list(args), capture_output=True, text=True, input=input)
    except OSError:
        if check:
            raise OSError(f"{args[0]} failed") from None
        return ""  # a tool that is missing, when its answer does not matter
    if check and p.returncode != 0:
        raise OSError(f"{args[0]} failed")
    return p.stdout


class LinuxTun:
    def __init__(self, name: str):
        import fcntl  # Linux only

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
                 node_route: bool = True, runner=None, open_tun=None):
        self._run = runner or run
        self._open_tun = open_tun or LinuxTun
        self.tun_name = tun_name
        self.node_route = node_route
        self.tun: LinuxTun | None = None
        self.resolv = resolv
        self.state = state or Path("/run/shear-privacy-vpn-client")
        self._routes: list[list[str]] = []
        self._dns_mode: str | None = None
        self._guard: tuple | None = None  # what the guard in place was made for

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
            f"    ip daddr {{ {', '.join(DOH_RESOLVERS_V4)} }} tcp dport {DOH_PORT} drop",
            f"    ip daddr {{ {', '.join(DOH_RESOLVERS_V4)} }} udp dport {DOH_PORT} drop",
            f"    udp dport {{ {', '.join(str(p) for p in LOCAL_NAME_PORTS)} }} drop",
            "    meta nfproto ipv6 icmpv6 type { nd-router-solicit, nd-neighbor-solicit, nd-neighbor-advert } accept",
            "    meta nfproto ipv6 drop",
        ]
        if kill_switch:
            lines.append("    drop")
        lines += ["  }", "}"]
        return "\n".join(lines) + "\n"

    def _guard_up(self, node_ip: str, node_port: int, kill_switch: bool) -> None:
        spec = (node_ip, int(node_port), bool(kill_switch))
        if self._guard == spec:
            return  # a reconnect to the same node: the guard in place is the right one
        # One transaction: the table is made if missing, emptied and filled again, so
        # there is never a moment without the guard.
        text = (f"add table inet {TABLE}\nflush table inet {TABLE}\n"
                + self.guard_rules(node_ip, node_port, kill_switch))
        self._run("nft", "-f", "-", input=text)
        self._guard = spec

    def _guard_down(self) -> None:
        self._run("nft", "delete", "table", "inet", TABLE, check=False)
        self._guard = None

    def cleanup_stale(self) -> None:
        """Takes back what a crashed run left: its guard, its tunnel device, and the
        resolv.conf it replaced (so a crash never leaves DNS locked out)."""
        self._run("nft", "delete", "table", "inet", TABLE, check=False)
        self._run("ip", "link", "del", self.tun_name, check=False)
        backup = self.state / "resolv.conf.before"
        if backup.exists():
            self.resolv.write_bytes(backup.read_bytes())
            backup.unlink()

    # ---- session

    def apply(self, params, node_ip: str, node_port: int, kill_switch: bool) -> None:
        """Guard first, then the tunnel, routes and DNS. Called again after a lost link."""
        self._guard_up(node_ip, node_port, kill_switch)
        if self.tun is None:
            self.tun = self._open_tun(self.tun_name)
        t = self.tun_name
        self._run("ip", "addr", "flush", "dev", t)
        self._run("ip", "addr", "add", f"{params.vpn_ip}/32", "peer", params.gateway_ip, "dev", t)
        self._run("ip", "link", "set", t, "mtu", str(params.mtu), "up")
        if self.node_route:
            via = _route_to(node_ip, self._run)
            self._route(["ip", "route", "replace", f"{node_ip}/32", *via])
        self._route(["ip", "route", "replace", "0.0.0.0/1", "dev", t])
        self._route(["ip", "route", "replace", "128.0.0.0/1", "dev", t])
        self._dns_up(params.gateway_ip)

    def _route(self, cmd: list[str]) -> None:
        self._run(*cmd)
        undo = ["ip", "route", "del", cmd[3]]
        if undo not in self._routes:
            self._routes.append(undo)

    def drop_session(self) -> None:
        """A session ended but the user still wants the tunnel: everything stays as it is,
        so traffic waits on the quiet tunnel instead of leaving outside it (fail closed)."""

    def revert(self) -> None:
        # Every step runs even when one before it fails (a resolv.conf that cannot be written
        # back never leaves the device or the guard in place); the first failure is still said.
        try:
            for cmd in reversed(self._routes):
                self._run(*cmd, check=False)
            self._routes.clear()
            self._dns_down()
        finally:
            try:
                if self.tun is not None:
                    self.tun.close()
                    self.tun = None
            finally:
                try:
                    self._run("ip", "link", "del", self.tun_name, check=False)
                finally:
                    self._guard_down()

    # ---- DNS

    def _dns_up(self, gateway: str) -> None:
        if self._dns_mode:
            return
        if shutil.which("resolvectl") and "127.0.0.53" in _read(self.resolv):
            self._run("resolvectl", "dns", self.tun_name, gateway)
            self._run("resolvectl", "domain", self.tun_name, "~.")
            self._run("resolvectl", "default-route", self.tun_name, "true")
            self._run("resolvectl", "flush-caches", check=False)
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
            self._run("resolvectl", "revert", self.tun_name, check=False)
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


def _route_to(ip: str, runner=run) -> list[str]:
    """How the node is reached now, before the default moves into the tunnel."""
    words = runner("ip", "-4", "route", "get", ip).split()
    out: list[str] = []
    if "via" in words:
        out += ["via", words[words.index("via") + 1]]
    if "dev" in words:
        out += ["dev", words[words.index("dev") + 1]]
    if not out:
        raise OSError("no route to the node")
    return out
