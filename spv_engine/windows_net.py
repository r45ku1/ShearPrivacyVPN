"""Windows network control for the engine: Wintun adapter, routes, DNS and the leak guard.

Same interface as linux_net.LinuxNet (driven by core.Engine):
  tun                      packet IO on the Wintun adapter: read(timeout), write(packet), close()
  apply(params, node_ip, node_port, kill_switch)
                           guard first, then adapter, DNS and routes; called again after a lost link
  drop_session()           keeps everything in place (fail closed)
  revert()                 routes, DNS, adapter, then the guard last; safe to call twice
  cleanup_stale()          removes leak-guard rules a crashed run left behind

Adapter. Wintun, through the functions of the official wintun.h API only (the Wintun
prebuilt-binaries licence allows redistributing wintun.dll only alongside software that
uses it through that API). The DLL is loaded from next to the frozen executable, or from
third_party/wintun/<arch>/wintun.dll in a checkout (put there by tools/fetch_wintun.py,
which checks the pinned sha256; the engine itself never downloads anything). An adapter made
with WintunCreateAdapter is removed by WintunCloseAdapter, and by Windows when the process
ends, so the adapter and every route on it are runtime only.

Leak guard. Windows Firewall rules (netsh advfirewall), every one named with the prefix
"Shear Privacy VPN -". In Windows Firewall a block rule beats any allow rule, so "block
everything except X" is written as a block rule whose remote (or local) addresses are the
complement of X, given as ranges. While the guard is up:
  - DNS and DNS over TLS (TCP and UDP 53 and 853) may reach only the gateway 10.77.0.1,
    and only from the tunnel address. This also stops the "smart multi-homed name
    resolution" leak: Windows sends each query to the DNS servers of every adapter at
    once, and the copies meant for the other adapters' servers hit the port-53 rule.
  - IPv6 may not leave the machine (the tunnel is IPv4), except link-local and
    link-scope multicast (fe80::/10, ff02::/16: neighbour discovery).
  - with the kill switch on, IPv4 may leave only from the tunnel address, to the ShearVPN
    node (UDP to its port only) or to loopback. The local LAN is not allowed (strict).
The guard goes up before the routes move and comes down last, and it stays up while a
lost link is retried.

Firewall rules are the one thing Windows keeps across a reboot. If the engine dies
without revert(), the rules stay (fail closed: DNS and IPv6 stay blocked) until the next
apply() or cleanup_stale() removes them by name.

Privacy: nothing is logged and nothing is written to disk. Commands run with no window
and their output is discarded.
"""

from __future__ import annotations

import ctypes
import hashlib
import ipaddress
import platform
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

from .leaks import DOH_PORT, DOH_RESOLVERS_V4, LOCAL_NAME_PORTS

ADAPTER_NAME = "Shear Privacy VPN"
TUNNEL_TYPE = "ShearPrivacyVPN"
# Fixed so Windows sees the same network each time (no new network-profile entry per connect).
ADAPTER_GUID = "{1200F1F6-D76C-4A60-94E0-BA3E029FAFDC}"

# Every guard rule has this one name (netsh allows many rules with one name), so a single
# "delete rule name=..." removes the whole guard; the description says what each rule is.
RULE_NAME = "Shear Privacy VPN"
# Two names, so a guard that must change (a new tunnel address after a reconnect) is
# replaced with no gap: the new set goes up under the other name before the old goes.
RULE_NAMES = (RULE_NAME, f"{RULE_NAME} 2")
RULE_PREFIX = f"{RULE_NAME} -"
TUNNEL_NET = ipaddress.IPv4Network("10.77.0.0/24")
GATEWAY = "10.77.0.1"
LOOPBACK4 = ipaddress.IPv4Network("127.0.0.0/8")
DNS_PORTS = "53,853"
# Never blocked: link-local and link-scope multicast (neighbour discovery), and :: and ::1
# (not a destination / loopback, which Windows Firewall does not filter anyway).
IPV6_ALLOWED = ("fe80::/10", "ff02::/16")
IPV6_NOT_ROUTED = "::/127"

RULE_DNS_UDP = f"{RULE_PREFIX} DNS UDP"
RULE_DNS_TCP = f"{RULE_PREFIX} DNS TCP"
RULE_DNS_GW_UDP = f"{RULE_PREFIX} DNS UDP outside tunnel"
RULE_DNS_GW_TCP = f"{RULE_PREFIX} DNS TCP outside tunnel"
RULE_IPV6 = f"{RULE_PREFIX} IPv6"
RULE_KS_IPV4 = f"{RULE_PREFIX} kill switch IPv4"
RULE_KS_NODE_TCP = f"{RULE_PREFIX} kill switch node TCP"
RULE_KS_NODE_UDP = f"{RULE_PREFIX} kill switch node UDP"
RULE_KS_NODE_ICMP = f"{RULE_PREFIX} kill switch node ICMP"
RULE_DOH_TCP = f"{RULE_PREFIX} DNS over HTTPS TCP outside tunnel"
RULE_DOH_UDP = f"{RULE_PREFIX} DNS over HTTPS UDP outside tunnel"
RULE_LOCAL_NAMES = f"{RULE_PREFIX} mDNS and LLMNR"
ALL_RULES = (RULE_DNS_UDP, RULE_DNS_TCP, RULE_DNS_GW_UDP, RULE_DNS_GW_TCP, RULE_IPV6,
             RULE_DOH_TCP, RULE_DOH_UDP, RULE_LOCAL_NAMES,
             RULE_KS_IPV4, RULE_KS_NODE_TCP, RULE_KS_NODE_UDP, RULE_KS_NODE_ICMP)

# Wintun 0.14.1, as tools/fetch_wintun.py fetches it: loaded only if the file is exactly this.
WINTUN_SHA256 = {
    "amd64": "e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce",
    "arm64": "f7ba89005544be9d85231a9e0d5f23b2d15b3311667e2dad0debd344918a3f80",
}
# The only programs the engine runs, always from the system folder.
SYSTEM_TOOLS = ("netsh", "route", "ipconfig")

ROUTE_METRIC = 5
NODE_ROUTE_METRIC = 1
CMD_TIMEOUT = 20.0
CREATE_NO_WINDOW = 0x08000000

# The only Wintun functions this module calls (official wintun.h API).
WINTUN_API = (
    "WintunCreateAdapter", "WintunOpenAdapter", "WintunCloseAdapter", "WintunGetAdapterLUID",
    "WintunStartSession", "WintunEndSession", "WintunGetReadWaitEvent", "WintunReceivePacket",
    "WintunReleaseReceivePacket", "WintunAllocateSendPacket", "WintunSendPacket",
)
RING_CAPACITY = 0x400000  # 4 MiB, within WINTUN_MIN/MAX_RING_CAPACITY
MAX_IP_PACKET = 0xFFFF
ERROR_HANDLE_EOF = 38
ERROR_NO_MORE_ITEMS = 259
ERROR_BUFFER_OVERFLOW = 111

V4_ALL = (0, 2**32 - 1)
V6_ALL = (0, 2**128 - 1)


# ---------------------------------------------------------------- address ranges (pure)

def ranges_excluding(full: tuple[int, int], excluded) -> list[tuple[int, int]]:
    """The parts of the integer range `full` not covered by any (lo, hi) in `excluded`."""
    out: list[tuple[int, int]] = []
    cur = full[0]
    for lo, hi in sorted(excluded):
        lo, hi = max(lo, full[0]), min(hi, full[1])
        if lo > hi:
            continue
        if lo > cur:
            out.append((cur, lo - 1))
        cur = max(cur, hi + 1)
    if cur <= full[1]:
        out.append((cur, full[1]))
    return out


def _span(net: str) -> tuple[int, int]:
    n = ipaddress.ip_network(net, strict=False)
    return int(n.network_address), int(n.broadcast_address)


def _fmt(ranges, v6: bool) -> str:
    make = ipaddress.IPv6Address if v6 else ipaddress.IPv4Address
    parts = []
    for lo, hi in ranges:
        parts.append(str(make(lo)) if lo == hi else f"{make(lo)}-{make(hi)}")
    return ",".join(parts)


def ipv4_except(*nets: str) -> str:
    """Every IPv4 address but `nets`, as a netsh address list of ranges."""
    return _fmt(ranges_excluding(V4_ALL, [_span(n) for n in nets]), v6=False)


def ipv6_except(*nets: str) -> str:
    return _fmt(ranges_excluding(V6_ALL, [_span(n) for n in nets]), v6=True)


def ports_except(port: int) -> str:
    return ",".join(f"{a}-{b}" if a != b else str(a) for a, b in ranges_excluding((0, 65535), [(port, port)]))


# ---------------------------------------------------------------- command builders (pure)

def _rule(what: str, name: str = RULE_NAME, **spec: str) -> list[str]:
    argv = ["netsh", "advfirewall", "firewall", "add", "rule", f"name={name}", f"description={what}",
            "dir=out", "action=block"]
    argv += [f"{k}={v}" for k, v in spec.items()]
    return argv + ["profile=any", "enable=yes"]


def guard_commands(node_ip: str, node_port: int, kill_switch: bool, vpn_ip: str,
                   name: str = RULE_NAME) -> list[list[str]]:
    """The leak-guard rules, in the order they go up. "Outside the tunnel" is any local
    address but this tunnel's own (vpn_ip), so another interface holding a 10.77.0.x
    address is outside it too (and apply() refuses to connect while one does)."""
    _check_node(node_ip, node_port)
    me = ipaddress.IPv4Address(vpn_ip)
    if me not in TUNNEL_NET or str(me) == GATEWAY or me in (TUNNEL_NET.network_address, TUNNEL_NET.broadcast_address):
        raise OSError("The ShearVPN node sent tunnel settings this app does not use.")
    not_gw = ipv4_except(f"{GATEWAY}/32") + "," + ipv6_except(IPV6_NOT_ROUTED)
    outside = ipv4_except(f"{vpn_ip}/32")
    doh = ",".join(DOH_RESOLVERS_V4)
    r = lambda what, **kw: _rule(what, name=name, **kw)  # noqa: E731
    cmds = [
        r(RULE_DNS_UDP, protocol="udp", remoteport=DNS_PORTS, remoteip=not_gw),
        r(RULE_DNS_TCP, protocol="tcp", remoteport=DNS_PORTS, remoteip=not_gw),
        r(RULE_DNS_GW_UDP, protocol="udp", remoteport=DNS_PORTS, remoteip=GATEWAY, localip=outside),
        r(RULE_DNS_GW_TCP, protocol="tcp", remoteport=DNS_PORTS, remoteip=GATEWAY, localip=outside),
        r(RULE_IPV6, protocol="any", remoteip=ipv6_except(IPV6_NOT_ROUTED, *IPV6_ALLOWED)),
        r(RULE_DOH_TCP, protocol="tcp", remoteport=str(DOH_PORT), remoteip=doh, localip=outside),
        r(RULE_DOH_UDP, protocol="udp", remoteport=str(DOH_PORT), remoteip=doh, localip=outside),
        r(RULE_LOCAL_NAMES, protocol="udp", remoteport=",".join(str(p) for p in LOCAL_NAME_PORTS)),
    ]
    if kill_switch:
        cmds += [
            r(RULE_KS_IPV4, protocol="any", localip=outside,
              remoteip=ipv4_except(f"{node_ip}/32", f"{GATEWAY}/32", str(LOOPBACK4))),
            # To the node itself, outside the tunnel: its RPT port only. (Other IP protocols
            # need raw sockets, which only an administrator can open.)
            r(RULE_KS_NODE_TCP, protocol="tcp", localip=outside, remoteip=node_ip),
            r(RULE_KS_NODE_UDP, protocol="udp", localip=outside, remoteip=node_ip,
              remoteport=ports_except(node_port)),
            r(RULE_KS_NODE_ICMP, protocol="icmpv4", localip=outside, remoteip=node_ip),
        ]
    return cmds


def guard_down_commands() -> list[list[str]]:
    """Removes the guard, and any a crashed run left: one call per rule-set name."""
    return [["netsh", "advfirewall", "firewall", "delete", "rule", f"name={n}"] for n in RULE_NAMES]


_FW_LOCAL = "SYSTEM\\CurrentControlSet\\Services\\SharedAccess\\Parameters\\FirewallPolicy\\"
_FW_POLICY = "SOFTWARE\\Policies\\Microsoft\\WindowsFirewall\\"
_FW_PROFILES = ("DomainProfile", "StandardProfile", "PublicProfile")


def _read_enable_firewall(key: str):
    """EnableFirewall under HKLM\\<key>, or None when it is not set."""
    import winreg

    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key) as k:
            return int(winreg.QueryValueEx(k, "EnableFirewall")[0])
    except (OSError, ValueError, TypeError):
        return None


def firewall_enabled(read=_read_enable_firewall) -> bool:
    """Whether Windows Firewall is on for every profile (the guard's rules do nothing while it
    is off). A group policy setting wins over the local one; a profile not known to be on is off."""
    for prof in _FW_PROFILES:
        v = read(_FW_POLICY + prof)
        if v is None:
            v = read(_FW_LOCAL + prof)
        if v != 1:
            return False
    return True


def adapter_commands(if_index: int, vpn_ip: str, mtu: int) -> list[list[str]]:
    """Address /32 with no gateway (Wintun cannot ARP one), MTU, lowest interface metric."""
    i = str(if_index)
    return [
        ["netsh", "interface", "ipv4", "set", "address", f"name={i}", "source=static",
         f"address={vpn_ip}", "mask=255.255.255.255", "gateway=none", "store=active"],
        ["netsh", "interface", "ipv4", "set", "subinterface", f"interface={i}", f"mtu={mtu}", "store=active"],
        ["netsh", "interface", "ipv4", "set", "interface", f"interface={i}", "metric=1", "dadtransmits=0",
         "store=active"],
    ]


def dns_commands(if_index: int, gateway: str = GATEWAY) -> list[list[str]]:
    return [["netsh", "interface", "ipv4", "set", "dnsservers", f"name={if_index}", "source=static",
             f"address={gateway}", "register=none", "validate=no"]]


def dns_revert_commands(if_index: int) -> list[list[str]]:
    return [["netsh", "interface", "ipv4", "set", "dnsservers", f"name={if_index}", "source=dhcp"],
            flush_dns_command()]


def flush_dns_command() -> list[str]:
    return ["ipconfig", "/flushdns"]


def _route_add(dest: str, mask: str, gw: str, if_index: int, metric: int) -> list[str]:
    return ["route", "add", dest, "mask", mask, gw, "metric", str(metric), "IF", str(if_index)]


def _route_del(dest: str, mask: str, gw: str, if_index: int) -> list[str]:
    return ["route", "delete", dest, "mask", mask, gw, "IF", str(if_index)]


def node_route_commands(node_ip: str, via: tuple[str, int]) -> tuple[list[str], list[str]]:
    """(add, undo) for the /32 host route that keeps the node outside the tunnel."""
    gw, ifi = via
    return (_route_add(node_ip, "255.255.255.255", gw, ifi, NODE_ROUTE_METRIC),
            _route_del(node_ip, "255.255.255.255", gw, ifi))


def tunnel_route_commands(if_index: int) -> list[tuple[list[str], list[str]]]:
    """(add, undo) pairs: the tunnel subnet and the two halves of IPv4, on-link to the adapter."""
    out = []
    for dest, mask in (("10.77.0.0", "255.255.255.0"), ("0.0.0.0", "128.0.0.0"), ("128.0.0.0", "128.0.0.0")):
        out.append((_route_add(dest, mask, "0.0.0.0", if_index, ROUTE_METRIC),
                    _route_del(dest, mask, "0.0.0.0", if_index)))
    return out


def route_commands(if_index: int, node_ip: str, via: tuple[str, int]) -> list[list[str]]:
    """All route adds in order: the node's host route first, so the tunnel's own UDP never loops into it."""
    return [node_route_commands(node_ip, via)[0]] + [a for a, _ in tunnel_route_commands(if_index)]


def revert_commands(if_index: int | None, routes_undo: list[list[str]], dns_set: bool) -> list[list[str]]:
    """Commands revert() runs, in order: routes, DNS, (the adapter closes here), then the guard."""
    cmds = list(reversed(routes_undo))
    if dns_set and if_index:
        cmds += dns_revert_commands(if_index)
    return cmds + guard_down_commands()


def pick_default_route(rows, exclude_if: int | None) -> tuple[str, int] | None:
    """Best IPv4 default route (dest 0.0.0.0/0) not on `exclude_if`: rows are (dest, mask, nexthop, if, metric)."""
    best = None
    for dest, mask, nexthop, ifi, metric in rows:
        if dest != "0.0.0.0" or mask != "0.0.0.0" or ifi == exclude_if:
            continue
        if best is None or metric < best[0]:
            best = (metric, nexthop, ifi)
    return (best[1], best[2]) if best else None


def on_link(nexthop: str, dest: str) -> str:
    """IP Helper reports an on-link route with the destination (or 0.0.0.0) as next hop."""
    return "0.0.0.0" if nexthop in ("0.0.0.0", dest) else nexthop


def check_params(params) -> None:
    try:
        vpn = ipaddress.IPv4Address(params.vpn_ip)
        gw = ipaddress.IPv4Address(params.gateway_ip)
        mtu = int(params.mtu)
    except (ValueError, TypeError):
        raise OSError("The ShearVPN node sent tunnel settings this app does not use.") from None
    if (str(gw) != GATEWAY or vpn not in TUNNEL_NET or vpn in (TUNNEL_NET.network_address, gw,
                                                             TUNNEL_NET.broadcast_address)
            or not 576 <= mtu <= 1500):
        raise OSError("The ShearVPN node sent tunnel settings this app does not use.")


def _check_node(node_ip: str, node_port: int) -> None:
    ip = ipaddress.IPv4Address(node_ip)
    if ip in TUNNEL_NET or ip in LOOPBACK4 or not 0 < int(node_port) < 65536:
        raise OSError("The ShearVPN node's address cannot be used.")


def ip_to_dword(ip: str) -> int:
    """An IPv4 address as IP Helper's DWORD (network byte order in memory)."""
    return int.from_bytes(socket.inet_aton(ip), "little")


def dword_to_ip(v: int) -> str:
    return socket.inet_ntoa(int(v).to_bytes(4, "little"))


# ---------------------------------------------------------------- running commands

def system_dir() -> Path:
    """The Windows system folder, asked of Windows itself (not of an environment variable)."""
    if sys.platform != "win32":
        return Path("C:/Windows/System32")
    buf = ctypes.create_unicode_buffer(260)
    n = ctypes.windll.kernel32.GetSystemDirectoryW(buf, len(buf))
    if not 0 < n < len(buf):
        raise OSError("The Windows system folder could not be found.")
    return Path(buf.value)


def _sysdll(name: str):
    """A system DLL by its full path, never by the search order (the app folder is writable)."""
    return ctypes.WinDLL(str(system_dir() / f"{name}.dll"), use_last_error=True)


def run(argv: list[str], check: bool = True) -> int:
    """Runs one of the system's own tools with no window; output is discarded, nothing
    reaches a file. The engine is elevated, so the tool is named by its full System32 path."""
    if not argv or argv[0] not in SYSTEM_TOOLS:
        raise OSError("The engine runs only the system's own network tools.")
    argv = [str(system_dir() / f"{argv[0]}.exe"), *argv[1:]]
    try:
        p = subprocess.run(argv, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                           creationflags=CREATE_NO_WINDOW if sys.platform == "win32" else 0, timeout=CMD_TIMEOUT)
    except (OSError, subprocess.TimeoutExpired):
        if check:
            raise OSError(f"{argv[0]} did not run") from None
        return -1
    if check and p.returncode != 0:
        raise OSError(f"{argv[0]} failed")
    return p.returncode


# ---------------------------------------------------------------- Wintun

def _arch() -> str:
    m = platform.machine().lower()
    if m in ("amd64", "x86_64") and ctypes.sizeof(ctypes.c_void_p) == 8:
        return "amd64"
    if m in ("arm64", "aarch64"):
        return "arm64"
    raise OSError("This Windows edition is not supported.")


def wintun_dll_candidates(frozen: bool | None = None, executable: str | None = None,
                          arch: str | None = None) -> list[Path]:
    frozen = bool(getattr(sys, "frozen", False)) if frozen is None else frozen
    if frozen:
        return [Path(executable or sys.executable).resolve().parent / "wintun.dll"]
    repo = Path(__file__).resolve().parent.parent
    return [repo / "third_party" / "wintun" / (arch or _arch()) / "wintun.dll"]


def wintun_dll_path() -> Path:
    for p in wintun_dll_candidates():
        if p.is_file():
            return p
    raise OSError("wintun.dll is missing from the app folder.")


class _GUID(ctypes.Structure):
    _fields_ = [("Data1", ctypes.c_uint32), ("Data2", ctypes.c_uint16), ("Data3", ctypes.c_uint16),
                ("Data4", ctypes.c_ubyte * 8)]

    @classmethod
    def parse(cls, text: str) -> "_GUID":
        import uuid

        u = uuid.UUID(text)
        g = cls(u.time_low, u.time_mid, u.time_hi_version)
        g.Data4[:] = list(u.bytes[8:])
        return g


class _LUID(ctypes.Structure):
    _fields_ = [("Value", ctypes.c_uint64)]


_GENERIC_READ = 0x80000000
_FILE_SHARE_READ = 0x00000001
_OPEN_EXISTING = 3
_INVALID_HANDLE = ctypes.c_void_p(-1).value


def _open_read_only_locked(path: Path):
    """The file opened so that nobody can write, rename or delete it while it is held."""
    from ctypes import wintypes as w

    k32 = ctypes.windll.kernel32
    k32.CreateFileW.argtypes = [w.LPCWSTR, w.DWORD, w.DWORD, ctypes.c_void_p, w.DWORD, w.DWORD, w.HANDLE]
    k32.CreateFileW.restype = w.HANDLE
    h = k32.CreateFileW(str(path), _GENERIC_READ, _FILE_SHARE_READ, None, _OPEN_EXISTING, 0, None)
    if not h or h == _INVALID_HANDLE:
        raise OSError("wintun.dll is missing from the app folder.")
    return h


def _read_handle(h) -> bytes:
    from ctypes import wintypes as w

    k32 = ctypes.windll.kernel32
    out = bytearray()
    buf = ctypes.create_string_buffer(1 << 16)
    got = w.DWORD(0)
    while True:
        if not k32.ReadFile(w.HANDLE(h), buf, len(buf), ctypes.byref(got), None):
            raise OSError("wintun.dll could not be read.")
        if got.value == 0:
            return bytes(out)
        out += buf.raw[: got.value]


def authenticode_valid(path: Path, handle=None) -> bool:
    """Whether Windows trusts the file's Authenticode signature (WinVerifyTrust, offline)."""
    from ctypes import wintypes as w

    class WINTRUST_FILE_INFO(ctypes.Structure):
        _fields_ = [("cbStruct", w.DWORD), ("pcwszFilePath", w.LPCWSTR), ("hFile", w.HANDLE),
                    ("pgKnownSubject", ctypes.c_void_p)]

    class WINTRUST_DATA(ctypes.Structure):
        _fields_ = [("cbStruct", w.DWORD), ("pPolicyCallbackData", ctypes.c_void_p),
                    ("pSIPClientData", ctypes.c_void_p), ("dwUIChoice", w.DWORD),
                    ("fdwRevocationChecks", w.DWORD), ("dwUnionChoice", w.DWORD),
                    ("pFile", ctypes.POINTER(WINTRUST_FILE_INFO)), ("dwStateAction", w.DWORD),
                    ("hWVTStateData", w.HANDLE), ("pwszURLReference", w.LPWSTR), ("dwProvFlags", w.DWORD),
                    ("dwUIContext", w.DWORD), ("pSignatureSettings", ctypes.c_void_p)]

    action = _GUID.parse("{00AAC56B-CD44-11d0-8CC2-00C04FC295EE}")  # WINTRUST_ACTION_GENERIC_VERIFY_V2
    fi = WINTRUST_FILE_INFO(ctypes.sizeof(WINTRUST_FILE_INFO), str(path), handle, None)
    data = WINTRUST_DATA()
    data.cbStruct = ctypes.sizeof(WINTRUST_DATA)
    data.dwUIChoice = 2            # WTD_UI_NONE
    data.fdwRevocationChecks = 0   # WTD_REVOKE_NONE
    data.dwUnionChoice = 1         # WTD_CHOICE_FILE
    data.pFile = ctypes.pointer(fi)
    data.dwStateAction = 1         # WTD_STATEACTION_VERIFY
    data.dwProvFlags = 0x1000      # WTD_CACHE_ONLY_URL_RETRIEVAL: nothing goes on the network
    fn = _sysdll("wintrust").WinVerifyTrust
    fn.argtypes = [w.HWND, ctypes.POINTER(_GUID), ctypes.POINTER(WINTRUST_DATA)]
    fn.restype = ctypes.c_long
    status = fn(None, ctypes.byref(action), ctypes.byref(data))
    data.dwStateAction = 2         # WTD_STATEACTION_CLOSE
    fn(None, ctypes.byref(action), ctypes.byref(data))
    return status == 0


def load_wintun(path: Path | None = None):
    """Loads wintun.dll and binds exactly the WINTUN_API functions, with their wintun.h
    signatures. The engine runs elevated, so the DLL is loaded only if it is exactly the
    pinned Wintun build (sha256) and Windows trusts its signature, and it is held locked
    against writes from that check until it is loaded."""
    from ctypes import wintypes as w

    path = Path(path or wintun_dll_path())
    h = _open_read_only_locked(path)
    try:
        digest = hashlib.sha256(_read_handle(h)).hexdigest()
        if digest != WINTUN_SHA256.get(_arch()):
            raise OSError("wintun.dll in the app folder is not the Wintun build this app ships. Reinstall the app.")
        if not authenticode_valid(path, h):
            raise OSError("wintun.dll in the app folder is not the Wintun build this app ships. Reinstall the app.")
        dll = ctypes.WinDLL(str(path), use_last_error=True)
    finally:
        ctypes.windll.kernel32.CloseHandle(w.HANDLE(h))
    vp, u8p = ctypes.c_void_p, ctypes.POINTER(ctypes.c_ubyte)
    sig = {
        "WintunCreateAdapter": ([w.LPCWSTR, w.LPCWSTR, ctypes.POINTER(_GUID)], vp),
        "WintunOpenAdapter": ([w.LPCWSTR], vp),
        "WintunCloseAdapter": ([vp], None),
        "WintunGetAdapterLUID": ([vp, ctypes.POINTER(_LUID)], None),
        "WintunStartSession": ([vp, w.DWORD], vp),
        "WintunEndSession": ([vp], None),
        "WintunGetReadWaitEvent": ([vp], w.HANDLE),
        "WintunReceivePacket": ([vp, ctypes.POINTER(w.DWORD)], u8p),
        "WintunReleaseReceivePacket": ([vp, u8p], None),
        "WintunAllocateSendPacket": ([vp, w.DWORD], u8p),
        "WintunSendPacket": ([vp, u8p], None),
    }
    api = {}
    for name in WINTUN_API:
        try:
            fn = getattr(dll, name)
        except AttributeError:
            raise OSError("wintun.dll is not a version this app supports.") from None
        fn.argtypes, fn.restype = sig[name]
        api[name] = fn
    return api


def _luid_to_index(luid: int) -> int:
    from ctypes import wintypes as w

    iph = _sysdll("iphlpapi")
    conv = iph.ConvertInterfaceLuidToIndex
    conv.argtypes = [ctypes.POINTER(_LUID), ctypes.POINTER(w.DWORD)]
    conv.restype = w.DWORD
    idx = w.DWORD(0)
    if conv(ctypes.byref(_LUID(luid)), ctypes.byref(idx)) != 0:
        return 0
    return int(idx.value)


class WintunTun:
    """The engine's tunnel adapter. read() and write() may run on different threads."""

    def __init__(self, api, adapter, created: bool):
        self._api = api
        self._adapter = adapter
        self.created = created
        self._session = None
        self._event = None
        self._rx = threading.Lock()
        self._tx = threading.Lock()
        self._closed = False
        self.if_index = 0

    @classmethod
    def open(cls, name: str = ADAPTER_NAME, wait: float = 5.0) -> "WintunTun":
        api = load_wintun()
        created = False
        # A leftover adapter of ours is reused (creating over its name can stall).
        adapter = api["WintunOpenAdapter"](name)
        if not adapter:
            guid = _GUID.parse(ADAPTER_GUID)
            adapter = api["WintunCreateAdapter"](name, TUNNEL_TYPE, ctypes.byref(guid))
            created = True
        if not adapter:
            raise OSError("The tunnel adapter could not be made. Run Shear Privacy VPN as administrator.")
        tun = cls(api, adapter, created)
        try:
            luid = _LUID()
            api["WintunGetAdapterLUID"](adapter, ctypes.byref(luid))
            deadline = time.monotonic() + wait
            while True:
                tun.if_index = _luid_to_index(int(luid.Value))
                if tun.if_index or time.monotonic() > deadline:
                    break
                time.sleep(0.1)
            if not tun.if_index:
                raise OSError("The tunnel adapter did not come up.")
        except BaseException:
            tun.close()
            raise
        return tun

    def start_session(self) -> None:
        """Opens the packet rings. Run after the netsh address change: it resets the adapter."""
        with self._rx, self._tx:
            if self._closed:
                raise OSError("The tunnel adapter is closed.")
            if self._session:
                self._api["WintunEndSession"](self._session)
                self._session = self._event = None
            s = self._api["WintunStartSession"](self._adapter, RING_CAPACITY)
            if not s:
                raise OSError("The tunnel adapter did not start.")
            self._session = s
            self._event = self._api["WintunGetReadWaitEvent"](s)

    def _receive(self) -> bytes | None:
        from ctypes import wintypes as w

        size = w.DWORD(0)
        ptr = self._api["WintunReceivePacket"](self._session, ctypes.byref(size))
        if not ptr:
            err = ctypes.get_last_error()
            if err == ERROR_NO_MORE_ITEMS:
                return None
            raise OSError("The tunnel adapter stopped.")
        try:
            return ctypes.string_at(ptr, int(size.value))
        finally:
            self._api["WintunReleaseReceivePacket"](self._session, ptr)

    def read(self, timeout: float) -> bytes | None:
        deadline = time.monotonic() + max(0.0, timeout)
        with self._rx:
            while True:
                if self._closed or not self._session:
                    raise OSError("The tunnel adapter is closed.")
                packet = self._receive()
                if packet is not None:
                    if packet and packet[0] >> 4 == 4:  # the tunnel carries IPv4 only
                        return packet
                    continue
                left = deadline - time.monotonic()
                if left <= 0:
                    return None
                ctypes.windll.kernel32.WaitForSingleObject(ctypes.c_void_p(self._event), int(left * 1000) + 1)

    def write(self, packet: bytes) -> None:
        n = len(packet)
        if not 0 < n <= MAX_IP_PACKET:
            return
        with self._tx:
            if self._closed or not self._session:
                raise OSError("The tunnel adapter is closed.")
            ptr = self._api["WintunAllocateSendPacket"](self._session, n)
            if not ptr:
                if ctypes.get_last_error() == ERROR_HANDLE_EOF:
                    raise OSError("The tunnel adapter stopped.")
                return  # ring full: drop, as a router would
            ctypes.memmove(ptr, packet, n)
            self._api["WintunSendPacket"](self._session, ptr)

    def close(self) -> None:
        with self._rx, self._tx:
            if self._closed:
                return
            self._closed = True
            if self._session:
                self._api["WintunEndSession"](self._session)
                self._session = self._event = None
            if self._adapter:
                self._api["WintunCloseAdapter"](self._adapter)  # removes an adapter we created
                self._adapter = None


# ---------------------------------------------------------------- IP Helper (read only)

def _forward_row_type():
    from ctypes import wintypes as w

    class MIB_IPFORWARDROW(ctypes.Structure):
        _fields_ = [(f, w.DWORD) for f in (
            "dest", "mask", "policy", "nexthop", "ifindex", "type", "proto", "age", "nexthop_as",
            "metric1", "metric2", "metric3", "metric4", "metric5")]

    return MIB_IPFORWARDROW


def best_route(dest: str) -> tuple[str, int]:
    """(next hop, interface index) Windows would use for `dest` right now."""
    Row = _forward_row_type()
    from ctypes import wintypes as w

    row = Row()
    fn = _sysdll("iphlpapi").GetBestRoute
    fn.argtypes = [w.DWORD, w.DWORD, ctypes.POINTER(Row)]
    fn.restype = w.DWORD
    if fn(ip_to_dword(dest), 0, ctypes.byref(row)) != 0 or not row.ifindex:
        raise OSError("There is no route to the ShearVPN node. Check the internet connection.")
    return on_link(dword_to_ip(row.nexthop), dest), int(row.ifindex)


def default_routes() -> list[tuple[str, str, str, int, int]]:
    from ctypes import wintypes as w

    Row = _forward_row_type()
    fn = _sysdll("iphlpapi").GetIpForwardTable
    fn.argtypes = [ctypes.c_void_p, ctypes.POINTER(w.ULONG), w.BOOL]
    fn.restype = w.DWORD
    size = w.ULONG(0)
    fn(None, ctypes.byref(size), False)
    buf = ctypes.create_string_buffer(size.value + 4 * ctypes.sizeof(Row))
    size = w.ULONG(len(buf))
    if fn(buf, ctypes.byref(size), False) != 0:
        return []
    count = w.DWORD.from_buffer(buf).value
    rows = (Row * count).from_buffer(buf, ctypes.sizeof(w.DWORD))
    return [(dword_to_ip(r.dest), dword_to_ip(r.mask), dword_to_ip(r.nexthop), int(r.ifindex), int(r.metric1))
            for r in rows]


def ipv4_addresses() -> list[tuple[str, int]]:
    """Every IPv4 address on this PC, with its interface index (GetIpAddrTable)."""
    from ctypes import wintypes as w

    class MIB_IPADDRROW(ctypes.Structure):
        _fields_ = [("addr", w.DWORD), ("index", w.DWORD), ("mask", w.DWORD), ("bcast", w.DWORD),
                    ("reasm", w.DWORD), ("unused", ctypes.c_ushort), ("type", ctypes.c_ushort)]

    fn = _sysdll("iphlpapi").GetIpAddrTable
    fn.argtypes = [ctypes.c_void_p, ctypes.POINTER(w.ULONG), w.BOOL]
    fn.restype = w.DWORD
    size = w.ULONG(0)
    fn(None, ctypes.byref(size), False)
    buf = ctypes.create_string_buffer(size.value + 8 * ctypes.sizeof(MIB_IPADDRROW))
    size = w.ULONG(len(buf))
    if fn(buf, ctypes.byref(size), False) != 0:
        raise OSError("This PC's addresses could not be read.")
    count = w.DWORD.from_buffer(buf).value
    rows = (MIB_IPADDRROW * count).from_buffer(buf, ctypes.sizeof(w.DWORD))
    return [(dword_to_ip(r.addr), int(r.index)) for r in rows]


def route_to_node(node_ip: str, tunnel_if: int | None) -> tuple[str, int]:
    """How the node is reached outside the tunnel: the best route to it, unless that is the
    tunnel (the node's host route went with a network that is gone), then the best default
    route that is not the tunnel's."""
    via = best_route(node_ip)
    if tunnel_if is None or via[1] != tunnel_if:
        return via
    d = pick_default_route(default_routes(), tunnel_if)
    if d is None:
        raise OSError("There is no route to the ShearVPN node. Check the internet connection.")
    return on_link(d[0], node_ip), d[1]


# ---------------------------------------------------------------- the engine's network control

REPIN_EVERY = 2.0


class WindowsNet:
    """runner, open_tun and find_route are the system hooks (tests pass fakes)."""

    def __init__(self, runner=run, open_tun=None, find_route=route_to_node, repin_every: float = REPIN_EVERY,
                 firewall_on=firewall_enabled, addresses=ipv4_addresses):
        self._run = runner
        self._firewall_on = firewall_on
        self._addresses = addresses
        self._guard_name: str | None = None  # which rule set is up
        self._open_tun = open_tun or WintunTun.open
        self._find_route = find_route
        self._repin_every = repin_every
        self._lock = threading.RLock()
        self.tun: WintunTun | None = None
        self._guard_spec: tuple | None = None
        self._guard_touched = False
        self._addr: tuple[str, int] | None = None
        self._dns = False
        self._routes: list[list[str]] = []       # undo commands, in the order the routes went in
        self._node_ip: str | None = None
        self._node_route: tuple[tuple[str, int], list[str]] | None = None
        self._repin_stop: threading.Event | None = None

    # ---- guard

    def cleanup_stale(self) -> None:
        """Removes guard rules a crashed run left behind (firewall rules outlive the process
        and a reboot). apply() does this too before the guard goes up."""
        with self._lock:
            for cmd in guard_down_commands():
                self._run(cmd, check=False)

    def _guard_up(self, node_ip: str, node_port: int, kill_switch: bool, vpn_ip: str) -> None:
        spec = (node_ip, int(node_port), bool(kill_switch), vpn_ip)
        if self._guard_spec == spec:
            return
        self._guard_touched = True
        if self._guard_name is None:
            for cmd in guard_down_commands():  # a crashed run's rules, if any (no rule: exit 1, fine)
                self._run(cmd, check=False)
            if not self._firewall_on():
                raise OSError("Windows Firewall is off, so the leak guard cannot work. Turn it on, then connect.")
            for cmd in guard_commands(node_ip, node_port, kill_switch, vpn_ip, RULE_NAMES[0]):
                self._run(cmd, check=True)
            self._guard_name, self._guard_spec = RULE_NAMES[0], spec
            return
        # A guard is up and must change: the new set first, then the old one goes.
        old = self._guard_name
        new = RULE_NAMES[1] if old == RULE_NAMES[0] else RULE_NAMES[0]
        self._guard_spec = None
        for cmd in guard_commands(node_ip, node_port, kill_switch, vpn_ip, new):
            self._run(cmd, check=True)
        self._run(["netsh", "advfirewall", "firewall", "delete", "rule", f"name={old}"], check=False)
        self._guard_name, self._guard_spec = new, spec

    def _guard_down(self) -> None:
        if not self._guard_touched:
            return
        for cmd in guard_down_commands():
            self._run(cmd, check=False)
        self._guard_touched = False
        self._guard_spec = None
        self._guard_name = None

    # ---- session

    def apply(self, params, node_ip: str, node_port: int, kill_switch: bool) -> None:
        """Guard first, then the adapter, DNS and routes. Called again after a lost link.
        If a step fails, everything done so far is undone and the error is raised."""
        with self._lock:
            self._stop_repin()
            try:
                check_params(params)
                self._apply(params, node_ip, node_port, kill_switch)
            except BaseException:
                self.revert()
                raise

    def _apply(self, params, node_ip: str, node_port: int, kill_switch: bool) -> None:
        self._guard_up(node_ip, node_port, kill_switch, params.vpn_ip)
        if self.tun is None:
            self.tun = self._open_tun()
            if not getattr(self.tun, "created", True):
                # A reused adapter may still hold routes from a run that crashed.
                for _, undo in tunnel_route_commands(self.tun.if_index):
                    self._run(undo, check=False)
        idx = self.tun.if_index
        # Only this adapter may hold a tunnel address: another one with a 10.77.0.x address
        # would count as "inside the tunnel" to anything that goes by address.
        for ip, if_index in self._addresses():
            if ipaddress.IPv4Address(ip) in TUNNEL_NET and if_index != idx:
                raise OSError("Another network on this PC uses 10.77.0.x, the tunnel's own addresses. "
                              "Disconnect it, then connect.")
        # Found before the routes move.
        try:
            via = self._find_route(node_ip, idx)
        except OSError:
            if self._node_route is None:
                raise
            via = self._node_route[0]  # a retry: the route that just carried the handshake
        addr = (params.vpn_ip, int(params.mtu))
        if self._addr != addr:
            for cmd in adapter_commands(idx, params.vpn_ip, int(params.mtu)):
                self._run(cmd, check=True)
            self._addr = addr
            # The address change resets the adapter: open the rings only after it.
            self.tun.start_session()
        if not self._dns:
            self._dns = True
            for cmd in dns_commands(idx, params.gateway_ip):
                self._run(cmd, check=True)
        self._node_ip = node_ip
        self._route_node(node_ip, via)
        for add, undo in tunnel_route_commands(idx):
            if undo in self._routes:
                continue
            self._run(add, check=True)
            self._routes.append(undo)
        self._run(flush_dns_command(), check=False)

    def _route_node(self, node_ip: str, via: tuple[str, int]) -> None:
        if self._node_route and self._node_route[0] == via:
            return
        add, undo = node_route_commands(node_ip, via)
        if self._node_route:
            old_undo = self._node_route[1]
            self._run(old_undo, check=False)
            if old_undo in self._routes:
                self._routes.remove(old_undo)
            self._node_route = None
        else:
            # A host route to the node left by a crashed run would make the add fail.
            self._run(["route", "delete", node_ip, "mask", "255.255.255.255"], check=False)
        self._run(add, check=True)
        self._node_route = (via, undo)
        self._routes.insert(0, undo)

    def drop_session(self) -> None:
        """A session ended but the user still wants the tunnel: everything stays as it is,
        so traffic waits on the quiet tunnel instead of leaving outside it (fail closed).
        Only the node's host route follows the network if it changes (Wi-Fi to cable, say),
        so the retries can reach the node; nothing else can use that route."""
        with self._lock:
            self._stop_repin()
            if self.tun is None or self._node_ip is None:
                return
            stop = threading.Event()
            self._repin_stop = stop
            threading.Thread(target=self._repin_loop, args=(stop,), daemon=True).start()

    def _repin_loop(self, stop: threading.Event) -> None:
        while not stop.wait(self._repin_every):
            with self._lock:
                if stop.is_set() or self.tun is None or self._node_ip is None:
                    return
                try:
                    self._route_node(self._node_ip, self._find_route(self._node_ip, self.tun.if_index))
                except OSError:
                    pass  # no network yet: try again

    def _stop_repin(self) -> None:
        if self._repin_stop is not None:
            self._repin_stop.set()
            self._repin_stop = None

    def revert(self) -> None:
        """Routes, DNS, adapter, then the guard last. Safe after a partial apply and twice."""
        with self._lock:
            self._stop_repin()
            try:
                for cmd in reversed(self._routes):
                    self._run(cmd, check=False)
            finally:
                self._routes.clear()
                self._node_route = None
                self._node_ip = None
                try:
                    if self._dns and self.tun is not None:
                        for cmd in dns_revert_commands(self.tun.if_index):
                            self._run(cmd, check=False)
                finally:
                    self._dns = False
                    try:
                        if self.tun is not None:
                            self.tun.close()
                    finally:
                        self.tun = None
                        self._addr = None
                        self._guard_down()
