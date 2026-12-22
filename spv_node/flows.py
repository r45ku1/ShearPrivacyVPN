"""The kernel's records of connections (conntrack), cleared from the node's own process: a command
would show every user of this host which tunnel address ended, and when."""

from __future__ import annotations

import os
import socket
import struct

KEEP_MARK = 0x40000000  # on the record of a connection that outlasts its session
_NEW, _DELETE = 0x100, 0x102  # of the conntrack subsystem
_REQUEST_ACK = 5
_TUPLE, _MARK, _MASK, _FILTER = 1, 8, 21, 25


def _attr(kind: int, *parts: bytes) -> bytes:
    body = b"".join(parts)
    return struct.pack("=HH", 4 + len(body), kind) + body + bytes(-len(body) % 4)


def _nest(kind: int, *parts: bytes) -> bytes:
    return _attr(kind | 0x8000, *parts)


def _ask(kind: int, body: bytes) -> None:
    msg = struct.pack("=BBH", socket.AF_INET, 0, 0) + body
    with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 12) as s:
        s.settimeout(10)
        s.send(struct.pack("=IHHII", 16 + len(msg), kind, _REQUEST_ACK, 1, 0) + msg)
        got = s.recv(65535)
    code = -struct.unpack("=i", got[16:20])[0]
    if code:
        raise OSError(code, os.strerror(code))


def keep(near: bytes, node: bytes) -> None:
    """Marks a TCP connection's record; each end is its address and port, as in a packet."""
    try:
        _ask(_NEW, _nest(_TUPLE, _nest(1, _attr(1, near[:4]), _attr(2, node[:4])),
                         _nest(2, _attr(1, b"\6"), _attr(2, near[4:]), _attr(3, node[4:]))) + _attr(_MARK, struct.pack("!I", KEEP_MARK)))
    except FileNotFoundError:
        pass  # the kernel forgot it already


def clear(ip: str, kept: bool = False) -> None:
    """Deletes every record of what an address opened, and of what was opened to it. [kept]: but
    those that are marked."""
    unmarked = _attr(_MARK, bytes(4)) + _attr(_MASK, struct.pack("!I", KEEP_MARK)) if kept else b""
    for side in (1, 2):  # the source, the destination
        _ask(_DELETE, _nest(_TUPLE, _nest(1, _attr(side, socket.inet_aton(ip))))
             + _nest(_FILTER, _attr(1, struct.pack("=I", side)), _attr(2, bytes(4))) + unmarked)


def works() -> bool:
    """Whether this kernel does it (Linux 6.9 and later): asked for an address nobody has."""
    try:
        clear("0.0.0.0")
        return True
    except OSError:
        return False
