"""RPT wire frames, version 3 (Shear Privacy VPN).

Version 3 keeps Restore Privacy's RPT handshake (ElGamal-wrapped hello, Pedersen
commitments, Ed25519 device key, ephemeral X25519 for forward secrecy) and changes
the session frames:

- one key per direction, so a frame can never be reflected back at its sender;
- every session frame after the hello is sealed, keepalives and goodbyes included,
  so nothing unauthenticated can move a session or close it;
- each direction carries a 64-bit counter, and a receiver refuses a counter it
  has already seen (sliding window, see ``spv.session.ReplayWindow``).

Every frame starts with MAGIC (4 bytes) and a type byte.

  CLIENT_HELLO  client_pub[32] commit[256] u32 hybrid_len hybrid[...] sig[64]
  COOKIE        cookie[16]                      node -> client, the answer to a bare hello
  HELLO_COOKIE  cookie[16] client_hello[...]    client -> node, the same hello with its cookie
  BUSY          cookie[16] wait_ms[u16 be]       node -> client: the hello was refused for now
  SERVER_HELLO  commit[256] session_id[8] nonce[12] sealed[...]
  DATA / PING / PONG / BYE
                session_id[8] counter[u64 be] nonce[12] sealed[...]

A node does no work for a bare CLIENT_HELLO: it answers with a COOKIE (a MAC of the
sender's address and the time, 21 bytes, so nothing is amplified), and runs the
handshake only for a HELLO_COOKIE whose cookie it made for that same address in the
last minute. A forged source address therefore costs the node one MAC and nothing more.

DATA carries one IP packet. PING is sent by the client and answered by PONG, both
with an empty sealed body. BYE ends the session; its sealed body is empty.

BILL_INFO (node -> client), CREDIT_USE and RECEIPT (client -> node) and CREDIT
(node -> client) carry billing, as canonical JSON (spv.billing, docs/BILLING.md).
"""

from __future__ import annotations

import struct
from enum import IntEnum

MAGIC = b"RPT3"
HEADER_LEN = 5
SID_LEN = 8
NONCE_LEN = 12
TAG_LEN = 16
SESSION_HEAD = HEADER_LEN + SID_LEN + 8 + NONCE_LEN  # 33
HYBRID_MIN = 512 + NONCE_LEN + TAG_LEN
COOKIE_LEN = 16
MAX_FRAME = 65535


class MsgType(IntEnum):
    CLIENT_HELLO = 0x01
    SERVER_HELLO = 0x02
    DATA = 0x03
    PING = 0x04
    PONG = 0x05
    BYE = 0x06
    COOKIE = 0x07
    HELLO_COOKIE = 0x08
    # Billing (docs/BILLING.md), sealed like DATA.
    BILL_INFO = 0x09
    CREDIT_USE = 0x0A
    RECEIPT = 0x0B
    CREDIT = 0x0C
    BUSY = 0x0D


SESSION_TYPES = (MsgType.DATA, MsgType.PING, MsgType.PONG, MsgType.BYE,
                 MsgType.BILL_INFO, MsgType.CREDIT_USE, MsgType.RECEIPT, MsgType.CREDIT)


class WireError(ValueError):
    pass


def peek_type(data: bytes) -> MsgType | None:
    if len(data) < HEADER_LEN or data[:4] != MAGIC:
        return None
    try:
        return MsgType(data[4])
    except ValueError:
        return None


def pack_client_hello(client_pub: bytes, commit: bytes, hybrid: bytes, sig: bytes) -> bytes:
    if len(client_pub) != 32 or len(commit) != 256 or len(sig) != 64 or len(hybrid) < HYBRID_MIN:
        raise WireError("bad CLIENT_HELLO fields")
    return MAGIC + bytes([MsgType.CLIENT_HELLO]) + client_pub + commit + struct.pack("!I", len(hybrid)) + hybrid + sig


def parse_client_hello(data: bytes) -> tuple[bytes, bytes, bytes, bytes]:
    if peek_type(data) != MsgType.CLIENT_HELLO or len(data) < HEADER_LEN + 32 + 256 + 4 + 64:
        raise WireError("bad CLIENT_HELLO")
    body = data[HEADER_LEN:]
    (hlen,) = struct.unpack("!I", body[288:292])
    # The frame is exactly its fields: no trailing bytes ride along.
    if hlen < HYBRID_MIN or len(body) != 292 + hlen + 64:
        raise WireError("bad CLIENT_HELLO length")
    return body[:32], body[32:288], body[292 : 292 + hlen], body[292 + hlen :]


def pack_cookie(cookie: bytes) -> bytes:
    if len(cookie) != COOKIE_LEN:
        raise WireError("bad COOKIE")
    return MAGIC + bytes([MsgType.COOKIE]) + cookie


def parse_cookie(data: bytes) -> bytes:
    if peek_type(data) != MsgType.COOKIE or len(data) != HEADER_LEN + COOKIE_LEN:
        raise WireError("bad COOKIE")
    return data[HEADER_LEN:]


def pack_busy(cookie: bytes, wait_ms: int) -> bytes:
    """The node's answer to a good hello it cannot take now (its limiter, or full). It echoes
    the cookie, which only the path between the two sees, so nobody else can say it."""
    if len(cookie) != COOKIE_LEN or not 0 < wait_ms <= 0xFFFF:
        raise WireError("bad BUSY")
    return MAGIC + bytes([MsgType.BUSY]) + cookie + struct.pack("!H", wait_ms)


def parse_busy(data: bytes) -> tuple[bytes, int]:
    if peek_type(data) != MsgType.BUSY or len(data) != HEADER_LEN + COOKIE_LEN + 2:
        raise WireError("bad BUSY")
    return data[HEADER_LEN : HEADER_LEN + COOKIE_LEN], struct.unpack("!H", data[HEADER_LEN + COOKIE_LEN :])[0]


def pack_hello_cookie(cookie: bytes, client_hello: bytes) -> bytes:
    if len(cookie) != COOKIE_LEN or peek_type(client_hello) != MsgType.CLIENT_HELLO:
        raise WireError("bad HELLO_COOKIE fields")
    return MAGIC + bytes([MsgType.HELLO_COOKIE]) + cookie + client_hello


def parse_hello_cookie(data: bytes) -> tuple[bytes, bytes]:
    if peek_type(data) != MsgType.HELLO_COOKIE or len(data) < HEADER_LEN + COOKIE_LEN + HEADER_LEN:
        raise WireError("bad HELLO_COOKIE")
    return data[HEADER_LEN : HEADER_LEN + COOKIE_LEN], data[HEADER_LEN + COOKIE_LEN :]


def pack_server_hello(commit: bytes, session_id: bytes, nonce: bytes, sealed: bytes) -> bytes:
    if len(commit) != 256 or len(session_id) != SID_LEN or len(nonce) != NONCE_LEN or len(sealed) < TAG_LEN:
        raise WireError("bad SERVER_HELLO fields")
    return MAGIC + bytes([MsgType.SERVER_HELLO]) + commit + session_id + nonce + sealed


def parse_server_hello(data: bytes) -> tuple[bytes, bytes, bytes, bytes]:
    if peek_type(data) != MsgType.SERVER_HELLO or len(data) < HEADER_LEN + 256 + SID_LEN + NONCE_LEN + TAG_LEN:
        raise WireError("bad SERVER_HELLO")
    body = data[HEADER_LEN:]
    return body[:256], body[256:264], body[264:276], body[276:]


def pack_session(kind: MsgType, session_id: bytes, counter: int, nonce: bytes, sealed: bytes) -> bytes:
    if kind not in SESSION_TYPES or len(session_id) != SID_LEN or len(nonce) != NONCE_LEN:
        raise WireError("bad session frame fields")
    if not 0 < counter < (1 << 64):
        raise WireError("bad counter")
    return MAGIC + bytes([kind]) + session_id + struct.pack("!Q", counter) + nonce + sealed


def parse_session(data: bytes) -> tuple[MsgType, bytes, int, bytes, bytes]:
    kind = peek_type(data)
    if kind not in SESSION_TYPES or len(data) < SESSION_HEAD + TAG_LEN:
        raise WireError("bad session frame")
    sid = data[HEADER_LEN : HEADER_LEN + SID_LEN]
    (counter,) = struct.unpack("!Q", data[HEADER_LEN + SID_LEN : HEADER_LEN + SID_LEN + 8])
    nonce = data[HEADER_LEN + SID_LEN + 8 : SESSION_HEAD]
    return kind, sid, counter, nonce, data[SESSION_HEAD:]


def session_aad(kind: MsgType, session_id: bytes, counter: int) -> bytes:
    """What a session frame's AEAD binds: its type, session and counter."""
    return MAGIC + bytes([kind]) + session_id + struct.pack("!Q", counter)
