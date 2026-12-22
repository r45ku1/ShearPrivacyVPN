"""Control API v2: what both ends of the loopback API compute from the pairing code.

The code never crosses the socket. Each request is signed with a key made from it, each
answer carries a proof made with the same key, and the bearer fields (the credit, a
payment's opening) are sealed with a keystream from it. See docs/PROTOCOL.md.
"""

from __future__ import annotations

import hashlib
import hmac
import re

CODE_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
CLOCK_WINDOW = 60  # seconds a request's clock may be from the engine's
NONCE_KEEP = 120  # seconds a nonce is remembered (twice the window)
NONCE_MAX = 4096
AUTH_HEADER = "X-Spv-Auth"
PROOF_HEADER = "X-Spv-Proof"

_AUTH = re.compile(r"([0-9]{1,12})\.([0-9a-f]{32})\.([0-9a-f]{64})")


class AuthError(ValueError):
    pass


def normalise_code(code: str) -> str:
    return "".join(c for c in code.upper() if c in CODE_ALPHABET)


def control_key(code: str) -> bytes:
    return hmac.new(normalise_code(code).encode("ascii"), b"spv control v2", hashlib.sha256).digest()


def _mac(key: bytes, *parts: bytes) -> bytes:
    return hmac.new(key, b"\n".join(parts), hashlib.sha256).digest()


def request_mac(key: bytes, method: str, path: str, t: str, n: str, body: bytes) -> str:
    return _mac(key, b"req", method.encode("ascii"), path.encode("ascii"), t.encode("ascii"), n.encode("ascii"), body).hex()


def auth_header(key: bytes, method: str, path: str, t: int, n: bytes, body: bytes) -> str:
    ts, ns = str(t), n.hex()
    return f"{ts}.{ns}.{request_mac(key, method, path, ts, ns, body)}"


def parse_auth(value: str) -> tuple[int, str, str]:
    """(t, n hex, m hex) from an X-Spv-Auth value, strictly."""
    got = _AUTH.fullmatch(value)
    if got is None:
        raise AuthError("auth")
    return int(got.group(1)), got.group(2), got.group(3)


def check_request(key: bytes, method: str, path: str, value: str, body: bytes) -> tuple[int, str]:
    """(t, n) when the request's mac checks (the clock and nonce are the caller's to check)."""
    t, n, m = parse_auth(value)
    want = request_mac(key, method, path, str(t), n, body)
    if not hmac.compare_digest(want, m):
        raise AuthError("mac")
    return t, n


def response_proof(key: bytes, n: str, status: int, body: bytes) -> str:
    return _mac(key, b"res", n.encode("ascii"), str(status).encode("ascii"), body).hex()


def keystream(key: bytes, label: str, n: str, length: int) -> bytes:
    out = b""
    i = 0
    while len(out) < length:
        out += _mac(key, b"seal", label.encode("ascii"), n.encode("ascii"), str(i).encode("ascii"))
        i += 1
    return out[:length]


def seal(key: bytes, label: str, n: str, field: bytes) -> str:
    return bytes(a ^ b for a, b in zip(field, keystream(key, label, n, len(field)))).hex()


def unseal(key: bytes, label: str, n: str, sealed: object, length: int) -> bytes:
    if not isinstance(sealed, str) or not re.fullmatch(f"[0-9a-f]{{{length * 2}}}", sealed):
        raise AuthError(label)
    raw = bytes.fromhex(sealed)
    return bytes(a ^ b for a, b in zip(raw, keystream(key, label, n, length)))
