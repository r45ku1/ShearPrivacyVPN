"""Billing, the parts node and client share (docs/BILLING.md).

Shear's own maths, as its crypto/qr does it (checked against its vectors in
tests/vectors/billing.json):

  H(domain, input) = SHA-384(domain byte || input)
  SHE_ASSET        = H(0x13, len("SHE") || "SHE")
  cm               = H(0x05, value u64le || asset[48] || addr[48] || rho[48] || r[32])

and a pay code is bech32m text with the prefix "she" over 2,370 bytes: version 1, the
owner tag addr[48], the diversifier d[48], an X25519 key[32] and an HQC-1 key. Its
checksum covers the whole string, at any length (Shear's long form of bech32m).

The session payloads are canonical JSON (sorted keys, no spaces), each at most
MAX_PAYLOAD bytes so a sealed frame fits one datagram. BILL_INFO carries a 3,802-character
pay code, so it goes in parts.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass

GIB = 1 << 30
MAX_PAYLOAD = 1200
PART_CHARS = 1000
U64 = (1 << 64) - 1

_D_CM = 0x05
_D_ASSET = 0x13
PAY_CODE_BYTES = 1 + 48 + 48 + 32 + 2241
PAY_CODE_VERSION = 1
CREDIT_STATES = ("none", "pending", "ok", "empty", "rejected")
MAX_REASON = 32


class BillingError(ValueError):
    pass


def shear_hash(domain: int, *parts: bytes) -> bytes:
    h = hashlib.sha384(bytes([domain]))
    for p in parts:
        h.update(p)
    return h.digest()


SHE_ASSET = shear_hash(_D_ASSET, bytes([3]), b"SHE")


def note_commit(value: int, asset: bytes, addr: bytes, rho: bytes, r: bytes) -> bytes:
    if not 0 <= value <= U64 or len(asset) != 48 or len(addr) != 48 or len(rho) != 48 or len(r) != 32:
        raise BillingError("bad opening")
    return shear_hash(_D_CM, value.to_bytes(8, "little"), asset, addr, rho, r)


# ---- bech32m, Shear's long form (crypto/qr/bech32m.js)

_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
_BECH32M = 0x2BC830A3
_GEN = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)


def _polymod(values) -> int:
    chk = 1
    for v in values:
        top = chk >> 25
        chk = ((chk & 0x1FFFFFF) << 5) ^ v
        for i in range(5):
            if (top >> i) & 1:
                chk ^= _GEN[i]
    return chk


def _hrp_expand(hrp: str) -> list[int]:
    return [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]


def bech32m_decode(hrp: str, text: str) -> bytes:
    if not isinstance(text, str):
        raise BillingError("not text")
    t = text.strip()
    if t != t.lower() and t != t.upper():
        raise BillingError("mixed case")
    s = t.lower()
    one = s.rfind("1")
    if one < 1 or s[:one] != hrp:
        raise BillingError("prefix")
    try:
        words = [_CHARSET.index(c) for c in s[one + 1 :]]
    except ValueError:
        raise BillingError("characters") from None
    if len(words) < 6 or _polymod(_hrp_expand(hrp) + words) != _BECH32M:
        raise BillingError("checksum")
    acc = bits = 0
    out = bytearray()
    for w in words[:-6]:
        acc = (acc << 5) | w
        bits += 5
        if bits >= 8:
            bits -= 8
            out.append((acc >> bits) & 0xFF)
        acc &= (1 << bits) - 1
    if bits >= 5 or acc:
        raise BillingError("padding")
    return bytes(out)


def pay_code_bytes(text: str) -> bytes:
    raw = bech32m_decode("she", text)
    if len(raw) != PAY_CODE_BYTES or raw[0] != PAY_CODE_VERSION:
        raise BillingError("not a pay code")
    return raw


def pay_code_addr(text: str) -> bytes:
    """The owner tag a payment to this pay code is made out to."""
    return pay_code_bytes(text)[1:49]


def credit_bytes(value: int, rate: int) -> int:
    """Bytes of traffic a payment of `value` rho buys at `rate` rho per GiB."""
    if rate <= 0 or value < 0:
        raise BillingError("bad rate")
    return value * GIB // rate


def credit_id(secret: bytes) -> bytes:
    if len(secret) != 32:
        raise BillingError("a credit secret is 32 bytes")
    return hashlib.sha384(secret).digest()


# ---- payloads

def _dump(obj: dict) -> bytes:
    raw = json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()
    if len(raw) > MAX_PAYLOAD:
        raise BillingError("payload too long")
    return raw


def _load(raw: bytes, keys: set[str]) -> dict:
    if len(raw) > MAX_PAYLOAD:
        raise BillingError("payload too long")
    try:
        obj = json.loads(raw)
    except (ValueError, UnicodeDecodeError, RecursionError):
        raise BillingError("not json") from None
    if not isinstance(obj, dict) or type(obj.get("v")) is not int or obj["v"] != 1 or not set(obj) <= keys | {"v"}:
        raise BillingError("bad payload")
    return obj


def _uint(obj: dict, key: str, top: int = U64) -> int:
    v = obj.get(key)
    if type(v) is not int or not 0 <= v <= top:
        raise BillingError(f"bad {key}")
    return v


_HEX = re.compile(r"[0-9a-f]*")


def _hexn(obj: dict, key: str, n: int) -> bytes:
    v = obj.get(key)
    # Lower-case hex digits only: bytes.fromhex would also take spaces (a short secret).
    if not isinstance(v, str) or len(v) != 2 * n or not _HEX.fullmatch(v):
        raise BillingError(f"bad {key}")
    return bytes.fromhex(v)


@dataclass(frozen=True)
class BillInfo:
    rate: int  # rho per GiB
    grace: int  # bytes a session may use before it pays
    min_conf: int  # confirmations a payment needs
    pay_code: str


def pack_bill_info(rate: int, grace: int, min_conf: int, pay_code: str) -> list[bytes]:
    chunks = [pay_code[i : i + PART_CHARS] for i in range(0, len(pay_code), PART_CHARS)] or [""]
    return [_dump({"v": 1, "rate": rate, "grace": grace, "minConf": min_conf,
                   "part": i, "parts": len(chunks), "code": c}) for i, c in enumerate(chunks)]


class BillInfoAssembler:
    """Puts BILL_INFO parts back together; parts of another bill (a new rate) start it over."""

    def __init__(self) -> None:
        self._head: tuple | None = None
        self._parts: dict[int, str] = {}

    def add(self, raw: bytes) -> BillInfo | None:
        try:
            o = _load(raw, {"rate", "grace", "minConf", "part", "parts", "code"})
            # The rate stops at 2^63-1, as the apps' integers do (Kotlin, Dart): one answer everywhere.
            head = (_uint(o, "rate", (1 << 63) - 1), _uint(o, "grace"), _uint(o, "minConf", 1000), _uint(o, "parts", 16))
            part = _uint(o, "part", 15)
            code = o.get("code")
            if not isinstance(code, str) or len(code) > PART_CHARS or head[0] == 0 or head[3] == 0 or part >= head[3]:
                raise BillingError("bad part")
        except BillingError:
            return None
        code = code.lower()
        if head != self._head or self._parts.get(part, code) != code:
            # another bill (a new rate, or a part that disagrees with the one held): start over
            self._head, self._parts = head, {}
        self._parts[part] = code
        if len(self._parts) != head[3]:
            return None
        text = "".join(self._parts[i] for i in range(head[3]))
        try:
            pay_code_bytes(text)
        except BillingError:
            return None
        return BillInfo(head[0], head[1], head[2], text)


def pack_credit_use(secret: bytes | None) -> bytes:
    if secret is not None and len(secret) != 32:
        raise BillingError("a credit secret is 32 bytes")
    return _dump({"v": 1, "credit": secret.hex() if secret is not None else None})


def parse_credit_use(raw: bytes) -> bytes | None:
    o = _load(raw, {"credit"})
    if o.get("credit") is None:
        return None
    return _hexn(o, "credit", 32)


TAG_LEN = 8  # a receipt's tag, echoed in its answer so an answer is matched to its receipt


def pack_receipt(cid: bytes, value: int, rho: bytes, r: bytes, tag: bytes | None = None) -> bytes:
    if len(cid) != 48 or len(rho) != 48 or len(r) != 32 or not 0 <= value <= U64 or (tag is not None and len(tag) != TAG_LEN):
        raise BillingError("bad receipt")
    o = {"v": 1, "creditId": cid.hex(), "value": value, "rho": rho.hex(), "r": r.hex()}
    if tag is not None:
        o["tag"] = tag.hex()
    return _dump(o)


def parse_receipt(raw: bytes) -> tuple[bytes, int, bytes, bytes]:
    o = _load(raw, {"creditId", "value", "rho", "r", "tag"})
    return _hexn(o, "creditId", 48), _uint(o, "value"), _hexn(o, "rho", 48), _hexn(o, "r", 32)


def receipt_tag(raw: bytes) -> bytes | None:
    o = _load(raw, {"creditId", "value", "rho", "r", "tag"})
    return None if o.get("tag") is None else _hexn(o, "tag", TAG_LEN)


CREDIT_RE = ("use", "receipt", "meter")


CREDIT_KEYS = {"state", "bytesLeft", "reason", "re", "creditId", "tag"}


def pack_credit(state: str, bytes_left: int, reason: str | None, re: str | None = None,
                credit_id: bytes | None = None, tag: bytes | None = None) -> bytes:
    """re: what the CREDIT answers (a CREDIT_USE, a RECEIPT, or the meter). credit_id names the
    credit a use or meter answer is about; tag is the receipt's own, echoed."""
    if state not in CREDIT_STATES or (re is not None and re not in CREDIT_RE):
        raise BillingError("bad state")
    if (credit_id is not None and len(credit_id) != 48) or (tag is not None and len(tag) != TAG_LEN):
        raise BillingError("bad credit")
    o = {"v": 1, "state": state, "bytesLeft": max(0, min(bytes_left, U64))}
    if reason is not None:
        o["reason"] = reason[:MAX_REASON]
    if re is not None:
        o["re"] = re
    if credit_id is not None:
        o["creditId"] = credit_id.hex()
    if tag is not None:
        o["tag"] = tag.hex()
    return _dump(o)


def credit_re(raw: bytes) -> str | None:
    o = _load(raw, CREDIT_KEYS)
    re = o.get("re")
    return re if re in CREDIT_RE else None


def credit_fields(raw: bytes) -> dict:
    """The credit id and the receipt tag a CREDIT names (None when it names none)."""
    o = _load(raw, CREDIT_KEYS)
    return {"creditId": None if o.get("creditId") is None else _hexn(o, "creditId", 48),
            "tag": None if o.get("tag") is None else _hexn(o, "tag", TAG_LEN)}


def parse_credit(raw: bytes) -> tuple[str, int, str | None]:
    o = _load(raw, CREDIT_KEYS)
    state = o.get("state")
    reason = o.get("reason")
    if state not in CREDIT_STATES or (reason is not None and (not isinstance(reason, str) or len(reason) > MAX_REASON)):
        raise BillingError("bad credit")
    return state, _uint(o, "bytesLeft"), reason
