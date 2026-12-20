"""Session keys, sealing and replay refusal for RPT v3."""

from __future__ import annotations

import os
import threading

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .wire import MsgType, pack_session, parse_session, session_aad

REPLAY_WINDOW = 2048


def hkdf(ikm: bytes, salt: bytes, info: bytes, length: int = 32) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=length, salt=salt, info=info).derive(ikm)


class ReplayWindow:
    """Accepts each counter once. Counters older than the window are refused."""

    def __init__(self, size: int = REPLAY_WINDOW) -> None:
        self.size = size
        self.top = 0
        self.bits = 0  # bit i set: counter (top - i) seen

    def check(self, counter: int) -> bool:
        """True when the counter is new (does not record it)."""
        if counter <= 0:
            return False
        if counter > self.top:
            return True
        back = self.top - counter
        if back >= self.size:
            return False
        return not (self.bits >> back) & 1

    def record(self, counter: int) -> None:
        if counter > self.top:
            shift = counter - self.top
            self.bits = ((self.bits << shift) | 1) & ((1 << self.size) - 1) if shift < self.size else 1
            self.top = counter
        else:
            self.bits |= 1 << (self.top - counter)


class SessionCrypto:
    """One direction's key out, the other's in. Thread-safe counters."""

    def __init__(self, session_id: bytes, key_out: bytes, key_in: bytes) -> None:
        self.session_id = session_id
        self.key_out = key_out
        self.key_in = key_in
        self._out = ChaCha20Poly1305(key_out)
        self._in = ChaCha20Poly1305(key_in)
        self._counter = 0
        self._lock = threading.Lock()
        self.replay = ReplayWindow()

    def seal(self, kind: MsgType, payload: bytes) -> bytes:
        with self._lock:
            self._counter += 1
            counter = self._counter
        nonce = os.urandom(12)
        sealed = self._out.encrypt(nonce, payload, session_aad(kind, self.session_id, counter))
        return pack_session(kind, self.session_id, counter, nonce, sealed)

    def open(self, frame: bytes) -> tuple[MsgType, bytes] | None:
        """The frame's type and payload, or None when it is forged, altered or replayed."""
        try:
            kind, sid, counter, nonce, sealed = parse_session(frame)
        except ValueError:
            return None
        if sid != self.session_id:
            return None
        with self._lock:
            if not self.replay.check(counter):
                return None
        try:
            payload = self._in.decrypt(nonce, sealed, session_aad(kind, sid, counter))
        except Exception:
            return None
        with self._lock:
            # Checked again: two threads may have opened the same counter at once.
            if not self.replay.check(counter):
                return None
            self.replay.record(counter)
        return kind, payload


def session_keys(session_shared: bytes, client_nonce: bytes) -> tuple[bytes, bytes]:
    """(client-to-node key, node-to-client key)."""
    salt = client_nonce[:16]
    return (
        hkdf(session_shared, salt, b"rpt-v3 client to node"),
        hkdf(session_shared, salt, b"rpt-v3 node to client"),
    )
