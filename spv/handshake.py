"""RPT v3 handshake: Restore Privacy's hello, with a fresh device key per session.

The client:
  - makes a fresh Ed25519 key and a fresh X25519 key for this session only, so no
    key it sends is the same on two connections (nothing on the wire names a device);
  - wraps client_nonce || Pedersen opening || X25519 public in a hybrid blob to the
    node's pinned ElGamal key (only that node can read it);
  - signs the hello.

The node opens the blob, checks the signature and the Pedersen opening, and answers
with SERVER_HELLO sealed under a key only the holder of client_nonce can make. The
answer carries the node's X25519 public, the tunnel address, the node's tunnel
address (also its DNS resolver) and the tunnel MTU. Both sides then derive the
session keys from the X25519 secret and the whole transcript (forward secrecy:
the long-term ElGamal key alone cannot recover a session key).
"""

from __future__ import annotations

import hashlib
import ipaddress
import os
import struct
from dataclasses import dataclass

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

from .elgamal import ElGamalCiphertext, ElGamalPublicKey, Q, decrypt, encrypt
from .pedersen import PedersenCommitment, PedersenOpening, commit_bytes, verify
from .session import SessionCrypto, hkdf, session_keys
from .wire import (
    HYBRID_MIN,
    pack_client_hello,
    pack_server_hello,
    parse_client_hello,
    parse_server_hello,
)

HYBRID_AAD = b"RPT3-HYBRID"
HELLO_PAYLOAD_LEN = 32 + 288 + 32
SERVER_PLAIN_LEN = 32 + 288 + 4 + 4 + 2 + 32


class HandshakeError(Exception):
    pass


def _raw_pub(priv: Ed25519PrivateKey) -> bytes:
    return priv.public_key().public_bytes_raw()


def client_transcript(client_pub: bytes, commit: bytes, hybrid: bytes) -> bytes:
    return b"RPT3-CLIENT-HELLO|" + client_pub + commit + hybrid


def pack_hybrid(node_pub: ElGamalPublicKey, plaintext: bytes) -> bytes:
    key = os.urandom(32)
    ct = encrypt(node_pub, key)
    nonce = os.urandom(12)
    return ct.export() + nonce + ChaCha20Poly1305(key).encrypt(nonce, plaintext, HYBRID_AAD)


def open_hybrid(node_priv, blob: bytes) -> bytes:
    if len(blob) < HYBRID_MIN:
        raise HandshakeError("hybrid blob too short")
    from .elgamal import P

    try:
        ct = ElGamalCiphertext.import_bytes(blob[:512])
        if not (1 < ct.c1 < P and 0 < ct.c2 < P):
            raise HandshakeError("ciphertext out of range")
        key = decrypt(node_priv, ct)
    except ValueError as exc:
        # Anyone can send a hello: a wrapped key that does not decode is a refusal, never a crash.
        raise HandshakeError("bad wrapped key") from exc
    if len(key) != 32:
        raise HandshakeError("bad wrapped key")
    try:
        return ChaCha20Poly1305(key).decrypt(blob[512:524], blob[524:], HYBRID_AAD)
    except Exception as exc:
        raise HandshakeError("hybrid open failed") from exc


def _hello_key(client_nonce: bytes, client_pub: bytes) -> bytes:
    return hkdf(hashlib.sha256(client_nonce + client_pub + b"|hello").digest(), client_nonce[:16], b"rpt-v3 hello")


def _session_shared(client_hello: bytes, server_commit: bytes, client_nonce: bytes, server_nonce: bytes,
                    session_id: bytes, eph_shared: bytes) -> bytes:
    return hashlib.sha256(
        b"RPT3-SESSION|"
        + hashlib.sha256(client_hello).digest()
        + hashlib.sha256(server_commit).digest()
        + client_nonce
        + server_nonce
        + session_id
        + eph_shared
    ).digest()


@dataclass
class ClientPending:
    frame: bytes
    client_nonce: bytes
    client_pub: bytes
    eph: X25519PrivateKey


@dataclass
class TunnelParams:
    vpn_ip: str
    gateway_ip: str
    mtu: int


def build_client_hello(node_pub: ElGamalPublicKey) -> ClientPending:
    device = Ed25519PrivateKey.generate()  # this session only
    client_pub = _raw_pub(device)
    client_nonce = os.urandom(32)
    commit, opening = commit_bytes(client_nonce)
    eph = X25519PrivateKey.generate()
    payload = client_nonce + opening.export() + eph.public_key().public_bytes_raw()
    hybrid = pack_hybrid(node_pub, payload)
    commit_b = commit.export()
    sig = device.sign(client_transcript(client_pub, commit_b, hybrid))
    return ClientPending(pack_client_hello(client_pub, commit_b, hybrid, sig), client_nonce, client_pub, eph)


@dataclass
class NodeResult:
    reply: bytes
    crypto: SessionCrypto


def node_complete_hello(node_priv, frame: bytes, session_id: bytes, params: TunnelParams) -> NodeResult:
    try:
        client_pub, commit_b, hybrid, sig = parse_client_hello(frame)
    except ValueError as exc:
        raise HandshakeError("bad hello") from exc
    try:
        Ed25519PublicKey.from_public_bytes(client_pub).verify(sig, client_transcript(client_pub, commit_b, hybrid))
    except Exception as exc:
        raise HandshakeError("bad signature") from exc
    opened = open_hybrid(node_priv, hybrid)
    if len(opened) != HELLO_PAYLOAD_LEN:
        raise HandshakeError("bad hello payload")
    client_nonce = opened[:32]
    try:
        commit = PedersenCommitment.import_bytes(commit_b)
        opening = PedersenOpening.import_bytes(opened[32:320])
    except ValueError as exc:
        raise HandshakeError("bad commitment") from exc
    if not verify(commit, opening):
        raise HandshakeError("commitment does not open")
    if opening.message % Q != int.from_bytes(hashlib.sha256(client_nonce).digest(), "big") % Q:
        raise HandshakeError("commitment is not of the nonce")
    try:
        client_eph = X25519PublicKey.from_public_bytes(opened[320:352])
        server_eph = X25519PrivateKey.generate()
        eph_shared = server_eph.exchange(client_eph)
    except Exception as exc:
        raise HandshakeError("ephemeral exchange failed") from exc

    server_nonce = os.urandom(32)
    s_commit, s_opening = commit_bytes(server_nonce)
    s_commit_b = s_commit.export()
    plain = (
        server_nonce
        + s_opening.export()
        + ipaddress.IPv4Address(params.vpn_ip).packed
        + ipaddress.IPv4Address(params.gateway_ip).packed
        + struct.pack("!H", params.mtu)
        + server_eph.public_key().public_bytes_raw()
    )
    nonce = os.urandom(12)
    sealed = ChaCha20Poly1305(_hello_key(client_nonce, client_pub)).encrypt(
        nonce, plain, b"RPT3-SERVER-HELLO" + session_id + s_commit_b)
    reply = pack_server_hello(s_commit_b, session_id, nonce, sealed)
    shared = _session_shared(frame, s_commit_b, client_nonce, server_nonce, session_id, eph_shared)
    c2n, n2c = session_keys(shared, client_nonce)
    return NodeResult(reply=reply, crypto=SessionCrypto(session_id, key_out=n2c, key_in=c2n))


def client_finish_hello(pending: ClientPending, reply: bytes) -> tuple[SessionCrypto, TunnelParams]:
    try:
        s_commit_b, session_id, nonce, sealed = parse_server_hello(reply)
        plain = ChaCha20Poly1305(_hello_key(pending.client_nonce, pending.client_pub)).decrypt(
            nonce, sealed, b"RPT3-SERVER-HELLO" + session_id + s_commit_b)
    except Exception as exc:
        raise HandshakeError("server hello did not open: not the pinned node") from exc
    if len(plain) != SERVER_PLAIN_LEN:
        raise HandshakeError("bad server hello")
    server_nonce = plain[:32]
    try:
        commit = PedersenCommitment.import_bytes(s_commit_b)
        opening = PedersenOpening.import_bytes(plain[32:320])
    except ValueError as exc:
        raise HandshakeError("bad server commitment") from exc
    if not verify(commit, opening) or opening.message % Q != int.from_bytes(
            hashlib.sha256(server_nonce).digest(), "big") % Q:
        raise HandshakeError("server commitment does not open")
    vpn_ip = str(ipaddress.IPv4Address(plain[320:324]))
    gateway = str(ipaddress.IPv4Address(plain[324:328]))
    (mtu,) = struct.unpack("!H", plain[328:330])
    if not 576 <= mtu <= 1500:
        raise HandshakeError("bad mtu")
    try:
        eph_shared = pending.eph.exchange(X25519PublicKey.from_public_bytes(plain[330:362]))
    except Exception as exc:
        raise HandshakeError("ephemeral exchange failed") from exc
    shared = _session_shared(pending.frame, s_commit_b, pending.client_nonce, server_nonce, session_id, eph_shared)
    c2n, n2c = session_keys(shared, pending.client_nonce)
    return SessionCrypto(session_id, key_out=c2n, key_in=n2c), TunnelParams(vpn_ip, gateway, mtu)
