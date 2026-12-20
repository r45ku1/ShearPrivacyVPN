"""The tunnel engine: one session at a time to the Finland node.

States: off, connecting, on, lost (the link went quiet; the engine keeps trying and
keeps traffic blocked), error (a connect failed; nothing is left changed).

Privacy: the engine writes nothing to disk and logs nothing. Its status says only
what the user sees on screen.
"""

from __future__ import annotations

import os
import socket
import threading
import time
from dataclasses import dataclass, field

from spv.handshake import HandshakeError, TunnelParams, build_client_hello, client_finish_hello
from spv.nodes import NodeEntry, node_for
from spv.session import SessionCrypto
from spv.wire import MsgType, WireError, pack_hello_cookie, parse_cookie, peek_type

HELLO_TRIES = 3
HELLO_TIMEOUT = 5.0
PING_EVERY = 10.0
DEAD_AFTER = 35.0
RETRY_AFTER = 3.0


@dataclass
class Status:
    state: str = "off"
    country: str = "FI"
    label: str = "Finland"
    kill_switch: bool = False
    since: float | None = None
    error: str | None = None
    dns: str = "off"
    ipv6: str = "off"

    def as_json(self) -> dict:
        return {
            "state": self.state,
            "country": self.country,
            "label": self.label,
            "killSwitch": self.kill_switch,
            "connectedFor": int(time.monotonic() - self.since) if self.since and self.state == "on" else 0,
            "error": self.error,
            "dns": self.dns,
            "ipv6": self.ipv6,
        }


class Engine:
    def __init__(self, net, catalog=None, resolve=None, make_socket=None):
        """net: the platform's network control (see linux_net.LinuxNet)."""
        self.net = net
        self.make_socket = make_socket or (lambda: socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
        self.catalog = catalog
        self.resolve = resolve or _resolve4
        self.status = Status()
        self._want = False
        self._lock = threading.Lock()
        self._worker: threading.Thread | None = None
        self._stop = threading.Event()
        self._session: _Session | None = None

    # ---- API

    def connect(self, country: str = "FI", kill_switch: bool = False) -> dict:
        try:
            node = node_for(country, self.catalog)
        except KeyError:
            return self._fail("Only Finland is offered.")
        with self._lock:
            if self._want:
                return self.status.as_json()
            self._want = True
            self._stop.clear()
            self.status = Status(state="connecting", country=node.country, label=node.label, kill_switch=kill_switch)
            self._worker = threading.Thread(target=self._run, args=(node, kill_switch), daemon=True)
            self._worker.start()
        return self.status.as_json()

    def disconnect(self, wait: float = 45.0) -> dict:
        """Stops the tunnel and waits for the network to be put back (netsh is slow on a busy PC)."""
        with self._lock:
            self._want = False
            self._stop.set()
            worker = self._worker
        if worker is not None:
            worker.join(wait)
        return self.status.as_json()

    def snapshot(self) -> dict:
        return self.status.as_json()

    # ---- worker

    def _fail(self, msg: str) -> dict:
        self.status = Status(state="error", error=msg)
        return self.status.as_json()

    def _run(self, node: NodeEntry, kill_switch: bool) -> None:
        guarded = False
        first = True
        try:
            try:
                # Resolved once: while the guard is up, DNS outside the tunnel is blocked.
                ip = self.resolve(node.host)
            except OSError as exc:
                self.status = Status(state="error", country=node.country, label=node.label,
                                     kill_switch=kill_switch, error=_plain(exc))
                return
            while not self._stop.is_set():
                try:
                    sess = _Session.open(node, ip, self._stop, self.make_socket)
                except (OSError, HandshakeError) as exc:
                    if first and not guarded:
                        self.status = Status(state="error", country=node.country, label=node.label,
                                             kill_switch=kill_switch, error=_plain(exc))
                        return
                    self.status.state = "lost"
                    self._stop.wait(RETRY_AFTER)
                    continue
                first = False
                try:
                    try:
                        # Marked first: a setup that fails half way is put back below.
                        guarded = True
                        self.net.apply(sess.params, ip, node.port, kill_switch)
                    except Exception:  # noqa: BLE001 - any platform failure ends the run cleanly
                        self.status = Status(state="error", country=node.country, label=node.label,
                                             kill_switch=kill_switch, error=SETUP_FAILED)
                        return
                    self.status.state = "on"
                    self.status.since = time.monotonic()
                    self.status.error = None
                    self.status.dns = "tunnel only"
                    self.status.ipv6 = "blocked"
                    self._session = sess
                    sess.pump(self.net.tun)
                finally:
                    sess.close(say_bye=self._stop.is_set())
                    self._session = None
                    self.net.drop_session()
                if not self._stop.is_set():
                    # The link went quiet. The guard stays: nothing leaks while we retry.
                    self.status.state = "lost"
                    self._stop.wait(RETRY_AFTER)
        finally:
            if guarded:
                self.net.revert()
            with self._lock:
                self._want = False
            if self.status.state != "error":
                self.status = Status(state="off", country=node.country, label=node.label)


class _Session:
    def __init__(self, sock: socket.socket, crypto: SessionCrypto, params: TunnelParams, stop: threading.Event):
        self.sock = sock
        self.crypto = crypto
        self.params = params
        self.stop = stop
        self.last_heard = time.monotonic()
        self._dead = threading.Event()

    @classmethod
    def open(cls, node: NodeEntry, ip: str, stop: threading.Event, make_socket) -> "_Session":
        sock = make_socket()
        try:
            sock.connect((ip, node.port))
            sock.settimeout(HELLO_TIMEOUT)
            for _ in range(HELLO_TRIES):
                if stop.is_set():
                    raise OSError("stopped")
                pending = build_client_hello(node.public)
                frame = pending.frame
                reply = None
                # The node answers a bare hello with a cookie for this address; the same hello
                # goes again with it (one more round trip, at most twice per try).
                for _ in range(2):
                    sock.send(frame)
                    try:
                        reply = sock.recv(65535)
                    except socket.timeout:
                        reply = None
                        break
                    if peek_type(reply) != MsgType.COOKIE:
                        break
                    try:
                        frame = pack_hello_cookie(parse_cookie(reply), pending.frame)
                    except WireError:
                        reply = None
                        break
                if reply is None or peek_type(reply) != MsgType.SERVER_HELLO:
                    continue
                crypto, params = client_finish_hello(pending, reply)
                sock.settimeout(1.0)
                return cls(sock, crypto, params, stop)
            raise OSError("The Finland node did not answer.")
        except BaseException:
            sock.close()
            raise

    def pump(self, tun) -> None:
        up = threading.Thread(target=self._uplink, args=(tun,), daemon=True)
        up.start()
        last_ping = 0.0
        while not self.stop.is_set() and not self._dead.is_set():
            now = time.monotonic()
            if now - last_ping >= PING_EVERY:
                self._send(MsgType.PING, b"")
                last_ping = now
            if now - self.last_heard > DEAD_AFTER:
                break
            try:
                frame = self.sock.recv(65535)
            except socket.timeout:
                continue
            except OSError:
                break
            opened = self.crypto.open(frame)
            if opened is None:
                continue
            self.last_heard = time.monotonic()
            kind, payload = opened
            if kind == MsgType.DATA:
                try:
                    tun.write(payload)
                except OSError:
                    break
        self._dead.set()

    def _uplink(self, tun) -> None:
        while not self.stop.is_set() and not self._dead.is_set():
            try:
                packet = tun.read(timeout=0.5)
            except OSError:
                break
            if packet:
                self._send(MsgType.DATA, packet)
        self._dead.set()

    def _send(self, kind: MsgType, payload: bytes) -> None:
        try:
            self.sock.send(self.crypto.seal(kind, payload))
        except OSError:
            pass

    def close(self, say_bye: bool) -> None:
        self._dead.set()
        if say_bye:
            for _ in range(2):
                self._send(MsgType.BYE, b"")
        self.sock.close()


def _resolve4(host: str) -> str:
    infos = socket.getaddrinfo(host, None, socket.AF_INET, socket.SOCK_DGRAM)
    if not infos:
        raise OSError("The Finland node's name did not resolve.")
    return infos[0][4][0]


SETUP_FAILED = "This device's network could not be set up for the tunnel. Nothing was left changed."


def _plain(exc: BaseException) -> str:
    if isinstance(exc, HandshakeError):
        return "The node did not prove it is the Finland node. Nothing was changed."
    text = str(exc) or exc.__class__.__name__
    if "resolve" in text.lower() or isinstance(exc, socket.gaierror):
        return "The Finland node's name did not resolve. Check the internet connection."
    if text.endswith("."):
        return text
    return "Could not reach the Finland node. Nothing was changed."
