"""The tunnel engine: one session at a time to the ShearVPN node.

States: off, connecting, on, lost (the link went quiet; the engine keeps trying and
keeps traffic blocked), error (a connect failed; nothing is left changed).

Privacy: the engine writes nothing to disk and logs nothing. Its status says only
what the user sees on screen.

Billing (docs/BILLING.md): the engine shows the bill the node advertises (rate, pay
code, the credit's bytes left), shows the node the credit Continuum hands it (kept in
memory only, never in the status) and forwards a payment's opening as a RECEIPT. It
never pays: only Continuum spends.
"""

from __future__ import annotations

import os
import socket
import threading
import time
from dataclasses import dataclass, field

from spv import billing as bl
from spv.handshake import HandshakeError, TunnelParams, build_client_hello, client_finish_hello
from spv.nodes import NodeEntry, node_for
from spv.session import SessionCrypto
from spv.wire import MsgType, WireError, pack_hello_cookie, parse_busy, parse_cookie, peek_type

HELLO_TRIES = 3
HELLO_TIMEOUT = 5.0
RESEND_EVERY = 1.0
BUSY_MAX = 10.0
PING_EVERY = 10.0
DEAD_AFTER = 35.0
RETRY_AFTER = 3.0
RECEIPT_WAIT = 4.0
CREDIT_USE_TRIES = 12  # per session: sent with the pings until the node answered it (it answers 16)


class ClientBilling:
    """What the engine knows of the bill. The credit secret leaves this object only
    sealed, to the node; it is never in a status (only its id, a hash, is)."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.info: bl.BillInfo | None = None
        self.state = "none"
        self.bytes_left = 0
        self.secret: bytes | None = None
        self.consented: int | None = None
        self._parts = bl.BillInfoAssembler()
        self._answer: tuple | None = None
        self._answered = threading.Event()
        self._awaiting: bytes | None = None  # the tag of the receipt being waited for
        self.use_answered = False  # this session's node answered for the credit held now
        self.live = False  # a session is up

    def credit_use(self) -> bytes:
        with self._lock:
            return bl.pack_credit_use(self.secret)

    def new_session(self) -> None:
        """A new session knows nothing of the last one's bill or credit until its node says."""
        with self._lock:
            self.info = None
            self._parts = bl.BillInfoAssembler()
            self.state = "none"
            self.bytes_left = 0
            self.use_answered = False
            self.live = True

    def session_gone(self) -> None:
        with self._lock:
            self.live = False
            self.use_answered = False

    def needs_use(self) -> bool:
        with self._lock:
            return not self.use_answered or self.info is None

    def set_secret(self, secret: bytes, consented: int | None) -> bool:
        """True when the node should be shown it (a new credit, or one it has not answered for)."""
        with self._lock:
            if secret != self.secret:
                self.use_answered = False
                self.state, self.bytes_left = "none", 0
            self.secret = secret
            self.consented = consented
            return not self.use_answered

    def on_frame(self, kind: MsgType, payload: bytes) -> None:
        if kind == MsgType.BILL_INFO:
            with self._lock:
                info = self._parts.add(payload)
                if info is not None:
                    self.info = info
            return
        try:
            state, left, reason = bl.parse_credit(payload)
            re = bl.credit_re(payload)
            named = bl.credit_fields(payload)
        except bl.BillingError:
            return
        with self._lock:
            if re == "receipt":
                # Only the receipt being waited for takes an answer, matched by its tag; a late
                # one, or another's, is dropped. A receipt's answer never sets the status: the
                # node's next use or meter answer shows the credit as it then is.
                if self._awaiting is None or named["tag"] != self._awaiting:
                    return
                self._answer = (state, left, reason)
                self._awaiting = None
                self._answered.set()
                return
            if re not in ("use", "meter"):
                return
            mine = bl.credit_id(self.secret) if self.secret is not None else None
            if named["creditId"] != mine:
                # The node now bills another credit (a late answer to the last one held, or one
                # that overtook ours): what was known about this one no longer holds, and it
                # is shown to the node again.
                self.use_answered = False
                return
            self.use_answered = True
            if state in ("ok", "none", "empty"):
                self.state = state
                self.bytes_left = 0 if state == "empty" else left

    def paid_into(self, cid: bytes, state: str, left: int) -> None:
        """A receipt's own answer (matched by its tag) for the credit this session's node holds:
        the status shows it now rather than at the next meter."""
        with self._lock:
            if state == "ok" and self.use_answered and self.secret is not None and cid == bl.credit_id(self.secret):
                self.state, self.bytes_left = "ok", left

    def wait_answer(self, timeout: float) -> tuple | None:
        ok = self._answered.wait(timeout)
        with self._lock:
            got, self._answer = self._answer, None
            self._answered.clear()
            self._awaiting = None
        return got if ok else None

    def expect_answer(self, tag: bytes) -> None:
        with self._lock:
            self._answer = None
            self._answered.clear()
            self._awaiting = tag

    def as_json(self) -> dict | None:
        with self._lock:
            if self.info is None or not self.live:
                return None
            return {
                "rate": self.info.rate,
                "payCode": self.info.pay_code,
                "minConf": self.info.min_conf,
                "grace": self.info.grace,
                "state": self.state,
                "bytesLeft": min(self.bytes_left, (1 << 63) - 1),  # the apps' integers stop there
                "credit": self.secret is not None,
                # Which credit the state is about (its id, never the secret), and whether this
                # session's node has answered for it: until it has, state and bytesLeft say nothing.
                "creditId": bl.credit_id(self.secret).hex() if self.secret is not None else None,
                "known": self.use_answered,
                "rateChanged": self.consented is not None and self.info.rate > self.consented,
            }


@dataclass
class Status:
    state: str = "off"
    country: str = "FI"
    label: str = "ShearVPN"
    kill_switch: bool = False
    since: float | None = None
    error: str | None = None
    dns: str = "off"
    ipv6: str = "off"
    billing: dict | None = None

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
            "billing": self.billing,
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
        self.billing = ClientBilling()
        self._receipts = threading.Lock()

    # ---- API

    def connect(self, country: str = "FI", kill_switch: bool = False) -> dict:
        with self._lock:
            if self._want:
                return self.snapshot()  # a running tunnel's status is never overwritten
            if self._worker is not None and self._worker.is_alive():
                # The last run is still putting the network back: one run at a time, or two
                # would drive one network and the old one's revert could undo the new guard.
                out = self.snapshot()
                out["error"] = STILL_STOPPING
                return out
            try:
                node = node_for(country, self.catalog)
            except KeyError:
                return self._fail("Only ShearVPN is offered.")
            self._want = True
            stop = threading.Event()  # its own, per run: a new run never wakes an old one
            self._stop = stop
            self.status = Status(state="connecting", country=node.country, label=node.label, kill_switch=kill_switch)
            self._worker = threading.Thread(target=self._run, args=(node, kill_switch, stop), daemon=True)
            self._worker.start()
        return self.snapshot()

    def disconnect(self, wait: float = 45.0) -> dict:
        """Stops the tunnel and waits for the network to be put back (netsh is slow on a busy PC)."""
        with self._lock:
            self._want = False
            self._stop.set()
            worker = self._worker
        if worker is not None:
            worker.join(wait)
        return self.snapshot()

    def snapshot(self) -> dict:
        out = self.status.as_json()
        out["billing"] = self.billing.as_json()
        return out

    def set_credit(self, secret: bytes, consented_rate: int | None = None) -> dict | None:
        """The credit Continuum holds (memory only), shown to the node at once if connected."""
        if len(secret) != 32:
            raise ValueError("a credit secret is 32 bytes")
        tell = self.billing.set_secret(secret, consented_rate)
        sess = self._session
        if sess is not None and tell:  # the same credit, answered already, is not sent again
            sess.send(MsgType.CREDIT_USE, self.billing.credit_use())
        return self.billing.as_json()

    def receipt(self, cid: bytes, value: int, rho: bytes, r: bytes) -> dict:
        """Forwards a payment's opening to the node and returns its answer."""
        tag = os.urandom(bl.TAG_LEN)
        payload = bl.pack_receipt(cid, value, rho, r, tag=tag)
        sess = self._session
        if sess is None:
            return {"state": "pending", "bytesLeft": min(self.billing.bytes_left, (1 << 63) - 1), "reason": "offline"}
        with self._receipts:  # one at a time, and its answer matched by its tag
            self.billing.expect_answer(tag)
            sess.send(MsgType.RECEIPT, payload)
            got = self.billing.wait_answer(RECEIPT_WAIT)
        if got is None:
            return {"state": "pending", "bytesLeft": min(self.billing.bytes_left, (1 << 63) - 1), "reason": "no answer"}
        state, left, reason = got
        self.billing.paid_into(cid, state, left)
        return {"state": state, "bytesLeft": min(left, (1 << 63) - 1), "reason": reason}

    # ---- worker

    def _fail(self, msg: str) -> dict:
        self.status = Status(state="error", error=msg)
        return self.status.as_json()

    def _run(self, node: NodeEntry, kill_switch: bool, stop: threading.Event) -> None:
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
            while not stop.is_set():
                try:
                    sess = _Session.open(node, ip, stop, self.make_socket, self.billing)
                except (OSError, HandshakeError) as exc:
                    if first and not guarded:
                        self.status = Status(state="error", country=node.country, label=node.label,
                                             kill_switch=kill_switch, error=_plain(exc))
                        return
                    self.status.state = "lost"
                    stop.wait(RETRY_AFTER)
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
                    self.billing.new_session()
                    self._session = sess
                    sess.pump(self.net.tun)
                finally:
                    sess.close(say_bye=stop.is_set())
                    self._session = None
                    self.billing.session_gone()
                    self.net.drop_session()
                if not stop.is_set():
                    # The link went quiet. The guard stays: nothing leaks while we retry.
                    self.status.state = "lost"
                    stop.wait(RETRY_AFTER)
        finally:
            reverted = True
            try:
                if guarded:
                    self.net.revert()
            except Exception:  # noqa: BLE001 - the run still ends, and says so
                reverted = False
            finally:
                with self._lock:
                    # Only the current run speaks for the engine (connect refuses a second
                    # while this one lives, so it is always this one; checked all the same).
                    if self._stop is stop:
                        self._want = False
                        if not reverted:
                            self.status = Status(state="error", country=node.country, label=node.label,
                                                 kill_switch=kill_switch, error=REVERT_FAILED)
                        elif self.status.state != "error":
                            self.status = Status(state="off", country=node.country, label=node.label)


class _Session:
    def __init__(self, sock: socket.socket, crypto: SessionCrypto, params: TunnelParams, stop: threading.Event,
                 billing: ClientBilling | None = None):
        self.sock = sock
        self.crypto = crypto
        self.params = params
        self.stop = stop
        self.billing = billing or ClientBilling()
        self.last_heard = time.monotonic()
        self._dead = threading.Event()

    @classmethod
    def open(cls, node: NodeEntry, ip: str, stop: threading.Event, make_socket, billing=None) -> "_Session":
        sock = make_socket()
        refused = False
        try:
            sock.connect((ip, node.port))
            sock.settimeout(HELLO_TIMEOUT)
            for _ in range(HELLO_TRIES):
                if stop.is_set():
                    raise OSError("stopped")
                pending = build_client_hello(node.public)
                # The node answers a bare hello with a cookie for this address; the same hello
                # goes again with it. Each is sent again after a second without an answer (a
                # lost datagram costs a second, not the whole timeout), a node that says it is
                # busy is waited for as long as it says (within bounds), and a reply that does
                # not check out (a stray or forged datagram, a late answer to an earlier try)
                # is passed over rather than ending the try.
                cookie = _exchange(sock, pending.frame, (MsgType.COOKIE,), stop, accept=_cookie_of)
                if cookie is None:
                    continue
                state = {"cookie": cookie}

                def finish(reply: bytes, kind: MsgType):
                    # A second COOKIE is never taken: a cookie stays good longer than this
                    # exchange, and one sent by somebody else must not replace ours.
                    try:
                        return client_finish_hello(pending, reply)
                    except HandshakeError:
                        state["forged"] = True
                        return None

                done = _exchange(sock, lambda: pack_hello_cookie(state["cookie"], pending.frame),
                                 (MsgType.SERVER_HELLO,), stop, accept=finish, cookie=lambda: state["cookie"])
                if done is None:
                    if state.get("forged"):
                        refused = True
                    continue
                crypto, params = done
                sock.settimeout(1.0)
                sess = cls(sock, crypto, params, stop, billing)
                # A sealed frame at once confirms the session to the node, which drops one it
                # has not heard from in 10 s: setting up the network (20 netsh calls on a slow
                # Windows PC) may take longer than that.
                # Twice: one lost datagram must not leave the node waiting.
                sess._send(MsgType.PING, b"")
                sess._send(MsgType.PING, b"")
                return sess
            if refused:
                raise HandshakeError("no answer the ShearVPN node's key checks")
            raise OSError("The ShearVPN node did not answer.")
        except BaseException:
            sock.close()
            raise

    def pump(self, tun) -> None:
        self.last_heard = time.monotonic()  # the dead-link clock starts with the pump, not the handshake
        up = threading.Thread(target=self._uplink, args=(tun,), daemon=True)
        up.start()
        last_ping = 0.0
        asks = 0
        while not self.stop.is_set() and not self._dead.is_set():
            now = time.monotonic()
            if now - last_ping >= PING_EVERY:
                self._send(MsgType.PING, b"")
                if asks < CREDIT_USE_TRIES and self.billing.needs_use():
                    # Sent again until the node answers it (a lost datagram must not leave the
                    # session on grace while a paid credit waits); its answer is the credit's
                    # state, and the bill if this session lacks it.
                    self._send(MsgType.CREDIT_USE, self.billing.credit_use())
                    asks += 1
                last_ping = now
            if now - self.last_heard > DEAD_AFTER:
                break
            try:
                frame = self.sock.recv(65535)
            except socket.timeout:
                continue
            except (ConnectionResetError, ConnectionRefusedError):
                continue  # an ICMP unreachable (a node restarting, or forged): not the end
            except OSError:
                break
            opened = self.crypto.open(frame)
            if opened is None:
                continue
            self.last_heard = time.monotonic()
            kind, payload = opened
            if kind == MsgType.DATA:
                if len(payload) < 20 or payload[0] >> 4 != 4:
                    continue  # IPv4 only, as on Android
                try:
                    tun.write(payload)
                except OSError:
                    break
            elif kind == MsgType.PING:
                # The node asks a new address of ours to prove itself (roaming): echo it.
                self._send(MsgType.PONG, payload)
            elif kind in (MsgType.BILL_INFO, MsgType.CREDIT):
                self.billing.on_frame(kind, payload)
        self._dead.set()

    def _uplink(self, tun) -> None:
        while not self.stop.is_set() and not self._dead.is_set():
            try:
                packet = tun.read(timeout=0.5)
            except OSError:
                break
            if packet and packet[0] >> 4 == 4:  # IPv4 only, as the node forwards (and Kotlin sends)
                self._send(MsgType.DATA, packet)
        self._dead.set()

    def send(self, kind: MsgType, payload: bytes) -> None:
        self._send(kind, payload)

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




def _cookie_of(reply: bytes, kind=None):
    try:
        return parse_cookie(reply)
    except WireError:
        return None


def _exchange(sock, frame, want: tuple, stop: threading.Event, accept=None, cookie=None):
    """Sends a hello frame (bytes, or a function giving it) and returns accept(reply, kind) for
    the first reply of a wanted type it takes, or None after HELLO_TIMEOUT. A reply accept
    refuses (None) is passed over, and the wait goes on.
    The frame goes again every RESEND_EVERY without an answer. A BUSY that echoes our cookie
    is waited out and does not count against the timeout, but all BUSY waits of one exchange
    together stay within BUSY_MAX. Anything else (a sealed frame of the node's that came
    first, a stray datagram) is passed over."""
    accept = accept or (lambda reply, kind: reply)
    end = time.monotonic() + HELLO_TIMEOUT
    waited = 0.0
    while not stop.is_set():
        now = time.monotonic()
        if now >= end:
            return None
        sock.send(frame() if callable(frame) else frame)
        resend = min(end, now + RESEND_EVERY)
        while True:
            left = resend - time.monotonic()
            if left <= 0:
                break
            sock.settimeout(left)
            try:
                reply = sock.recv(65535)
            except socket.timeout:
                break
            except (ConnectionResetError, ConnectionRefusedError):
                continue  # an ICMP unreachable is passed over like any stray datagram
            kind = peek_type(reply)
            if kind in want:
                got = accept(reply, kind)
                if got is not None:
                    return got
                continue
            ours = cookie() if callable(cookie) else cookie
            if kind == MsgType.BUSY and ours is not None:
                try:
                    said, wait_ms = parse_busy(reply)
                except WireError:
                    continue
                if said != ours:
                    continue
                wait = min(wait_ms / 1000.0, BUSY_MAX - waited)
                if wait <= 0:
                    return None
                waited += wait
                if stop.wait(wait):
                    return None
                end += wait
                break
    return None


def _resolve4(host: str) -> str:
    infos = socket.getaddrinfo(host, None, socket.AF_INET, socket.SOCK_DGRAM)
    if not infos:
        raise OSError("The ShearVPN node's name did not resolve.")
    return infos[0][4][0]


SETUP_FAILED = "This device's network could not be set up for the tunnel. Nothing was left changed."
STILL_STOPPING = "The last connection is still being closed. Try again in a moment."
REVERT_FAILED = ("This device's network could not be put back fully after the tunnel. "
                 "Restart the device if web pages do not load.")


def _plain(exc: BaseException) -> str:
    if isinstance(exc, HandshakeError):
        return "The node did not prove it is the ShearVPN node. Nothing was changed."
    text = str(exc) or exc.__class__.__name__
    if "resolve" in text.lower() or isinstance(exc, socket.gaierror):
        return "The ShearVPN node's name did not resolve. Check the internet connection."
    if text.endswith("."):
        return text
    return "Could not reach the ShearVPN node. Nothing was changed."
