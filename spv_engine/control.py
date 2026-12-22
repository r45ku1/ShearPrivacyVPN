"""The engine's control API (api 2): loopback only, for the app and the Continuum vortice.

  GET  /v1/hello        {"app":"shear-privacy-vpn","api":2}   (no pairing code needed)
  GET  /v1/status       the status
  POST /v1/connect      {"country":"FI","killSwitch":false}
  POST /v1/disconnect   {}
  POST /v1/quit         {}   disconnect, put the network back, and stop the engine
  POST /v1/credit       {"credit": <sealed>, "consentedRate": <rho per GiB>?}
                        the bearer credit Continuum holds (memory only; never in a status)
  POST /v1/receipt      {"creditId", "value", "rho": <sealed>, "r": <sealed>}   a payment's
                        opening, passed to the node; the answer is the node's
  POST /v1/code         {"code": <sealed>}   the app made a new pairing code: from the next
                        call on, only it is taken (the tunnel is left alone);
                        only a code the app's pairing file holds

The pairing code is made by the app on this device and shown to the user, who pastes it
into the vortice. It never crosses the socket: every call but hello is signed with a key
made from it (X-Spv-Auth), every answer to a signed call carries a proof made with that key
(X-Spv-Proof), and the credit and a payment's opening are sealed with it. So a program that
took the port before the app can neither take the credit nor tell the wallet what to pay.
See docs/PROTOCOL.md for the exact bytes (spv/control_auth.py computes them).

What else keeps other programs and web pages out:
  - it listens on 127.0.0.1 only;
  - the Host header must be the loopback address and port (no DNS rebinding), and
    there must be exactly one, and at most one of every other header it reads;
  - a request with an Origin header (one a browser made) is refused;
  - no CORS and no preflight; any method but GET and POST gets 405;
  - POST bodies must be application/json in UTF-8;
  - a request is good once (its nonce is remembered) and only within 60 s of the clock;
  - a connection is cut 5 s after it was accepted unless its request is in, and at most 4
    are served at once (a fifth is closed at once), so no local program can tie it up.
Nothing is logged.
"""

from __future__ import annotations

import json
import os
import stat
import re
import secrets
import socket
import sys
import threading
import time
from pathlib import Path
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from spv import billing as bl
from spv import control_auth as ca
from spv.control_auth import CODE_ALPHABET, normalise_code

API = 2
DEFAULT_PORT = 47830
MAX_BODY = 4096
TIMEOUT = 5.0     # seconds a connection may take to send its request
MAX_CLIENTS = 4   # connections served at once
_ONE_EACH = ("Host", "Content-Type", "Content-Length", ca.AUTH_HEADER, "Transfer-Encoding")


def new_pairing_code() -> str:
    """24 characters, about 120 bits, shown in groups of 4."""
    raw = "".join(secrets.choice(CODE_ALPHABET) for _ in range(24))
    return "-".join(raw[i : i + 4] for i in range(0, 24, 4))


class ControlServer(ThreadingHTTPServer):
    daemon_threads = True
    # No other program may bind this port beside it. On Windows SO_REUSEADDR would let one,
    # so it is off there and the bind is exclusive. On Linux it lets no second listener on
    # the port anyway, and without it a restart could not bind while the last run's closed
    # connections wait out TIME_WAIT.
    allow_reuse_address = sys.platform != "win32"
    # Deep enough that a flood of connects is queued, not refused: on Windows a full queue
    # refuses, and a refusal must never look like "no engine runs".
    request_queue_size = 128

    def server_bind(self) -> None:
        if sys.platform == "win32":
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        super().server_bind()

    def __init__(self, engine, pairing_code: str, port: int = DEFAULT_PORT, on_quit=None, pairing_file=None):
        self.engine = engine
        self.on_quit = on_quit
        # The file the app keeps its code in: a new code is taken only when it holds it.
        self.pairing_file = pairing_file
        code = normalise_code(pairing_code)
        if len(code) != 24:
            raise ValueError("pairing code must be 24 characters")
        self.key = ca.control_key(code)
        self.nonce_max = ca.NONCE_MAX
        self._nonces: dict[str, float] = {}  # nonce -> when it may be forgotten
        self._nonce_lock = threading.Lock()
        self._slots = threading.BoundedSemaphore(MAX_CLIENTS)
        # A call signed before this engine started was not made to it: one a program on the
        # port kept while the engine was down is never taken (its nonce was not remembered).
        self.started = int(time.time())
        super().__init__(("127.0.0.1", port), _Handler)
        self.port = self.server_address[1]

    def process_request(self, request, client_address):
        if not self._slots.acquire(blocking=False):
            self.shutdown_request(request)  # full: no thread, no answer
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self._slots.release()
            raise

    def fresh(self, t: int, n: str) -> int:
        """200 when (t, n) may be taken now (and n is then remembered), else 401 or 503."""
        now = time.time()
        if abs(now - t) > ca.CLOCK_WINDOW or t < self.started:
            return 401
        with self._nonce_lock:
            for k in [k for k, until in self._nonces.items() if until <= now]:
                del self._nonces[k]
            if n in self._nonces:
                return 401
            if len(self._nonces) >= self.nonce_max:
                return 503  # never forget one early: that would let it be replayed
            self._nonces[n] = now + ca.NONCE_KEEP
        return 200

    def handle_error(self, request, client_address) -> None:
        return  # no logs: a client that went away or was cut off is nobody's business

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._slots.release()


KEPT_CODE_MAX = 256  # the pairing file holds one code and a newline


def read_kept_code(path) -> str | None:
    """The code in the app's pairing file, or None. The file is the user's and this engine
    runs elevated: never read through a link, never more than a code's few bytes."""
    if path is None:
        return None
    try:
        p = Path(path)
        if p.is_symlink():
            return None
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
        fd = os.open(p, flags)  # a FIFO opened so never blocks
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                return None
            raw = os.read(fd, KEPT_CODE_MAX + 1)
        finally:
            os.close(fd)
        if len(raw) > KEPT_CODE_MAX:
            return None
        return normalise_code(raw.decode("utf-8"))
    except (TypeError, ValueError, OSError, UnicodeDecodeError):
        return None


class _Handler(BaseHTTPRequestHandler):
    server: ControlServer
    server_version = "spv"
    sys_version = ""
    timeout = TIMEOUT  # the socket's timeout: a silent client is dropped

    def setup(self) -> None:
        super().setup()
        # A deadline from accept, not only an idle timeout: a client that sends a byte now and
        # then is cut off too, so four of them cannot hold every slot.
        self._cut = threading.Timer(TIMEOUT, self._cut_off)
        self._cut.daemon = True
        self._cut.start()

    def _cut_off(self) -> None:
        try:
            self.connection.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass

    def _request_read(self) -> None:
        self._cut.cancel()

    def finish(self) -> None:
        self._cut.cancel()
        super().finish()

    def log_message(self, *args) -> None:  # no logs
        return

    def _reply(self, code: int, body: dict, nonce: str | None = None) -> None:
        raw = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        if nonce is not None:
            self.send_header(ca.PROOF_HEADER, ca.response_proof(self._key, nonce, code, raw))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(raw)

    def send_error(self, code, message=None, explain=None) -> None:
        # The base class's own refusals (a bad request line, an unknown method) in this API's form.
        self.close_connection = True
        try:
            self._reply(405 if code == 501 else code, {"error": "method" if code == 501 else "request"})
        except OSError:
            pass

    def _host_ok(self) -> bool:
        hosts = self.headers.get_all("Host") or []
        if len(hosts) != 1 or self.headers.get("Origin") is not None:
            return False  # a second Host, or a browser's request
        return hosts[0] in (f"127.0.0.1:{self.server.port}", f"localhost:{self.server.port}")

    def _one_each(self) -> bool:
        return all(len(self.headers.get_all(h) or []) <= 1 for h in _ONE_EACH)

    def _signed(self, body: bytes) -> tuple[int, str | None]:
        """(200, nonce) when the request is signed with the code, fresh, and not seen before."""
        value = self.headers.get(ca.AUTH_HEADER)
        if value is None:
            return 401, None
        try:
            t, n = ca.check_request(self._key, self.command, self.path, value, body)
        except ca.AuthError:
            return 401, None
        st = self.server.fresh(t, n)
        return st, (n if st == 200 else None)

    def _refuse(self, code: int, error: str) -> None:
        self._reply(code, {"error": error})

    def do_OPTIONS(self) -> None:
        self._refuse(405, "method")

    do_PUT = do_DELETE = do_PATCH = do_HEAD = do_TRACE = do_CONNECT = do_OPTIONS

    # The key is read once a request: its check, seals and proof all use the same one, even
    # when a new pairing code arrives meanwhile.
    _key = b""

    def do_GET(self) -> None:
        self._key = self.server.key
        self._request_read()
        if not self._host_ok():
            return self._refuse(403, "host")
        if not self._one_each():
            return self._refuse(400, "headers")
        if self.path == "/v1/hello":
            return self._reply(200, {"app": "shear-privacy-vpn", "api": API})
        st, n = self._signed(b"")
        if st != 200:
            return self._refuse(st, "pairing" if st == 401 else "busy")
        if self.path == "/v1/status":
            return self._reply(200, self.server.engine.snapshot(), n)
        self._reply(404, {"error": "path"}, n)

    def _drain(self) -> None:
        """Reads a small body that will not be used, so the refusal is not cut off by a reset."""
        try:
            size = int(self.headers.get("Content-Length", "0"))
            if 0 < size <= MAX_BODY and self.headers.get("Transfer-Encoding") is None:
                self.rfile.read(size)
        except (ValueError, OSError):
            pass

    def do_POST(self) -> None:
        self._key = self.server.key
        if not self._host_ok():
            self._drain()
            return self._refuse(403, "host")
        if not self._one_each() or self.headers.get("Transfer-Encoding") is not None:
            self._drain()
            return self._refuse(400, "headers")
        ctype = [p.strip().lower() for p in self.headers.get("Content-Type", "").split(";")]
        if ctype[0] != "application/json" or any(p not in ("", "charset=utf-8") for p in ctype[1:]):
            self._drain()
            return self._refuse(415, "type")
        try:
            size = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            size = -1
        if not 0 <= size <= MAX_BODY:
            return self._refuse(413, "size")
        try:
            raw = self.rfile.read(size)
        except OSError:
            return
        self._request_read()
        # The key is read once the whole call has come: a call still arriving when the code
        # changed is checked with the new code, never signed with the old one after the swap.
        self._key = self.server.key
        st, n = self._signed(raw)
        if st != 200:
            return self._refuse(st, "pairing" if st == 401 else "busy")
        try:
            body = json.loads(raw.decode("utf-8") if raw else "{}")
            if not isinstance(body, dict):
                raise ValueError
        except (ValueError, RecursionError):
            return self._reply(400, {"error": "json"}, n)
        key = self._key
        eng = self.server.engine
        if self.path == "/v1/connect":
            country = str(body.get("country", "FI"))
            return self._reply(200, eng.connect(country, kill_switch=body.get("killSwitch") is True), n)
        if self.path == "/v1/disconnect":
            return self._reply(200, eng.disconnect(), n)
        if self.path == "/v1/credit":
            rate = body.get("consentedRate")
            try:
                secret = ca.unseal(key, "credit", n, body.get("credit"), 32)
            except ca.AuthError:
                return self._reply(400, {"error": "credit"}, n)
            if not (rate is None or (type(rate) is int and 0 < rate < 1 << 63)):  # as on Android
                return self._reply(400, {"error": "credit"}, n)
            return self._reply(200, {"billing": eng.set_credit(secret, consented_rate=rate)}, n)
        if self.path == "/v1/receipt":
            try:
                rho = ca.unseal(key, "rho", n, body.get("rho"), 48)
                r = ca.unseal(key, "r", n, body.get("r"), 32)
                plain = {"v": 1, "creditId": body.get("creditId"), "value": body.get("value"), "rho": rho.hex(), "r": r.hex()}
                cid, value, rho, r = bl.parse_receipt(json.dumps(plain).encode())
                if value >= 1 << 63:
                    raise bl.BillingError("value")  # as on Android: the apps' integers stop there
            except (ca.AuthError, bl.BillingError):
                return self._reply(400, {"error": "receipt"}, n)
            return self._reply(200, eng.receipt(cid, value, rho, r), n)
        if self.path == "/v1/code":
            try:
                new = ca.unseal(key, "code", n, body.get("code"), 24).decode("ascii")
            except (ca.AuthError, UnicodeDecodeError):
                return self._reply(400, {"error": "code"}, n)
            if normalise_code(new) != new or len(new) != 24:
                return self._reply(400, {"error": "code"}, n)
            # Knowing the code is not enough to set a new one: the new code must be the one
            # the app wrote to its own pairing file. Whoever else holds the code (the wallet,
            # or anyone it leaked to) cannot lock the app out of its engine, and whatever code
            # the engine takes, the app can read back from its file.
            kept = read_kept_code(self.server.pairing_file)
            if kept != new:
                return self._reply(409, {"error": "code_file"}, n)
            # Out before the answer: whoever has it never finds the old code still taken. The
            # answer is proved with the code it was asked with (self._key).
            self.server.key = ca.control_key(new)
            return self._reply(200, {"ok": True}, n)
        if self.path == "/v1/quit":
            out = eng.disconnect()
            self._reply(200, out, n)
            if self.server.on_quit is not None:
                self.server.on_quit()
            return
        self._reply(404, {"error": "path"}, n)
