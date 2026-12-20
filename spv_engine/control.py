"""The engine's control API: loopback only, for the app and the Continuum vortice.

  GET  /v1/hello        {"app":"shear-privacy-vpn","api":1}   (no pairing code needed)
  GET  /v1/status       the status (pairing code needed)
  POST /v1/connect      {"country":"FI","killSwitch":false}
  POST /v1/disconnect   {}
  POST /v1/quit         {}   disconnect, put the network back, and stop the engine

Every call but hello needs  Authorization: Bearer <pairing code>.  The code is made
by the app on this device and shown to the user, who pastes it into the vortice.

What keeps other programs and web pages out:
  - it listens on 127.0.0.1 only;
  - the Host header must be the loopback address and port (no DNS rebinding), and
    there must be exactly one;
  - a request with an Origin header (one a browser made) is refused;
  - a browser page cannot add the Authorization header across origins without a
    preflight, and the API answers no preflight (no CORS);
  - POST bodies must be application/json;
  - the pairing code is compared in constant time;
  - a connection that says nothing is closed after 5 s, and at most 4 are served at
    once (a fifth is closed at once), so no local program can tie the engine up.
Nothing is logged.
"""

from __future__ import annotations

import hmac
import json
import secrets
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

API = 1
DEFAULT_PORT = 47830
MAX_BODY = 4096
TIMEOUT = 5.0     # seconds a connection may sit without finishing its request
MAX_CLIENTS = 4   # connections served at once
CODE_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"


def new_pairing_code() -> str:
    """24 characters, about 120 bits, shown in groups of 4."""
    raw = "".join(secrets.choice(CODE_ALPHABET) for _ in range(24))
    return "-".join(raw[i : i + 4] for i in range(0, 24, 4))


def normalise_code(code: str) -> str:
    return "".join(c for c in code.upper() if c in CODE_ALPHABET)


class ControlServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, engine, pairing_code: str, port: int = DEFAULT_PORT, on_quit=None):
        self.engine = engine
        self.on_quit = on_quit
        self.code = normalise_code(pairing_code)
        if len(self.code) != 24:
            raise ValueError("pairing code must be 24 characters")
        self._slots = threading.BoundedSemaphore(MAX_CLIENTS)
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

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._slots.release()


class _Handler(BaseHTTPRequestHandler):
    server: ControlServer
    server_version = "spv"
    sys_version = ""
    timeout = TIMEOUT  # the socket's timeout: a silent client is dropped

    def log_message(self, *args) -> None:  # no logs
        return

    def _reply(self, code: int, body: dict) -> None:
        raw = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(raw)

    def _host_ok(self) -> bool:
        hosts = self.headers.get_all("Host") or []
        if len(hosts) != 1 or self.headers.get("Origin") is not None:
            return False  # a second Host, or a browser's request
        return hosts[0] in (f"127.0.0.1:{self.server.port}", f"localhost:{self.server.port}")

    def _authed(self) -> bool:
        got = self.headers.get("Authorization", "")
        if not got.startswith("Bearer "):
            return False
        return hmac.compare_digest(normalise_code(got[7:]).encode(), self.server.code.encode())

    def do_OPTIONS(self) -> None:
        self._reply(405, {"error": "method"})

    def do_GET(self) -> None:
        if not self._host_ok():
            return self._reply(403, {"error": "host"})
        if self.path == "/v1/hello":
            return self._reply(200, {"app": "shear-privacy-vpn", "api": API})
        if not self._authed():
            return self._reply(401, {"error": "pairing"})
        if self.path == "/v1/status":
            return self._reply(200, self.server.engine.snapshot())
        self._reply(404, {"error": "path"})

    def do_POST(self) -> None:
        if not self._host_ok():
            return self._reply(403, {"error": "host"})
        if not self._authed():
            return self._reply(401, {"error": "pairing"})
        if self.headers.get("Content-Type", "").split(";")[0].strip() != "application/json":
            return self._reply(415, {"error": "type"})
        try:
            n = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            n = -1
        if not 0 <= n <= MAX_BODY:
            return self._reply(413, {"error": "size"})
        try:
            body = json.loads(self.rfile.read(n) or b"{}")
            if not isinstance(body, dict):
                raise ValueError
        except ValueError:
            return self._reply(400, {"error": "json"})
        eng = self.server.engine
        if self.path == "/v1/connect":
            country = str(body.get("country", "FI"))
            return self._reply(200, eng.connect(country, kill_switch=body.get("killSwitch") is True))
        if self.path == "/v1/disconnect":
            return self._reply(200, eng.disconnect())
        if self.path == "/v1/quit":
            st = eng.disconnect()
            self._reply(200, st)
            if self.server.on_quit is not None:
                self.server.on_quit()
            return
        self._reply(404, {"error": "path"})
