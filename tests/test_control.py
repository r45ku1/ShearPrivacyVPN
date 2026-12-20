import http.client
import json
import socket
import threading
import time
import unittest

from spv_engine.control import ControlServer, new_pairing_code, normalise_code
from spv_engine.control import MAX_CLIENTS, TIMEOUT as CONTROL_TIMEOUT


class FakeEngine:
    def __init__(self):
        self.calls = []

    def snapshot(self):
        return {"state": "off"}

    def connect(self, country, kill_switch=False):
        self.calls.append(("connect", country, kill_switch))
        return {"state": "connecting"}

    def disconnect(self):
        self.calls.append(("disconnect",))
        return {"state": "off"}


class Control(unittest.TestCase):
    def setUp(self):
        self.code = new_pairing_code()
        self.engine = FakeEngine()
        self.quit = threading.Event()
        self.srv = ControlServer(self.engine, self.code, port=0, on_quit=self.quit.set)
        self.srv.port = self.srv.server_address[1]
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()

    def req(self, method, path, body=None, code=None, host=None, ctype="application/json"):
        c = http.client.HTTPConnection("127.0.0.1", self.srv.port, timeout=5)
        h = {"Host": host or f"127.0.0.1:{self.srv.port}"}
        if code is not None:
            h["Authorization"] = f"Bearer {code}"
        raw = None
        if body is not None:
            raw = json.dumps(body).encode()
            h["Content-Type"] = ctype
        c.request(method, path, body=raw, headers=h)
        r = c.getresponse()
        out = (r.status, json.loads(r.read() or b"{}"))
        c.close()
        return out

    def test_code_format(self):
        self.assertEqual(len(normalise_code(self.code)), 24)
        self.assertEqual(normalise_code(self.code.lower()), normalise_code(self.code))

    def test_hello_needs_no_code_and_says_nothing_else(self):
        self.assertEqual(self.req("GET", "/v1/hello"), (200, {"app": "shear-privacy-vpn", "api": 1}))

    def test_status_needs_the_code(self):
        self.assertEqual(self.req("GET", "/v1/status")[0], 401)
        self.assertEqual(self.req("GET", "/v1/status", code="WRONG-CODE")[0], 401)
        self.assertEqual(self.req("GET", "/v1/status", code=self.code), (200, {"state": "off"}))

    def test_wrong_host_is_refused(self):
        self.assertEqual(self.req("GET", "/v1/status", code=self.code, host="evil.example:47830")[0], 403)

    def test_post_needs_json(self):
        self.assertEqual(self.req("POST", "/v1/connect", {"country": "FI"}, code=self.code, ctype="text/plain")[0], 415)
        self.assertEqual(self.engine.calls, [])

    def test_no_preflight(self):
        self.assertEqual(self.req("OPTIONS", "/v1/connect")[0], 405)

    def test_connect_disconnect_quit(self):
        self.assertEqual(self.req("POST", "/v1/connect", {"country": "FI", "killSwitch": True}, code=self.code)[0], 200)
        self.assertEqual(self.req("POST", "/v1/disconnect", {}, code=self.code)[0], 200)
        self.assertEqual(self.req("POST", "/v1/quit", {}, code=self.code)[0], 200)
        self.assertEqual(self.engine.calls, [("connect", "FI", True), ("disconnect",), ("disconnect",)])
        # The reply goes first and the engine is told to stop after it (so the reply is never cut
        # off by the process ending): wait for that signal rather than racing it.
        self.assertTrue(self.quit.wait(2.0))

    # ---- limits: one Host, no Origin, timeouts, four clients

    def raw(self, text: bytes, timeout=3.0) -> bytes:
        c = socket.create_connection(("127.0.0.1", self.srv.port), timeout=timeout)
        try:
            c.sendall(text)
            out = b""
            while True:
                chunk = c.recv(4096)
                if not chunk:
                    return out
                out += chunk
        finally:
            c.close()

    def test_a_request_from_a_web_page_is_refused(self):
        h = f"127.0.0.1:{self.srv.port}"
        got = self.raw(f"GET /v1/status HTTP/1.1\r\nHost: {h}\r\nOrigin: https://evil.example\r\n"
                       f"Authorization: Bearer {self.code}\r\nConnection: close\r\n\r\n".encode())
        self.assertTrue(got.startswith(b"HTTP/1.0 403") or got.startswith(b"HTTP/1.1 403"), got[:40])

    def test_two_host_headers_are_refused(self):
        h = f"127.0.0.1:{self.srv.port}"
        got = self.raw(f"GET /v1/hello HTTP/1.1\r\nHost: {h}\r\nHost: evil.example\r\nConnection: close\r\n\r\n".encode())
        self.assertIn(b" 403 ", got[:20])

    def test_an_idle_connection_is_closed(self):
        c = socket.create_connection(("127.0.0.1", self.srv.port), timeout=10)
        t = time.monotonic()
        try:
            self.assertEqual(c.recv(10), b"")  # the server hangs up on a client that says nothing
        finally:
            c.close()
        self.assertLess(time.monotonic() - t, CONTROL_TIMEOUT + 3)

    def test_at_most_four_clients_at_once(self):
        idle = [socket.create_connection(("127.0.0.1", self.srv.port), timeout=10) for _ in range(MAX_CLIENTS)]
        try:
            with self.assertRaises((OSError, http.client.HTTPException)):
                self.req("GET", "/v1/hello")
        finally:
            for c in idle:
                c.close()
        # The slots come back as each handler sees its client go (not on a timer).
        end = time.monotonic() + 5.0
        while True:
            try:
                self.assertEqual(self.req("GET", "/v1/hello")[0], 200)
                break
            except (OSError, http.client.HTTPException):
                if time.monotonic() > end:
                    raise
                time.sleep(0.05)

    def test_kill_switch_must_be_true_not_truthy(self):
        self.req("POST", "/v1/connect", {"killSwitch": "yes"}, code=self.code)
        self.assertEqual(self.engine.calls, [("connect", "FI", False)])


if __name__ == "__main__":
    unittest.main()
