import http.client
import json
import threading
import unittest

from spv_engine.control import ControlServer, new_pairing_code, normalise_code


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

    def test_kill_switch_must_be_true_not_truthy(self):
        self.req("POST", "/v1/connect", {"killSwitch": "yes"}, code=self.code)
        self.assertEqual(self.engine.calls, [("connect", "FI", False)])


if __name__ == "__main__":
    unittest.main()
