import http.client
import json
import shutil
import tempfile
import socket
import sys
import threading
import time
import unittest
from pathlib import Path

import os

from spv import control_auth as ca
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

    def set_credit(self, secret, consented_rate=None):
        self.calls.append(("credit", secret, consented_rate))
        return {"state": "none"}

    def receipt(self, cid, value, rho, r):
        self.calls.append(("receipt", cid, value, rho, r))
        return {"state": "pending", "bytesLeft": 0, "reason": "unseen"}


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

    def req(self, method, path, body=None, code=None, host=None, ctype="application/json", raw=None,
            nonce=None, t=None, seal=None):
        """A call as the app or the wallet makes it: signed with the code when one is given, the
        bearer fields in seal sealed, and the answer's proof checked (self.proof)."""
        c = http.client.HTTPConnection("127.0.0.1", self.srv.port, timeout=5)
        h = {"Host": host or f"127.0.0.1:{self.srv.port}"}
        n = nonce or os.urandom(16)
        if body is not None:
            body = dict(body)
            if code is not None:
                key = ca.control_key(code)
                for label, field in (seal or {}).items():
                    body[label] = ca.seal(key, label, n.hex(), field)
            raw = json.dumps(body).encode()
        if raw is not None:
            h["Content-Type"] = ctype
        if code is not None:
            h["X-Spv-Auth"] = ca.auth_header(ca.control_key(code), method, path, int(time.time()) if t is None else t, n, raw or b"")
        c.request(method, path, body=raw, headers=h)
        r = c.getresponse()
        data = r.read()
        self.proof = None
        if code is not None and r.getheader("X-Spv-Proof") is not None:
            self.proof = r.getheader("X-Spv-Proof") == ca.response_proof(ca.control_key(code), n.hex(), r.status, data)
        out = (r.status, json.loads(data or b"{}"))
        c.close()
        return out

    def test_code_format(self):
        self.assertEqual(len(normalise_code(self.code)), 24)
        self.assertEqual(normalise_code(self.code.lower()), normalise_code(self.code))

    def test_hello_needs_no_code_and_says_nothing_else(self):
        self.assertEqual(self.req("GET", "/v1/hello"), (200, {"app": "shear-privacy-vpn", "api": 2}))

    def test_status_needs_the_code(self):
        self.assertEqual(self.req("GET", "/v1/status")[0], 401)
        self.assertEqual(self.req("GET", "/v1/status", code="WRONG-CODE")[0], 401)
        self.assertEqual(self.req("GET", "/v1/status", code=self.code), (200, {"state": "off"}))
        self.assertTrue(self.proof, "the answer proves the engine holds the code")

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


class ControlBilling(unittest.TestCase):
    """Continuum hands the app the credit and the payment's opening (pairing code needed)."""

    setUp = Control.setUp
    tearDown = Control.tearDown
    req = Control.req

    def test_credit_needs_the_code_and_a_sealed_32_byte_secret(self):
        secret = bytes(range(32))
        self.assertEqual(self.req("POST", "/v1/credit", {"credit": secret.hex()})[0], 401)
        for bad in ({"credit": "zz"}, {"credit": secret.hex()[:-2]}, {}):
            self.assertEqual(self.req("POST", "/v1/credit", bad, code=self.code)[0], 400, bad)
        for bad in ({"consentedRate": -1}, {"consentedRate": True}):
            self.assertEqual(self.req("POST", "/v1/credit", bad, code=self.code, seal={"credit": secret})[0], 400, bad)
        self.assertEqual(self.req("POST", "/v1/credit", {"consentedRate": 10**9}, code=self.code, seal={"credit": secret})[0], 200)
        self.assertTrue(self.proof)
        self.assertEqual(self.engine.calls[-1], ("credit", secret, 10**9))

    def test_a_receipt_is_checked_then_passed_on(self):
        cid, rho, r = b"\x01" * 48, b"\x02" * 48, b"\x03" * 32
        body = {"creditId": cid.hex(), "value": 10**10}
        sealed = {"rho": rho, "r": r}
        self.assertEqual(self.req("POST", "/v1/receipt", {**body, "rho": rho.hex(), "r": r.hex()})[0], 401)
        self.assertEqual(self.req("POST", "/v1/receipt", {**body, "value": -1}, code=self.code, seal=sealed)[0], 400)
        self.assertEqual(self.req("POST", "/v1/receipt", {**body, "value": 1 << 63}, code=self.code, seal=sealed)[0], 400)
        self.assertEqual(self.req("POST", "/v1/receipt", {**body, "rho": rho.hex(), "r": "00"}, code=self.code)[0], 400)
        st, got = self.req("POST", "/v1/receipt", body, code=self.code, seal=sealed)
        self.assertEqual((st, got["state"]), (200, "pending"))
        self.assertEqual(self.engine.calls[-1], ("receipt", cid, 10**10, rho, r))


class ControlAccess(unittest.TestCase):
    """The control API: what a local program may and may not do."""

    setUp = Control.setUp
    tearDown = Control.tearDown
    req = Control.req

    def test_a_client_that_trickles_its_request_is_cut_off_at_the_deadline(self):
        c = socket.create_connection(("127.0.0.1", self.srv.port), timeout=CONTROL_TIMEOUT + 5)
        t = time.monotonic()
        try:
            c.sendall(b"GET /v1/status HTTP/1.1\r\n")
            while time.monotonic() - t < CONTROL_TIMEOUT + 4:
                try:
                    c.sendall(b"X")  # one byte now and then: never idle, never done
                except OSError:
                    break
                time.sleep(0.5)
            self.assertLess(time.monotonic() - t, CONTROL_TIMEOUT + 2)
        finally:
            c.close()

    def test_a_credit_or_body_that_is_not_strict_is_refused(self):
        self.assertEqual(self.req("POST", "/v1/credit", {"credit": "00" * 31 + "  "}, code=self.code)[0], 400)
        self.assertEqual(self.req("POST", "/v1/credit", {"credit": "AB" * 32}, code=self.code)[0], 400)
        self.assertEqual(self.req("POST", "/v1/connect", code=self.code, raw=b"[" * 3000)[0], 400)


class ControlV2(unittest.TestCase):
    """A program on the port before the app must learn nothing it can use
    and be able to tell the wallet nothing. Both ends prove they hold the code; it never crosses."""

    setUp = Control.setUp
    tearDown = Control.tearDown
    req = Control.req
    raw = Control.raw

    def test_the_code_itself_is_never_accepted_on_the_socket(self):
        h = f"127.0.0.1:{self.srv.port}"
        got = self.raw(f"GET /v1/status HTTP/1.1\r\nHost: {h}\r\nAuthorization: Bearer {self.code}\r\nConnection: close\r\n\r\n".encode())
        self.assertIn(b" 401 ", got[:20])

    def test_a_request_is_good_once_and_only_near_now(self):
        n = os.urandom(16)
        self.assertEqual(self.req("GET", "/v1/status", code=self.code, nonce=n)[0], 200)
        self.assertEqual(self.req("GET", "/v1/status", code=self.code, nonce=n)[0], 401, "replayed")
        self.assertEqual(self.req("GET", "/v1/status", code=self.code, t=int(time.time()) - 61)[0], 401)
        self.assertEqual(self.req("GET", "/v1/status", code=self.code, t=int(time.time()) + 61)[0], 401)

    def test_the_signature_covers_method_path_and_body(self):
        n = os.urandom(16)
        key = ca.control_key(self.code)
        body = b'{"country":"FI"}'
        auth = ca.auth_header(key, "POST", "/v1/connect", int(time.time()), n, body)
        for method, path, raw in (("POST", "/v1/connect", b'{"country":"SE"}'), ("POST", "/v1/disconnect", body)):
            c = http.client.HTTPConnection("127.0.0.1", self.srv.port, timeout=5)
            c.request(method, path, body=raw, headers={"Host": f"127.0.0.1:{self.srv.port}", "Content-Type": "application/json", "X-Spv-Auth": auth})
            self.assertEqual(c.getresponse().status, 401, path)
            c.close()
        self.assertEqual(self.engine.calls, [])

    def test_answers_after_the_check_carry_a_proof_and_earlier_ones_none(self):
        self.req("POST", "/v1/credit", {"credit": "zz"}, code=self.code)
        self.assertTrue(self.proof, "a refusal is proven too")
        self.req("GET", "/v1/status", code=ca.normalise_code(new_pairing_code()))
        self.assertIsNone(self.proof, "nothing is proven to a caller without the code")

    def test_the_sealed_fields_never_cross_in_the_clear(self):
        secret = os.urandom(32)
        seen = []
        real = http.client.HTTPConnection.send

        def spy(conn, data):
            seen.append(bytes(data))
            return real(conn, data)

        http.client.HTTPConnection.send = spy
        try:
            self.req("POST", "/v1/credit", {}, code=self.code, seal={"credit": secret})
        finally:
            http.client.HTTPConnection.send = real
        wire = b"".join(seen)
        self.assertNotIn(secret.hex().encode(), wire)
        self.assertNotIn(ca.normalise_code(self.code).encode(), wire)
        self.assertEqual(self.engine.calls[-1][1], secret)

    def test_a_full_nonce_table_says_busy_rather_than_forgetting(self):
        self.srv.nonce_max = 3
        for _ in range(3):
            self.assertEqual(self.req("GET", "/v1/status", code=self.code)[0], 200)
        self.assertEqual(self.req("GET", "/v1/status", code=self.code)[0], 503)

    def test_one_of_each_header_utf8_only_and_405_for_other_methods(self):
        h = f"127.0.0.1:{self.srv.port}"
        body = b'{"country":"FI"}'
        auth = ca.auth_header(ca.control_key(self.code), "POST", "/v1/connect", int(time.time()), os.urandom(16), body)
        got = self.raw((f"POST /v1/connect HTTP/1.1\r\nHost: {h}\r\nContent-Type: application/json\r\n"
                        f"X-Spv-Auth: {auth}\r\nX-Spv-Auth: {auth}\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n").encode() + body)
        self.assertIn(b" 400 ", got[:20])
        got = self.raw((f"POST /v1/connect HTTP/1.1\r\nHost: {h}\r\nContent-Type: application/json\r\nContent-Type: text/plain\r\n"
                        f"X-Spv-Auth: {auth}\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n").encode() + body)
        self.assertIn(b" 400 ", got[:20])
        self.assertEqual(self.req("POST", "/v1/connect", code=self.code, raw='{"country":"FI"}'.encode("utf-16"))[0], 400)
        self.assertEqual(self.req("POST", "/v1/connect", code=self.code, raw=body, ctype="application/json; charset=utf-16")[0], 415)
        for method in ("PUT", "DELETE", "FOO"):
            st, out = self.req(method, "/v1/status")
            self.assertEqual((st, out), (405, {"error": "method"}), method)
        self.assertEqual(self.engine.calls, [])

    def test_the_vectors_hold(self):
        v = json.loads((Path(__file__).parent / "vectors" / "control.json").read_text())
        key = ca.control_key(v["code"])
        self.assertEqual(key.hex(), v["key"])
        self.assertEqual(ca.auth_header(key, v["method"], v["path"], v["t"], bytes.fromhex(v["n"]), v["body"].encode()), v["auth"])
        self.assertEqual(ca.response_proof(key, v["n"], v["status"], v["answer"].encode()), v["proof"])
        self.assertEqual(ca.seal(key, "credit", v["n"], bytes.fromhex(v["credit"])), v["sealedCredit"])
        self.assertEqual(ca.seal(key, "rho", v["n"], bytes.fromhex(v["rho"])), v["sealedRho"])
        self.assertEqual(ca.seal(key, "r", v["n"], bytes.fromhex(v["r"])), v["sealedR"])
        self.assertEqual(ca.seal(key, "code", v["n"], v["newCode"].encode()), v["sealedCode"])
        self.assertEqual(ca.auth_header(key, "GET", v["getPath"], v["t"], bytes.fromhex(v["n"]), b""), v["getAuth"])


class ControlOneEngineOnePort(unittest.TestCase):
    """No program shares the port with the engine, and no call signed before it started counts."""

    setUp = Control.setUp
    tearDown = Control.tearDown
    req = Control.req

    def test_no_other_program_can_bind_the_port_beside_it(self):
        # On Windows SO_REUSEADDR would let another program share the port; on Linux it does not.
        self.assertEqual(ControlServer.allow_reuse_address, sys.platform != "win32")
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.addCleanup(s.close)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        with self.assertRaises(OSError):
            s.bind(("127.0.0.1", self.srv.port))

    def test_a_call_signed_before_the_engine_started_is_refused(self):
        self.srv.started = int(time.time())
        self.assertEqual(self.req("GET", "/v1/status", code=self.code, t=self.srv.started - 5)[0], 401)
        self.assertEqual(self.req("GET", "/v1/status", code=self.code, t=self.srv.started)[0], 200)


class ControlNewCodeAndPort(unittest.TestCase):
    """A new pairing code is taken by the running engine, and a restart binds at once."""

    setUp = Control.setUp
    tearDown = Control.tearDown
    req = Control.req

    def setUp(self):
        Control.setUp(self)
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        self.file = Path(d) / "pairing-code"
        self.file.write_text(self.code + "\n", encoding="utf-8")
        self.srv.pairing_file = self.file

    def test_a_new_code_is_taken_at_once_and_the_old_one_no_longer_works(self):
        new = new_pairing_code()
        self.file.write_text(new + "\n", encoding="utf-8")  # the app keeps the new code first
        st, body = self.req("POST", "/v1/code", {}, code=self.code, seal={"code": normalise_code(new).encode()})
        self.assertEqual((st, body), (200, {"ok": True}))
        self.assertTrue(self.proof, "the answer is proved with the code it was asked with")
        self.assertEqual(self.req("GET", "/v1/status", code=self.code)[0], 401)
        self.assertEqual(self.req("GET", "/v1/status", code=new)[0], 200)
        self.assertEqual(self.engine.calls, [], "the tunnel is not touched")

    def test_the_old_code_is_out_before_the_new_one_is_answered_for(self):
        from unittest import mock

        import spv_engine.control as control

        new, held, reply = new_pairing_code(), [], control._Handler._reply

        def spy(handler, *a):
            held.append(handler.server.key)
            reply(handler, *a)

        self.file.write_text(new + "\n", encoding="utf-8")
        with mock.patch.object(control._Handler, "_reply", spy):
            st, _ = self.req("POST", "/v1/code", {}, code=self.code, seal={"code": normalise_code(new).encode()})
        self.assertEqual((st, held), (200, [ca.control_key(normalise_code(new))]))
        self.assertTrue(self.proof, "and still proved with the code it was asked with")

    def test_a_code_the_pairing_file_does_not_hold_is_refused(self):
        # Holding the code is not enough to set a new one: a program that knows it (the
        # wallet, or anyone it leaked to) cannot lock the app out of its own engine. The new
        # code must be the one the app kept in its own settings folder.
        mine = new_pairing_code()
        st, body = self.req("POST", "/v1/code", {}, code=self.code, seal={"code": normalise_code(mine).encode()})
        self.assertEqual((st, body), (409, {"error": "code_file"}))
        self.assertEqual(self.req("GET", "/v1/status", code=self.code)[0], 200)
        self.assertEqual(self.req("GET", "/v1/status", code=mine)[0], 401)

    def test_the_pairing_file_is_read_small_and_never_through_a_link(self):
        # The engine runs elevated and the file is the user's: a huge file is not read whole,
        # and a link is not followed to whatever it names.
        new = new_pairing_code()
        self.file.write_text(new + "\n" + "x" * (4 << 20), encoding="utf-8")
        import spv_engine.control as control
        self.assertIsNone(control.read_kept_code(self.file))
        st, _ = self.req("POST", "/v1/code", {}, code=self.code, seal={"code": normalise_code(new).encode()})
        self.assertEqual(st, 409)
        self.file.write_text(new + "\n", encoding="utf-8")
        self.assertEqual(control.read_kept_code(self.file), normalise_code(new))
        link = self.file.with_name("link")
        try:
            link.symlink_to(self.file)
        except (OSError, NotImplementedError):
            self.skipTest("this account cannot make links")
        self.assertIsNone(control.read_kept_code(link))

    def test_a_pairing_file_that_is_no_plain_file_is_not_read(self):
        import spv_engine.control as control
        self.assertIsNone(control.read_kept_code(self.file.parent))  # a folder
        if hasattr(os, "mkfifo"):
            fifo = self.file.with_name("fifo")
            os.mkfifo(fifo)
            self.assertIsNone(control.read_kept_code(fifo), "a FIFO never blocks the engine")

    def test_the_accept_queue_is_deep_enough_that_a_flood_is_not_read_as_no_engine(self):
        import spv_engine.control as control
        self.assertGreaterEqual(control.ControlServer.request_queue_size, 64)

    def test_with_no_pairing_file_no_new_code_is_taken(self):
        self.srv.pairing_file = None
        new = new_pairing_code()
        st, _ = self.req("POST", "/v1/code", {}, code=self.code, seal={"code": normalise_code(new).encode()})
        self.assertEqual(st, 409)
        self.assertEqual(self.req("GET", "/v1/status", code=self.code)[0], 200)

    def test_the_key_is_read_once_the_whole_call_has_come(self):
        # A call whose body is still on its way when the code changes is checked with the new
        # code, never signed with the old one after the swap.
        import spv_engine.control as control
        seen = []
        real = control._Handler._signed
        def spy(handler, raw):
            seen.append(handler._key)
            return real(handler, raw)
        control._Handler._signed = spy
        self.addCleanup(setattr, control._Handler, "_signed", real)
        orig_read = control._Handler._request_read
        swapped = ca.control_key(new_pairing_code())
        def late(handler):
            self.srv.key = swapped  # the code changes while the body arrives
            orig_read(handler)
        control._Handler._request_read = late
        self.addCleanup(setattr, control._Handler, "_request_read", orig_read)
        st, _ = self.req("POST", "/v1/connect", {"country": "FI"}, code=self.code)
        self.assertEqual(seen, [swapped])
        self.assertEqual(st, 401)

    def test_a_new_code_that_is_not_one_is_refused_and_the_old_one_stays(self):
        for bad in (b"abcdefghjklmnpqrstuvwxyz", b"ABCDEFGHJKLMNPQRSTUVWXY0"):
            st, _ = self.req("POST", "/v1/code", {}, code=self.code, seal={"code": bad})
            self.assertEqual(st, 400)
        self.assertEqual(self.req("GET", "/v1/status", code=self.code)[0], 200)

    def test_a_consented_rate_the_apps_cannot_hold_is_refused(self):
        secret = bytes(range(32))
        st, _ = self.req("POST", "/v1/credit", {"consentedRate": 1 << 63}, code=self.code, seal={"credit": secret})
        self.assertEqual(st, 400)
        st, _ = self.req("POST", "/v1/credit", {"consentedRate": (1 << 63) - 1}, code=self.code, seal={"credit": secret})
        self.assertEqual(st, 200)

    def test_the_port_is_bound_again_at_once_after_serving_calls(self):
        port = self.srv.port
        self.assertEqual(self.req("GET", "/v1/status", code=self.code)[0], 200)
        self.srv.shutdown()
        self.srv.server_close()
        again = ControlServer(self.engine, self.code, port)  # the closed calls' TIME_WAIT does not keep it
        again.server_close()


if __name__ == "__main__":
    unittest.main()
