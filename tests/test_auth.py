"""Sign-in (lens/auth.py): a SECDS username and password checked by Samsung Jira's login.jsp - here the stand-in in
tests/fake_jira.py - LENS's own 12-hour sessions, and every /api route closed without one.
Run with:  python -m unittest discover -s tests -v"""
import http.client
import json
import os
import socket
import sys
import tempfile
import threading
import unittest
from http.server import ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from lens import auth, server, store  # noqa: E402
from fake_jira import FakeJira  # noqa: E402


class AuthCase(unittest.TestCase):
    class Quiet(server.Handler):
        def log_message(self, *a):
            pass

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.saved = (store.ROOT, auth.JIRA, auth.ENABLED)
        store.ROOT = os.path.join(self.tmp.name, "cases")
        self.jira = FakeJira().start()
        auth.JIRA, auth.ENABLED = self.jira.url, True
        auth._fails.clear()
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), self.Quiet)
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def tearDown(self):
        self.httpd.shutdown()
        self.httpd.server_close()
        self.jira.stop()
        store.ROOT, auth.JIRA, auth.ENABLED = self.saved
        auth._fails.clear()
        self.tmp.cleanup()

    def call(self, method, path, body=None, cookie=None, origin=None):
        c = http.client.HTTPConnection("127.0.0.1", self.httpd.server_address[1], timeout=30)
        h = {"Content-Type": "application/json"}
        if cookie:
            h["Cookie"] = cookie
        if origin:
            h["Origin"] = origin
        c.request(method, path, json.dumps(body) if body is not None else None, h)
        r = c.getresponse()
        raw, sc = r.read(), r.getheader("Set-Cookie")
        c.close()
        return r.status, json.loads(raw or b"{}"), sc

    def login(self, user="alice.kim", pw="S3cret!pw", keep=True):
        return self.call("POST", "/api/auth/login", {"username": user, "password": pw, "keep": keep})


class TestCheck(AuthCase):
    def test_yes_no_and_captcha(self):
        p = auth.check("alice.kim", "S3cret!pw")
        self.assertEqual(p, {"user": "alice.kim", "name": "Alice Kim", "email": "alice.kim@samsung.com"})
        self.assertEqual([c[:2] for c in self.jira.calls], [("POST", "/login.jsp"), ("GET", "/rest/api/2/myself"),
                                                            ("DELETE", "/rest/auth/1/session")])   # out of Jira again
        self.assertNotIn("os_password", json.dumps(self.jira.calls))
        with self.assertRaisesRegex(auth.Refused, "Wrong username or password"):
            auth.check("alice.kim", "nope")
        with self.assertRaisesRegex(auth.Refused, "Enter your username"):
            auth.check("", "x")
        self.jira.wrong = 3
        with self.assertRaisesRegex(auth.Refused, "CAPTCHA"):          # reported, never got around
            auth.check("alice.kim", "S3cret!pw")

    def test_too_many_wrong_passwords_wait(self):
        self.jira.captcha_after = 99
        for _ in range(auth.MAX_FAILS):
            with self.assertRaises(auth.Refused):
                auth.check("bob", "wrong")
        n = len(self.jira.calls)
        with self.assertRaisesRegex(auth.Refused, "Wait a minute"):
            auth.check("Bob", "wrong")
        self.assertEqual(len(self.jira.calls), n)                        # Jira not asked again: the account is not locked

    def test_unreachable_and_unreadable(self):
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        auth.JIRA = f"http://127.0.0.1:{s.getsockname()[1]}"             # nothing listens there
        s.close()
        with self.assertRaisesRegex(auth.Unreachable, "Can't reach Samsung Jira"):
            auth.check("alice.kim", "S3cret!pw")
        auth.JIRA = "http://ssirjirasw.samsungds.net"
        with self.assertRaisesRegex(ValueError, "https://"):            # never the password over plain http
            auth.check("alice.kim", "S3cret!pw")
        auth.JIRA, self.jira.mode = self.jira.url, "silent"
        with self.assertRaisesRegex(auth.Refused, "did not say"):       # e.g. a single sign-on page in front of Jira
            auth.check("alice.kim", "S3cret!pw")
        self.assertEqual(auth.SESSION_S, 12 * 3600)


class TestServer(AuthCase):
    def test_closed_until_signed_in(self):
        st, data, _ = self.call("GET", "/api/cases")
        self.assertEqual((st, data.get("signin")), (401, True))
        self.assertEqual(self.call("GET", "/api/health")[0], 200)
        self.assertEqual(self.call("GET", "/api/auth/me")[1]["user"], None)
        self.assertEqual(self.call("DELETE", "/api/cases/x")[0], 401)
        self.assertEqual(self.call("POST", "/api/analyze", {"paths": ["x"]})[0], 401)

        st, data, _ = self.login(pw="wrong")
        self.assertEqual((st, data["error"]), (401, "Wrong username or password."))
        st, data, sc = self.login()
        self.assertEqual((st, data["user"]["name"]), (200, "Alice Kim"))
        self.assertIn("HttpOnly", sc)
        self.assertIn("SameSite=Strict", sc)
        self.assertIn(f"Max-Age={12 * 3600}", sc)
        cookie = sc.split(";")[0]
        self.assertEqual(self.call("GET", "/api/cases", cookie=cookie)[0], 200)
        self.assertEqual(self.call("GET", "/api/auth/me", cookie=cookie)[1]["user"]["user"], "alice.kim")

        kept = open(os.path.join(store.ROOT, "_auth", "sessions.json")).read()
        self.assertNotIn(cookie.split("=", 1)[1], kept)                  # only a hash of the session code
        self.assertNotIn("S3cret", kept)                                 # never the password

        st, _, sc2 = self.call("POST", "/api/auth/logout", {}, cookie=cookie)
        self.assertIn("Max-Age=0", sc2)
        self.assertEqual(self.call("GET", "/api/cases", cookie=cookie)[0], 401)

    def test_twelve_hours_then_out(self):
        cookie = self.login(keep=False)[2]
        self.assertNotIn("Max-Age", cookie)                              # not kept: goes with the browser
        cookie = cookie.split(";")[0]
        real = auth._now
        try:
            auth._now = lambda: real() + 12 * 3600 + 1
            self.assertEqual(self.call("GET", "/api/cases", cookie=cookie)[0], 401)
        finally:
            auth._now = real
        self.assertEqual(self.call("GET", "/api/cases", cookie=cookie)[0], 200)

    def test_refused_when_jira_unreachable_and_from_other_pages(self):
        self.jira.stop()
        st, data, sc = self.login()
        self.assertEqual((st, data.get("unreachable"), sc), (503, True, None))   # no Jira, no way in
        self.assertIn("Can't reach Samsung Jira", data["error"])
        st, data, sc = self.call("POST", "/api/auth/login", {"username": "alice.kim", "password": "S3cret!pw"},
                                 origin="http://evil.example")
        self.assertEqual((st, sc), (403, None))
        self.jira = FakeJira().start()                                   # for tearDown


if __name__ == "__main__":
    unittest.main()
