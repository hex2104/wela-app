"""Sign-in (lens/auth.py, lens/seal.py): the SECDS username and password, sealed by the sign-in page and checked by
Samsung Jira - here the stand-in in tests/fake_jira.py, in each of the three ways Jira takes a password from a
program - LENS's own 12-hour sessions, and every /api route closed without one.
Run with:  python -m unittest discover -s tests -v"""
import builtins
import contextlib
import getpass
import http.client
import io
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

from lens import auth, seal, server, store  # noqa: E402
from lens import __main__ as cli  # noqa: E402
from fake_jira import PASSWORD, USERS, FakeJira  # noqa: E402

USER = "alice.kim"
MYSELF, SESSION, TSV = auth.MYSELF, auth.SESSION, auth.TSV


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

    def sealed(self, user=USER, password=PASSWORD):
        """What the sign-in page sends: the username and password sealed with the server's key and a one-time code."""
        st, offered, _ = self.call("GET", "/api/auth/key")
        self.assertEqual(st, 200)
        return seal.seal(offered, user, password)

    def login(self, user=USER, password=PASSWORD, keep=True):
        return self.call("POST", "/api/auth/login", {"sealed": self.sealed(user, password), "keep": keep})

    def paths(self, since=0):
        return [c[:3] for c in self.jira.calls[since:]]


class TestCheck(AuthCase):
    def test_yes_and_no(self):
        p = auth.check(USER, PASSWORD)
        self.assertEqual(p, {"user": "alice.kim", "name": "Alice Kim", "email": "alice.kim@samsung.com"})
        self.assertEqual(self.paths(), [("GET", MYSELF, "basic"), ("DELETE", SESSION, "cookie")])   # asked, then out again
        self.assertEqual(self.jira.sessions, {})                                 # no Jira session left behind
        self.assertEqual(auth.check(f"  {USER} ", PASSWORD)["user"], USER)
        self.assertEqual(auth.check("min.ji", USERS["min.ji"][0])["name"], "Min Ji")   # any characters, a colon too
        n = len(self.jira.calls)
        with self.assertRaisesRegex(auth.Refused, "Wrong username or password"):
            auth.check(USER, "not-it")
        self.assertEqual(self.paths(n), [("GET", MYSELF, "basic")])             # Jira's no: no other way is tried
        n = len(self.jira.calls)
        for u, pw in (("", PASSWORD), (USER, ""), ("  ", "x")):
            with self.assertRaisesRegex(auth.Refused, "Enter your username and password"):
                auth.check(u, pw)
        self.assertEqual(len(self.jira.calls), n)                                # not even asked
        self.assertEqual(auth.SESSION_S, 12 * 3600)

    def test_each_way_jira_takes_a_password(self):
        ways = {"nobasic": [("GET", MYSELF, "basic"), ("POST", SESSION, "password"), ("GET", MYSELF, "cookie"),
                            ("DELETE", SESSION, "cookie")],
                "jira10": [("GET", MYSELF, "basic"), ("POST", SESSION, "password"), ("POST", TSV, "password"),
                           ("GET", MYSELF, "cookie"), ("DELETE", SESSION, "cookie")]}
        for mode, calls in ways.items():
            self.jira.mode, n = mode, len(self.jira.calls)
            self.assertEqual(auth.check(USER, PASSWORD)["name"], "Alice Kim", mode)
            self.assertEqual(self.paths(n), calls, mode)
            self.assertEqual(self.jira.sessions, {}, mode)
            n = len(self.jira.calls)
            with self.assertRaisesRegex(auth.Refused, "Wrong username or password", msg=mode):
                auth.check(USER, "not-it")
            self.assertEqual(self.paths(n), calls[:len(calls) - 2], mode)       # stops at the way that checked it
            self.assertEqual(len(auth._fails[USER]), 1, mode)                   # one mistake counts once
            auth._fails.clear()

    def test_what_stands_in_the_way_is_named(self):
        cases = {"closed": "Allow basic authentication on API calls", "secondstep": "second step",
                 "captcha": "CAPTCHA", "sso": "sent LENS on to sso.example.test",
                 "page": 'in front of Jira answered instead of Jira (myself: HTTP 200 "Samsung SSO")',
                 "waf": 'in front of Jira answered instead of Jira (myself: HTTP 403 "Request Rejected")',
                 "inactive": "not active"}
        for mode, said in cases.items():
            self.jira.mode, n = mode, len(self.jira.calls)
            steps = []
            with self.assertRaises(auth.Refused, msg=mode) as ctx:
                auth.check(USER, PASSWORD, steps)
            self.assertIn(said, str(ctx.exception), mode)
            shown = str(ctx.exception) + "\n".join(auth.describe(steps))
            self.assertNotIn(PASSWORD, shown, mode)
            self.assertNotIn("TGVucy10ZXN0LXB3LTEh", shown, mode)                # nor its base64
            if mode in ("captcha", "sso", "page", "waf"):                     # Jira's no, or not Jira: nothing else
                self.assertEqual(len(self.jira.calls) - n, 1, mode)
        self.assertTrue(all(c[1].startswith("/rest/") for c in self.jira.calls))   # a redirect is not followed
        self.assertEqual(auth._fails, {})                                        # none of these was a wrong password

    def test_too_many_wrong_passwords_then_a_wait(self):
        for _ in range(auth.MAX_FAILS):
            with self.assertRaisesRegex(auth.Refused, "Wrong"):
                auth.check(USER, "not-it")
        n = len(self.jira.calls)
        with self.assertRaisesRegex(auth.Refused, "Too many wrong passwords"):
            auth.check(USER.upper(), PASSWORD)                                   # the same username, any case
        self.assertEqual(len(self.jira.calls), n)                                # Jira not asked
        real = auth._now
        try:
            auth._now = lambda: real() + auth.WAIT_S + 1
            self.assertEqual(auth.check(USER, PASSWORD)["user"], USER)
        finally:
            auth._now = real
        self.assertNotIn(USER, auth._fails)                                      # a yes clears the count

    def test_unreachable_and_https_only(self):
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        auth.JIRA = f"http://127.0.0.1:{s.getsockname()[1]}"             # nothing listens there
        s.close()
        with self.assertRaisesRegex(auth.Unreachable, "Can't reach Samsung Jira"):
            auth.check(USER, PASSWORD)
        auth.JIRA = "http://ssirjirasw.samsungds.net"
        with self.assertRaisesRegex(ValueError, "https://"):            # never a password over plain http
            auth.check(USER, PASSWORD)

    def test_what_auth_check_prints(self):
        saved, real_input = getpass.getpass, builtins.input
        try:
            builtins.input = lambda *a: USER
            getpass.getpass = lambda *a: PASSWORD
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                cli._auth_check()
            text = out.getvalue()
            self.assertIn("Yes: Jira knows alice.kim (Alice Kim, alice.kim@samsung.com)", text)
            self.assertIn("1. GET /rest/api/2/myself (username and password, HTTP Basic) -> 200 OK", text)
            self.assertIn("Jira answered", text)
            self.assertIn("Jira 9.12.3 (Server)", text)
            self.assertNotIn(PASSWORD, text)
            text.encode("ascii")                                         # plain text: any Windows console prints it
            self.jira.mode = "closed"
            out = io.StringIO()
            with contextlib.redirect_stdout(out), self.assertRaises(SystemExit):
                cli._auth_check()
            text = out.getvalue()
            self.assertIn("No: Samsung Jira didn't check the password", text)
            self.assertIn("Send the lines below", text)
            self.assertIn("message: Basic Authentication has been disabled on this instance.", text)
            self.assertIn("POST /rest/tsv/latest/authenticate (username and password) -> 403", text)
            self.assertNotIn(PASSWORD, text)
            self.jira.mode = "waf"
            out = io.StringIO()
            with contextlib.redirect_stdout(out), self.assertRaises(SystemExit):
                cli._auth_check()
            self.assertIn("no Jira headers", out.getvalue())
        finally:
            getpass.getpass, builtins.input = saved, real_input


class TestServer(AuthCase):
    def test_closed_until_signed_in(self):
        st, data, _ = self.call("GET", "/api/cases")
        self.assertEqual((st, data.get("signin")), (401, True))
        self.assertEqual(self.call("GET", "/api/health")[0], 200)
        me = self.call("GET", "/api/auth/me")[1]
        self.assertEqual((me["user"], me["jira"]), (None, "127.0.0.1"))
        self.assertEqual(self.call("DELETE", "/api/cases/x")[0], 401)
        self.assertEqual(self.call("POST", "/api/analyze", {"paths": ["x"]})[0], 401)

        st, data, _ = self.login(password="not-it")
        self.assertEqual((st, data["error"], data["wrong"]), (401, auth.WRONG, True))   # the page marks the password
        st, data, sc = self.login()
        self.assertEqual((st, data["user"]["name"]), (200, "Alice Kim"))
        self.assertIn("HttpOnly", sc)
        self.assertIn("SameSite=Strict", sc)
        self.assertIn(f"Max-Age={12 * 3600}", sc)
        cookie = sc.split(";")[0]
        self.assertEqual(self.call("GET", "/api/cases", cookie=cookie)[0], 200)
        self.assertEqual(self.call("GET", "/api/auth/me", cookie=cookie)[1]["user"]["user"], "alice.kim")

        with open(os.path.join(store.ROOT, "_auth", "sessions.json")) as fh:
            kept = fh.read()
        self.assertNotIn(cookie.split("=", 1)[1], kept)                  # only a hash of the session code
        self.assertNotIn(PASSWORD, kept)                                 # never the password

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
        st, data, sc = self.call("POST", "/api/auth/login", {"sealed": self.sealed()}, origin="http://evil.example")
        self.assertEqual((st, sc), (403, None))
        self.assertEqual(self.call("GET", "/api/auth/key", origin="http://evil.example")[0], 403)
        self.jira = FakeJira().start()                                   # for tearDown

    def test_only_sealed_never_plain(self):
        st, data, sc = self.call("POST", "/api/auth/login", {"username": USER, "password": PASSWORD})
        self.assertEqual((st, data.get("stale"), sc), (400, True, None))  # plain text is refused, and Jira not asked
        self.assertEqual(self.jira.calls, [])
        st, offered, _ = self.call("GET", "/api/auth/key")
        self.assertEqual((offered["key"]["kty"], offered["key"]["alg"], offered["max"]), ("RSA", "RSA-OAEP-256", 190))
        self.assertNotIn("d", offered["key"])                            # the private part never leaves the server
        blocks = seal.seal(offered, USER, PASSWORD)
        self.assertNotIn(PASSWORD[:8], json.dumps(blocks))
        self.assertNotIn(USER, json.dumps(blocks))
        self.assertEqual(self.call("POST", "/api/auth/login", {"sealed": blocks})[0], 200)
        st, data, _ = self.call("POST", "/api/auth/login", {"sealed": blocks})
        self.assertEqual((st, data.get("stale")), (400, True))          # a recorded request cannot be sent again
        self.assertIn("reload", data["error"])
        bad = self.sealed()
        bad[0] = bad[0][:10] + ("A" if bad[0][10] != "A" else "B") + bad[0][11:]
        self.assertEqual(self.call("POST", "/api/auth/login", {"sealed": bad})[0], 400)   # tampered
        for junk in (None, "x", [], ["not base64!"], ["QUJD"], [1, 2], ["A" * 344] * 9):
            self.assertEqual(self.call("POST", "/api/auth/login", {"sealed": junk})[0], 400, junk)

    def test_seal_round_trip(self):
        for pw in (PASSWORD, "t" * 600, "한글 ✓ \"\\ \n", ""):                # several blocks, any characters
            offered = seal.offer()
            blocks = seal.seal(offered, USER, pw)
            self.assertEqual(len(blocks), -(-len(json.dumps({"u": USER, "p": pw, "n": offered["nonce"]}).encode()) // 190))
            self.assertEqual(seal.unseal(blocks), (USER, pw))
        offered = seal.offer()
        real = seal._now
        try:
            seal._now = lambda: real() + seal.NONCE_S + 1               # a code lasts 10 minutes
            with self.assertRaises(seal.Stale):
                seal.unseal(seal.seal(offered, USER, PASSWORD))
        finally:
            seal._now = real


if __name__ == "__main__":
    unittest.main()
