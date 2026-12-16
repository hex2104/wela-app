"""Sign-in (lens/auth.py, lens/seal.py): a Jira personal access token, sealed by the sign-in page and checked by
Samsung Jira's /rest/api/2/myself - here the stand-in in tests/fake_jira.py - LENS's own 12-hour sessions, and every
/api route closed without one.
Run with:  python -m unittest discover -s tests -v"""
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
from fake_jira import TOKEN, FakeJira  # noqa: E402

WRONG = "lens-test-token.unknown.0000"   # shaped like a token, known to no one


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
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), self.Quiet)
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def tearDown(self):
        self.httpd.shutdown()
        self.httpd.server_close()
        self.jira.stop()
        store.ROOT, auth.JIRA, auth.ENABLED = self.saved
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

    def sealed(self, token=TOKEN):
        """What the sign-in page sends: the token sealed with the server's key and a one-time code."""
        st, offered, _ = self.call("GET", "/api/auth/key")
        self.assertEqual(st, 200)
        return seal.seal(offered, token)

    def login(self, token=TOKEN, keep=True):
        return self.call("POST", "/api/auth/login", {"sealed": self.sealed(token), "keep": keep})


class TestCheck(AuthCase):
    def test_yes_and_no(self):
        p = auth.check(TOKEN)
        self.assertEqual(p, {"user": "alice.kim", "name": "Alice Kim", "email": "alice.kim@samsung.com"})
        self.assertEqual(self.jira.calls, [("GET", "/rest/api/2/myself", "bearer")])   # one question, nothing else
        self.assertEqual(auth.check(f"  Bearer {TOKEN[:20]}\n{TOKEN[20:]} ")["user"], "alice.kim")   # as a copy may bring it
        with self.assertRaisesRegex(auth.Refused, "didn't accept this token"):
            auth.check(WRONG)
        with self.assertRaisesRegex(auth.Refused, "Paste your Jira access token"):
            auth.check("  ")
        n = len(self.jira.calls)
        with self.assertRaisesRegex(auth.Refused, "doesn't look like a Jira access token"):
            auth.check("my password!")
        self.assertEqual(len(self.jira.calls), n)                        # not even asked
        self.assertEqual(auth.SESSION_S, 12 * 3600)

    def test_unreachable_and_https_only(self):
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        auth.JIRA = f"http://127.0.0.1:{s.getsockname()[1]}"             # nothing listens there
        s.close()
        with self.assertRaisesRegex(auth.Unreachable, "Can't reach Samsung Jira"):
            auth.check(TOKEN)
        auth.JIRA = "http://ssirjirasw.samsungds.net"
        with self.assertRaisesRegex(ValueError, "https://"):            # never the token over plain http
            auth.check(TOKEN)

    def test_what_stands_in_the_way_is_named(self):
        cases = {"sso": "sent LENS on to sso.example.test", "page": 'myself: HTTP 200 "Samsung SSO"',
                 "waf": 'myself: HTTP 403 "Request Rejected"',
                 "disabled": "Jira refused this token: Personal access tokens are disabled", "inactive": "not active"}
        for mode, said in cases.items():
            self.jira.mode = mode
            steps = []
            with self.assertRaises(auth.Refused, msg=mode) as ctx:
                auth.check(TOKEN, steps)
            self.assertIn(said, str(ctx.exception), mode)
            self.assertNotIn(TOKEN, str(ctx.exception) + "\n".join(auth.describe(steps)), mode)   # even when Jira repeats it
        self.assertTrue(all(c[:2] == ("GET", "/rest/api/2/myself") for c in self.jira.calls))   # a redirect is not followed
        self.jira.mode = "waf"
        with self.assertRaisesRegex(auth.Refused, 'myself: HTTP 403 "Request Rejected"'):   # the sign-in page's way too
            auth.check(TOKEN)

    def test_what_auth_check_prints(self):
        saved = getpass.getpass
        try:
            getpass.getpass = lambda *a: TOKEN
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                cli._auth_check()
            text = out.getvalue()
            self.assertIn("Yes: the token is alice.kim's (Alice Kim, alice.kim@samsung.com)", text)
            self.assertIn("1. GET /rest/api/2/myself -> 200 OK", text)
            self.assertIn("Jira answered", text)
            self.assertIn("Jira 9.12.3 (Server)", text)
            self.assertIn("Personal Access Tokens", text)                # where to make one
            self.assertNotIn(TOKEN, text)
            text.encode("ascii")                                         # plain text: any Windows console prints it
            self.jira.mode = "waf"
            out = io.StringIO()
            with contextlib.redirect_stdout(out), self.assertRaises(SystemExit):
                cli._auth_check()
            self.assertIn("No: Jira's answer did not say whose token this is", out.getvalue())
            self.assertIn("Send the lines below", out.getvalue())
            self.assertIn("no Jira headers", out.getvalue())
            self.assertNotIn(TOKEN, out.getvalue())
        finally:
            getpass.getpass = saved


class TestServer(AuthCase):
    def test_closed_until_signed_in(self):
        st, data, _ = self.call("GET", "/api/cases")
        self.assertEqual((st, data.get("signin")), (401, True))
        self.assertEqual(self.call("GET", "/api/health")[0], 200)
        me = self.call("GET", "/api/auth/me")[1]
        self.assertEqual((me["user"], me["tokens"]), (None, self.jira.url + auth.TOKENS_PAGE))
        self.assertEqual(self.call("DELETE", "/api/cases/x")[0], 401)
        self.assertEqual(self.call("POST", "/api/analyze", {"paths": ["x"]})[0], 401)

        st, data, _ = self.login(WRONG)
        self.assertEqual((st, data["error"]), (401, auth.NOT_TAKEN))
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
        self.assertNotIn(TOKEN, kept)                                    # never the token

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
        st, data, sc = self.call("POST", "/api/auth/login", {"token": TOKEN})
        self.assertEqual((st, data.get("stale"), sc), (400, True, None))  # plain text is refused, and Jira not asked
        self.assertEqual(self.jira.calls, [])
        st, offered, _ = self.call("GET", "/api/auth/key")
        self.assertEqual((offered["key"]["kty"], offered["key"]["alg"], offered["max"]), ("RSA", "RSA-OAEP-256", 190))
        self.assertNotIn("d", offered["key"])                            # the private part never leaves the server
        blocks = seal.seal(offered, TOKEN)
        self.assertNotIn(TOKEN[:12], json.dumps(blocks))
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
        for tok in (TOKEN, "t" * 600, "한글 ✓ \"\\ \n", ""):                # several blocks, any characters
            offered = seal.offer()
            blocks = seal.seal(offered, tok)
            self.assertEqual(len(blocks), -(-len(json.dumps({"t": tok, "n": offered["nonce"]}).encode()) // 190))
            self.assertEqual(seal.unseal(blocks), tok)
        offered = seal.offer()
        real = seal._now
        try:
            seal._now = lambda: real() + seal.NONCE_S + 1               # a code lasts 10 minutes
            with self.assertRaises(seal.Stale):
                seal.unseal(seal.seal(offered, TOKEN))
        finally:
            seal._now = real


if __name__ == "__main__":
    unittest.main()
