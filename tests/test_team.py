"""LENS for a team (lens/teamserver.py, lens/host.py): a real https server on this PC, Samsung Jira's and the CodeMate proxy's
stand-ins, and several people signed in at the same time.
Run with:  python -m unittest discover -s tests -v"""
import atexit
import contextlib
import gzip
import http.client
import io
import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import zipfile
from unittest import mock
from urllib.parse import quote

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from lens import (ai, auth, catalog, certs, decision, demo, disk, engine, host, learning, ml, parser, proxy, seal, server, store,  # noqa: E402
                  team, teamserver, turns, work)
from lens import __main__ as cli  # noqa: E402
import fake_jira  # noqa: E402
from fake_proxy import FakeProxy  # noqa: E402

PASSWORD = fake_jira.PASSWORD
PEOPLE = {"alice.kim": "Alice Kim", "ben.r": "Ben R", "chitra.s": "Chitra S", "dae.ho": "Dae Ho", "esha.p": "Esha P", "farid.k": "Farid K"}
CERT = {}


def quick_cert():
    """One certificate for all of this module's servers: making the key takes half a second."""
    if not CERT:
        d = tempfile.mkdtemp()
        atexit.register(shutil.rmtree, d, True)
        der, pem, key = certs.make("LENS on TEST", ["localhost", "lens-test"], ["127.0.0.1"])
        CERT.update(der=der, cert=os.path.join(d, "c.pem"), key=os.path.join(d, "k.pem"))
        with open(CERT["cert"], "w") as fh:
            fh.write(pem)
        certs.write_private(CERT["key"], key)
    return CERT


class Page:
    """One person's browser: its own cookie, its own connections."""

    def __init__(self, port, user=None, password=PASSWORD):
        self.port, self.cookie, self.user = port, None, user
        if user:
            st, out = self.login(user, password)
            assert st == 200, out

    def raw(self, method, path, body=None, headers=None, host=None):
        ctx = ssl.create_default_context()
        ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
        c = http.client.HTTPSConnection("127.0.0.1", self.port, timeout=60, context=ctx)
        h = {"Host": host or f"127.0.0.1:{self.port}"}
        if self.cookie:
            h["Cookie"] = self.cookie
        if isinstance(body, (dict, list)):
            body, h["Content-Type"] = json.dumps(body).encode(), "application/json"
        h.update(headers or {})
        c.request(method, path, body, h)
        self.der = c.sock.getpeercert(True)
        r = c.getresponse()
        data = r.read()
        c.close()
        if r.getheader("Content-Encoding") == "gzip":
            data = gzip.decompress(data)
        return r.status, r.headers, data

    def ask(self, method, path, body=None, headers=None):
        st, _, data = self.raw(method, path, body if body is not None or method == "GET" or method == "DELETE" else {}, headers)
        return st, json.loads(data or b"null")

    def login(self, user, password=PASSWORD):
        offered = self.ask("GET", "/api/auth/key")[1]
        st, h, data = self.raw("POST", "/api/auth/login", {"sealed": seal.seal(offered, user, password)})
        if st == 200:
            self.set_cookie, self.cookie = h["Set-Cookie"], h["Set-Cookie"].split(";")[0]
        return st, json.loads(data)

    def upload(self, files, upload="upload-0001"):
        """files: {name: bytes} -> what the server calls them."""
        out = []
        for i, (name, data) in enumerate(files.items()):
            st, _, got = self.raw("POST", f"/api/upload/{upload}/{i}?name={quote(name)}", data, {"Content-Type": "application/octet-stream"})
            assert st == 200, got
            out.append(json.loads(got)["name"])
        return out

    def wait(self, job, limit=60):
        until = time.time() + limit
        while time.time() < until:
            st, out = self.ask("GET", f"/api/progress/{job}")
            if st != 200 or out["step"] in ("done", "error", "stopped"):
                return out
            time.sleep(0.05)
        raise AssertionError(f"{job} did not end: {out}")

    def analyse(self, files, name="", upload="upload-0001", job=None):
        job = job or f"job-{time.time_ns()}"
        names = self.upload(files, upload)
        st, out = self.ask("POST", "/api/analyze", {"upload": upload, "files": names, "name": name, "job": job})
        assert st == 202, out
        return self.wait(job)


class TeamCase(unittest.TestCase):
    """A team's LENS with alice (admin), ben, chitra, dae.ho, esha and farid on its list."""
    ANALYSES = 2

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.saved = (store.ROOT, auth.JIRA, auth.ENABLED, ai.SETTINGS, learning.AUTO, dict(fake_jira.USERS), decision.later)
        store.ROOT = os.path.join(cls.tmp.name, "cases")
        ai.SETTINGS = os.path.join(cls.tmp.name, "lens_ai.json")
        learning.AUTO, auth.ENABLED = False, True
        fake_jira.USERS.update({u: (PASSWORD, n, f"{u}@example.test") for u, n in PEOPLE.items()})
        cls.jira = fake_jira.FakeJira().start()
        auth.JIRA = cls.jira.url
        auth._fails.clear()
        for u in PEOPLE:
            team.add(u, u == "alice.kim", "test")
        cls.app = teamserver.App(["lens-test"], cls.ANALYSES)
        c = quick_cert()
        cls.httpd = teamserver.TeamServer(("127.0.0.1", 0), cls.app, teamserver.context(c["cert"], c["key"]))
        cls.port = cls.httpd.server_address[1]
        threading.Thread(target=cls.httpd.serve_forever, daemon=True).start()
        cls.logs = {}
        for p in demo.build(os.path.join(cls.tmp.name, "logs")):
            with open(p, "rb") as fh:
                cls.logs[os.path.basename(p)] = fh.read()

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()
        cls.app.close()
        cls.jira.stop()
        store.ROOT, auth.JIRA, auth.ENABLED, ai.SETTINGS, learning.AUTO, users, decision.later = cls.saved
        fake_jira.USERS.clear()
        fake_jira.USERS.update(users)
        auth._fails.clear()
        proxy._pings.clear()
        for _ in range(20):          # (Windows: a file still held)
            with contextlib.suppress(OSError):
                cls.tmp.cleanup()
                break
            time.sleep(0.1)

    def page(self, user="alice.kim"):
        return Page(self.port, user)


class TestWhoMayComeIn(TeamCase):
    def test_only_people_on_the_list(self):
        fake_jira.USERS["zed.x"] = (PASSWORD, "Zed X", "zed.x@example.test")
        p = Page(self.port)
        st, out = p.login("zed.x")                                    # Jira knows them; this LENS does not
        self.assertEqual(st, 401)
        self.assertIn("not on this LENS's team list", out["error"])
        self.assertIn("alice.kim", out["error"].lower().replace("alice kim", "alice.kim"))      # whom to ask
        st, out = p.login("ben.r", "wrong")                           # and a wrong password says no more than that it is wrong
        self.assertEqual((st, out["wrong"]), (401, True))
        for path in ("/api/cases", "/api/pulse", "/api/team", "/api/ai", "/api/config"):
            self.assertEqual(p.ask("GET", path)[0], 401, path)
        self.assertEqual(p.raw("POST", "/api/upload/upload-0001/0?name=System.evtx", b"ElfFile\0", {"Content-Type": "application/octet-stream"})[0], 401)

    def test_a_session_is_a_persons_own(self):
        a, b = self.page("alice.kim"), self.page("ben.r")
        self.assertEqual([x.ask("GET", "/api/auth/me")[1]["user"]["user"] for x in (a, b)], ["alice.kim", "ben.r"])
        self.assertEqual([x.ask("GET", "/api/auth/me")[1]["user"]["admin"] for x in (a, b)], [True, False])
        for flag in ("HttpOnly", "Secure", "SameSite=Strict"):
            self.assertIn(flag, a.set_cookie)
        b.ask("POST", "/api/auth/logout")
        self.assertEqual([x.ask("GET", "/api/cases")[0] for x in (a, b)], [200, 401])      # one signs out, the other works on

    def test_off_the_list_means_out_at_once(self):
        a, f = self.page("alice.kim"), self.page("farid.k")
        self.assertEqual(f.ask("GET", "/api/cases")[0], 200)
        self.assertEqual(a.ask("DELETE", "/api/team/farid.k")[0], 200)
        self.assertEqual(f.ask("GET", "/api/cases")[0], 401)
        self.assertEqual(a.ask("POST", "/api/team", {"user": "farid.k"})[0], 200)
        self.assertEqual(f.ask("GET", "/api/cases")[0], 401)          # back on the list: they sign in again
        self.assertEqual(self.page("farid.k").ask("GET", "/api/cases")[0], 200)

    def test_what_only_an_admin_may(self):
        a, b = self.page("alice.kim"), self.page("ben.r")
        for path in ("/api/ai/settings", "/api/ai/test", "/api/ai/proxy/start", "/api/ai/proxy/stop", "/api/ai/model/train",
                     "/api/ai/model/use", "/api/ai/learning", "/api/team"):
            st, out = b.ask("POST", path, {"user": "zed.x", "v": 1})
            self.assertEqual((st, "Only an admin" in out["error"]), (403, True), path)
        self.assertEqual(b.ask("DELETE", "/api/team/chitra.s")[0], 403)
        self.assertEqual(a.ask("DELETE", "/api/team/alice.kim")[0], 400)                    # not oneself
        self.assertEqual(a.ask("POST", "/api/team", {"user": "alice.kim", "admin": False})[0], 400)
        for bad in ("", "a b", "x;y", "<b>", "DOMAIN\\ben"):
            self.assertEqual(a.ask("POST", "/api/team", {"user": bad})[0], 400, bad)
        self.assertNotIn("last", b.ask("GET", "/api/team")[1][0])                           # when somebody was last here: admins only
        self.assertIn("last", a.ask("GET", "/api/team")[1][0])
        with mock.patch.multiple(self.app, links=["https://10.1.2.3:8765"], fingerprint="1234ABCD"):
            self.assertEqual(a.ask("GET", "/api/team/address"), (200, {"links": ["https://10.1.2.3:8765"], "fingerprint": "1234ABCD"}))
            self.assertEqual(b.ask("GET", "/api/team/address")[0], 403)

    def test_the_list_by_its_admin(self):
        a = self.page("alice.kim")
        is_admin = lambda rows: {x["user"]: x["admin"] for x in rows}      # noqa: E731
        self.assertTrue(is_admin(a.ask("POST", "/api/team", {"user": "dae.ho", "admin": True})[1])["dae.ho"])
        self.assertTrue(is_admin(a.ask("POST", "/api/team", {"user": "DAE.HO"})[1])["dae.ho"])      # put on the list once more: still one
        self.assertFalse(is_admin(a.ask("POST", "/api/team", {"user": "dae.ho", "admin": False})[1])["dae.ho"])
        self.assertIn("gil.s@corp", is_admin(a.ask("POST", "/api/team", {"user": "gil.s@corp"})[1]))
        st, rows = a.ask("DELETE", "/api/team/gil.s%40corp")                                 # as a browser writes it
        self.assertEqual((st, sorted(is_admin(rows))), (200, sorted(PEOPLE)))
        self.assertEqual(a.ask("DELETE", "/api/team/gil.s%40corp")[0], 400)

    def test_one_pc_trying_many_names_has_to_wait(self):
        with mock.patch.object(auth, "PC_FAILS", 3):
            p = Page(self.port)
            for i in range(3):
                self.assertTrue(p.login(f"guess{i}", "x")[1]["wrong"])
            before = len(self.jira.calls)
            st, out = p.login("alice.kim")
            self.assertIn("Too many wrong sign-ins from this PC", out["error"])
            self.assertEqual(len(self.jira.calls), before)            # Jira was not asked
        auth._fails.clear()


class TestTheDoor(TeamCase):
    """What reaches LENS over the network, and what does not."""

    def test_https_with_lens_s_own_certificate(self):
        p = Page(self.port)
        self.assertEqual(p.ask("GET", "/api/health")[1]["ok"], True)
        self.assertEqual(p.der, CERT["der"])                          # the certificate of the file, whose fingerprint people compare
        d = ssl._ssl._test_decode_cert(CERT["cert"])
        self.assertEqual(d["subjectAltName"], (("DNS", "localhost"), ("DNS", "lens-test"), ("IP Address", "127.0.0.1")))
        left = ssl.cert_time_to_seconds(d["notAfter"]) - time.time()
        self.assertTrue(820 * 86400 < left < 826 * 86400)

    def test_http_is_sent_on_to_https(self):
        for line, host_, want in (("GET /x?y=1 HTTP/1.1", f"127.0.0.1:{self.port}", f"Location: https://127.0.0.1:{self.port}/x?y=1"),
                                  ("GET / HTTP/1.1", f"lens-test:{self.port}", f"Location: https://lens-test:{self.port}/"),
                                  ("GET / HTTP/1.1", "elsewhere.example", "400"), ("POST /api/auth/login HTTP/1.1", f"127.0.0.1:{self.port}", "400")):
            with socket.create_connection(("127.0.0.1", self.port), 5) as s:
                s.sendall(f"{line}\r\nHost: {host_}\r\n\r\n".encode())
                got = s.recv(2000).decode()
            self.assertIn(want, got)
            self.assertNotIn("Set-Cookie", got)

    def test_only_its_own_addresses_and_its_own_page(self):
        p = self.page()
        for h, want in ((f"127.0.0.1:{self.port}", 200), (f"10.9.8.7:{self.port}", 200), (f"[fe80::1]:{self.port}", 200), (f"LENS-Test:{self.port}", 200),
                        (f"lens-test.:{self.port}", 200), ("localhost", 200), (f"evil.example:{self.port}", 403), ("", 403), ("127.0.0.1.evil.example", 403),
                        ("lens-test@evil.example", 403)):
            st, _, data = p.raw("GET", "/api/cases", host=h or " ")
            self.assertEqual(st, want, h)
        self.assertIn(b"lens_host.json", p.raw("GET", "/api/cases", host="lens.corp.example")[2])      # how to let a name in
        own = f"https://127.0.0.1:{self.port}"
        for h, want in (({"Origin": own}, 200), ({"Origin": "https://evil.example"}, 403), ({"Origin": own.replace("https", "http")}, 403),
                        ({"Origin": "null"}, 403), ({"Sec-Fetch-Site": "cross-site"}, 403), ({"Sec-Fetch-Site": "same-site"}, 403), ({"Sec-Fetch-Site": "same-origin"}, 200)):
            self.assertEqual(p.raw("GET", "/api/cases", headers=h)[0], want, h)
        for path in ("/api/demo", "/api/team", "/api/ai/confirm", "/api/upload/upload-0001/0?name=a.xml"):
            self.assertEqual(p.raw("POST", path, b"a=b", {"Content-Type": "application/x-www-form-urlencoded"})[0], 403, path)

    def test_a_connection_that_says_nothing_holds_up_nobody(self):
        quiet = [socket.create_connection(("127.0.0.1", self.port), 5) for _ in range(20)]
        half = []
        for _ in range(5):            # ... nor one that stops in the middle of a request
            s = socket.create_connection(("127.0.0.1", self.port), 5)
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
            t = ctx.wrap_socket(s)
            t.sendall(b"POST /api/demo HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 50\r\n")
            half.append(t)
        t0 = time.time()
        self.assertEqual(Page(self.port).ask("GET", "/api/health")[0], 200)
        self.assertLess(time.time() - t0, 2)
        for s in quiet + half:
            s.close()

    def test_no_more_connections_than_there_is_room_for(self):
        room = threading.BoundedSemaphore(3)
        with mock.patch.object(self.httpd, "_room", room):
            held = [socket.create_connection(("127.0.0.1", self.port), 5) for _ in range(3)]
            time.sleep(0.3)
            with self.assertRaises((OSError, http.client.HTTPException)):
                Page(self.port).ask("GET", "/api/health")
            for s in held:
                s.close()
            time.sleep(0.3)
            self.assertEqual(Page(self.port).ask("GET", "/api/health")[0], 200)      # room again
            time.sleep(0.3)

    def two(self, first: bytes):
        """This, then a second request on the same connection -> everything that came back."""
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
        s = ctx.wrap_socket(socket.create_connection(("127.0.0.1", self.port), 10))
        s.sendall(first)
        out = b""
        with contextlib.suppress(OSError):
            while True:
                data = s.recv(65536)
                if not data:
                    break
                out += data
        s.close()
        return out

    def test_where_one_request_ends_and_the_next_begins(self):
        head = f"Host: 127.0.0.1:{self.port}\r\n"
        ok = f"GET /api/health HTTP/1.1\r\n{head}Connection: close\r\n\r\n"
        self.assertEqual(self.two((f"GET /api/health HTTP/1.1\r\n{head}\r\n" + ok).encode()).count(b"HTTP/1.1 200"), 2)      # kept open, used again
        inner = f"GET /api/config HTTP/1.1\r\n{head}\r\n"
        for h in (f"Content-Length: {len(inner)}\r\n",                                                  # refused before its body was read
                  f"Content-Length: {len(inner)}\r\nTransfer-Encoding: chunked\r\n", f"Content-Length: 5\r\nContent-Length: {len(inner)}\r\n",
                  "Content-Length: -1\r\n", "Content-Length: 1e3\r\n"):
            got = self.two((f"POST /api/demo HTTP/1.1\r\n{head}{h}\r\n" + inner + ok).encode())
            self.assertEqual(len(re.findall(rb"HTTP/1\.1 \d\d\d", got)), 1, (h, got[:300]))      # one answer, then the connection ends
            self.assertNotIn(b"HTTP/1.1 200", got)

    def test_the_page_guard_and_the_log(self):
        p = self.page()
        st, h, _ = p.raw("GET", "/")
        self.assertIn("default-src 'self'", h["Content-Security-Policy"])
        st, h, data = p.raw("GET", "/app.js", headers={"Accept-Encoding": "gzip"})
        self.assertEqual((st, h["Content-Encoding"], h["Content-Type"]), (200, "gzip", "text/javascript; charset=utf-8"))
        with open(os.path.join(server.WEB, "app.js"), "rb") as fh:
            self.assertEqual(data, fh.read())
        p.ask("GET", "/api/cases?q=not-for-the-log")
        Page(self.port).login("ben.r", "a-wrong-one-9")
        time.sleep(0.2)
        with open(os.path.join(store.ROOT, "_log", "lens.log"), encoding="utf-8") as fh:
            text = fh.read()
        self.assertRegex(text, r"127\.0\.0\.1 alice\.kim GET /api/cases 200 \d+ ms")
        for secret in (PASSWORD, "a-wrong-one-9", "not-for-the-log", p.cookie.split("=")[1]):
            self.assertNotIn(secret, text)


class TestLogs(TeamCase):
    """From one's own PC to a case everybody can open."""

    def test_a_case_from_uploaded_logs(self):
        b, a = self.page("ben.r"), self.page("alice.kim")
        end = b.analyse(self.logs, "Claim 4711")
        self.assertEqual(end["step"], "done", end)
        cid = end["case"]
        r = b.ask("GET", f"/api/cases/{cid}")[1]
        self.assertEqual((r["case_name"], r["owner"]), ("Claim 4711", {"user": "ben.r", "name": "Ben R"}))
        folder = os.path.join(store.ROOT, cid, "logs")
        self.assertEqual(sorted(os.listdir(folder)), sorted(self.logs))                             # the logs stay with the case
        self.assertTrue(all(p.startswith(folder) for p in r["input_paths"]), r["input_paths"])
        # the same verdicts as an analysis in this process
        same = server.run_analysis([os.path.join(self.tmp.name, "logs", n) for n in self.logs], "Same")
        for k in ("counts", "coverage", "computer", "settings"):
            self.assertEqual(r[k], json.loads(json.dumps(same[k])), k)
        self.assertEqual(r["items"], json.loads(json.dumps(same["items"])))
        store.delete(same["id"])
        # a colleague sees it, by whom it is, and everything in it
        line = next(c for c in a.ask("GET", "/api/cases")[1] if c["id"] == cid)
        self.assertEqual(line["owner"]["name"], "Ben R")
        for path in ("brief", "compare", "ids", "ai", "events?limit=5", "rows?from=0&to=20", "messages"):
            self.assertEqual(a.ask("GET", f"/api/cases/{cid}/{path}")[0], 200, path)
        self.assertEqual(self.page("chitra.s").ask("DELETE", f"/api/cases/{cid}")[0], 403)           # not hers to delete
        self.assertEqual(b.ask("DELETE", f"/api/cases/{cid}")[0], 200)
        self.assertFalse(os.path.exists(os.path.join(store.ROOT, cid)))
        self.assertIsNone(a.ask("GET", f"/api/pulse?case={cid}")[1]["case"])

    def test_the_same_logs_again_into_the_same_case(self):
        b = self.page("ben.r")
        cid = b.analyse(self.logs, "Again")["case"]
        r = b.ask("GET", f"/api/cases/{cid}")[1]
        hard = next(x["id"] for x in r["items"] if x["type"] == "hard")
        b.ask("POST", "/api/ai/confirm", {"case": cid, "cycle": hard, "cause": "power"})
        mark = b.ask("GET", f"/api/pulse?case={cid}")[1]
        c = self.page("chitra.s")                                     # anybody can: the case stays Ben's
        self.assertEqual(c.ask("POST", f"/api/cases/{cid}/reanalyze", {"job": "again-1"})[0], 202)
        self.assertEqual(c.wait("again-1"), {"step": "done", "case": cid})
        r2 = b.ask("GET", f"/api/cases/{cid}")[1]
        self.assertEqual((r2["owner"]["user"], r2["case_name"], r2["items"]), ("ben.r", "Again", r["items"]))
        self.assertNotEqual(r2["generated"], r["generated"])
        row = next(x for x in b.ask("GET", f"/api/cases/{cid}/ai")[1]["items"] if x["id"] == hard)
        self.assertEqual(row["confirmed"]["cause"], "power")          # the answer stays with it
        now = b.ask("GET", f"/api/pulse?case={cid}")[1]
        self.assertNotEqual((mark["cases"], mark["case"]), (now["cases"], now["case"]))      # every page hears of it
        b.ask("DELETE", f"/api/cases/{cid}")

    def test_the_cases_folder_can_move_to_another_pc(self):
        b = self.page("ben.r")
        cid = b.analyse(self.logs, "Moves")["case"]
        p = os.path.join(store.ROOT, cid, "result.json")
        with open(p, encoding="utf-8") as fh:
            r = json.load(fh)
        r["input_paths"] = ["C:\\Users\\old\\lens\\cases\\" + cid + "\\logs\\" + os.path.basename(x) for x in r["input_paths"]]      # as the old PC wrote them
        with open(p, "w", encoding="utf-8") as fh:
            json.dump(r, fh)
        self.assertEqual(b.ask("POST", f"/api/cases/{cid}/reanalyze", {"job": "moved-1"})[0], 202)
        self.assertEqual(b.wait("moved-1")["step"], "done")
        self.assertFalse(store._is_demo(r["input_paths"]))
        self.assertTrue(store._is_demo(["C:\\x\\cases\\20260101-1\\_demo_logs\\System.xml"]))
        b.ask("DELETE", f"/api/cases/{cid}")

    def test_what_is_not_taken(self):
        b = self.page("ben.r")
        raw = {"Content-Type": "application/octet-stream"}
        for name, data, says in (("notes.txt", b"hello", "not an event log"), ("System.evtx", b"MZ\x90 a program", "not an event log"),
                                 ("System.xml", b"PK\3\4", "not an event log"), ("System.evtx", b"", "is empty"), ("", b"<x/>", "not an event log")):
            st, _, out = b.raw("POST", f"/api/upload/upload-bad1/0?name={quote(name)}", data, raw)
            self.assertEqual((st, says in json.loads(out)["error"]), (400, True), (name, out))
        self.assertEqual(b.raw("POST", "/api/upload/short/0?name=a.xml", b"<x/>", raw)[0], 400)
        with mock.patch.object(self.app, "largest", 10):
            self.assertIn(b"larger than", b.raw("POST", "/api/upload/upload-bad2/0?name=a.xml", b"<Events></Events>", raw)[2])
            self.assertEqual(b.ask("GET", "/api/pulse")[1]["largest"], 10)                     # the page says so before it sends anything
        st, _, out = b.raw("POST", "/api/upload/upload-bad2/0?name=a.txt", b"x" * (24 << 20), raw)      # refused at its first bytes ...
        self.assertEqual((st, b"not an event log" in out), (400, True))                         # ... and the answer still arrives
        with mock.patch.object(teamserver.shutil, "disk_usage", return_value=mock.Mock(free=1000)):
            self.assertIn(b"too little free disk space", b.raw("POST", "/api/upload/upload-bad3/0?name=a.xml", b"<Events></Events>", raw)[2])
        for d in os.listdir(work.new_dir()):
            self.assertFalse(any(".part" in f for _, _, fs in os.walk(os.path.join(work.new_dir(), d)) for f in fs), d)
        # no path on the PC that hosts LENS: not in a name, not as a file, not as before
        for name, kept in (("..\\..\\lens\\x.xml", "x.xml"), ("/etc/passwd.xml", "passwd.xml"), ("a:b*.xml", "a_b_.xml"), ("CON.xml", "log_CON.xml"), ("시스템.xml", "시스템.xml")):
            self.assertEqual(b.upload({name: b"<Events/>"}, f"upload-{abs(hash(name))}"), [kept])
        for body in ({"paths": [os.path.join(self.tmp.name, "logs")]}, {"upload": "upload-bad1", "files": ["../../../secret.xml"]}, {"upload": "../..", "files": ["x"]},
                     {"upload": "upload-0001", "files": "x"}, {}):
            st, out = b.ask("POST", "/api/analyze", {**body, "job": "no-1"})
            self.assertEqual(st, 400, (body, out))
        self.assertEqual(b.ask("POST", "/api/pick", {"kind": "folder"})[0], 400)
        # another person's upload is not theirs to analyse
        b.upload(self.logs, "upload-bens")
        st, out = self.page("chitra.s").ask("POST", "/api/analyze", {"upload": "upload-bens", "files": list(self.logs), "job": "no-2"})
        self.assertEqual((st, out["error"]), (400, "Choose the logs first"))

    def test_two_logs_of_one_name(self):
        b = self.page("ben.r")
        one = b.upload({"System.xml": b"<Events/>"}, "upload-twice")
        self.assertEqual(one + b.upload({"System.xml": b"<Events/>"}, "upload-twice"), ["System.xml", "System (2).xml"])

    def test_the_demo_is_each_persons_own(self):
        b, c = self.page("ben.r"), self.page("chitra.s")
        for p, j in ((b, "demo-b1"), (c, "demo-c1"), (b, "demo-b2")):
            self.assertEqual(p.ask("POST", "/api/demo", {"job": j})[0], 202)
        for p, j in ((b, "demo-b1"), (c, "demo-c1"), (b, "demo-b2")):
            self.assertEqual(p.wait(j)["step"], "done")
        until = time.time() + 5
        while time.time() < until:       # the earlier demo of the same person goes once the new one is there
            demos = [x for x in b.ask("GET", "/api/cases")[1] if x["demo"]]
            if len(demos) == 2:
                break
            time.sleep(0.05)
        self.assertEqual(sorted(x["owner"]["user"] for x in demos), ["ben.r", "chitra.s"])
        for p, x in ((b, "ben.r"), (c, "chitra.s")):
            p.ask("DELETE", "/api/cases/" + next(d["id"] for d in demos if d["owner"]["user"] == x))


class TestManyAtOnce(TeamCase):
    def test_the_line_for_the_analyses(self):
        """Two at a time; the others are told their place; stopped while waiting or while running, nothing is left behind."""
        real = work._start
        gate = threading.Event()

        def slow(job):
            gate.wait(20)
            return real(job)
        pages = [self.page(u) for u in list(PEOPLE)[:4]]
        self.app.analyses.line._served.clear()                       # nobody had a turn yet: first come, first served
        with mock.patch.object(work, "_start", slow):
            for i, p in enumerate(pages):
                names = p.upload(self.logs, f"upload-line{i}")
                self.assertEqual(p.ask("POST", "/api/analyze", {"upload": f"upload-line{i}", "files": names, "name": f"Line {i}", "job": f"line-{i}"})[0], 202)
                time.sleep(0.1)
            said = [p.ask("GET", f"/api/progress/line-{i}")[1] for i, p in enumerate(pages)]
            self.assertEqual([x["step"] for x in said], ["start", "start", "queued", "queued"])
            self.assertEqual([x.get("place") for x in said[2:]], [1, 2])
            self.assertEqual(pages[0].ask("GET", "/api/progress/line-3")[0], 404)                   # a colleague's analysis is not one's own
            self.assertFalse(pages[0].ask("POST", "/api/progress/line-3/cancel")[1]["ok"])
            self.assertTrue(pages[3].ask("POST", "/api/progress/line-3/cancel")[1]["ok"])           # stopped in the line
            self.assertEqual(pages[3].wait("line-3")["step"], "stopped")
            self.assertTrue(pages[1].ask("POST", "/api/progress/line-1/cancel")[1]["ok"])           # ... and while it is worked on
            self.assertEqual([j["name"] for j in pages[0].ask("GET", "/api/pulse")[1]["jobs"]], ["Line 0"])
            gate.set()
            self.assertEqual([pages[i].wait(f"line-{i}")["step"] for i in (0, 1, 2)], ["done", "stopped", "done"])
        for i in (0, 2):
            pages[i].ask("DELETE", "/api/cases/" + pages[i].wait(f"line-{i}")["case"])
        self.assertEqual([d for d in os.listdir(work.new_dir()) if "line" in d], [])

    def test_a_process_that_dies_takes_nobody_with_it(self):
        p = self.page()
        real = work._start
        started = []

        def dies(job):
            if job["do"] == "train":                                    # the model's training goes on beside this
                return real(job)
            started.append(real(job))
            started[-1].kill()
            return started[-1]
        with mock.patch.object(work, "_start", dies):
            end = p.analyse(self.logs, "Dies", "upload-dies")
        self.assertEqual((end["step"], "ended unexpectedly" in end["error"]), ("error", True))

        def hangs(job):                                                # a process that says where it is, and then nothing more
            if job["do"] == "train":
                return real(job)
            q = subprocess.Popen([sys.executable, "-c", "import time; print('{\"step\": \"read\"}', flush=True); time.sleep(60)"],
                                 stdout=subprocess.PIPE, start_new_session=True)
            q.said = b""
            started.append(q)
            return q
        with mock.patch.object(work, "STUCK_S", 0.5), mock.patch.object(work, "_start", hangs):
            end = p.analyse(self.logs, "Hangs", "upload-hangs")
        self.assertEqual((end["step"], "made no progress" in end["error"]), ("error", True))
        self.assertTrue(all(q.wait(5) is not None for q in started))
        end = p.analyse(self.logs, "Lives", "upload-lives")            # the next one is none the worse
        self.assertEqual(end["step"], "done")
        p.ask("DELETE", "/api/cases/" + end["case"])
        bad = p.analyse({"System.xml": b"<Events><Event>"}, "Broken", "upload-broken")
        self.assertEqual((bad["step"], bad["error"][:24]), ("error", "No events could be read."))      # said as before

    def test_one_person_cannot_fill_the_line(self):
        gate = threading.Event()
        p, real = self.page("dae.ho"), work._start
        with mock.patch.object(work, "_start", lambda job: gate.wait(20) and real(job)):
            for i in range(work.EACH):
                self.assertEqual(p.ask("POST", "/api/demo", {"job": f"many-{i}"})[0], 202)
            st, out = p.ask("POST", "/api/demo", {"job": "many-x"})
            self.assertEqual((st, "analyses under way" in out["error"]), (400, True))
            for i in range(work.EACH):
                p.ask("POST", f"/api/progress/many-{i}/cancel")
            gate.set()
            for i in range(work.EACH):
                self.assertEqual(p.wait(f"many-{i}")["step"], "stopped")

    def test_six_people_at_the_same_time(self):
        """Each analyses a claim, opens it, reads it and answers for it, all at once: everybody gets their own, whole."""
        out, errors = {}, []

        def work_day(user):
            try:
                p = self.page(user)
                end = p.analyse(self.logs, f"Claim of {user}", f"upload-{user.replace('.', '-')}")
                assert end["step"] == "done", end
                cid = end["case"]
                r = p.ask("GET", f"/api/cases/{cid}")[1]
                for path in ("brief", "ai", "compare", "ids", "index", "events?limit=50", "rows?from=0&to=200"):
                    st, _ = p.ask("GET", f"/api/cases/{cid}/{path}")
                    assert st == 200, (path, st)
                hard = next(x["id"] for x in r["items"] if x["type"] == "hard")
                st, got = p.ask("POST", "/api/ai/confirm", {"case": cid, "cycle": hard, "cause": "drive", "by": "Somebody Else", "seen": ""})
                assert st == 200, got
                out[user] = (cid, r["case_name"], got["row"]["confirmed"]["by"], len(r["items"]))
            except Exception as exc:
                errors.append(f"{user}: {exc!r}")
        th = [threading.Thread(target=work_day, args=(u,)) for u in PEOPLE]
        for t in th:
            t.start()
        for t in th:
            t.join(90)
        self.assertEqual(errors, [])
        self.assertEqual({u: (v[1], v[2]) for u, v in out.items()}, {u: (f"Claim of {u}", n) for u, n in PEOPLE.items()})      # no name but the session's
        self.assertEqual(len({v[0] for v in out.values()}), 6)
        self.assertEqual(len({v[3] for v in out.values()}), 1)
        mine = {e["case"]: e for e in decision.library()}
        self.assertEqual({mine[v[0]]["user"] for v in out.values()}, set(PEOPLE))           # six answers written at once: none lost
        a = self.page("alice.kim")
        for v in out.values():
            a.ask("DELETE", f"/api/cases/{v[0]}")


class TestOneModel(TeamCase):
    """Two engineers on one power cycle, and the model everybody shares."""

    def setUp(self):
        until = time.time() + 30
        while self.app.trainer.busy() and time.time() < until:      # what the test before set going
            time.sleep(0.05)
        self.a, self.b = self.page("alice.kim"), self.page("ben.r")
        self.cid = self.a.analyse(self.logs, "Shared", f"upload-{time.time_ns()}")["case"]
        self.items = [x for x in self.a.ask("GET", f"/api/cases/{self.cid}")[1]["items"] if x["type"] != "sleep"]

    def tearDown(self):
        self.a.ask("DELETE", f"/api/cases/{self.cid}")

    def say(self, page, cycle, cause, seen=None):
        return page.ask("POST", "/api/ai/confirm", {"case": self.cid, "cycle": cycle, "cause": cause, **({} if seen is None else {"seen": seen})})

    def test_a_colleagues_answer_is_not_overwritten_unseen(self):
        c = self.items[0]["id"]
        st, one = self.say(self.a, c, "drive", "")
        self.assertEqual((st, one["row"]["confirmed"]["by"]), (200, "Alice Kim"))
        st, two = self.say(self.b, c, "software", "")                                  # Ben's page still shows no answer
        self.assertEqual((st, two["answered"]["cause"], two["answered"]["by"]), (409, "drive", "Alice Kim"))
        self.assertIn("Alice Kim has answered this one meanwhile: The drive", two["error"])
        self.assertEqual(decision.confirmed_for(self.cid)[c]["cause"], "drive")        # nothing changed
        st, three = self.say(self.b, c, "software", two["answered"]["when"])           # he has seen it, and says otherwise
        self.assertEqual((st, three["row"]["confirmed"]["cause"]), (200, "software"))
        self.assertEqual([(x["cause"], x["by"]) for x in three["row"]["confirmed"]["before"]], [("drive", "Alice Kim")])
        st, _ = self.say(self.a, c, "", one["row"]["confirmed"]["when"])               # and hers cannot take his back unseen
        self.assertEqual(st, 409)
        self.assertEqual(self.say(self.b, c, "")[0], 200)
        self.assertNotIn(c, decision.confirmed_for(self.cid))

    def test_the_model_learns_in_the_background_and_is_the_same_for_all(self):
        v0 = self.a.ask("GET", "/api/ai")[1]["model"]["current"]
        self.a.ask("GET", f"/api/cases/{self.cid}/ai")                                 # (the first model is made when it is first needed)
        v0 = decision.version()
        row = next(x for x in self.a.ask("GET", f"/api/cases/{self.cid}/ai")[1]["items"] if x["model"]["cause"] != "user" and x["type"] == "hard")
        with mock.patch.object(work.Trainer, "GATHER_S", 0.2):
            t0 = time.time()
            st, out = self.say(self.b, row["id"], "user")                              # a correction
            self.assertEqual((st, out["trained"], out["training"]), (200, None, True))
            self.assertLess(time.time() - t0, 2)                                       # nobody waits for the training
            until = time.time() + 40
            while decision.pending() and time.time() < until:                          # ... which others' work goes on beside
                self.assertEqual(self.a.ask("GET", "/api/cases")[0], 200)
                time.sleep(0.1)
        self.assertEqual(decision.pending(), 0)
        entry = ml.versions(decision.models_dir())["versions"][-1]
        self.assertEqual((entry["gold"], entry["reason"]), (1, f"{row['id']} was corrected"))
        seen = [p.ask("GET", f"/api/pulse?case={self.cid}")[1]["model"] for p in (self.a, self.b, self.page("dae.ho"))]
        self.assertEqual(len(set(seen)), 1)                                            # one version for everybody
        self.assertEqual(seen[0], entry["v"] if entry["status"] == "in use" else v0)
        self.assertEqual(self.a.ask("POST", "/api/ai/model/use", {"v": v0})[1]["model"]["current"]["v"], v0)      # back, by an admin
        self.assertEqual(self.b.ask("GET", "/api/pulse")[1]["model"], v0)

    def test_an_issue_named_by_one_is_known_to_all(self):
        """RADAR pre-leak: one engineer gives it its name, every page shows it, and nobody's name is overwritten unseen."""
        def row(page):
            return next(x for x in page.ask("GET", f"/api/cases/{self.cid}/ai")[1]["items"] if any(i["kind"] == "leak" for i in x["issues"]))
        it = row(self.a)
        leak = next(i for i in it["issues"] if i["kind"] == "leak")
        on = {"case": self.cid, "cycle": it["id"], "key": leak["key"], "cause": "software"}
        told = self.b.ask("GET", f"/api/pulse?case={self.cid}")[1]["case"]
        st, one = self.a.ask("POST", "/api/ai/issues", {**on, "name": "RADAR pre-leak", "ticket": "SSD-1", "by": "Somebody Else", "seen": ""})
        self.assertEqual((st, one["issues"][0]["by"]), (200, "Alice Kim"))              # who is signed in, whatever the page says
        self.assertNotEqual(self.b.ask("GET", f"/api/pulse?case={self.cid}")[1]["case"], told)      # Ben's page hears of it
        self.assertIn("The team knows it as RADAR pre-leak (SSD-1).", row(self.b)["claim"]["text"])
        st, two = self.b.ask("POST", "/api/ai/issues", {**on, "name": "Other name", "seen": ""})
        self.assertEqual((st, two["named"]["name"], two["named"]["by"]), (409, "RADAR pre-leak", "Alice Kim"))
        self.assertEqual(self.b.ask("POST", "/api/ai/issues", {**on, "name": "Other name", "seen": two["named"]["when"]})[0], 200)
        self.assertEqual(self.a.ask("POST", "/api/ai/issues", {"key": leak["key"], "name": None, "seen": two["named"]["when"]})[0], 409)
        self.assertEqual(self.b.ask("POST", "/api/ai/issues", {"key": leak["key"], "name": None})[1]["issues"], [])
        self.assertNotIn("The team knows it", row(self.a)["claim"]["text"])

    def test_what_lens_learns_in_the_background_is_no_news_of_the_case(self):
        """It saves an answer every few seconds for minutes after an analysis: the pages with a case open asked for its AI parts again
        and drew its summary anew each time."""
        def pulse():
            return self.b.ask("GET", f"/api/pulse?case={self.cid}")[1]
        first = pulse()
        for i in range(3):
            learning.add_answer({"log": "s", "provider": "Contoso-Part", "eid": 700 + i}, {"title": "T", "meaning": "M", "category": "storage",
                                "severity": "error", "drive_related": True, "confidence": 0.8}, "test", "Contoso-Part disk")
        learning.settle()
        then = pulse()
        self.assertEqual((then["case"], then["model"], then["cases"]), (first["case"], first["model"], first["cases"]))
        self.assertNotEqual(then["learned"], first["learned"])                          # the Learning tab hears of it
        decision.save_review(self.cid, self.items[0]["id"], {"cause": "drive", "verdict": "hard"})
        self.assertNotEqual(pulse()["case"], first["case"])                             # what the AI said of this case is news

    def test_a_training_that_hangs_is_stopped_and_the_next_one_learns(self):
        def hangs(job):
            q = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"], stdout=subprocess.PIPE, start_new_session=True)
            q.said = b""
            return q
        t0 = time.time()
        with mock.patch.object(work, "STUCK_S", 0.5), mock.patch.object(work, "_start", hangs):
            self.assertIsNone(self.app.trainer.train("hangs"))
        self.assertLess(time.time() - t0, 10)
        self.assertFalse(self.app.trainer.training)
        self.assertGreater(self.app.trainer.train("lives")["entry"]["v"], 0)

    def test_an_answer_given_during_a_training_is_in_the_next_one(self):
        decision.ensure_model()
        made = decision.prepare("one")
        decision.confirm(self.cid, store.load_result(self.cid), self.items[1]["id"], "drive", by="Ana")
        got = decision.keep(made)
        self.assertEqual((got["entry"]["gold"], decision.pending()), (0, 1))
        self.assertGreater(decision.waits(), 0)
        again = decision.prepare("two")
        ml.use(decision.models_dir(), ml.versions(decision.models_dir())["versions"][0]["v"])
        if again["against"] != decision.version():
            self.assertIsNone(decision.keep(again))                                    # checked against a model no longer in use: once more
        self.assertEqual(decision.retrain("three")["entry"]["gold"], 1)
        self.assertEqual((decision.pending(), decision.waits()), (0, 0.0))
        decision.unconfirm(self.cid, self.items[1]["id"])


class TestTheAI(TeamCase):
    """Six people and one CodeMate: everybody is answered, in turn."""

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.fake = FakeProxy(os.path.join(cls.tmp.name, "proxy"), delay=0.15).start()
        proxy._pings.clear()
        ai.save_settings({"proxy_folder": cls.fake.folder})
        cls.assertTrue(cls(), ai.check()["ok"])

    @classmethod
    def tearDownClass(cls):
        cls.fake.stop()
        super().tearDownClass()

    def runTest(self):
        pass

    def test_nobody_is_turned_away(self):
        got, pages = {}, {u: self.page(u) for u in PEOPLE}
        n = len(self.fake.calls)

        def go(u, i):
            got[u, i] = pages[u].ask("POST", "/api/ai/ask", {"task": "ask", "text": f"question {i} of {u}", "job": f"q-{u.replace('.', '-')}-{i}"})
        th = [threading.Thread(target=go, args=(u, i)) for u in PEOPLE for i in range(3 if u == "alice.kim" else 1)]
        for t in th[:3]:                # Alice asks three at once, before the others
            t.start()
        time.sleep(0.1)
        for t in th[3:]:
            t.start()
        for t in th:
            t.join(60)
        self.assertEqual({v[0] for v in got.values()}, {200})
        self.assertTrue(all(v[1]["ok"] for v in got.values()))
        order = [re.search(r"question \d of (\S+)", c["prompt"]).group(1) for c in self.fake.calls[n:]]
        self.assertEqual(len(order), 8)
        self.assertEqual(order.count("alice.kim"), 3)
        self.assertGreaterEqual(order.index("alice.kim", order.index("alice.kim") + 1), 4)      # her second waited until the others had their first
        with open(ai.log_path(), encoding="utf-8") as fh:
            self.assertEqual({json.loads(x).get("by") for x in fh.read().splitlines()[-8:]}, set(PEOPLE))

    def test_the_place_in_the_line_and_leaving_it(self):
        a, b = self.page("alice.kim"), self.page("ben.r")
        self.fake.httpd.delay = 1.5
        try:
            box = {}
            one = threading.Thread(target=lambda: box.update(a=a.ask("POST", "/api/ai/ask", {"task": "ask", "text": "first", "job": "line-a"})))
            two = threading.Thread(target=lambda: box.update(b=b.ask("POST", "/api/ai/ask", {"task": "ask", "text": "second", "job": "line-b"})))
            one.start()
            time.sleep(0.4)
            two.start()
            time.sleep(0.4)
            self.assertEqual([p.ask("GET", f"/api/ai/progress/{j}")[1]["place"] for p, j in ((a, "line-a"), (b, "line-b"))], [0, 1])
            b.ask("POST", "/api/ai/cancel/line-b")
            two.join(5)
            self.assertEqual((box["b"][0], box["b"][1].get("cancelled")), (409, True))
            one.join(10)
            self.assertTrue(box["a"][1]["ok"])
        finally:
            self.fake.httpd.delay = 0.15

    def test_two_at_a_time_when_the_proxy_can(self):
        pages = [self.page(u) for u in list(PEOPLE)[:4]]
        self.fake.httpd.delay = 0.6

        def all_at_once():
            t0 = time.time()
            th = [threading.Thread(target=p.ask, args=("POST", "/api/ai/ask", {"task": "ask", "text": "hello"})) for p in pages]
            for t in th:
                t.start()
            for t in th:
                t.join(30)
            return time.time() - t0
        try:
            with mock.patch.object(ai.line, "at_once", 2):
                two = all_at_once()
            one = all_at_once()
        finally:
            self.fake.httpd.delay = 0.15
        self.assertGreater(one, two * 1.5)


class TestTheLine(unittest.TestCase):
    """lens/turns.py by itself."""

    def test_whoever_was_served_longest_ago_goes_next(self):
        line, order, gate = turns.Line(1), [], threading.Event()

        def go(who, rank=0):
            with line.turn(who, rank, f"{who}{rank}", 20):
                order.append(who)
                gate.wait(5) if not order[1:] else time.sleep(0.01)
        th = []
        for who, rank in (("a", 0), ("a", 0), ("a", 0), ("", 1), ("b", 0), ("c", 0), ("b", 0)):
            th.append(threading.Thread(target=go, args=(who, rank)))
            th[-1].start()
            time.sleep(0.05)
        self.assertEqual((line.place("b0"), line.place("c0"), line.place("1"), line.place("x"), line.count(), line.count("a")), (1, 2, 6, None, 7, 3))
        gate.set()
        for t in th:
            t.join(10)
        self.assertEqual(order, ["a", "b", "c", "a", "b", "a", ""])      # LENS's own work last
        self.assertFalse(line.busy())

    def test_too_long_and_left(self):
        line = turns.Line(1)
        with line.turn("a"):
            with self.assertRaises(turns.TooLong):
                with line.turn("b"):
                    self.fail("there was no room")
            t0, stop = time.time(), threading.Event()
            threading.Timer(0.2, stop.set).start()
            with self.assertRaises(turns.Left):
                with line.turn("b", wait=30, stopped=stop.is_set):
                    self.fail("it was stopped")
            self.assertLess(time.time() - t0, 3)
        with line.turn("b"):
            self.assertTrue(line.busy())
        with self.assertRaises(KeyError):                                 # what goes wrong in a turn does not keep it
            with line.turn("b"):
                raise KeyError("x")
        self.assertFalse(line.busy())


class TestFiles(unittest.TestCase):
    """lens/disk.py: written whole or not at all, and never over something that could not be read."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.p = os.path.join(self.tmp.name, "x.json")

    def tearDown(self):
        self.tmp.cleanup()

    def test_read_while_it_is_written(self):
        disk.write_json(self.p, {"n": 0, "pad": "x" * 5000})
        bad, stop = [], threading.Event()

        def read():
            while not stop.is_set():
                got = disk.read_json(self.p, None, sure=True)
                if not got or len(got["pad"]) != 5000:
                    bad.append(got)
        th = [threading.Thread(target=read) for _ in range(4)]
        for t in th:
            t.start()
        for n in range(300):
            disk.write_json(self.p, {"n": n, "pad": "x" * 5000}, sure=n % 50 == 0)
        stop.set()
        for t in th:
            t.join()
        self.assertEqual((bad, disk.read_json(self.p)["n"], os.listdir(self.tmp.name)), ([], 299, ["x.json"]))

    def test_what_cannot_be_read_is_not_taken_for_empty(self):
        self.assertEqual(disk.read_json(self.p, [], sure=True), [])       # not there: nothing yet
        with open(self.p, "w") as fh:
            fh.write('[{"cause": "drive"')                                 # half of it (a full disk, another program)
        self.assertEqual(disk.read_json(self.p, []), [])
        with self.assertRaises(ValueError) as e:
            disk.read_json(self.p, [], sure=True)
        self.assertIn("Nothing was changed", str(e.exception))
        with mock.patch("builtins.open", side_effect=PermissionError("held")), mock.patch.object(disk.time, "sleep"):
            with self.assertRaises(ValueError):
                disk.read_json(self.p, [], sure=True)
        was = store.ROOT
        store.ROOT = self.tmp.name
        try:                                                               # so an answer is refused rather than written over all the others
            os.makedirs(os.path.join(store.ROOT, "_ai"))
            lib = os.path.join(store.ROOT, "_ai", "library.json")
            with open(lib, "w") as fh:
                fh.write("[{")
            it = {"items": [{"id": "T1", "type": "hard", "confidence": 1.0, "drive": {}, "software": {}}], "id": "c"}
            with self.assertRaises(ValueError):
                decision.confirm("c", it, "T1", "drive")
            with open(lib) as fh:
                self.assertEqual(fh.read(), "[{")
        finally:
            store.ROOT = was

    def test_a_file_held_for_a_moment(self):
        real, n = os.replace, [0]

        def held(a, b):
            n[0] += 1
            if n[0] < 4:
                raise PermissionError("held by a scanner")
            return real(a, b)
        with mock.patch.object(disk.os, "replace", held):
            disk.write_json(self.p, 1)
        self.assertEqual((disk.read_json(self.p), n[0]), (1, 4))
        with mock.patch.object(disk.os, "replace", side_effect=PermissionError("held")), mock.patch.object(disk.time, "sleep"):
            with self.assertRaises(PermissionError):
                disk.write_json(self.p, 2)
        self.assertEqual((disk.read_json(self.p), os.listdir(self.tmp.name)), (1, ["x.json"]))      # as it was, nothing beside it

    def test_the_log_goes_on(self):
        with tempfile.TemporaryDirectory() as d, mock.patch.object(store, "ROOT", d):
            held, seen = threading.Event(), []

            class Clicked(io.StringIO):          # a window somebody clicked into: whoever prints there waits
                def write(self, text):
                    held.wait(20)
                    seen.append(text)
                    return len(text)
            with mock.patch.object(sys, "stdout", Clicked()):
                app = teamserver.App(console=True)
                try:
                    t = time.monotonic()
                    for i in range(3000):
                        app.log(f"line {i}")
                    self.assertLess(time.monotonic() - t, 5)
                    err = teamserver.Errors(app.log)
                    print("Traceback (most recent call last):\n  File x\nValueError: no", file=err)
                    held.set()
                    time.sleep(0.2)
                finally:
                    app.close()
            self.assertIn("line 0\n", "".join(seen))
            with open(os.path.join(d, "_log", "lens.log"), encoding="utf-8") as fh:
                text = fh.read()
            self.assertTrue("line 2999\n" in text and "! ValueError: no\n" in text)
            # full, and somebody has it open (Windows then refuses to rename it): nothing is lost, and later it is put aside after all
            f = os.path.join(d, "small.log")
            h = teamserver._File(f, maxBytes=200, backupCount=2, encoding="utf-8")
            log = teamserver.logging.Logger("x")
            log.addHandler(h)
            with mock.patch.object(teamserver.logging.handlers.os, "rename", side_effect=PermissionError):
                for i in range(20):
                    log.info("while it is held %02d", i)
            with open(f, encoding="utf-8") as fh:
                self.assertEqual(len(fh.readlines()), 20)
            log.info("one more")
            h.close()
            self.assertEqual(sorted(n for n in os.listdir(d) if n.startswith("small")), ["small.log", "small.log.1"])

    def test_one_at_a_time(self):
        a, b = disk.Only(os.path.join(self.tmp.name, "_auth", "team.lock")), disk.Only(os.path.join(self.tmp.name, "_auth", "team.lock"))
        self.assertEqual((a.take(), b.take()), (True, False))
        a.drop()
        self.assertTrue(b.take())
        b.drop()


class TestHost(unittest.TestCase):
    """python run_lens.py host, team, backup: what the PC's owner does."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.saved = (store.ROOT, host.CONFIG, ai.SETTINGS, auth.JIRA, auth.ENABLED)
        store.ROOT, host.CONFIG = os.path.join(self.tmp.name, "cases"), os.path.join(self.tmp.name, "lens_host.json")
        ai.SETTINGS = os.path.join(self.tmp.name, "lens_ai.json")
        os.makedirs(store.ROOT)
        self.jira = fake_jira.FakeJira().start()
        auth.JIRA, auth.ENABLED = self.jira.url, True

    def tearDown(self):
        self.jira.stop()
        store.ROOT, host.CONFIG, ai.SETTINGS, auth.JIRA, auth.ENABLED = self.saved
        ai.line.at_once = 1
        self.tmp.cleanup()

    def cli(self, *args):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            try:
                cli.main(list(args))
                code = 0
            except SystemExit as exc:
                code = exc.code
        return code, out.getvalue()

    def free_port(self):
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            return s.getsockname()[1]

    def test_settings(self):
        self.assertEqual(host.config(), host.DEFAULTS)
        for text, says in (("{", "not valid JSON"), ("[1]", "is expected"), ('{"prot": 1}', 'no setting "prot"'), ('{"port": "8765"}', "a number from 1"),
                           ('{"port": 0}', "a number from 1"), ('{"port": 80.5}', "a number from 1"), ('{"analyses_at_once": true}', "a number from 1"),
                           ('{"names": "x"}', "is a list"), ('{"start_proxy": 1}', "true or false"), ('{"backup_to": 5}', "a text in quotes"),
                           ('{"certificate": "a.pem"}', "needs its key too")):
            with open(host.CONFIG, "w", encoding="utf-8") as fh:
                fh.write(text)
            with self.assertRaises(host.Problem) as e:
                host.config()
            self.assertIn(says, str(e.exception), text)
        with open(host.CONFIG, "w", encoding="utf-8-sig") as fh:      # as Notepad saves it
            fh.write('{"port": 9000, "names": ["https://LENS.corp.example:9000/", "10.20.30.40"]}')
        cfg = host.config()
        self.assertEqual((cfg["port"], cfg["analyses_at_once"]), (9000, 2))
        self.assertEqual(host.links(cfg)[:2], ["https://10.20.30.40:9000", "https://lens.corp.example:9000"])

    def test_the_first_start(self):
        with self.assertRaises(host.Problem) as e:                    # with nobody to ask, nobody is let in
            host.first_start(host.config(), interactive=False)
        self.assertIn("team add", str(e.exception))
        with mock.patch.object(host, "_ask", side_effect=["bad name", "alice.kim", "n"]), contextlib.redirect_stdout(io.StringIO()):
            cfg = host.first_start(host.config())
        self.assertEqual(([x["user"] for x in team.admins()], cfg["start_proxy"]), (["alice.kim"], False))
        with open(host.CONFIG, encoding="utf-8") as fh:
            self.assertEqual(json.load(fh), {**host.DEFAULTS, "start_proxy": False})
        with mock.patch.object(host, "_ask", side_effect=AssertionError("asked again")):
            host.first_start(host.config())

    def test_the_list_from_the_command_line(self):
        self.assertIn("Nobody yet", self.cli("team")[1])
        self.assertEqual(self.cli("team", "add", "alice.kim", "--admin")[0], 0)
        self.assertRegex(self.cli("team", "add", "ben.r")[1], r"alice\.kim +admin[^\n]*\n +ben\.r")
        self.assertIn("make somebody else an admin first", self.cli("team", "remove", "alice.kim")[0])
        self.assertEqual(self.cli("team", "remove", "ben.r")[0], 0)
        self.assertIn("Not on the list", self.cli("team", "remove", "ben.r")[0])

    def test_the_certificate_stays_until_it_has_to_change(self):
        cfg = host.config()
        one = host.certificate(cfg)
        self.assertTrue({"localhost"} < set(one["names"]) and "127.0.0.1" in one["ips"])
        self.assertEqual(host.certificate(cfg)["sha1"], one["sha1"])
        with open(one["file"], "rb") as fh:
            self.assertEqual(certs.prints(fh.read())["sha1"], one["sha1"])
        teamserver.context(one["cert"], one["key"])
        if os.name != "nt":
            self.assertEqual(os.stat(one["key"]).st_mode & 0o077, 0)                   # the key is this user's only
        with mock.patch.object(host, "addresses", return_value=["10.1.1.1"]):          # another address: people trusted this one, it stays ...
            self.assertEqual(host.certificate(cfg)["sha1"], one["sha1"])
            rows = {w: (ok, how) for ok, w, how in host.check(cfg, jira=False)}
            self.assertIn("Not for 10.1.1.1", rows["Certificate"][1])                  # ... and the check says so
            two = host.certificate(cfg, renew=True)
            self.assertTrue("10.1.1.1" in two["ips"] and two["sha1"] != one["sha1"])
        three = host.certificate({**cfg, "names": ["lens.corp.example"]})              # a name it does not carry: a new one
        self.assertIn("lens.corp.example", three["names"])
        with mock.patch.object(host.time, "time", return_value=time.time() + (certs.DAYS - 20) * 86400):
            self.assertNotEqual(host.certificate({**cfg, "names": ["lens.corp.example"]})["sha1"], three["sha1"])      # about to run out
        mine = {**cfg, "certificate": two["cert"], "key": two["key"]}                  # one from the company, as PEM files
        got = host.certificate(mine)
        self.assertEqual((got["own"], "localhost" in got["names"]), (False, True))
        with self.assertRaises(host.Problem):
            host.certificate({**mine, "certificate": os.path.join(self.tmp.name, "gone.pem")})
        with self.assertRaises(host.Problem):
            host.certificate({**mine, "certificate": host.CONFIG if os.path.exists(host.CONFIG) else two["key"]})

    def test_it_serves_once_and_says_how_it_stands(self):
        team.add("alice.kim", True)
        cfg = {**host.config(), "port": self.free_port(), "questions_at_once": 2}
        rows = {w: ok for ok, w, _ in host.check(cfg)}
        self.assertEqual((rows["LENS for the team"], rows["Samsung Jira"], rows["Team list"]), (False, True, True))
        httpd = host.open_server(cfg, "127.0.0.1")
        keep = host.Keeper(cfg, httpd.app)
        th = threading.Thread(target=httpd.serve_forever, daemon=True)
        th.start()
        try:
            with mock.patch.object(host, "addresses", return_value=["127.0.0.1"]):
                rows = {w: (ok, how) for ok, w, how in host.check(cfg)}
            self.assertTrue(all(rows[k][0] for k in ("LENS for the team", "Reached by its address", "Certificate", "Its fingerprint", "Samsung Jira")), rows)
            self.assertEqual(ai.line.at_once, 2)
            with self.assertRaises(host.Problem) as e:
                host.open_server(cfg, "127.0.0.1")
            self.assertIn("answers there already", str(e.exception))
        finally:
            keep.close()
            httpd.shutdown()
            httpd.server_close()
            httpd.app.close()
        mine = host.lock()
        self.assertTrue(mine.take())
        self.assertTrue(host.running())
        with self.assertRaises(SystemExit) as e:                      # LENS for one person does not write to the team's folder
            server.serve(self.free_port(), False)
        self.assertIn("serves the team from this folder", str(e.exception))
        with self.assertRaises(host.Problem):
            host.host()
        mine.drop()
        one = host.lock("one")
        self.assertTrue(one.take())
        with self.assertRaises(host.Problem) as e:
            host.host("alice.kim", False)
        self.assertIn("for one person runs", str(e.exception))
        one.drop()

    def test_the_daily_copy(self):
        team.add("alice.kim", True)
        host.certificate(host.config())
        disk.write_json(os.path.join(store.ROOT, "_ai", "library.json"), [{"cause": "drive"}])
        disk.write_json(os.path.join(store.ROOT, "_ai", "models", "index.json"), {"versions": []})
        disk.write_json(os.path.join(store.ROOT, "_auth", "sessions.json"), {"x": 1})
        for p in ("_ai/log.jsonl", "20260101-1-PC/result.json", "20260101-1-PC/logs/System.evtx", "_new/x/logs/a.xml", "_log/lens.log"):
            os.makedirs(os.path.dirname(os.path.join(store.ROOT, p)), exist_ok=True)
            with open(os.path.join(store.ROOT, p), "w") as fh:
                fh.write("x")

        def inside(p):
            with zipfile.ZipFile(p) as z:
                self.assertIsNone(z.testzip())
                return sorted(n.replace("\\", "/") for n in z.namelist())
        self.assertEqual(inside(host.backup()), ["_ai/library.json", "_ai/models/index.json", "_auth/team.json"])      # no key, no session
        whole = inside(host.backup(os.path.join(self.tmp.name, "second disk"), everything=True))
        self.assertEqual(whole, ["20260101-1-PC/logs/System.evtx", "20260101-1-PC/result.json", "_ai/library.json", "_ai/models/index.json", "_auth/team.json"])
        app = mock.Mock(proxy_wanted=True)
        app.analyses._tasks = {}
        k = host.Keeper.__new__(host.Keeper)
        k.cfg, k.app = {**host.DEFAULTS, "backup_to": os.path.join(self.tmp.name, "share")}, app
        folder = os.path.join(store.ROOT, "_backup")
        n = len(os.listdir(folder))
        k.copy()                                                      # today's is there
        self.assertEqual(len(os.listdir(folder)), n)
        for f in os.listdir(folder):
            os.remove(os.path.join(folder, f))
        for d in range(1, 21):
            with open(os.path.join(folder, f"LENS-learned-202601{d:02d}-000000.zip"), "w") as fh:
                fh.write("")
        k.copy()
        self.assertEqual((len(os.listdir(folder)), len(os.listdir(k.cfg["backup_to"]))), (host.KEEP_DAYS, 1))
        old = os.path.join(store.ROOT, "_new", "x")                   # uploaded and never analysed
        k.sweep()
        self.assertTrue(os.path.isdir(old))
        os.utime(old, (time.time() - 90000,) * 2)
        k.sweep()
        self.assertFalse(os.path.isdir(old))

    def test_the_proxy_is_started_when_it_is_away(self):
        k = host.Keeper.__new__(host.Keeper)
        k.cfg, k.app, up, started = dict(host.DEFAULTS), mock.Mock(), [False], []
        with mock.patch.object(host.proxy, "ping", lambda *a, **kw: {"up": up[0]}), \
                mock.patch.object(host.ai, "start_proxy", lambda: started.append(1) or {"message": "Started"}), \
                mock.patch.object(host.ai, "backend_in_use", return_value="proxy"):
            down = 0
            for _ in range(8):                                        # 8 minutes: not every minute
                down = k.proxy(down)
            self.assertEqual((down, len(started)), (8, 3))
            up[0] = True
            self.assertEqual((k.proxy(down), len(started)), (0, 3))


if __name__ == "__main__":
    unittest.main()
