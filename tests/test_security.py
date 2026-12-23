"""What LENS refuses: requests that do not come from its own page, files outside its own, oversized or broken requests, logs
made to do harm when they are read or exported - and secrets in its own code.
Run with:  python -m unittest discover -s tests -v"""
import csv
import http.client
import io
import json
import os
import re
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from http.server import ThreadingHTTPServer
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from lens import auth, catalog, engine, parser, report, server, store  # noqa: E402
from test_engine import EL, KG, KP, boot, ev  # noqa: E402

BAD = "=HYPERLINK(\"http://x.example\",\"open\")"      # a formula, as an app or a computer could be called in a log
TAG = "<img src=x onerror=alert(1)>"


class Quiet(server.Handler):
    def log_message(self, *a):
        pass


class TestRequests(unittest.TestCase):
    """A real server on this PC. The sign-in is off, so that every refusal seen here is not the sign-in's."""

    @classmethod
    def setUpClass(cls):
        cls.was = auth.ENABLED, store.ROOT
        auth.ENABLED, store.ROOT = False, tempfile.mkdtemp()
        cls.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Quiet)
        cls.port = cls.httpd.server_address[1]
        threading.Thread(target=cls.httpd.serve_forever, daemon=True).start()
        evs = boot("2026-01-01T08:00:00Z") + [ev("2026-01-01T09:00:00Z", KG, 13)] + boot("2026-01-01T10:00:00Z")
        store.save("case-1", engine.analyze(evs, catalog.load_config(), []), evs)

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()
        auth.ENABLED, store.ROOT = cls.was

    def ask(self, method, path, body=None, **headers):
        """-> (status, headers, body). The path goes out exactly as written: no client tidies it up."""
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=20)
        h = {"Host": f"127.0.0.1:{self.port}", **({"Content-Type": "application/json"} if body is not None else {})}
        h.update({k.replace("_", "-"): v for k, v in headers.items()})
        data = body if isinstance(body, (bytes, type(None))) else json.dumps(body).encode()
        c.putrequest(method, path, skip_host=True, skip_accept_encoding=True)
        for k, v in {**h, **({"Content-Length": str(len(data))} if data is not None and "Content-Length" not in h else {})}.items():
            c.putheader(k, v)
        c.endheaders(data)
        r = c.getresponse()
        out = r.status, r.headers, r.read()
        c.close()
        return out

    def test_every_answer_carries_the_page_guard(self):
        for path in ("/", "/app.js", "/api/health", "/api/cases", "/nothing-here"):
            _, h, _ = self.ask("GET", path)
            self.assertIn("default-src 'self'", h["Content-Security-Policy"], path)      # no script or call to anywhere else
            self.assertIn("frame-ancestors 'none'", h["Content-Security-Policy"], path)
            self.assertNotIn("'unsafe-inline'; script", h["Content-Security-Policy"])
            self.assertEqual((h["X-Content-Type-Options"], h["X-Frame-Options"], h["Referrer-Policy"]), ("nosniff", "DENY", "no-referrer"), path)
            self.assertNotIn("Python", h["Server"])

    def test_the_page_needs_no_inline_script(self):
        """The guard forbids them, so there must be none: not in the page, nor in what the scripts write."""
        for name in os.listdir(server.WEB):
            if name.endswith((".html", ".js")):
                with open(os.path.join(server.WEB, name), encoding="utf-8") as fh:
                    text = fh.read()
                self.assertFalse(re.findall(r"<script(?![^>]*\bsrc=)[^>]*>", text), name)
                self.assertFalse(re.findall(r"<[a-z][^>`]*\son(?:click|error|load|change|input|submit|key\w+)=", text), name)
                self.assertFalse(re.findall(r"\b(?:src|href)=\"https?://", text), name)      # nothing is loaded from the internet

    def test_only_its_own_page_is_answered(self):
        own, other = f"http://127.0.0.1:{self.port}", "http://elsewhere.example"
        for path in ("/api/cases", "/api/cases/case-1", "/api/cases/case-1/export.csv", "/api/health", "/api/config", "/api/auth/key", "/api/ai"):
            self.assertEqual(self.ask("GET", path)[0], 200, path)
            self.assertEqual(self.ask("GET", path, Host=f"elsewhere.example:{self.port}")[0], 403, path)      # a name pointed at this PC
            self.assertEqual(self.ask("GET", path, Origin=other)[0], 403, path)
            self.assertEqual(self.ask("GET", path, Origin=own)[0], 200, path)
        for path in ("/api/analyze", "/api/demo", "/api/pick", "/api/ai/settings", "/api/auth/login", "/api/cases/case-1/export"):
            self.assertEqual(self.ask("POST", path, {}, Origin=other)[0], 403, path)
            self.assertEqual(self.ask("POST", path, b"kind=folder", Content_Type="application/x-www-form-urlencoded")[0], 403, path)
        self.assertEqual(self.ask("DELETE", "/api/cases/case-1", Origin=other)[0], 403)
        self.assertEqual(self.ask("GET", "/api/cases/case-1")[0], 200)      # still there

    def test_no_file_outside_the_pages_is_served(self):
        beside = server.WEB + "-old"      # a folder whose name begins like the pages' own
        with mock.patch.object(server.os.path, "isfile", return_value=True):
            for path in ("/../lens/server.py", "/../../etc/passwd", "/../" + os.path.basename(beside) + "/x.txt", "/..", "/."):
                self.assertEqual(self.ask("GET", path)[0], 404, path)
        for path in ("/..%2flens%2fserver.py", "/%2e%2e/lens/server.py", "/..\\lens\\server.py", "/C:/Windows/win.ini"):
            self.assertEqual(self.ask("GET", path)[0], 404, path)

    def test_no_case_outside_the_store_is_read_or_deleted(self):
        out = tempfile.mkdtemp()
        for cid in ("..", "%2e%2e", "..%2f..", "a.b", "a%00b", "C:", os.path.basename(out)):
            self.assertIn(self.ask("GET", f"/api/cases/{cid}")[0], (400, 404), cid)
            self.assertIn(self.ask("GET", f"/api/cases/{cid}/brief")[0], (400, 404), cid)
            self.assertIn(self.ask("GET", f"/api/cases/{cid}/messages")[0], (200, 400, 404), cid)
            self.assertIn(self.ask("DELETE", f"/api/cases/{cid}")[0], (200, 400, 404), cid)
        self.assertTrue(os.path.isdir(out) and os.path.isdir(store.ROOT))
        self.assertEqual(self.ask("GET", "/api/cases/case-1")[0], 200)

    def test_requests_that_make_no_sense(self):
        self.assertEqual(self.ask("POST", "/api/analyze", b"{", )[0], 400)                       # broken JSON
        self.assertEqual(self.ask("POST", "/api/analyze", [1, 2])[0], 400)                       # not an object
        self.assertEqual(self.ask("POST", "/api/analyze", {"paths": [5, None, ""]})[0], 400)
        self.assertEqual(self.ask("POST", "/api/analyze", {"paths": "x"})[0], 400)
        self.assertEqual(self.ask("POST", "/api/analyze", b"", Content_Length="-1")[0], 400)
        t0 = time.time()
        st, _, body = self.ask("POST", "/api/analyze", b"", Content_Length=str(server.MAX_BODY + 1))      # refused before it is read
        self.assertEqual((st, b"too large" in body), (400, True))
        self.assertLess(time.time() - t0, 5)
        for q in ("around=x", "limit=x", "from=nonsense"):
            self.assertIn(self.ask("GET", f"/api/cases/case-1/events?{q}")[0], (200, 400), q)
        self.assertEqual(self.ask("GET", "/api/cases/case-1/rows?ids=1,x")[0], 400)
        self.assertEqual(self.ask("GET", "/api/cases/case-1/compare?fail=T99")[0], 400)

    def test_settings_a_page_never_sends(self):
        """Nonsense in place of the drive window leaves the default."""
        log = os.path.join(tempfile.mkdtemp(), "System.xml")
        with open(log, "w", encoding="utf-8") as fh:
            fh.write("<Events>" + "".join(XML.format(eid=e, t=t, prov=p, data="") for e, t, p in
                                          ((12, "2026-01-01T08:00:00Z", KG), (6005, "2026-01-01T08:00:05Z", EL), (13, "2026-01-01T09:00:00Z", KG))) + "</Events>")
        for v in (-5, 0, float("nan"), float("inf"), True, "60", None, [60]):
            r = server.run_analysis([log], "x", {"drive_window_s": v, "no such": 1})
            self.assertEqual(r["settings"]["drive_window_s"], 60, v)
        for s in ([1], "x", None, 5):
            self.assertEqual(server.run_analysis([log], "x", s)["settings"]["drive_window_s"], 60)
        self.assertEqual(server.run_analysis([log], "x", {"drive_window_s": 120})["settings"]["drive_window_s"], 120)


XML = ("<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='{prov}'/><EventID>{eid}</EventID>"
       "<Level>4</Level><TimeCreated SystemTime='{t}'/><EventRecordID>1</EventRecordID><Channel>System</Channel><Computer>PC</Computer>"
       "</System><EventData>{data}</EventData></Event>")


class TestHostileLogs(unittest.TestCase):
    """The logs come from outside: a claim's folder can hold anything."""

    def test_an_entity_bomb_is_refused(self):
        """A few bytes that unfold into gigabytes: XML entities. No event log has any, so a file that declares some is not read."""
        lol = "".join(f'<!ENTITY l{i} "{f"&l{i - 1};" * 10}">' for i in range(1, 10))
        folder = tempfile.mkdtemp()
        body = XML.format(eid=12, t="2026-01-01T08:00:00Z", prov=KG, data="<Data Name='x'>&l9;</Data>")
        for name, head in (("a.xml", '<?xml version="1.0"?>'), ("b.xml", ""), ("c.xml", "<!-- a log -->")):
            with open(os.path.join(folder, name), "w", encoding="utf-8") as fh:
                fh.write(f'{head}<!DOCTYPE Events [<!ENTITY l0 "lol">{lol}]><Events>{body}</Events>')
        t0 = time.time()
        for name in ("a.xml", "b.xml", "c.xml"):
            events, sources, _ = parser.load([os.path.join(folder, name)])
            self.assertEqual((events, bool(sources[0].get("error"))), ([], True), name)
        self.assertLess(time.time() - t0, 5)
        with open(os.path.join(folder, "secret.txt"), "w") as fh:      # nor one that asks for another file's text
            fh.write("TOP-SECRET")
        with open(os.path.join(folder, "d.xml"), "w", encoding="utf-8") as fh:
            fh.write(f'<!DOCTYPE Events [<!ENTITY x SYSTEM "file://{folder}/secret.txt">]><Events>' + body.replace("&l9;", "&x;") + "</Events>")
        self.assertEqual(parser.load([os.path.join(folder, "d.xml")])[0], [])

    def case(self, text):
        """A hard shutdown on a PC whose names - app, device, computer, message - are all this text."""
        evs = (boot("2026-01-01T08:00:00Z")
               + [ev("2026-01-01T09:00:00Z", "Application Error", 1000, chan="Application", level=2, param1=text, param2=text, AppName=text),
                  ev("2026-01-01T09:00:01Z", "disk", 7, level=2, param1=text), ev("2026-01-01T09:00:02Z", text, 77, level=2, param1=text)]
               + boot("2026-01-01T10:00:00Z")
               + [ev("2026-01-01T10:00:10Z", EL, 6008), ev("2026-01-01T10:00:20Z", KP, 41, BugcheckCode=0, PowerButtonTimestamp=0, SleepInProgress=0)])
        for i, e in enumerate(evs):
            e.computer, e.msg, e.rid = text, text, i + 1
        r = engine.analyze(evs, catalog.load_config(), [])
        r.update(id="x", case_name=text, input_paths=[])
        return r

    def test_no_formula_reaches_a_spreadsheet(self):
        for text in (BAD, "+1+1", "-2+3", "@SUM(A1)", "\tx", "\rx"):
            rows = list(csv.reader(io.StringIO(report.to_csv(self.case(text)).decode("utf-8-sig"))))
            self.assertGreater(len(rows), 1)
            for row in rows:
                for cell in row:
                    self.assertFalse(re.match(r"[=@\t\r]|[+-](?![\d.]+$)", cell), (text, cell))
        self.assertEqual([report._no_formula(v) for v in ("=1", "a=1", "", -5, None, "—")], ["'=1", "a=1", "", -5, None, "—"])

    def test_no_markup_reaches_a_report(self):
        html = report.to_html(self.case(TAG), 0).decode("utf-8")
        self.assertIn("&lt;img src=x", html)
        self.assertNotIn("<img src=x", html)
        self.assertNotRegex(html, r"<script")

    def test_a_file_name_is_never_part_of_a_command(self):
        """PowerShell takes curly quotes for quotes too: the path must reach it as a value."""
        path = "/logs/a\u2019; calc; \u2018.evtx"
        with mock.patch.object(parser.shutil, "which", return_value="powershell"), \
                mock.patch.object(parser.subprocess, "run", return_value=mock.Mock(returncode=0, stdout=b"", stderr=b"")) as run:
            parser._parse_evtx_powershell(path)
        args, kw = run.call_args
        self.assertNotIn("calc", " ".join(args[0]))
        self.assertEqual(kw["env"]["LENS_LOG"], path)
        self.assertFalse(kw.get("shell"))


class TestNoSecrets(unittest.TestCase):
    PATTERNS = {"a private key": r"-----BEGIN [A-Z ]*PRIVATE KEY", "a GitHub token": r"\bgh[pousr]_[A-Za-z0-9]{20}|github_pat_[A-Za-z0-9_]{20}",
                "a cloud key": r"\bAKIA[0-9A-Z]{16}\b", "a Slack token": r"\bxox[abprs]-[A-Za-z0-9-]{10}", "an AI key": r"\bsk-[A-Za-z0-9_-]{20}",
                "a signed token": r"\beyJ[A-Za-z0-9_-]{15,}\.[A-Za-z0-9_-]{10}", "a password in an address": r"https?://[^/\s:@\"'{}]+:[^/\s@\"'{}]+@"}

    def files(self):
        try:
            out = subprocess.run(["git", "ls-files", "-co", "--exclude-standard"], cwd=ROOT, capture_output=True, text=True, timeout=20)
            names = out.stdout.splitlines() if out.returncode == 0 else []
        except OSError:
            names = []
        if not names:      # a copy without git
            names = [os.path.relpath(os.path.join(d, f), ROOT) for d, _, fs in os.walk(ROOT) if "cases" not in d.split(os.sep) for f in fs]
        return [n for n in names if n.endswith((".py", ".js", ".html", ".css", ".md", ".json", ".txt", ".toml", ".cmd", ".ps1", ".yml"))
                and not n.startswith("Claude outputs")]

    def test_no_secret_in_the_code(self):
        files = self.files()
        self.assertGreater(len(files), 40)
        for n in files:
            with open(os.path.join(ROOT, n), encoding="utf-8", errors="replace") as fh:
                text = fh.read()
            for what, rx in self.PATTERNS.items():
                m = re.search(rx, text)
                self.assertIsNone(m, f"{what} in {n}: {m and m.group(0)[:12]}…")


if __name__ == "__main__":
    unittest.main()
