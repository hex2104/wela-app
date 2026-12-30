"""A case gets another name (and which LENS this is, at the end): by whom, what follows it, and that nothing else of the case changes - also while it is analysed again."""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
from http.client import HTTPConnection
from http.server import ThreadingHTTPServer
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.dirname(HERE), HERE]

from lens import auth, build, decision, demo, known, learning, server, store  # noqa: E402
from test_team import TeamCase  # noqa: E402


class Quiet(server.Handler):
    def log_message(self, *a):
        pass


class NameCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        cls.saved = (store.ROOT, auth.ENABLED, learning.AUTO)
        store.ROOT, auth.ENABLED, learning.AUTO = os.path.join(cls.tmp, "cases"), False, False
        cls.logs = demo.build(os.path.join(cls.tmp, "logs"))
        cls.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Quiet)
        threading.Thread(target=cls.httpd.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()
        store.ROOT, auth.ENABLED, learning.AUTO = cls.saved
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def setUp(self):
        self.r = server.run_analysis(self.logs)
        self.cid = self.r["id"]
        self.addCleanup(store.delete, self.cid)
        self.file = os.path.join(store.ROOT, self.cid, "result.json")

    def call(self, method, path, body=None):
        c = HTTPConnection("127.0.0.1", self.httpd.server_address[1], timeout=60)
        c.request(method, path, None if body is None else json.dumps(body), {"Content-Type": "application/json"})
        r = c.getresponse()
        data = r.read()
        c.close()
        return r.status, r.headers, data

    def name(self, name, cid=None):
        st, _, data = self.call("POST", f"/api/cases/{cid or self.cid}/rename", {"name": name})
        return st, json.loads(data)

    def line(self):
        return next(c for c in store.list_cases() if c["id"] == self.cid)


class TestRename(NameCase):
    def test_only_the_name_changes(self):
        self.assertEqual(self.r["case_name"], self.r["computer"])               # analysed without a name: its PC's
        was, listed, at = store.load_result(self.cid), self.line(), os.stat(self.file).st_mtime_ns
        rows, view = store.event_rows(self.cid, 0, 50), decision.case_view(self.cid, known.load(self.cid))
        kept = {n: open(os.path.join(store.ROOT, self.cid, n), "rb").read() for n in os.listdir(os.path.dirname(self.file))
                if n.startswith("events")}
        mark = store.changes()
        self.assertEqual(self.name("Claim 4711"), (200, {"id": self.cid, "name": "Claim 4711"}))
        self.assertEqual(store.load_result(self.cid), {**was, "case_name": "Claim 4711"})
        self.assertEqual(self.line(), {**listed, "name": "Claim 4711"})
        self.assertEqual(json.loads(self.call("GET", f"/api/cases/{self.cid}")[2])["case_name"], "Claim 4711")
        self.assertNotEqual(store.changes(), mark)                              # every open page asks for the list again
        self.assertEqual(store.event_rows(self.cid, 0, 50), rows)
        self.assertEqual(kept, {n: open(os.path.join(store.ROOT, self.cid, n), "rb").read() for n in kept})
        self.assertLess(abs(os.stat(self.file).st_mtime_ns - at), 10 ** 7)      # still the analysis of then
        self.assertEqual(decision.case_view(self.cid, known.load(self.cid)), view)
        self.assertEqual([n for n in os.listdir(os.path.dirname(self.file)) if n.endswith(".tmp")], [])

    def test_a_name_of_the_same_length_and_after_a_start(self):
        for n in ("AAAA", "BBBB", "CCCC"):                                      # the file's size says nothing then
            self.name(n)
            self.assertEqual(self.line()["name"], n)
            store._sums.clear()                                                 # (as after a start)
            self.assertEqual(self.line()["name"], n)

    def test_what_a_name_may_be(self):
        for given, name in (("  two\n words\t ", "two words"), ("", self.r["computer"]), (" \n", self.r["computer"]), ("한국 노트북 #7", "한국 노트북 #7"),
                            ("a\x00b\ud800c\u202ed", "a b c d"), ("x" * 300, "x" * 120), ("<b>\"&'=1+1", "<b>\"&'=1+1")):
            self.assertEqual(self.name(given), (200, {"id": self.cid, "name": name}))
            self.assertEqual((store.load_result(self.cid)["case_name"], self.line()["name"]), (name, name))
            for fmt in ("html", "xlsx", "csv", "json"):
                self.assertEqual(self.call("POST", f"/api/cases/{self.cid}/export", {"format": fmt})[0], 200, (name, fmt))
        for bad in (None, 7, ["x"], {}):
            self.assertEqual(self.name(bad)[0], 400)
        self.assertEqual(self.line()["name"], "<b>\"&'=1+1")

    def test_a_case_that_is_not_there(self):
        for cid in ("20260101-000000-none", "..", "a%2Fb"):
            self.assertEqual(self.name("x", cid)[0], 400, cid)
        self.assertFalse(os.path.exists(os.path.join(store.ROOT, "20260101-000000-none")))

    def test_a_disk_that_does_not_write(self):
        was = open(self.file, "rb").read()
        with mock.patch.object(store, "_replace", side_effect=PermissionError("held")):
            self.assertNotEqual(self.name("Never")[0], 200)
        self.assertEqual(open(self.file, "rb").read(), was)
        self.assertEqual(self.line()["name"], self.r["case_name"])
        self.assertEqual(self.name("Now")[0], 200)
        self.assertEqual(self.line()["name"], "Now")

    def test_downloads_have_the_name(self):
        def file():
            return self.call("POST", f"/api/cases/{self.cid}/export", {"format": "csv"})[1]["Content-Disposition"]
        self.assertEqual(file(), f'attachment; filename="LENS_{self.cid}.csv"')      # as ever, until it is renamed
        self.name("Claim 4711 / HP")
        self.assertEqual(file(), f'attachment; filename="LENS_{self.cid[:15]}-Claim-4711-HP.csv"')
        self.assertEqual(json.loads(self.call("POST", f"/api/cases/{self.cid}/export", {"format": "json"})[2])["case_name"], "Claim 4711 / HP")
        self.assertEqual(store.label("c1", "Any"), "c1")

    def test_the_answers_of_its_power_cycles_say_the_name(self):
        r = known.load(self.cid)
        hard = next(x["id"] for x in r["items"] if x["type"] == "hard")
        decision.confirm(self.cid, r, hard, "drive", by="Ben")
        self.addCleanup(decision.unconfirm, self.cid, hard)
        e = decision.library()[-1]
        self.name("Claim 4711")
        self.assertEqual(decision.public(e)["case_name"], "Claim 4711")
        self.assertEqual(decision.similar(e["features"], 1)[0]["case_name"], "Claim 4711")
        gone = {**e, "case": "20260101-000000-deleted"}                         # a deleted case: the name it had then
        self.assertEqual(decision.public(gone)["case_name"], self.r["case_name"])
        rv = {"technical": "t", "simple": "s", "reasons": [], "refs": {}, "past": [{"case": self.cid, "case_name": "old", "cycle": "T1"}, {"case_name": "before"}]}
        self.assertEqual([p["case_name"] for p in decision._named(rv, r["items"][0])["past"]], ["Claim 4711", "before"])


class TestAgain(NameCase):
    def test_it_keeps_its_name(self):
        self.name("Claim 4711")
        st, _, data = self.call("POST", f"/api/cases/{self.cid}/reanalyze", {"settings": {"drive_window_s": 300}})
        r = json.loads(data)
        self.assertEqual((st, r["id"], r["case_name"], r["settings"]["drive_window_s"]), (200, self.cid, "Claim 4711", 300))
        self.assertEqual(self.line()["name"], "Claim 4711")

    def test_stopped_half_way_it_is_as_it_was(self):
        was, listed = open(self.file, "rb").read(), self.line()
        for at in ("read", "classify", "review"):
            job = server.Job()

            def step(name, **info):
                if name == at:
                    job.cancel()                                                # Cancel, on the lens over the page
                job(name, **info)
            with self.assertRaises(server.Cancelled):
                server.run_analysis(self.logs, self.r["case_name"], None, step, case_id=self.cid)
            self.assertEqual((open(self.file, "rb").read(), self.line()), (was, listed), at)
            self.assertEqual(store.event_rows(self.cid, 0, 5)[0]["idx"], 0)

    def test_a_name_given_while_it_is_analysed(self):
        def step(name, **info):
            if name == "review":                                                # done, and not saved yet
                store.rename(self.cid, "Given meanwhile")
        r = server.run_analysis(self.logs, self.r["case_name"], None, step, case_id=self.cid)
        self.assertEqual((r["case_name"], store.load_result(self.cid)["case_name"], self.line()["name"]), ("Given meanwhile",) * 3)

    def test_a_name_given_while_another_process_analyses_it(self):
        made = tempfile.mkdtemp(dir=self.tmp)                                   # a team's LENS: made elsewhere, then moved in
        r = server.run_analysis(self.logs, self.r["case_name"], None, None, case_id=self.cid, into=made)
        store.rename(self.cid, "Given meanwhile")
        store.put(self.cid, made, again=True)
        self.assertEqual(store.load_result(self.cid), json.loads(json.dumps({**r, "case_name": "Given meanwhile"})))
        self.assertEqual(self.line()["name"], "Given meanwhile")

    def test_many_at_once(self):
        """Names, an analysis and people reading at the same time: at the end one name everywhere, and a whole case."""
        bad, stop = [], threading.Event()

        def read():
            while not stop.is_set():
                try:
                    n = self.line()["name"]
                    if n != self.r["case_name"] and not n.startswith("Name "):
                        bad.append(n)
                    json.loads(store.result_bytes(self.cid))
                except Exception as exc:
                    bad.append(repr(exc))
        readers = [threading.Thread(target=read) for _ in range(3)]
        names = [threading.Thread(target=lambda k=k: [store.rename(self.cid, f"Name {k}{i}") for i in range(6)]) for k in "ab"]
        again = threading.Thread(target=lambda: server.run_analysis(self.logs, self.r["case_name"], case_id=self.cid))
        for t in readers + names + [again]:
            t.start()
        for t in names + [again]:
            t.join(60)
        stop.set()
        for t in readers:
            t.join(10)
        self.assertEqual(bad, [])
        last = store.load_result(self.cid)
        self.assertRegex(last["case_name"], r"^Name [ab]5$")
        self.assertEqual((self.line()["name"], len(last["items"])), (last["case_name"], len(self.r["items"])))


class TestInATeam(TeamCase):
    def test_who_analysed_it_names_it(self):
        ben, alice, chitra = self.page("ben.r"), self.page("alice.kim"), self.page("chitra.s")
        cid = ben.analyse(self.logs)["case"]
        path, pc = f"/api/cases/{cid}/rename", ben.ask("GET", f"/api/cases/{cid}")[1]["computer"]
        for who in (alice, chitra):                                             # not a colleague, and not an admin
            st, out = who.ask("POST", path, {"name": "Mine"})
            self.assertEqual((st, out["error"]), (403, "Ben R analysed this case: only they can change its name"))
        self.assertEqual(ben.ask("GET", f"/api/cases/{cid}")[1]["case_name"], pc)
        was = alice.ask("GET", "/api/pulse")[1]["cases"]
        self.assertEqual(ben.ask("POST", path, {"name": "Claim 4711"}), (200, {"id": cid, "name": "Claim 4711"}))
        self.assertNotEqual(alice.ask("GET", "/api/pulse")[1]["cases"], was)     # her page hears of it
        self.assertEqual(next(c["name"] for c in alice.ask("GET", "/api/cases")[1] if c["id"] == cid), "Claim 4711")

        # a colleague analyses it again: the name and the case stay Ben's, also when he gives it a new one meanwhile
        self.assertEqual(chitra.ask("POST", f"/api/cases/{cid}/reanalyze", {"job": "named-1", "settings": {"drive_window_s": 120}})[0], 202)
        self.assertEqual(ben.ask("POST", path, {"name": "Claim 4712"})[0], 200)
        self.assertEqual(chitra.wait("named-1"), {"step": "done", "case": cid})
        r = ben.ask("GET", f"/api/cases/{cid}")[1]
        self.assertEqual((r["case_name"], r["owner"]["user"], r["settings"]["drive_window_s"]), ("Claim 4712", "ben.r", 120))
        self.assertEqual(chitra.ask("POST", path, {"name": "Mine now"})[0], 403)
        self.assertEqual(ben.ask("DELETE", f"/api/cases/{cid}")[0], 200)
        self.assertEqual(ben.ask("POST", path, {"name": "Gone"})[0], 403)        # nobody's any more, and he is no admin
        self.assertEqual(alice.ask("POST", path, {"name": "Gone"})[0], 400)
        self.assertFalse(os.path.exists(os.path.join(store.ROOT, cid)))

    def test_a_case_from_before_the_team(self):
        cid = server.run_analysis([os.path.join(self.tmp.name, "logs", n) for n in self.logs], "Old")["id"]
        self.addCleanup(store.delete, cid)
        self.assertEqual(self.page("ben.r").ask("POST", f"/api/cases/{cid}/rename", {"name": "x"})[0], 403)
        self.assertEqual(self.page("alice.kim").ask("POST", f"/api/cases/{cid}/rename", {"name": "Older"})[0], 200)
        self.assertEqual(store.name_of(cid), "Older")


class TestAbout(TeamCase):
    """Which LENS this is."""

    def test_the_build_is_the_commit(self):
        if not shutil.which("git"):
            self.skipTest("Git is not on this PC")
        top = tempfile.mkdtemp(dir=self.tmp.name)
        env = {**os.environ, "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.com",
               "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.com", "GIT_COMMITTER_DATE": "2026-12-30T12:25:22+05:30"}

        def git(*args):
            return subprocess.run(["git", "-C", top, *args], env=env, capture_output=True, check=True).stdout
        os.makedirs(os.path.join(top, "lens"))
        for f in (".gitattributes", os.path.join("lens", "build.py")):
            shutil.copy(os.path.join(build.HERE, f), os.path.join(top, f))
        git("init", "-q")
        git("add", "-A")
        git("commit", "-q", "-m", "one")
        head = git("rev-parse", "HEAD").decode().strip()
        a = build.read(top)
        self.assertEqual((a["version"], a["build"]), (build.__version__, head[:7]))
        self.assertTrue(a["date"].startswith("2026-12-30T"), a)
        packed = git("archive", "HEAD", "lens/build.py").decode("utf-8", "replace")                # GitHub's ZIP: written into the file
        zipped = packed.split('_ZIP = "', 1)[1].split('"', 1)[0]
        self.assertEqual(build.read(os.path.join(top, "lens"), zipped), a)                         # (and not asked of the folder above)
        for nothing in ("", "$Format:%H %cI$"):
            self.assertEqual(build.read(os.path.join(top, "lens"), nothing), {"version": build.__version__, "build": "", "date": ""})
        with mock.patch.object(build.subprocess, "run", side_effect=OSError):
            self.assertEqual(build.read(top)["build"], "")

    def test_who_is_told(self):
        self.assertEqual(self.page("ben.r").ask("GET", "/api/about"), (200, build.about()))
        nobody = self.page("ben.r")
        nobody.cookie = ""
        self.assertEqual(nobody.ask("GET", "/api/about")[0], 401)
        self.assertEqual(self.page("ben.r").ask("GET", "/api/pulse")[1]["version"], build.name())      # another build: "reload this page"


del TeamCase, NameCase


if __name__ == "__main__":
    unittest.main()
