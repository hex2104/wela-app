"""The case in a few bullets (lens/brief.py) and a failed power cycle beside one that passed (lens/compare.py): every
number and every event they name is counted again here, from the events themselves.
Run with:  python -m unittest discover -s tests -v"""
import copy
import json
import os
import re
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from collections import Counter
from http.server import ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import winsim  # noqa: E402
from lens import auth, brief, catalog, compare, demo, engine, parser, server, store  # noqa: E402
from test_engine import EL, KG, KP, boot, ev, req  # noqa: E402

DISK, APP = "disk", "Application Hang"
TAG = re.compile(r"\[([^\]]+)\]")


def ids(text):
    return [i for g in TAG.findall(text) for i in g.split(", ")]


def points(b, key):
    return next(([p["text"] for p in r["points"]] for r in b["rows"] if r["key"] == key), [])


def day(d, *mid, stop=True, kind="power off"):
    """One day of work, from 08:00 to 18:00, ended by a normal stop unless stop=False."""
    t = f"2026-01-{d:02d}T"
    return boot(f"{t}08:00:00Z") + list(mid) + ([req(f"{t}17:59:40Z", "RuntimeBroker.exe", "0x0", kind=kind), ev(f"{t}17:59:58Z", EL, 6006),
                                                 ev(f"{t}18:00:00Z", KG, 13)] if stop else [])


def unclean(d):
    """What Windows logs at the start of a day after a hard shutdown."""
    return [ev(f"2026-01-{d:02d}T08:00:16Z", EL, 6008),
            ev(f"2026-01-{d:02d}T08:00:20Z", KP, 41, BugcheckCode=0, PowerButtonTimestamp=0, SleepInProgress=0)]


class Case(unittest.TestCase):
    """Builds cases in a temporary store."""

    @classmethod
    def setUpClass(cls):
        cls.enabled, auth.ENABLED = auth.ENABLED, False
        cls.root, store.ROOT = store.ROOT, tempfile.mkdtemp()

    @classmethod
    def tearDownClass(cls):
        auth.ENABLED, store.ROOT = cls.enabled, cls.root

    def case(self, events, cid="c", sources=None):
        events.sort(key=lambda e: e.ts)
        r = engine.analyze(events, catalog.load_config(), sources)
        r["id"], r["case_name"], r["input_paths"] = cid, cid, []
        store.save(cid, r, events)
        server._bases.clear()
        return r


class TestBrief(Case):
    def setUp(self):
        events, sources, _ = parser.load(demo.build(tempfile.mkdtemp()))
        self.r = self.case(events, sources=sources)
        self.b = brief.case(self.r)

    def test_every_number_and_id_is_the_cases_own(self):
        items = self.r["items"]
        hard = [x["id"] for x in items if x["type"] == "hard"]
        self.assertIn(f"{len(hard)} of {self.r['counts']['power_cycles']} power cycles in 6 days", self.b["headline"])
        self.assertTrue(self.b["headline"].endswith("were hard shutdowns."), self.b["headline"])        # a count, no cause
        fail = points(self.b, "failures")
        false, fail = [t for t in fail if t.startswith("**Not a crash**")], [t for t in fail if not t.startswith("**Not a crash**")]
        self.assertEqual(sorted(i for t in fail for i in ids(t)), sorted(hard))              # each failure once
        self.assertEqual([i for t in false for i in ids(t)], [x["id"] for x in self.r["items"] if "next start failed" in x["subtype"]])
        for t in fail:
            self.assertEqual(int(re.match(r"\*\*(\d+) ×\*\*", t).group(1)), len(ids(t)), t)
        why = points(self.b, "before")
        new = why.pop(next(i for i, t in enumerate(why) if t.startswith("**Installed or updated")))      # what was new before the first one: a line of its own
        self.assertEqual(new, "**Installed or updated in the 2 days before the first failure** [T5]: 2026-09 Cumulative Update for Windows 11 (KB5099001) DEMO (19 h before).")
        self.assertEqual(sorted(i for t in why for i in ids(t)), sorted(hard + ["T16"]))     # and what came before it, once; T16: a restart nobody asked for
        self.assertIn("**Samsung drive warnings or errors** [T5, T8]", why[0])
        self.assertIn("None of the 8 normal stops had any.", why[0])
        seen = Counter()
        for x in items:
            if x["id"] in ("T5", "T8"):
                seen.update(x["drive"]["before"]["counts"])
        for label, n in re.findall(r"([A-Za-z/ ]+) ×(\d+)", why[0].split(": ", 1)[1]):       # its counts add up
            self.assertEqual(int(n), {k.lower(): v for k, v in seen.items()}[label.strip().lower()])
        self.assertEqual(self.r["disks"][0]["Model"], re.search(r"\*\*(.+?)\*\*", points(self.b, "drive")[0]).group(1))
        self.assertEqual({i for r in self.b["rows"] for p in r["points"] for i in ids(p["text"])} - {x["id"] for x in items}, set())
        self.assertFalse(re.search(r"\d{4}-\d\d-\d\d|\d\d:\d\d", json.dumps(self.b["rows"])))   # no times: the page has its own zone

    def test_it_says_what_was_logged_not_whose_fault_it_was(self):
        self.assertNotRegex(" ".join(brief.lines(self.b)).lower(), r"likely|possibl|probabl|may have caused|suspect")

    def test_a_hardware_error_is_tied_to_the_drive_only_when_it_names_it(self):
        """T7's WHEA events in the demo case: what the line says is what the events themselves say."""
        t7 = next(x for x in self.r["items"] if x["id"] == "T7")
        named = any(g["highlight"] for g in t7["drive"]["before"]["by_drive"])
        line = next(t for t in points(self.b, "before") if "WHEA" in t)
        self.assertIn("they name the Samsung device." if named else "they name no Samsung device.", line)

    def test_without_the_partition_log_nothing_is_pinned_on_the_drive(self):
        """The demo has a USB disk too. Without the inventory only the events that name the Samsung drive are counted as its own."""
        events, src, _ = parser.load([f for f in demo.build(tempfile.mkdtemp()) if "Partition" not in f])
        r = engine.analyze(events, catalog.load_config(), src)
        b = brief.case(r)
        mine = [e for e in r["storage_events"] if e["state"] != "info" and e["hl"]]
        self.assertTrue(mine and all(e["dev_basis"] == "named in the event" for e in mine))
        first = next(t for t in points(b, "before") if "Samsung drive" in t)
        self.assertIn("first I/O error in a period ×6 in the last 60 s, and 13 more that name another drive or none.", first)
        self.assertTrue(any("16 warnings and errors can't be tied to a drive. The Partition log" in t for t in points(b, "drive")))

    def test_its_rows(self):
        self.assertEqual([r["title"] for r in self.b["rows"]], ["Failures", "Logged before", "The drive", "Log quality"])   # what was found, no to-do list
        self.assertNotIn("check next", " ".join(brief.lines(self.b)).lower())
        self.assertIn("37 records missing from the logs.", points(self.b, "quality"))
        self.assertTrue(any(t.startswith("[T10, T11] can't be judged") for t in points(self.b, "quality")))
        self.assertFalse(any("T1]" in t for t in points(self.b, "quality")))                 # where the log starts is no flaw

    def test_a_quiet_case(self):
        b = brief.case(self.case(day(1) + day(2) + day(3, stop=False)))
        self.assertEqual(b["headline"], "No hard shutdown in 2 days: every one of the 2 stops was orderly.")   # T1, before the log, is no stop of it
        self.assertEqual(points(b, "failures"), ["None: no hard shutdown in the log."])
        self.assertEqual(points(b, "before"), [])
        self.assertEqual([r["key"] for r in b["rows"]], ["failures", "drive"])

    def test_nothing_at_all(self):
        b = brief.case(self.case([ev("2026-01-01T08:00:00Z", "Service Control Manager", 7036)]))
        self.assertEqual(b["headline"], "These logs hold no start or shutdown.")
        self.assertEqual([r["key"] for r in b["rows"]], [])

    def test_another_drive_is_never_called_the_highlighted_one(self):
        part = [ev(f"2026-01-0{d}T08:00:03Z", "Microsoft-Windows-Partition", 1006, chan="Microsoft-Windows-Partition/Diagnostic",
                   DiskNumber=n, Model=m, SerialNumber=s) for d in (1, 2) for n, m, s in ((0, "SAMSUNG MZVL21T0HCLR-00B00", "S1"), (1, "WDC WD10SPZX", "W1"))]
        bad = [ev(f"2026-01-01T18:59:{s:02d}Z", DISK, 153, level=3, param1=r"\Device\Harddisk1\DR1") for s in (20, 30, 40)]
        r = self.case(day(1, stop=False) + part + bad + day(2, stop=False) + unclean(2))
        b = brief.case(r)
        self.assertIn("**Another drive's warnings or errors** ", points(b, "before")[0])
        self.assertNotIn("Samsung", b["headline"])
        self.assertIn("No warning or error on the Samsung drive in the whole log, 3 more on other drives", points(b, "drive")[1])

    def test_long_lists_are_counted_not_listed(self):
        r = self.case(winsim.PC(5).live(400).events)
        b = brief.case(r)
        n = sum(1 for x in r["items"] if x["type"] == "hard")
        for key in ("failures", "before"):
            total = 0
            for t in [t for t in points(b, key) if not t.startswith("**Not a crash**")]:
                more = re.search(r"\] and ([\d,]+) more", t)
                total += len(ids(t)) + (int(more.group(1).replace(",", "")) if more else 0)
                rest = re.match(r"\*\*(\d+)\*\* more, of", t)
                total += int(rest.group(1)) if rest else 0
                self.assertLessEqual(len(ids(t)), brief.SHOW)
            self.assertEqual(total, n, key)
        self.assertLessEqual(sum(len(x["points"]) for x in b["rows"]), 22)

    def test_a_case_from_an_older_version(self):
        old = copy.deepcopy(self.r)
        for x in old["items"]:
            for k in ("off_ts", "off_basis", "reached", "confidence_why", "confidence_ok", "confidence_short", "boot_logged"):
                x.pop(k, None)
        for k in ("boot_check", "filtered", "cut_files", "unreadable_files", "other_computers"):
            old["integrity"].pop(k, None)
        b = brief.case(old)
        self.assertEqual(b["headline"], self.b["headline"])
        self.assertEqual(points(b, "failures"), points(self.b, "failures"))
        view = server.compare_view("c", old)["view"]
        self.assertEqual((view["fail"]["id"], view["pass"]["id"]), ("T8", "T4"))


class TestCompare(Case):
    def demo(self):
        events, sources, _ = parser.load(demo.build(tempfile.mkdtemp()))
        return self.case(events, sources=sources), events

    def check(self, r, events, v, cid="c"):
        """What must hold for any pair: the events are the case's own, inside each side's own stretch, and every count of
        "only" is what counting the raw events gives."""
        by, hv = {x["id"]: x for x in r["items"]}, r["highlight_vendor"]
        w = v["window_s"]
        for side in ("fail", "pass"):
            s = v[side]
            off, on = compare.times(by[s["id"]])
            since, until, _ = compare._edges(by[s["id"]])
            for part, anchor, lo, hi in (("before", off, max(off - w, since), off + compare.SLACK_S), ("after", on, on, min(on + w, max(until, on)))):
                got = {e["idx"] for e in s[part]}
                want = {e.idx for e in events if lo - 0.001 <= e.ts <= hi + 0.001} if anchor is not None else set()
                if part == "before" and on is not None and on <= off + compare.SLACK_S:
                    want = {i for i in want if events[i].ts < on}
                if len(want) <= compare.LISTED:      # times are kept to the millisecond: one right on an edge may fall either way
                    edge = {i for i in got ^ want if min(abs(events[i].ts - lo), abs(events[i].ts - hi)) < 0.002}
                    self.assertEqual(got - edge, want - edge, (s["id"], part))
                for e in s[part]:
                    self.assertAlmostEqual(e["off"], events[e["idx"]].ts - anchor, delta=0.06)
        logged = {e.idx for e in events}
        self.check_questions(v, by, logged)
        for row in v["steps"]:
            for side in ("fail", "pass"):
                self.assertTrue(row[side]["text"], row)
                self.assertTrue(row[side].get("idx") is None or row[side]["idx"] in logged)
        self.assertTrue(v["answer"] and v["answer"].count("**") % 2 == 0, v["answer"])
        f = by[v["fail"]["id"]]
        for x in v["only"]:
            def is_it(e, x=x):
                hl = ((e.storage or {}).get("device") or {}).get("hl") or ""
                return (e.provider, e.eid) == (x["provider"], x["eid"]) and (hl in ("yes", "probably")) == (x["hl"] in ("yes", "probably"))
            n = {}
            for it in r["items"]:
                off = compare.times(it)[0]
                if off is not None:
                    lo = max(off - w, compare._edges(it)[0])
                    n[it["id"]] = sum(1 for e in events if lo - 0.001 <= e.ts <= off + compare.SLACK_S and is_it(e))
            self.assertEqual(x["n"], n[f["id"]], x)
            self.assertEqual(n[v["pass"]["id"]], 0, x)
            self.assertEqual(x["failed"], sum(1 for i, k in n.items() if k and by[i]["type"] == "hard"), x)
            kind = (lambda it: it["type"] == "sleep") if v["kind"].startswith("sleeps") else (lambda it: it["type"] in ("shutdown", "restart"))
            self.assertEqual(x["passed"], sum(1 for i, k in n.items() if k and kind(by[i]) and compare.is_passed(by[i])), x)

    def check_questions(self, v, by, logged):
        """The four questions: "Yes" only when the log shows it was good, "No" only with an event or the verdict behind it."""
        self.assertEqual(len(v["questions"]), 4)
        for n, row in enumerate(v["questions"]):
            self.assertTrue(row["q"].endswith("?"), row)
            for side in ("fail", "pass"):
                a, it = row[side], by[v[side]["id"]]
                self.assertIn(a["ok"], (True, False, None))
                self.assertTrue(a["text"].strip() and "None" not in a["text"] and "{" not in a["text"] and a["text"].endswith("."), a)
                self.assertNotRegex(a["text"], r"(?i)\b(likely|possibly|probably|maybe|perhaps)\b")
                self.assertTrue(a.get("idx") is None or a["idx"] in logged, a)
                pre = it["drive"].get("before") or {}
                if n == 0:        # the one that failed never "shut down properly", the one that passed always did
                    self.assertEqual(a["ok"], True if side == "pass" else None if it["type"] == "unknown" else False, (it["id"], a))
                elif n == 1:      # the drive, as its own list has it
                    want = None if pre.get("state") in (None, "no data") else not pre.get("counts")
                    self.assertEqual(a["ok"], want, (it["id"], a))
                    if a["ok"] is False:
                        self.assertIn(str(sum(pre["counts"].values())), a["text"])
                elif n == 2:
                    bad = [e for e in v[side]["before"] if e["kind"] == "app" and e["state"] not in (None, "info")]
                    if a["ok"] is False:
                        self.assertTrue(bad or v[side]["cut"][0], a)

    def test_the_demo_every_failure(self):
        r, events = self.demo()
        first = server.compare_view("c", r)
        self.assertEqual(first["pair"], ["T8", "T4"])
        self.assertIn("The Samsung drive was in trouble before T8 and quiet before T4", first["view"]["answer"])
        self.assertIn("before **2 of 6** hard shutdowns and **0 of 8** normal stops", first["view"]["pattern"])
        self.assertEqual({"failed": 6, "passed": 8}, first["view"]["of"])
        for f in first["failed"]:
            self.check(r, events, server.compare_view("c", r, f)["view"])
        v = server.compare_view("c", r, "T5", "T2")["view"]                    # any other pair
        self.assertEqual((v["fail"]["id"], v["pass"]["id"]), ("T5", "T2"))
        self.check(r, events, v)
        steps = {x["label"]: x for x in v["steps"]}
        self.assertEqual(steps["Windows stopped (13)"]["fail"]["text"], "not logged")
        self.assertTrue(steps["Windows stopped (13)"]["differ"])
        self.assertFalse(steps["Running for"]["differ"])
        self.assertIn("RuntimeBroker.exe", steps["Shutdown asked for (1074)"]["pass"]["text"])

    def test_a_normal_shutdown_that_41_calls_unclean(self):
        """The one that passed only had its next Fast Startup fail: its 41 and 6008 are not told as a failure of its own."""
        r, events = self.demo()
        v = server.compare_view("c", r, "T5", "T14")["view"]
        self.check(r, events, v)
        row = next(x for x in v["steps"] if x["label"] == "The next start reports")
        self.assertEqual((row["pass"]["text"], row["pass"]["bad"], row["differ"]), ("Only that its Fast Startup failed (41, 6008)", False, True))
        start = next(x for x in v["questions"] if x["q"] == "Was the next start clean?")
        self.assertEqual((start["pass"]["ok"], start["pass"]["text"]), (True, "Only that its Fast Startup failed (41, 6008)."))
        self.assertEqual((start["fail"]["ok"], "41, 6008" in start["fail"]["text"]), (False, True))

    def test_what_both_had_is_no_difference(self):
        """An app hung before the failure: said to set the two apart only when none hung before the one that passed."""
        hang = lambda d, at: ev(f"2026-01-{d:02d}T17:5{at}:00Z", APP, 1002, chan="Application", level=2, param1="x.exe", AppName="x.exe")  # noqa: E731
        for both in (False, True):
            evs = day(5, *([hang(5, 8)] if both else [])) + day(6, hang(6, 9), stop=False) + boot("2026-01-07T08:00:00Z") + unclean(7)
            r = self.case(evs)
            f = next(x for x in r["items"] if x["type"] == "hard")
            self.assertEqual(f["software"]["trigger"], "hang")
            v = server.compare_view("c", r, f["id"], "T2")["view"]
            self.assertEqual("Apps or services hung" in v["answer"], not both, v["answer"])
            self.assertEqual("not before T2" in v["answer"], not both, v["answer"])

    def test_a_failed_sleep_is_set_beside_one_that_woke(self):
        r, _ = self.demo()
        v = server.compare_view("c", r, "T9")["view"]
        self.assertEqual(v["pass"]["id"], "S1")
        self.assertEqual(v["answer"], "**T9 never woke from sleep**; S1 did.")
        self.assertEqual(v["kind"], "sleeps that woke")
        woke = next(x for x in v["steps"] if x["label"] == "Woke up")
        self.assertEqual((woke["fail"]["text"], woke["differ"]), ("never", True))

    def test_a_restart_that_hung_is_set_beside_one_that_finished(self):
        hung = req("2026-01-03T17:59:40Z", "TrustedInstaller.exe", "0x80020003", kind="restart")
        again = boot("2026-01-01T18:00:40Z") + [ev("2026-01-01T20:59:58Z", EL, 6006), ev("2026-01-01T21:00:00Z", KG, 13)]
        r = self.case(day(1, kind="restart") + again + day(2) + day(3, hung, stop=False) + day(4) + unclean(4))
        f = next(x for x in r["items"] if x["type"] == "hard")
        v = server.compare_view("c", r, f["id"])["view"]
        p = next(x for x in r["items"] if x["id"] == v["pass"]["id"])
        self.assertEqual(p["type"], "restart")
        self.assertIn(f"**{f['id']} hung on the way down**; {p['id']} went through every step.", v["answer"])
        down = v["questions"][0]
        self.assertIn("got as far as “Shutdown asked for (1074)”, then stopped logging", down["fail"]["text"])
        self.assertTrue(down["pass"]["ok"])

    def test_nothing_to_tell_them_apart_is_said(self):
        r = self.case(day(1) + day(2, stop=False) + day(3) + unclean(3))
        v = server.compare_view("c", r)["view"]
        self.assertIn("Nothing was logged before T3 that sets it apart from T2", v["answer"])
        self.assertIn("It went off with no warning in the log", v["answer"])
        self.assertEqual([x["fail"]["ok"] for x in v["questions"]], [False, True, True, False])
        self.assertEqual((v["only"], v["pattern"]), ([], ""))

    def test_a_drive_in_trouble_before_both(self):
        bad = lambda d, n: [ev(f"2026-01-{d:02d}T17:59:{s:02d}Z", DISK, 153, level=3) for s in range(20, 20 + n)]   # noqa: E731
        r = self.case(day(1, *bad(1, 2)) + day(2, *bad(2, 5), ev("2026-01-02T17:59:55Z", "Service Control Manager", 7036), stop=False)
                      + day(3) + unclean(3))
        v = server.compare_view("c", r)["view"]
        self.assertIn("**Both had drive problems**, so those alone don't explain T3.", v["answer"])
        self.assertEqual(v["only"], [])

    def test_no_failure_or_nothing_that_passed(self):
        r = self.case(day(1) + day(2))
        got = server.compare_view("c", r)
        self.assertEqual((got["view"], got["failed"], got["pair"]), (None, [], None))
        r = self.case(day(1, stop=False) + day(2, stop=False) + unclean(2))
        got = server.compare_view("c", r)
        self.assertEqual((got["view"], got["passed"], len(got["failed"])), (None, [], 1))

    def test_thousands_of_mixed_power_cycles(self):
        """Simulated PCs, also with events and records missing: every failure compares, and what is said holds."""
        for seed, miss in ((3, 0.0), (4, 0.05)):
            events = winsim.PC(seed, miss=miss).live(300).numbered()
            r = self.case(events)
            got = server.compare_view("c", r)
            self.assertGreater(len(got["failed"]), 60)
            for f in got["failed"][:: 6]:
                self.check(r, events, server.compare_view("c", r, f)["view"])

    def test_the_routes(self):
        self.demo()
        h = ThreadingHTTPServer(("127.0.0.1", 0), type("Quiet", (server.Handler,), {"log_message": lambda *a: None}))
        threading.Thread(target=h.serve_forever, daemon=True).start()
        self.addCleanup(h.server_close)
        self.addCleanup(h.shutdown)

        def get(path):
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{h.server_address[1]}/api/cases/{path}") as a:
                    return a.status, json.loads(a.read())
            except urllib.error.HTTPError as e:
                return e.code, json.loads(e.read())

        self.assertTrue(get("c/brief")[1]["headline"].startswith("6 of 17 power cycles"))
        self.assertEqual(get("c/compare")[1]["view"]["fail"]["id"], "T8")
        self.assertEqual(get("c/compare?fail=T5&pass=T3")[1]["view"]["pass"]["id"], "T3")
        self.assertEqual(get("c/compare?fail=T2&pass=T3"), (400, {"error": "T2 is not a failed power cycle of this case"}))
        self.assertEqual(get("c/compare?fail=T5&pass=T7"), (400, {"error": "T7 is not a power cycle of this case that passed"}))
        self.assertEqual(get("nope/brief")[0], 404)
        self.assertEqual(get("..%2f..%2fetc/brief")[0], 400)


if __name__ == "__main__":
    unittest.main()
