"""Any event that goes with the failures (lens/patterns.py), whatever Windows calls it and however long before: found without a rule for
it, and never by chance, by a longer session, or because it is what a crash leaves behind. And a power cycle's times and a drive's card.
Run with:  python -m unittest discover -s tests -v"""
import os
import random
import re
import shutil
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import winsim  # noqa: E402
from lens import ai_tasks, brief, catalog, engine, issues, known, learning, patterns, report, server, store  # noqa: E402
from test_compare import Case, points, unclean  # noqa: E402
from test_engine import EL, KG, KP, SAMSUNG, app, boot, ev, hard_cycle, inv, req, run, transitions  # noqa: E402
from test_issues import GUESS, low_memory, wer  # noqa: E402


def at(d, t):
    return f"2026-01-{d:02d}T{t}Z"


def history(ends, before=lambda d, end: [], hours=4, after=lambda d: []):
    """One session a day from 08:00. ends: "h" (a hard shutdown) or "n" (a normal stop) for each day; hours: how long a session runs, or
    a function of its end. before(day, end): what it logs; after(day): what it logs because the one before it was a hard shutdown."""
    out = []
    for d, end in enumerate(ends, 1):
        h = 8 + (hours(end) if callable(hours) else hours)
        out += boot(at(d, "08:00:00")) + list(before(d, end))
        out += [ev(at(d, f"{x:02d}:{m:02d}:00"), "Service Control Manager", 7040) for x in range(8, h) for m in (20, 50)]
        out += [app(at(d, f"{x:02d}:15:00"), "SecurityCenter", 1, level=4) for x in range(8, h)] + [app(at(d, "08:00:00"), "SecurityCenter", 1, level=4)]
        if end == "h":
            out.append(ev(at(d, f"{h:02d}:00:00"), "Service Control Manager", 7036))
        else:
            out += [req(at(d, f"{h - 1:02d}:59:40"), "RuntimeBroker.exe", "0x0", kind="power off"), ev(at(d, f"{h - 1:02d}:59:58"), EL, 6006), ev(at(d, f"{h:02d}:00:00"), KG, 13)]
        if d > 1 and ends[d - 2] == "h":
            out += unclean(d) + list(after(d))
    out += boot(at(len(ends) + 1, "08:00:00")) + [app(at(len(ends) + 1, "08:00:00"), "SecurityCenter", 1, level=4)] + (unclean(len(ends) + 1) if ends[-1] == "h" else [])
    return sorted(out, key=lambda e: e.ts)


def failed(r):
    return [t for t in r["items"] if t["type"] == "hard"]


MIXED = "nhnnhnnhnnhnnnnn"        # 4 hard shutdowns, 12 normal stops


class Unknown(unittest.TestCase):
    """A problem that nobody told LENS about."""

    def test_whatever_windows_calls_it_and_however_long_before(self):
        own = "OemDock/Operational"
        for name, make in {
            "OemDockService 300": lambda d: ev(at(d, "11:20:00"), "OemDockService", 300, level=4),            # information, 40 min before
            "OemDockService 412": lambda d: ev(at(d, "09:30:00"), "OemDockService", 412, level=3),            # a warning, 2 h before
            "Service installed": lambda d: ev(at(d, "11:58:00"), "Service Control Manager", 7045, level=4),
            "Error report NEW_DIAG_77: x.exe": lambda d: wer(at(d, "09:30:00"), "NEW_DIAG_77", "x.exe"),      # a report LENS has never seen
            "OemDock 7": lambda d: ev(at(d, "11:20:00"), "OemDock", 7, chan=own, level=4),                    # in a log of its own
        }.items():
            r = run(history(MIXED, lambda d, end: [ev(at(d, "08:00:00"), "OemDock", 1, chan=own)] + ([make(d)] if end == "h" else []))
                    + [ev(at(len(MIXED) + 1, "08:00:00"), "OemDock", 1, chan=own)])
            for t in failed(r):
                self.assertEqual([(x["name"], x["pattern"], x["hard"][0], x["ok"][0]) for x in t["issues"]], [(name, True, 4, 0)], name)
                self.assertIn(f"{name}, ", t["claim"]["text"])
                self.assertIn("was logged before all 4 hard shutdowns and none of the 12 normal stops", t["claim"]["text"])
                self.assertEqual((t["claim"]["to"], t["claim"]["issue"], t["claim"]["cause"]), ("open", "", "unknown"))      # it decides nothing by itself
                self.assertEqual(GUESS.findall(" ".join(map(str, t["claim"].values()))), [])
            self.assertEqual(r["issues"][0]["at"], [t["id"] for t in failed(r)])
            self.assertTrue(any(p.startswith(f"**{name}**") for p in points(brief.case(r), "before")))
        self.assertEqual([t["issues"] for t in transitions(r) if t["type"] == "shutdown"], [[]] * 12)      # a stop somebody asked for has none

    def test_the_drives_own_warnings_half_an_hour_before(self):
        """The drive's window is the last 60 s. What it logged earlier is told all the same: as a pattern, or for a single failure."""
        bad = lambda d, end: [ev(at(d, "11:30:00"), "disk", 153, level=3)] if end == "h" else []     # noqa: E731
        r = run(history(MIXED, bad))
        t = failed(r)[0]
        self.assertEqual((t["issues"][0]["kind"], t["issues"][0]["pattern"], t["claim"]["to"]), ("drive", True, "open"))
        self.assertIn("I/O retried, 30 min before it went off, was logged before all 4 hard shutdowns", t["claim"]["text"])
        r = run(history("nnnhnn", bad))
        t = failed(r)[0]
        self.assertEqual(([x["name"] for x in t["issues"]], [x["name"] for x in t["others"]]), ([], ["I/O retried"]))
        self.assertIn("Earlier in that session: I/O retried (it names no drive), 30 min before it went off.", t["claim"]["text"])
        self.assertIn("SMART", t["claim"]["open"])
        self.assertIn(f"**Earlier in the session: I/O retried (it names no drive)** [{t['id']}]: 30 min before it went off, and in no session with a normal stop.",
                      points(brief.case(r), "before"))

    def test_of_which_drive_it_was(self):
        """Another maker's disk is no matter for the claim: it is told of only where there is nothing else, and by its name."""
        wd = {**SAMSUNG, "Vendor": "", "Model": "WDC WD10-X", "SerialNumber": "WD1", "BusType": "7"}
        both = lambda d: [inv(at(d, "08:00:03"), 0, SAMSUNG), inv(at(d, "08:00:04"), 1, wd)]     # noqa: E731
        retry = lambda d, n: ev(at(d, "11:20:00"), "disk", 153, level=3, param1=f"\\Device\\Harddisk{n}\\DR{n}")     # noqa: E731
        said = lambda *ns: failed(run(history("nnnhnn", lambda d, end: both(d) + ([retry(d, n) for n in ns] if end == "h" else []))))[0]["claim"]     # noqa: E731
        self.assertTrue(said(0)["text"].endswith("Earlier in that session: I/O retried, 40 min before it went off."))
        self.assertEqual(said(0, 1), said(0))
        self.assertTrue(said(1)["text"].endswith("Earlier in that session: I/O retried on WDC WD10-X, 40 min before it went off."))
        self.assertIn("A power cut and a system drive that stops answering look the same", said(1)["open"])

    def test_the_drives_warnings_are_told_without_normal_stops_too(self):
        """Nothing to compare with, and hours before: still nobody may read that the drive had logged nothing."""
        for ends, hours in (("hn", 4), ("nh", 4), ("nnnh", lambda end: 9 if end == "h" else 1)):
            t = failed(run(history(ends, lambda d, end: [ev(at(d, "08:20:00"), "disk", 153, level=3)] if end == "h" else [], hours)))
            self.assertEqual([[x["name"] for x in x_["others"]] for x_ in t], [["I/O retried"]] * len(t), ends)
            self.assertTrue(all("Earlier in that session: I/O retried" in x["claim"]["text"] for x in t), ends)

    def test_what_comes_before_normal_stops_too(self):
        """A warning in every session: said to be so, not that nothing was logged."""
        r = run(history("nnnhnn", lambda d, end: [ev(at(d, "11:58:00"), "OtherTool", 9, level=3)]))
        self.assertIn("The other warnings and errors right before it come before the normal stops too.", failed(r)[0]["claim"]["text"])
        r = run(history("nnnhnn"))
        self.assertEqual(failed(r)[0]["claim"]["text"], "No warning or error was logged right before it, by the drive or by Windows.")

    def test_it_is_told_where_the_log_points_away_from_the_drive(self):
        r = run(history("nnnhnn", lambda d, end: [inv(at(d, "08:00:03"), 0, SAMSUNG)] + ([ev(at(d, "11:20:00"), "disk", 153, level=3), low_memory(at(d, "11:55:00"), ("game.exe", 20))] if end == "h" else [])))
        c = failed(r)[0]["claim"]
        self.assertEqual(c["to"], "away")
        self.assertIn("Earlier in that session: I/O retried, 40 min before it went off.", c["text"])

    def test_what_lens_has_a_rule_for_decides_only_from_close_by(self):
        """A display driver that stopped an hour before every failure goes with them, but does not point away from the drive."""
        r = run(history(MIXED, lambda d, end: [ev(at(d, "11:00:00"), "Display", 4101, level=3, param1="nvlddmkm")] if end == "h" else []))
        t = failed(r)[0]
        self.assertEqual((t["issues"][0]["name"], t["issues"][0]["pattern"], t["claim"]["to"]), ("Display driver stopped responding: nvlddmkm", True, "open"))

    def test_one_of_each_provider(self):
        r = run(history(MIXED, lambda d, end: [ev(at(d, "11:20:00"), p, 10 + i) for p in ("A", "B", "C", "D") for i in range(6)] if end == "h" else []))
        for t in failed(r):
            self.assertEqual([x["provider"] for x in t["issues"]], ["A", "B", "C"])

    def test_one_failure_is_too_few(self):
        r = run(history("nnnnnhnnnnnn", lambda d, end: [ev(at(d, "11:20:00"), "OemDockService", 300)] if end == "h" else []))
        t = failed(r)[0]
        self.assertEqual((t["issues"], t["others"], [x["name"] for x in t["more"]]), ([], [], ["OemDockService 300"]))
        self.assertFalse(r["compared"]["enough"])
        self.assertIn("**Too few to compare:** these logs hold too few hard shutdowns or normal stops to tell which other events go with the failures.", points(brief.case(r), "before"))

    def test_nothing_goes_with_the_failures(self):
        r = run(history(MIXED))
        self.assertEqual((r["compared"]["enough"], r["compared"]["found"], r["compared"]["hard"], r["compared"]["ok"]), (True, 0, 4, 12))
        self.assertTrue(any(p.startswith("**Nothing else goes with the failures:** LENS compared ") for p in points(brief.case(r), "before")))

    def test_logs_with_nothing_to_compare(self):
        for evs in ([], boot(at(1, "08:00:00")), [ev(at(1, "08:00:00"), "X", 1)], hard_cycle()):
            r = run(sorted(evs, key=lambda e: e.ts))
            self.assertEqual((r["compared"]["found"], r["compared"]["enough"]), (0, False))
            self.assertTrue(brief.lines(brief.case(r)))


class Honest(unittest.TestCase):
    """What looks like a sign and is none."""

    def names(self, r):
        return {x["name"] for t in r["items"] for x in t.get("issues") or []}

    def test_what_a_crash_leaves_behind(self):
        """Ten failures in a row: what Windows logs because of the last one comes before the next one too."""
        r = run(history("n" * 9 + "h" * 9 + "n" * 9, after=lambda d: [ev(at(d, "08:40:00"), "CrashUploader", 5)]))
        self.assertEqual(self.names(r), set())

    def test_the_first_minutes_after_a_start(self):
        r = run(history(MIXED, lambda d, end: [ev(at(d, "08:05:00"), "Starter", 5)] if end == "h" else []))
        self.assertEqual(self.names(r), set())

    def test_a_session_that_ran_longer(self):
        """The PC runs 13 h before a failure and 3 h before a normal stop: what it logs once every eight hours is no sign."""
        r = run(history(MIXED, lambda d, end: [ev(at(d, "16:30:00"), "Daily", 5)] if end == "h" else [], hours=lambda end: 13 if end == "h" else 3))
        self.assertEqual(self.names(r), set())

    def test_what_is_said_counts_the_whole_session(self):
        """The event was logged in the five long ones of the twelve normal sessions too (l), only earlier than the time that is compared:
        "none of the normal stops" would be untrue, and it is no sign."""
        early = lambda d, end: [ev(at(d, "11:20:00" if end == "h" else "09:00:00"), "Tool", 5)] if end in "hl" else []     # noqa: E731
        r = run(history("nhlnhlnhlnhlnlnn", early, hours=lambda end: {"h": 4, "n": 3, "l": 12}[end]))
        self.assertEqual((r["counts"]["hard"], r["counts"]["shutdown"]), (4, 12))
        self.assertEqual(self.names(r), set())

    def test_a_log_that_does_not_go_back_as_far(self):
        """The tool's own log begins on day 9: before that nobody can say that the event was missing."""
        own = "OemDock/Operational"
        r = run(history("nnnnnnnnnnnhnhhh", lambda d, end: [ev(at(d, "11:20:00"), "OemDock", 7, chan=own), ev(at(d, "08:00:00"), "OemDock", 1, chan=own)] if d > 11 else []))
        self.assertEqual(self.names(r), set())

    def test_normal_stops_with_records_missing(self):
        """Every normal stop has lost records from the System log: they do not count as stops without the event."""
        evs = history(MIXED, lambda d, end: [ev(at(d, "11:20:00"), "OemDockService", 300)] if end == "h" else [])
        n = 0
        for e in evs:
            if e.channel == "System":
                n += 1
                if e.eid == 7040 and e.time.hour == 9 and MIXED[e.time.day - 1] == "n":
                    n += 5
                e.rid = n
        r = run(evs)
        self.assertEqual((len(r["integrity"]["record_gaps"]) >= 12, self.names(r)), (True, set()))

    def test_chance_on_simulated_pcs(self):
        """Forty simulated PCs with 120 kinds of event that mean nothing: chance brings one up in fewer than one PC in twenty. The one event
        that does come before their hard shutdowns is found on every PC that has enough of them."""
        cfg, wrong, found, could = catalog.load_config(), 0, 0, 0
        for seed in range(1, 41):
            evs, r = winsim.PC(seed, busy_s=3600).live(45).numbered(), random.Random(seed)
            cycles = [t for t in transitions(engine.analyze(evs, cfg)) if t.get("off_ts") and t["start_time"]]
            for t in cycles:
                start = engine._try_time(t["start_time"]).timestamp()
                evs += [ev(winsim.z(start + r.random() * (t["off_ts"] - start - 2)), f"P{i % 30}", 100 + i) for i in range(120) if r.random() < (i + 1) / 125 and t["off_ts"] - start > 5]
                if t["type"] == "hard" and t["off_ts"] - start > 1500:
                    evs.append(ev(winsim.z(t["off_ts"] - 700), "OemThing", 900))
            for e in evs:
                e.rid = None
            res = engine.analyze(evs, cfg)
            names = {x["name"] for t in res["items"] for x in t.get("issues") or [] if x.get("pattern")}
            wrong += bool(names - {"OemThing 900"})
            could += res["compared"]["enough"]
            found += res["compared"]["enough"] and "OemThing 900" in names
        self.assertLessEqual(wrong, 2)
        self.assertGreater(could, 25)
        self.assertEqual(found, could)

    def test_the_test_itself(self):
        """Fisher's exact test, by hand: 4 of 4 against 0 of 12 is one table in 1,820."""
        self.assertAlmostEqual(patterns.chance(4, 4, 0, 12), 1 / 1820)
        self.assertAlmostEqual(patterns.chance(0, 4, 3, 12), 1.0)
        self.assertAlmostEqual(patterns.chance(3, 4, 1, 12), (4 * 12 + 1) / 1820)


class Team(Case):
    """What one case shows, or an engineer says, helps the next one."""

    def setUp(self):
        store.ROOT = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, store.ROOT, True)

    def pc(self, cid, ends, name, extra=lambda d, end: []):
        evs = history(ends, lambda d, end: ([ev(at(d, "11:20:00"), "OemDockService", 300, State="retry")] if end == "h" else []) + extra(d, end))
        for e in evs:
            e.computer = name
        return self.case(evs, cid)

    def hard(self, cid):
        return next(t for t in known.load(cid)["items"] if t["type"] == "hard")

    def test_a_single_failure_is_named_once_another_pc_has_shown_it(self):
        self.pc("one", "nnnnnhnn", "PC-1")
        self.assertEqual(self.hard("one")["issues"], [])
        self.assertNotIn("more", self.hard("one"))                      # kept for this, not sent to the page
        self.pc("many", MIXED, "PC-2")
        t = self.hard("one")
        self.assertEqual([(x["name"], x["pattern"], x["seen"]["pcs"]) for x in t["issues"]], [("OemDockService 300", True, 1)])
        self.assertEqual(t["claim"]["to"], "open")
        self.assertIn("was logged before the one hard shutdown and none of the 7 normal stops, and goes with the hard shutdowns of 1 other PC.", t["claim"]["text"])
        r = known.load("one")
        self.assertEqual([(x["name"], x["at"]) for x in r["issues"]], [("OemDockService 300", [t["id"]])])
        self.assertTrue(any("**OemDockService 300**" in p and "1 other PC" in p for p in points(brief.case(r), "before")))
        self.assertIn("OemDockService 300, 40 min before it went off, before the one hard shutdown and none of the 7 normal stops", report.to_html(r).decode())

    def test_another_failure_of_the_same_pc_is_no_second_witness(self):
        self.pc("one", "nnnnnhnn", "PC-1")
        self.pc("many", MIXED, "PC-1")
        self.assertEqual(self.hard("one")["issues"], [])

    def test_an_engineers_name_for_an_information_event(self):
        self.pc("many", MIXED, "PC-1")
        self.pc("one", "nnnnnhnn", "PC-1")
        key = self.hard("many")["issues"][0]["key"]
        known.name(key, "OemDockService 300", "Dock firmware bug", "DOCK-9", "software", "Ana", user="ana")
        for cid in ("many", "one"):
            t = self.hard(cid)
            self.assertEqual((t["issues"][0]["team"]["name"], t["claim"]["to"], t["claim"]["issue"]), ("Dock firmware bug", "away", key))      # it is software, they say
            self.assertIn("The team knows it as Dock firmware bug (DOCK-9).", t["claim"]["text"])

    def test_the_summary_of_a_case_from_before(self):
        """A case counted by an earlier LENS has five fields a line."""
        self.pc("one", "nnnnnhnn", "PC-1")
        with mock.patch.object(store, "tallies", lambda: [({"id": "old", "computer": "PC-9", "name": "Old", "demo": False}, [["event|oemdockservice|300", "x", 2, 0, True]])]):
            self.assertEqual(known.elsewhere("one", "PC-1"), {"event|oemdockservice|300": {"pcs": 1, "cases": [{"id": "old", "name": "Old"}]}})
            self.assertEqual(self.hard("one")["issues"], [])

    def test_the_ai_reads_what_windows_wrote(self):
        self.pc("many", MIXED, "PC-1")
        r = known.load("many")
        t = next(t for t in r["items"] if t["type"] == "hard")
        q = ai_tasks.review(r, t["id"], True, [], server._others("many", t))
        line = next(x for x in q["prompt"].splitlines() if "OemDockService 300" in x and x.startswith("E"))
        self.assertIn("retry", line)
        self.assertIn("before all 4 hard shutdowns and none of the 12 normal stops", q["prompt"])

    def test_the_ai_is_asked_what_it_means(self):
        """The learning loop asks about information too, once it goes with the failures; a warning that does not comes after it."""
        self.pc("many", MIXED, "PC-1", lambda d, end: [ev(at(d, "11:00:00"), "OtherTool", 9, level=3)])
        goes = learning._goes(store.load_result("many"))
        self.assertEqual(goes, {"oemdockservice|300"})
        self.assertEqual([k for _, k, _ in learning._open_types("many", goes)], ["oemdockservice|300", "othertool|9"])
        self.assertEqual([k for _, k, _ in learning._open_types("many")], ["othertool|9"])
        n = learning.count(learning.pool(), "oemdockservice|300", "far")
        status, why = learning.judge({"agree": True, "severity": "warning", "group": "app"}, n, False)
        self.assertEqual((status, GUESS.findall(why)), ("noted", []))
        self.assertIn("information", why)


class Card(unittest.TestCase):
    """The panel's times and the drive's card."""

    def test_when_it_was_started_and_when_it_went_off(self):
        r = run(history("nhn"))
        t = {x["id"]: x for x in transitions(r)}
        self.assertEqual([(t[k]["start_time"], t[k]["time"][:19], t[k]["boot_time"][:19]) for k in ("T3",)],
                         [(t["T2"]["boot_time"], "2026-01-02T12:00:00", "2026-01-03T08:00:00")])
        self.assertEqual((t["T1"]["start_time"], t["T1"]["off_ts"], t["T2"]["start_time"]), (None, None, t["T1"]["boot_time"]))
        rows = lambda k: re.findall(r"<span><i>([^<]+)</i> ([^<]*)</span>", report._detail_html(t[k], r, 0, "UTC"))     # noqa: E731
        self.assertEqual(rows("T3")[:4], [("Started", "2026-01-02 08:00:00"), ("Went off", "2026-01-02 12:00:00"), ("Clean stop logged", "none"),
                                          ("Off for", t["T3"]["gap"])])
        self.assertNotIn("Next start", dict(rows("T3")))
        self.assertEqual(rows("T1")[:4], [("Started", "before the log begins"), ("Went off", "before the log begins"), ("Clean stop logged", "none"),
                                          ("Off for", "not in the log")])
        self.assertIn("2026-01-02 08:00:00 UTC &middot;", report._detail_html(t["T3"], r, 0, "UTC"))        # under its title: the start
        self.assertIn("before the log begins &middot;", report._detail_html(t["T1"], r, 0, "UTC"))
        page = "".join(report._cycles_html(r, 60, "UTC+01:00"))                # and in the list
        self.assertIn("<td class='cid'>T3</td><td>2026-01-02 09:00:00</td>", page)
        self.assertIn("<td class='cid'>T1</td><td>before the log begins</td>", page)

    def test_a_sleep_too(self):
        r = run(sorted(hard_cycle([ev("2026-01-01T09:00:00Z", KP, 42, TargetState=4), ev("2026-01-01T09:30:00Z", KP, 107)]), key=lambda e: e.ts))
        s = next(x for x in r["items"] if x["type"] == "sleep")
        self.assertEqual(s["start_time"], next(x for x in transitions(r))["boot_time"])
        self.assertEqual(report._when(s), "2026-01-01 09:00:00")         # its own start: when it went to sleep

    def test_a_case_from_before_gets_them_when_it_is_opened(self):
        r = run(history("nhn"))
        want = [x["start_time"] for x in r["items"]]
        for x in r["items"]:
            del x["start_time"]
        r["disks"] = [{"Model": "X", "AdapterSerialNumber": "1", "FirmwareSlotCount": "3", "FirmwareSupportsUpgrade": "true", "Revision": "7"}]
        engine.upgrade(r)
        self.assertEqual(([x["start_time"] for x in r["items"]], r["disks"]), (want, [{"Model": "X", "Revision": "7"}]))
        engine.upgrade({"items": [{"subtype": "x"}]})              # and one without either

    def test_what_nobody_asks_of_a_drive(self):
        more = {"AdapterSerialNumber": "S6DEMO0001", "FirmwareSlotCount": 3, "FirmwareSupportsUpgrade": "true", "Revision": "GXA7801Q"}
        r = run(hard_cycle([inv("2026-01-01T08:00:03Z", 0, {**SAMSUNG, **more})]))
        self.assertEqual((sorted(r["disks"][0]), r["disks"][0]["SerialNumber"], r["disks"][0]["Revision"]),
                         (["BusType", "DiskNumber", "Model", "Revision", "SerialNumber", "Vendor", "first_seen", "highlight", "source"], "S6DEMO0001", "GXA7801Q"))


if __name__ == "__main__":
    unittest.main()
