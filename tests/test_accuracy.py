"""Accuracy: the input made right before any rule runs (lens/prepare.py), the evidence Windows writes that the rules
read, one confidence per question - and verdicts that must not change when the input is shuffled, given twice, moved
in time or names the PC another way.
Run with:  python -m unittest discover -s tests -v"""
import copy
import os
import random
import re
import sys
import tempfile
import unittest
from collections import defaultdict
from datetime import timedelta

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from lens import auth, catalog, demo, engine, parser, prepare, report  # noqa: E402
from lens.models import Event  # noqa: E402
from test_engine import EL, KG, KP, boot, ev, req  # noqa: E402

auth.ENABLED = False
KB, SCM, WER = "Microsoft-Windows-Kernel-Boot", "Service Control Manager", "Microsoft-Windows-WER-SystemErrorReporting"


def numbered(evs, start=100, computer=""):
    """Record IDs as Windows gives them: per log, in the order the events were written."""
    n = defaultdict(lambda: start)
    for e in evs:
        e.rid = n[e.channel]
        n[e.channel] += 1
        if computer:
            e.computer = computer
    return evs


def clone(e, **k):
    d = dict(time=e.time, channel=e.channel, provider=e.provider, eid=e.eid, rid=e.rid, level=e.level,
             computer=e.computer, data=dict(e.data), msg=e.msg, source=e.source)
    d.update(k)
    return Event(**d)


def run(evs, cfg=None):
    return engine.analyze(evs, cfg or catalog.load_config())


def cycles(r):
    return [x for x in r["items"] if x["type"] != "sleep"]


def verdicts(r):
    return [(x["id"], x["type"], x["subtype"], x["confidence"]) for x in r["items"]]


BASE = lambda: boot("2026-01-01T08:00:00Z") + [ev("2026-01-01T09:00:00Z", SCM, 7036)]   # noqa: E731
STOP = lambda t="2026-01-01T10:00:00Z": [ev(t, KG, 13), ev(t, EL, 6006)]               # noqa: E731


def hard_boot(t="2026-01-01T10:05:00Z", **k41):
    f = {"BugcheckCode": 0, "PowerButtonTimestamp": 0, "SleepInProgress": 0, **k41}
    return boot(t) + [ev((ev(t, KG, 12).time + timedelta(seconds=20)).strftime("%Y-%m-%dT%H:%M:%SZ"), KP, 41, **f)]


class TestOnePC(unittest.TestCase):
    def test_two_pcs_logging_together_keep_the_main_one(self):
        a = numbered(BASE() + STOP() + boot("2026-01-01T10:01:00Z"), computer="PC-A.corp.samsung.com")
        b = numbered(boot("2026-01-01T08:30:00Z") + [ev("2026-01-01T09:30:00Z", SCM, 7036)] + hard_boot("2026-01-01T09:45:00Z"),
                     computer="PC-B")
        r = run(a + b)
        self.assertEqual([(x["type"]) for x in cycles(r)], ["unknown", "restart"])      # PC-B's hard shutdown is not PC-A's
        self.assertEqual(r["integrity"]["other_computers"], [{"computer": "PC-B", "events": len(b)}])
        self.assertEqual(r["computer"], "PC-A.corp.samsung.com")
        self.assertEqual(r["event_count"], len(a))                                        # the case keeps PC-A's events only

    def test_one_pc_renamed_or_with_its_domain_stays_one(self):
        old = numbered(BASE() + STOP(), computer="DESKTOP-1A2B3C")
        new = numbered(boot("2026-01-01T10:01:00Z") + [ev("2026-01-01T11:00:00Z", SCM, 7036)], start=500, computer="SSD-LAB-07")
        fq = [clone(e, computer="ssd-lab-07.corp.samsung.com", rid=e.rid + 1000) for e in
              numbered([ev("2026-01-01T11:30:00Z", SCM, 7036)], start=1)]
        r = run(old + new + fq)
        self.assertEqual(r["integrity"]["other_computers"], [])
        self.assertEqual((r["computer"], r["integrity"]["renamed"]), ("SSD-LAB-07", ["DESKTOP-1A2B3C"]))   # its latest name
        self.assertEqual([x["type"] for x in cycles(r)], ["unknown", "restart"])
        self.assertEqual(r["event_count"], len(old) + len(new) + 1)


class TestOnce(unittest.TestCase):
    def test_a_log_given_twice_counts_once(self):
        one = numbered(BASE() + STOP() + boot("2026-01-01T10:01:00Z"))
        r1 = run([clone(e) for e in one])
        r2 = run([clone(e) for e in one] + [clone(e, source="copy.evtx") for e in one])
        self.assertEqual(verdicts(r1), verdicts(r2))
        self.assertEqual((r2["integrity"]["duplicates"], r2["event_count"]), (len(one), len(one)))

    def test_the_copy_with_its_message_is_kept_and_unnumbered_events_never_merge(self):
        e = numbered([ev("2026-01-01T09:00:00Z", SCM, 7036)])[0]
        kept, n = prepare.once([clone(e), clone(e, msg="The service entered the running state.")])
        self.assertEqual((n, kept[0].msg), (1, "The service entered the running state."))
        loose = [ev("2026-01-01T09:00:00Z", "Microsoft-Windows-StorPort", 549) for _ in range(3)]
        self.assertEqual(prepare.once(loose)[1], 0)                                       # no record ID: never a copy


class TestClock(unittest.TestCase):
    def wrong_boot(self, proc="C:\\Windows\\System32\\svchost.exe"):
        return [ev("2020-01-01T00:00:05Z", KG, 12), ev("2020-01-01T00:00:05Z", KB, 27, BootType=0),
                ev("2020-01-01T00:00:06Z", EL, 6005), ev("2020-01-01T00:00:20Z", SCM, 7036, chan="Application"),
                ev("2026-01-01T10:10:40Z", KG, 1, NewTime="2026-01-01T10:10:40Z", OldTime="2020-01-01T00:00:40Z",
                   ProcessName=proc), ev("2026-01-01T10:20:00Z", SCM, 7036)]

    def test_a_boot_with_a_flat_cmos_battery_lands_where_it_happened(self):
        for proc in ("C:\\Windows\\System32\\svchost.exe", ""):     # Windows' time service, or no process named
            with self.subTest(proc or "no process"):
                evs = numbered(BASE() + STOP() + self.wrong_boot(proc))
                r = run(evs)
                self.assertEqual([x["type"] for x in cycles(r)], ["unknown", "shutdown"])   # the clean stop is kept
                fix = r["integrity"]["time_fixes"]
                self.assertEqual((len(fix), fix[0]["events"], fix[0]["other_logs"]), (1, 4, True))
                self.assertEqual(fix[0]["time"], "2026-01-01T10:10:06.000Z")
                moved = [e for e in evs if "TimeAsLogged" in e.data]
                self.assertEqual(sorted(e.data["TimeAsLogged"][:4] for e in moved), ["2020"] * 4)
                self.assertTrue(all(e.time.year == 2026 for e in evs))

    def test_a_right_clock_set_wrong_by_a_person_moves_nothing(self):
        evs = numbered(BASE() + STOP() + boot("2026-01-01T10:01:00Z") + [
            ev("2026-01-01T10:11:00Z", KG, 1, NewTime="2027-01-01T10:11:00Z", OldTime="2026-01-01T10:11:00Z",
               ProcessName="C:\\Windows\\ImmersiveControlPanel\\SystemSettings.exe")])
        r = run(evs)
        self.assertEqual(r["integrity"]["time_fixes"], [])
        self.assertEqual(len(r["integrity"]["time_changes"]), 1)                       # said, not acted on
        self.assertFalse(any("TimeAsLogged" in e.data for e in evs))

    def test_other_logs_stay_when_their_times_cant_be_told_apart(self):
        # the wrong clock falls inside the real history: System has real events in that window too
        real = numbered(boot("2025-12-31T23:59:00Z") + [ev("2026-01-01T00:00:10Z", SCM, 7036)] + STOP("2026-01-01T00:00:30Z")
                        + boot("2026-01-01T00:01:00Z") + [ev("2026-01-01T09:00:00Z", SCM, 7036)] + STOP())
        wrong = numbered([ev("2026-01-01T00:00:00Z", KG, 12), ev("2026-01-01T00:00:01Z", EL, 6005),
                          ev("2026-01-01T00:00:15Z", SCM, 7036, chan="Application"),
                          ev("2026-01-01T10:15:40Z", KG, 1, NewTime="2026-01-01T10:15:40Z", OldTime="2026-01-01T00:00:40Z",
                             ProcessName="C:\\Windows\\System32\\svchost.exe")], start=len(real) + 100)
        r = run(real + wrong)
        fix = r["integrity"]["time_fixes"]
        self.assertEqual((len(fix), fix[0]["other_logs"]), (1, False))
        app = next(e for e in real + wrong if e.channel == "Application")
        self.assertNotIn("TimeAsLogged", app.data)


class TestBoots(unittest.TestCase):
    def test_a_slow_boot_is_one_boot(self):
        evs = BASE() + STOP() + [ev("2026-01-01T10:01:00Z", KG, 12), ev("2026-01-01T10:01:00Z", KB, 27, BootType=0),
                                 ev("2026-01-01T10:02:30Z", SCM, 7036), ev("2026-01-01T10:04:20Z", EL, 6005),
                                 ev("2026-01-01T10:04:21Z", EL, 6009)]
        r = run(evs)
        self.assertEqual([x["type"] for x in cycles(r)], ["unknown", "restart"])          # no phantom hard shutdown
        self.assertEqual(r["counts"]["boots"], 2)

    def test_markers_after_a_stop_start_a_new_boot(self):
        # 6005 with no 12 of its own, after a clean stop: a new boot, even within the old 180 s
        evs = boot("2026-01-01T08:00:00Z") + STOP("2026-01-01T08:01:00Z") + [ev("2026-01-01T08:02:00Z", EL, 6005)]
        self.assertEqual(run(evs)["counts"]["boots"], 2)


class TestWindowsEvidence(unittest.TestCase):
    def test_event_41s_newer_fields(self):
        for fields, sub in (({"LongPowerButtonPressDetected": "true"}, "Power button long-press"),
                            ({"ConnectedStandbyInProgress": "true"}, "Power lost during sleep/hibernate"),
                            ({"BugcheckInfoFromEFI": "true"}, "Crash (bugcheck)"),
                            ({"SleepInProgress": "true"}, "Power lost during sleep/hibernate"),
                            ({"LongPowerButtonPressDetected": "false", "ConnectedStandbyInProgress": "false"}, "Power loss")):
            with self.subTest(fields):
                t = cycles(run(BASE() + [ev("2026-01-01T10:00:00Z", SCM, 7036)] + hard_boot(**fields)))[1]
                self.assertEqual(t["type"], "hard")
                self.assertTrue(t["subtype"].startswith(sub), t["subtype"])

    def test_a_hung_restart_then_the_power_button_says_both(self):
        evs = BASE() + [req("2026-01-01T10:00:00Z", "C:\\Windows\\explorer.exe", "0x500ff", kind="restart")] + \
            hard_boot("2026-01-01T10:09:00Z", PowerButtonTimestamp="133000000000000000")
        self.assertEqual(cycles(run(evs))[1]["subtype"], "Power button long-press after a hung restart")

    def test_a_late_crash_report_is_the_crash(self):
        evs = BASE() + [ev("2026-01-01T10:00:00Z", SCM, 7036)] + hard_boot() + [
            ev("2026-01-01T10:25:30Z", WER, 1001, param1="0x0000007a (0x1, 0x2, 0x3, 0x4)")]
        t = cycles(run(evs))[1]
        self.assertEqual(t["subtype"], "Crash (bugcheck 0x7A)")
        self.assertTrue(any("written 20m" in f["text"] for f in t["flags"]))

    def test_a_crash_report_after_an_orderly_stop_is_an_older_crash(self):
        evs = BASE() + STOP() + boot("2026-01-01T10:01:00Z") + [ev("2026-01-01T10:30:00Z", WER, 1001, param1="0x0000007a")]
        self.assertEqual(cycles(run(evs))[1]["type"], "restart")

    def test_kernel_boot_20(self):
        status = lambda good: [ev("2026-01-01T10:01:05Z", KB, 20, LastShutdownGood=good, LastBootGood="true")]   # noqa: E731
        # stop events logged, Windows says not good: kept, flagged, low confidence
        t = cycles(run(BASE() + STOP() + boot("2026-01-01T10:01:00Z") + status("false")))[1]
        self.assertEqual(t["type"], "restart")
        self.assertTrue(t["needs_review"] and any("Kernel-Boot 20" in f["text"] for f in t["flags"]))
        # only the request logged (no 13 / 6006), Windows says not good: the shutdown hung
        evs = BASE() + [req("2026-01-01T10:00:00Z", "C:\\Windows\\explorer.exe", "0x500ff", kind="power off")] + \
            boot("2026-01-01T10:01:00Z") + status("false")
        t = cycles(run(evs))[1]
        self.assertEqual((t["type"], t["subtype"]), ("hard", "Shutdown started but did not complete (hang)"))
        # nothing logged and Windows says it completed: undetermined, not a hard shutdown
        t = cycles(run(BASE() + [ev("2026-01-01T10:00:00Z", SCM, 7036)] + boot("2026-01-01T10:01:00Z") + status("true")))[1]
        self.assertEqual(t["type"], "unknown")
        # nothing logged and Windows says not good: confirmed, more confident than the guess alone
        guess = cycles(run(BASE() + [ev("2026-01-01T10:00:00Z", SCM, 7036)] + boot("2026-01-01T10:01:00Z")))[1]
        sure = cycles(run(BASE() + [ev("2026-01-01T10:00:00Z", SCM, 7036)] + boot("2026-01-01T10:01:00Z") + status("false")))[1]
        self.assertEqual((sure["type"], guess["type"]), ("hard", "hard"))
        self.assertGreater(sure["confidence"], guess["confidence"])

    def test_restart_or_shutdown_words_only_in_the_type(self):
        e1074 = ev("2026-01-01T10:00:00Z", "User32", 1074, param1="C:\\Windows\\System32\\shutdown.exe (PC)", param2="PC",
                   param3="", param4="0x80000000", param5="", param6="restart please", param7="PC\\user")
        t = cycles(run(BASE() + [e1074] + STOP("2026-01-01T10:00:10Z") + boot("2026-01-01T10:10:00Z")))[1]
        self.assertEqual(t["type"], "shutdown")                                          # from the gap, and said so
        self.assertLess(t["confidence"], 0.6)
        self.assertTrue(any("inferred" in f["text"] for f in t["flags"]))

    def test_korean_types(self):
        for word, kind in (("전원 끄기", "shutdown"), ("다시 시작", "restart"), ("종료", "shutdown")):
            evs = BASE() + [req("2026-01-01T10:00:00Z", "C:\\Windows\\System32\\shutdown.exe", "0x80000000", kind=word)] + \
                STOP("2026-01-01T10:00:10Z") + boot("2026-01-01T10:02:00Z")
            with self.subTest(word):
                t = cycles(run(evs))[1]
                self.assertEqual(t["type"], kind)
                self.assertEqual(t["confidence_parts"][1]["value"], 0.9)

    def test_event_109_decides_only_when_trusted(self):
        e109 = lambda a: ev("2026-01-01T10:00:05Z", KP, 109, ShutdownActionType=a, ShutdownEventCode=0, ShutdownReason=1)   # noqa: E731
        evs = lambda a: BASE() + [req("2026-01-01T10:00:00Z", "x.exe", "0x0", kind="?"), e109(a)] + \
            STOP("2026-01-01T10:00:10Z") + boot("2026-01-01T10:02:00Z")   # noqa: E731
        t = cycles(run(evs(6)))[1]
        self.assertEqual(t["type"], "restart")                                           # not trusted: the 2 min gap guesses
        self.assertIn("ShutdownActionType=6 (power off)", " ".join(x["note"] for x in t["evidence_found"]))
        cfg = catalog.load_config()
        cfg["trust_109_action"] = True
        for a, kind in ((6, "shutdown"), (5, "restart")):
            with self.subTest(a):
                t = cycles(run(evs(a), cfg))[1]
                self.assertEqual(t["type"], kind)
                self.assertEqual(t["confidence_parts"][1]["why"], "said by the kernel's shutdown event (109)")


class TestConfidence(unittest.TestCase):
    def test_one_confidence_per_question(self):
        said = cycles(run(BASE() + [req("2026-01-01T10:00:00Z", "x.exe", "0x0", kind="power off")] + STOP()
                          + boot("2026-01-02T08:00:00Z")))[1]
        guessed = cycles(run(BASE() + STOP() + boot("2026-01-01T10:02:00Z")))[1]
        hard = cycles(run(BASE() + [ev("2026-01-01T10:00:00Z", SCM, 7036)] + hard_boot()))[1]
        self.assertEqual([p["q"] for p in said["confidence_parts"]], ["ended", "kind"])
        self.assertEqual(said["confidence"], min(p["value"] for p in said["confidence_parts"]))
        self.assertEqual(guessed["confidence_parts"][1]["value"], 0.55)                  # a 2 min gap: a real guess
        self.assertTrue(guessed["needs_review"])
        self.assertIn("guessed from the 2m 0s", guessed["confidence_parts"][1]["why"])
        self.assertEqual([p["q"] for p in hard["confidence_parts"]], ["ended"])

    def test_reports_show_both(self):
        r = run(BASE() + STOP() + boot("2026-01-01T10:02:00Z"))
        html = report.to_html(r, 0, {"details": True}).decode()
        self.assertIn("Restart or shutdown <b>55%</b>", html)


class TestSameAnswer(unittest.TestCase):
    """Metamorphic: what the verdicts must not depend on."""

    @classmethod
    def setUpClass(cls):
        cls.events, cls.sources, _ = parser.load(demo.build(tempfile.mkdtemp()))
        cls.base = verdicts(engine.analyze([clone(e) for e in cls.events], catalog.load_config(), cls.sources))

    def again(self, evs):
        return verdicts(engine.analyze(evs, catalog.load_config(), self.sources))

    def test_order_of_the_input(self):
        evs = [clone(e) for e in self.events]
        random.Random(7).shuffle(evs)
        self.assertEqual(self.again(evs), self.base)

    def test_every_log_given_twice(self):
        self.assertEqual(self.again([clone(e) for e in self.events] + [clone(e, source="copy/" + e.source) for e in self.events]),
                         self.base)

    def test_moved_in_time(self):
        shift = timedelta(days=123, hours=5, minutes=7)
        evs = [clone(e, time=e.time + shift) for e in self.events]
        for e in evs:   # times inside the events (a sleep's start and wake, a clock change) move with them
            for k, v in list(e.data.items()):
                if re.match(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}", str(v)):
                    e.data[k] = (parser.parse_time(v) + shift).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        self.assertEqual([v[:3] for v in self.again(evs)], [v[:3] for v in self.base])

    def test_the_pc_named_with_its_domain(self):
        evs = [clone(e, computer=e.computer + ".corp.samsung.com" if i % 2 else e.computer) for i, e in enumerate(self.events)]
        self.assertEqual(self.again(evs), self.base)


if __name__ == "__main__":
    unittest.main()
