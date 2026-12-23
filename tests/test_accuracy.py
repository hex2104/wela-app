"""Accuracy: the input made right before any rule runs (lens/prepare.py), the evidence Windows writes that the rules
read - and verdicts that must not change when the input is shuffled, given twice, moved in time or names the PC another
way. What each verdict's confidence is made of: tests/test_confidence.py.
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

from lens import auth, catalog, demo, engine, parser, prepare  # noqa: E402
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


def filetime(t: str) -> str:
    """A time as event 41's PowerButtonTimestamp: a Windows FILETIME."""
    return str(int((ev(t, KG, 12).ts + 11644473600) * 10_000_000))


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


NOT_USED = "Fast Startup shutdown, next start failed"
CUT = engine.FAST_CUT
# Event 41 as real PCs logged it, from public posts: the page, when it was logged, its PowerButtonTimestamp, SleepInProgress and
# BootAppStatus, what LENS has to say of it, and what the owner says
QA = "https://learn.microsoft.com/en-us/answers/"
REAL_41 = [
    # a normal shut-down each time, and no more 41s once Fast Startup was turned off
    (QA + "questions/3755671", "2020-06-19T15:09:26Z", 0, 6, 3221225684, "shutdown", NOT_USED),
    # "it is NOT shutting down unexpectedly"; Kernel-Boot 29 was logged five seconds before
    ("https://www.windowsphoneinfo.com/threads/event-41-kernel-power-the-system-has-rebooted.30754/", "2016-02-24T11:40:20Z",
     0, 6, 3221225684, "shutdown", NOT_USED),
    # the PC "crashed again" in a game. The button was pressed 25 s before this event: not to be called a normal shutdown
    (QA + "a/7739031", "2024-08-10T05:33:53Z", 133677416088903180, 6, 3221225684, "unknown", CUT),
    # crashes under load, and nothing about this very event. The last press was almost 7 hours before it
    (QA + "questions/6046324", "2026-10-20T21:09:03Z", 134369795569644136, 6, 3225616396, "shutdown", NOT_USED),
    # a blue screen at work, then a black screen at power-on until it started after many tries
    (QA + "a/12661372", "2026-03-10T14:53:33Z", 0, 6, 3221225684, "shutdown", NOT_USED),
    # many 41s, and nothing about this one. The button was pressed 23 s before it, with no shutdown under way
    (QA + "questions/2084205", "2024-09-30T03:19:22Z", 133721399393716826, 0, 0, "hard", "Power button long-press")]


class TestWhat41Says(unittest.TestCase):
    """41 is logged after every start that found no clean end before it. Its fields say what that end was."""

    def day(self, *end, **k41):
        """A start at 08:00, work until 10:00, how it ended, and a start at 12:00 that logs 41 with these fields."""
        after = [ev("2026-01-01T12:00:01Z", KB, 29, level=2, FailureStatus=3221225684)] if k41.pop("ev29", False) else []
        return cycles(run(BASE() + [ev("2026-01-01T10:00:00Z", SCM, 7036)] + list(end) + hard_boot("2026-01-01T12:00:00Z", **k41) + after))[1]

    fast = [req("2026-01-01T10:00:10Z", "C:\\Windows\\explorer.exe", "0x500ff", kind="power off"),
            ev("2026-01-01T10:00:16Z", KP, 42, TargetState=6, EffectiveState=5)]

    def test_events_as_real_pcs_logged_them(self):
        for page, at, press, sleep, status, kind, how in REAL_41:
            with self.subTest(page):
                t41, day = ev(at, KG, 12).time, timedelta(days=1)
                stamp = lambda t: t.strftime("%Y-%m-%dT%H:%M:%SZ")      # noqa: E731
                on, start = stamp(t41 - day), stamp(t41 - timedelta(seconds=8))
                evs = boot(on) + [ev(stamp(t41 - day + timedelta(hours=1)), SCM, 7036)] + boot(start) + [
                    ev(at, KP, 41, level=1, BugcheckCode=0, SleepInProgress=sleep, PowerButtonTimestamp=press, BootAppStatus=status,
                       Checkpoint=16, ConnectedStandbyInProgress="false", LongPowerButtonPressDetected="false")]
                t = cycles(run(sorted(evs, key=lambda e: e.time)))[1]
                self.assertEqual((t["type"], t["subtype"]), (kind, how))
                self.assertLess(t["confidence"], 1)       # the posts show 41 alone: what else was logged is not known

    def test_a_normal_shutdown_whose_fast_startup_failed_is_no_crash(self):
        state = dict(SleepInProgress=6, BootAppStatus=3221225684)
        for why, end, k41, conf in (("41 and 29", self.fast, dict(state, ev29=True), 0.9), ("41 alone", self.fast, state, 0.9),
                                    ("42 missing", self.fast[:1], state, 0.8), ("29 alone", self.fast, {"ev29": True}, 0.9)):
            with self.subTest(why):
                t = self.day(*end, **k41)
                self.assertEqual((t["type"], t["subtype"], t["confidence"]), ("shutdown", NOT_USED, conf))
                self.assertTrue(any(f["text"].startswith("Not a crash") and "0xC00000D4" in f["text"] for f in t["flags"]))

    def test_the_press_that_shut_it_down_is_not_a_hold(self):
        press = filetime("2026-01-01T10:00:09Z")
        for long, conf, why in (("false", 0.9, []), (None, 0.8, ["press_or_hold"]), ("true", 0.9, None)):
            with self.subTest(long):
                k41 = dict(SleepInProgress=6, BootAppStatus=3221225684, PowerButtonTimestamp=press)
                t = self.day(*self.fast, **k41, **({"LongPowerButtonPressDetected": long} if long else {}))
                if long == "true":        # Windows says that it was held down: then it was cut short
                    self.assertEqual((t["type"], t["subtype"], t["confidence"]), ("hard", "Power button long-press", conf))
                else:
                    self.assertEqual((t["type"], t["subtype"], t["confidence"]), ("shutdown", NOT_USED, conf))
                    self.assertEqual([w["key"] for w in t["confidence_why"] if "press" in w["key"]], why)

    def test_a_fast_startup_shutdown_that_never_finished(self):
        """No start tried to go on from it: whether Windows got to the end of it is not known."""
        for end in (self.fast, self.fast[:1], []):
            t = self.day(*end, SleepInProgress=6, BootAppStatus=0)
            self.assertEqual((t["type"], t["subtype"], t["confidence"]), ("unknown", CUT, 0))
        t = self.day(*self.fast, SleepInProgress=6, PowerButtonTimestamp=filetime("2026-01-01T10:05:00Z"))    # held 5 min later
        self.assertEqual((t["type"], t["subtype"]), ("hard", "Power button long-press after a hung shutdown"))

    def test_back_at_once_after_a_fast_startup_shutdown(self):
        """Somebody turned it off and on again, or it hung and was switched off: Windows' "unclean" is only overruled when the PC
        stayed off, or nothing says that the button was used."""
        late = [req("2026-01-01T11:59:16Z", "C:\\Windows\\explorer.exe", "0x500ff", kind="power off"),
                ev("2026-01-01T11:59:22Z", KP, 42, TargetState=6, EffectiveState=5)]
        state = dict(SleepInProgress=6, BootAppStatus=3221225684)
        t = self.day(*late, **state, PowerButtonTimestamp=filetime("2026-01-01T11:59:15Z"), LongPowerButtonPressDetected="false")
        self.assertEqual((t["type"], t["subtype"], t["confidence_why"][0]["key"]), ("unknown", CUT, "fast_cut"))
        self.assertIn("pressed only 45s before the PC started again", t["confidence_why"][0]["text"])
        self.assertEqual(t["confidence"], 0)
        self.assertFalse(any("Not a crash" in f["text"] for f in t["flags"]))
        t = self.day(*late, **state)
        self.assertEqual((t["type"], t["subtype"], t["confidence"]), ("shutdown", NOT_USED, 0.7))
        self.assertIn("starting again 38s after", " ".join(w["text"] for w in t["confidence_why"]))

    def test_a_press_long_before_the_end_did_not_switch_it_off(self):
        t = self.day(PowerButtonTimestamp=filetime("2026-01-01T09:20:00Z"), LongPowerButtonPressDetected="false")
        self.assertEqual((t["type"], t["subtype"]), ("hard", "Power loss / hang / forced reset"))
        self.assertTrue(any("pressed 40m 0s before the end" in f["text"] for f in t["flags"]), t["flags"])

    def test_a_hold_that_sent_it_to_sleep_first(self):
        """Holding the button makes most laptops go to sleep before they are off. Somebody then starts them again at once."""
        for enter, k41 in ((ev("2026-01-01T11:59:20Z", KP, 42, TargetState=4), {"SleepInProgress": 4}),
                           (ev("2026-01-01T11:59:20Z", KP, 506, Reason=1), {"ConnectedStandbyInProgress": "true"})):
            t = self.day(enter, PowerButtonTimestamp=filetime("2026-01-01T11:59:19Z"), LongPowerButtonPressDetected="false", **k41)
            self.assertEqual((t["type"], t["subtype"]), ("hard", "Power button long-press"))
            self.assertIn("press_not_long", [w["key"] for w in t["confidence_why"]])

    def test_the_press_that_sent_it_to_sleep_is_not_a_hold(self):
        for enter, k41 in ((ev("2026-01-01T10:00:20Z", KP, 42, TargetState=4), {"SleepInProgress": 4}),
                           (ev("2026-01-01T10:00:20Z", KP, 506, Reason=1), {"ConnectedStandbyInProgress": "true"})):
            with self.subTest(enter.eid):
                t = self.day(enter, PowerButtonTimestamp=filetime("2026-01-01T10:00:19Z"), **k41)
                self.assertEqual((t["type"], t["subtype"]), ("hard", "Power lost during sleep/hibernate"))
                t = self.day(enter, PowerButtonTimestamp=filetime("2026-01-01T11:58:00Z"), **k41)       # pressed when it would not wake
                self.assertEqual((t["type"], t["subtype"]), ("hard", "Power button long-press - did not wake from sleep"))

    def test_a_hold_that_asked_for_a_shutdown_first(self):
        """Holding the button while Windows runs makes it begin a shutdown, a few seconds before the power is gone. When Windows
        logged more than that, it was a press that asked for the shutdown, and that hung."""
        asked = req("2026-01-01T10:00:10Z", "C:\\Windows\\explorer.exe", "0x500ff", kind="power off")
        press = filetime("2026-01-01T10:00:09Z")
        for long, key in ((None, "press_or_hold"), ("false", "press_not_long"), ("true", None)):
            t = self.day(asked, PowerButtonTimestamp=press, **({"LongPowerButtonPressDetected": long} if long else {}))
            self.assertEqual((t["type"], t["subtype"]), ("hard", "Power button long-press"))
            self.assertEqual([w["key"] for w in t["confidence_why"] if "press" in w["key"]], [key] if key else [])
        t = self.day(asked, ev("2026-01-01T10:01:10Z", SCM, 7036), PowerButtonTimestamp=press)
        self.assertEqual((t["type"], t["subtype"]), ("hard", "Shutdown started but did not complete (hang)"))
        self.assertTrue(any("Windows ran on after it" in f["text"] for f in t["flags"]), t["flags"])
        t = self.day(asked, PowerButtonTimestamp=filetime("2026-01-01T10:03:00Z"))
        self.assertEqual((t["type"], t["subtype"]), ("hard", "Power button long-press after a hung shutdown"))

    def test_windows_that_ran_on_was_not_switched_off_by_the_button(self):
        t = self.day(PowerButtonTimestamp=filetime("2026-01-01T09:30:00Z"), LongPowerButtonPressDetected="true")
        self.assertEqual((t["type"], t["subtype"]), ("hard", "Power loss / hang / forced reset"))

    def test_a_press_is_a_hold_only_when_windows_says_so(self):
        for long, conf, keys in (("true", 1.0, []), (None, 1.0, []), ("false", 0.9, ["press_not_long"])):
            t = self.day(ev("2026-01-01T12:00:16Z", EL, 6008), PowerButtonTimestamp=filetime("2026-01-01T10:00:30Z"),
                         **({"LongPowerButtonPressDetected": long} if long else {}))
            self.assertEqual((t["subtype"], t["confidence"], [w["key"] for w in t["confidence_why"]]), ("Power button long-press", conf, keys))
            note = next(e["note"] for e in t["evidence_found"] if e["eid"] == 41)
            self.assertIn("last pressed at 2026-01-01T10:00:30", note)       # the number, as a time

    def test_any_fields_get_a_verdict_that_adds_up(self):
        """Random, missing and broken values, around random ends: no error, the points add up, and no sentence has a hole."""
        r, press = random.Random(41), lambda t: filetime(f"2026-01-01T{t}Z")
        ends = [req("2026-01-01T10:00:10Z", "C:\\Windows\\explorer.exe", "0x0", kind="power off"), ev("2026-01-01T10:00:12Z", KP, 109),
                ev("2026-01-01T10:00:15Z", KP, 42, TargetState=6), ev("2026-01-01T10:00:16Z", KP, 42, TargetState="x"),
                ev("2026-01-01T10:00:17Z", KP, 506), ev("2026-01-01T10:00:18Z", EL, 6006), ev("2026-01-01T10:00:19Z", KG, 13)]
        values = {"BugcheckCode": [0, 0, 0, "", "x", 159], "SleepInProgress": [0, 1, 4, 5, 6, 6, "true", "", "x", -1, 99],
                  "PowerButtonTimestamp": [0, 1, "", "x", -5, 2 ** 63, *map(press, ("09:00:00", "10:00:09", "10:00:14", "11:59:50", "13:00:00"))],
                  "BootAppStatus": [0, 3221225684, "0xC00000D4", "", "x", -3], "LongPowerButtonPressDetected": ["true", "false", "", "x"],
                  "ConnectedStandbyInProgress": ["true", "false", ""], "ev29": [True, False]}
        for _ in range(600):
            k41 = {k: r.choice(v) for k, v in values.items() if r.random() < 0.7}
            t = self.day(*[clone(e) for e in ends if r.random() < 0.4], **k41)
            points = 100 - sum(w["points"] for w in t["confidence_why"])
            self.assertEqual(round(t["confidence"] * 100), 0 if t["type"] == "unknown" else max(10, points), k41)
            for text in [w["text"] for w in t["confidence_why"]] + [f["text"] for f in t["flags"]] + [t["subtype"]]:
                self.assertFalse(re.search(r"None|[{}]|  |\(\)|-\d+s", text), (text, k41))

    def test_hibernate_that_did_not_come_back(self):
        for k41 in ({"SleepInProgress": 5, "BootAppStatus": 3221226513}, {"SleepInProgress": 5}):
            t = self.day(ev("2026-01-01T10:00:20Z", KP, 42, TargetState=5), **k41)
            self.assertEqual((t["type"], t["subtype"]), ("hard", "Did not resume from hibernate"))
            self.assertEqual(any("0xC0000411" in f["text"] for f in t["flags"]), "BootAppStatus" in k41)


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
            hard_boot("2026-01-01T10:09:00Z", PowerButtonTimestamp=filetime("2026-01-01T10:08:20Z"))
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
        # stop events logged, Windows says not good: kept, with less confidence, and why
        t = cycles(run(BASE() + STOP() + boot("2026-01-01T10:01:00Z") + status("false")))[1]
        self.assertEqual(t["type"], "restart")
        self.assertTrue(t["needs_review"] and any("Kernel-Boot 20" in w["text"] for w in t["confidence_why"]))
        # only the request logged (no 13 / 6006), Windows says not good, and no 41: it hung, or only its next Fast Startup failed
        evs = BASE() + [req("2026-01-01T10:00:00Z", "C:\\Windows\\explorer.exe", "0x500ff", kind="power off")] + \
            boot("2026-01-01T10:01:00Z") + status("false")
        t = cycles(run(evs))[1]
        self.assertEqual((t["type"], t["subtype"], t["confidence_why"][0]["key"]), ("unknown", engine.ENDS_UNLOGGED, "no_41_down"))
        # nothing logged and Windows says it completed: undetermined, not a hard shutdown
        t = cycles(run(BASE() + [ev("2026-01-01T10:00:00Z", SCM, 7036)] + boot("2026-01-01T10:01:00Z") + status("true")))[1]
        self.assertEqual(t["type"], "unknown")
        # nothing logged and Windows says not good: a hard shutdown. Without that, nothing says how it ended: no verdict
        guess = cycles(run(BASE() + [ev("2026-01-01T10:00:00Z", SCM, 7036)] + boot("2026-01-01T10:01:00Z")))[1]
        sure = cycles(run(BASE() + [ev("2026-01-01T10:00:00Z", SCM, 7036)] + boot("2026-01-01T10:01:00Z") + status("false")))[1]
        self.assertEqual((sure["type"], guess["type"], guess["subtype"]), ("hard", "unknown", engine.NOT_LOGGED))
        self.assertGreater(sure["confidence"], guess["confidence"])

    def test_restart_or_shutdown_words_only_in_the_type(self):
        e1074 = ev("2026-01-01T10:00:00Z", "User32", 1074, param1="C:\\Windows\\System32\\shutdown.exe (PC)", param2="PC",
                   param3="", param4="0x80000000", param5="", param6="restart please", param7="PC\\user")
        t = cycles(run(BASE() + [e1074] + STOP("2026-01-01T10:00:10Z") + boot("2026-01-01T10:10:00Z")))[1]
        self.assertEqual((t["type"], t["subtype"]), ("shutdown", engine.EITHER))         # counted by the gap, and said so
        self.assertEqual(t["confidence"], 0.85)
        self.assertTrue(any(w["key"] == "kind_gap" and "which fits both" in w["text"] for w in t["confidence_why"]))

    def test_korean_types(self):
        for word, kind in (("전원 끄기", "shutdown"), ("다시 시작", "restart"), ("종료", "shutdown")):
            evs = BASE() + [req("2026-01-01T10:00:00Z", "C:\\Windows\\System32\\shutdown.exe", "0x80000000", kind=word)] + \
                STOP("2026-01-01T10:00:10Z") + boot("2026-01-01T10:02:00Z")
            with self.subTest(word):
                t = cycles(run(evs))[1]
                self.assertEqual((t["type"], t["confidence"]), (kind, 1.0))

    def test_event_109_says_restart_or_shutdown_when_the_request_does_not(self):
        e109 = lambda a: ev("2026-01-01T10:00:05Z", KP, 109, ShutdownActionType=a, ShutdownEventCode=0, ShutdownReason=1)   # noqa: E731
        evs = lambda a: BASE() + [req("2026-01-01T10:00:00Z", "x.exe", "0x0", kind="?"), e109(a)] + \
            STOP("2026-01-01T10:00:10Z") + boot("2026-01-01T10:02:00Z")   # noqa: E731
        cfg = catalog.load_config()
        cfg["trust_109_action"] = True
        for a, kind in ((6, "shutdown"), (4, "shutdown"), (5, "restart")):
            with self.subTest(a):
                t = cycles(run(evs(a)))[1]        # nothing in the log to check it against: read, and called an assumption
                self.assertEqual((t["type"], t["confidence"], t["confidence_why"][0]["key"]), (kind, 0.85, "kind_109_assumed"))
                self.assertIn("this is an assumption", t["confidence_why"][0]["text"])
                self.assertIn(f"ShutdownActionType={a} (", " ".join(x["note"] for x in t["evidence_found"]))
                t = cycles(run(evs(a), cfg))[1]   # the team decided to trust it
                self.assertEqual((t["type"], t["confidence"]), (kind, 1.0))
        self.assertEqual(cycles(run(evs(7)))[1]["confidence_why"][0]["key"], "kind_gap")   # an unknown value: the gap guesses

    def test_event_109_is_checked_against_this_logs_own_requests(self):
        def stops(n, action, word, last_action):
            out, day = [], 1
            for i in range(n):
                d = f"2026-01-{day:02d}"
                out += boot(f"{d}T08:00:00Z") + [req(f"{d}T18:00:00Z", "x.exe", "0x0", kind=word),
                                                 ev(f"{d}T18:00:05Z", KP, 109, ShutdownActionType=action)] + STOP(f"{d}T18:00:10Z")
                day += 1
            d = f"2026-01-{day:02d}"
            return out + boot(f"{d}T08:00:00Z") + [ev(f"{d}T18:00:05Z", KP, 109, ShutdownActionType=last_action)] + \
                STOP(f"{d}T18:00:10Z") + boot(f"2026-01-{day + 1:02d}T08:00:00Z")

        t = cycles(run(stops(3, 6, "power off", 6)))[-1]
        self.assertEqual((t["type"], t["confidence"], t["confidence_why"][0]["key"]), ("shutdown", 0.95, "kind_109_learned"))
        self.assertIn("all 3 other stops", t["confidence_why"][0]["text"])
        # this PC logs 6 for a restart too: what the log itself says counts, not the assumption
        t = cycles(run(stops(3, 6, "restart", 6)))[-1]
        self.assertEqual((t["type"], sorted(w["key"] for w in t["confidence_why"])), ("restart", ["kind_109_learned", "restart_late"]))
        # and one that means both says nothing: the time it was off guesses, and says so
        mixed = stops(2, 6, "restart", 6)
        for e in mixed:
            if e.eid == 1074 and e.time.day == 1:
                e.data["param5"] = "power off"
        t = cycles(run(mixed))[-1]
        self.assertEqual(t["confidence_why"][0]["key"], "kind_gap_clear")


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
        for e in evs:   # times inside the events (a sleep's start and wake, a clock change, the power button) move with them
            for k, v in list(e.data.items()):
                if k == "PowerButtonTimestamp" and int(v):
                    e.data[k] = str(int(v) + int(shift.total_seconds() * 10_000_000))
                if re.match(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}", str(v)):
                    e.data[k] = (parser.parse_time(v) + shift).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        self.assertEqual([v[:3] for v in self.again(evs)], [v[:3] for v in self.base])

    def test_the_pc_named_with_its_domain(self):
        evs = [clone(e, computer=e.computer + ".corp.samsung.com" if i % 2 else e.computer) for i, e in enumerate(self.events)]
        self.assertEqual(self.again(evs), self.base)


if __name__ == "__main__":
    unittest.main()
