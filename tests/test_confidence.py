"""Why a verdict's confidence is what it is (lens/confidence.py): every score is 100 minus points that each have a written
reason, for every combination of the evidence Windows can log around a power cycle.
Run with:  python -m unittest discover -s tests -v"""
import itertools
import os
import re
import struct
import sys
import tempfile
import unittest
from datetime import timedelta

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from lens import ai_tasks, auth, catalog, confidence, demo, engine, parser, report  # noqa: E402
from test_engine import EL, KG, KP, boot, ev, req, run, transitions  # noqa: E402

auth.ENABLED = False
KB, SCM, WER = "Microsoft-Windows-Kernel-Boot", "Service Control Manager", "Microsoft-Windows-WER-SystemErrorReporting"
PT, WL = "Microsoft-Windows-Power-Troubleshooter", "Microsoft-Windows-Winlogon"
OFF, ON = "2026-01-01T18:00", "2026-01-01T18:02"


def base():
    return boot("2026-01-01T08:00:00Z") + [ev("2026-01-01T17:50:00Z", SCM, 7036)]


def keys(x):
    return [w["key"] for w in x["confidence_why"]]


def last(events, cfg=None):
    r = engine.analyze(events, cfg or catalog.load_config())
    return transitions(r)[-1]


def alive(utc_h, utc_m, tz_min=330):
    """6008's binary data for 2026-01-01 utc_h:utc_m, on a PC tz_min ahead of UTC."""
    t = ev(f"2026-01-01T{utc_h:02d}:{utc_m:02d}:00Z", EL, 6008).time
    return b"".join(struct.pack("<8H", d.year, d.month, 4, d.day, d.hour, d.minute, 0, 0) for d in (t + timedelta(minutes=tz_min), t)).hex()


class TestScore(unittest.TestCase):
    def check(self, x):
        """What every power cycle must hold, whatever its evidence."""
        why, unknown = x["confidence_why"], x["type"] == "unknown"
        self.assertEqual(round(x["confidence"] * 100), 100 - sum(w["points"] for w in why), x)    # the points add up
        self.assertTrue(all(w["points"] > 0 and w["short"] and w["text"].endswith(".") for w in why), why)
        self.assertFalse(any("{" in w["text"] + w["short"] for w in why), why)                    # nothing left unfilled
        self.assertEqual(unknown, x["confidence"] == 0)                                           # no verdict, no score
        self.assertTrue(unknown or x["confidence"] >= confidence.FLOOR / 100)
        self.assertEqual(x["confidence"] == 1.0, not why)                                         # 100% only with no reason
        self.assertTrue(unknown or x["confidence_ok"].endswith("."), x)
        self.assertTrue(confidence.explain(x) and x["confidence_short"])

    def test_every_combination_of_evidence(self):
        """2 048 power cycles: each piece of evidence there or not. Every one gets a verdict whose points add up."""
        before = [("request", [req(f"{OFF}:00Z", "x.exe", "0x0", kind="power off")]), ("109", [ev(f"{OFF}:05Z", KP, 109, ShutdownActionType=6)]),
                  ("6006", [ev(f"{OFF}:08Z", EL, 6006)]), ("13", [ev(f"{OFF}:10Z", KG, 13)]), ("logoff", [ev(f"{OFF}:02Z", WL, 7002)])]
        after = [("41", [ev(f"{ON}:20Z", KP, 41, BugcheckCode=0, PowerButtonTimestamp=0, SleepInProgress=0)]), ("6008", [ev(f"{ON}:16Z", EL, 6008)]),
                 ("1001", [ev(f"{ON}:50Z", WER, 1001, param1="0x0000009f (0x3)")]), ("20 good", [ev(f"{ON}:02Z", KB, 20, LastShutdownGood="true")]),
                 ("20 bad", [ev(f"{ON}:02Z", KB, 20, LastShutdownGood="false")]), ("fast", [])]
        cfg, seen = catalog.load_config(), {}
        for pick in itertools.product((0, 1), repeat=len(before) + len(after)):
            has = {n for (n, _), p in zip(before + after, pick) if p}
            evs = base() + [e for n, es in before if n in has for e in es] + boot(f"{ON}:00Z", bt=1 if "fast" in has else 0) + \
                [e for n, es in after if n in has for e in es]
            x = last(evs, cfg)
            self.check(x)
            seen[frozenset(has)] = x
            if "41" in has:                                           # Windows reports it: a hard shutdown
                self.assertEqual(x["type"], "hard", has)
            elif "6008" in has and not {"13", "6006"} <= has:         # 6008 alone: never called orderly. With a shutdown under
                down = has & {"request", "109", "logoff"} and not has & {"13", "6006", "1001"}      # way, only 41 can tell
                self.assertEqual(x["type"], "unknown" if down else "hard", has)
            if {"13", "6006"} <= has and not has & {"41", "6008", "1001", "20 bad"}:
                self.assertIn(x["type"], ("shutdown", "restart"), has)
        self.assertEqual(len(seen), 2048)
        # the same evidence, the same answer - and less evidence for a stop never makes it surer
        for has, more in ((("request", "13", "6006"), ()), (("request", "13"), ("6006",)), (("request", "6006"), ("13",)), (("request",), ("13", "6006"))):
            self.assertGreaterEqual(seen[frozenset(has + more)]["confidence"], seen[frozenset(has)]["confidence"])

    def test_what_each_score_means(self):
        ask, e109 = [req(f"{OFF}:00Z", "x.exe", "0x0", kind="power off")], [ev(f"{OFF}:05Z", KP, 109, ShutdownActionType=6)]
        log, stop = [ev(f"{OFF}:08Z", EL, 6006)], [ev(f"{OFF}:10Z", KG, 13)]
        on, k41, e6008 = boot(f"{ON}:00Z"), [ev(f"{ON}:20Z", KP, 41, BugcheckCode=0)], [ev(f"{ON}:16Z", EL, 6008)]
        good, bad = ([ev(f"{ON}:02Z", KB, 20, LastShutdownGood=v)] for v in ("true", "false"))
        late = boot("2026-01-01T18:40:00Z")
        for name, evs, typ, score, why in (
                ("a whole stop", ask + e109 + log + stop + on, "shutdown", 100, []),
                ("6006 missing", ask + stop + on, "shutdown", 90, ["no_6006"]),
                ("13 missing", ask + log + on, "shutdown", 90, ["no_13"]),
                ("only the request", ask + on, "unknown", 0, ["no_stop_events"]),
                ("only the request, next boot says it completed", ask + on + good, "shutdown", 85, ["no_stop_events_ok"]),
                ("no request, back in 2 minutes", log + stop + on, "shutdown", 85, ["kind_gap"]),
                ("no request, 109 says so", e109 + log + stop + on, "shutdown", 85, ["kind_109_assumed"]),
                ("whole stop, next boot disagrees", ask + log + stop + on + bad, "shutdown", 70, ["status_bad"]),
                ("whole stop and a lone 6008", ask + log + stop + on + e6008, "shutdown", 80, ["only_6008"]),
                ("a restart that came back late", [req(f"{OFF}:00Z", "x.exe", "0x0", kind="restart")] + log + stop + late, "restart", 90, ["restart_late"]),
                ("41 and 6008", on + k41 + e6008, "hard", 100, []),
                ("only 41", on + k41, "hard", 90, ["only_41"]),
                ("only 41, next boot agrees", on + k41 + bad, "hard", 100, []),
                ("only 6008", on + e6008, "hard", 80, ["no_41"]),
                ("only the next boot's status", on + bad, "hard", 60, ["only_status"]),
                ("41 and 6008 after a whole stop", ask + log + stop + on + k41 + e6008, "hard", 85, ["stopped_first"]),
                ("nothing at all", on, "unknown", 0, ["nothing_logged"]),
                ("nothing, but the next boot says it completed", on + good, "unknown", 0, ["status_says_good"]),
                ("only a logoff", [ev(f"{OFF}:02Z", WL, 7002)] + on, "unknown", 0, ["only_logoff"])):
            with self.subTest(name):
                x = last(base() + evs)
                self.check(x)
                self.assertEqual((x["type"], round(x["confidence"] * 100), keys(x)), (typ, score, why))

    def test_the_first_boot_of_a_log_has_no_verdict(self):
        x = transitions(run(base()))[0]
        self.assertEqual((x["type"], x["confidence"], keys(x)), ("unknown", 0, ["log_starts"]))
        self.assertEqual(confidence.percent(x), "—")

    def test_the_points_are_the_teams_to_tune(self):
        cfg = catalog.load_config()
        cfg["confidence"]["no_6006"] = 25
        evs = base() + [req(f"{OFF}:00Z", "x.exe", "0x0", kind="power off"), ev(f"{OFF}:10Z", KG, 13)] + boot(f"{ON}:00Z")
        self.assertEqual(last(evs, cfg)["confidence"], 0.75)
        cfg["confidence"]["no_6006"] = 0          # a reason worth nothing is not shown
        self.assertEqual((last(evs, cfg)["confidence"], keys(last(evs, cfg))), (1.0, []))

    def test_every_reason_has_its_points_and_its_words(self):
        undecided = {"log_starts", "gap_hides_it", "system_missing", "only_logoff", "status_says_good", "nothing_logged", "slept_then_nothing",
                     "no_stop_events", "fast_unfinished", "fast_cut", "only_6008_gap", "press_gap", "restart_gap", "stopped_gap", "no_41_down"}
        self.assertEqual(set(confidence.WORDS) - undecided, set(catalog.DEFAULTS["confidence"]))
        with open(engine.__file__, encoding="utf-8") as f:
            source = f.read()
        for key in confidence.WORDS:
            self.assertRegex(source, rf'"{key}"', f"{key}: nothing in the engine gives this reason")

    def test_the_demo_case_and_its_reports_say_why(self):
        events, src, _ = parser.load(demo.build(tempfile.mkdtemp()))
        r = engine.analyze(events, catalog.load_config(), src)
        for x in r["items"]:
            with self.subTest(x["id"]):
                self.check(x)
        got = {x["id"]: (round(x["confidence"] * 100), keys(x)) for x in r["items"]}
        self.assertEqual({k: got[k] for k in ("T2", "T4", "T5", "T6", "T10", "T13", "S2", "S4")}, {
            "T2": (100, []), "T4": (100, []), "T5": (100, []), "T6": (90, ["no_6006"]), "T10": (0, ["nothing_logged"]),
            "T13": (85, ["kind_109_assumed"]), "S2": (90, ["sleep_entry_missing"]), "S4": (80, ["never_woke"])})
        html, csv = report.to_html(r, 0, {"details": True}).decode(), report.to_csv(r).decode("utf-8")
        for text in (html, csv):
            self.assertIn("Event 6006 (event log closed) is missing", text)
        self.assertIn("confidence —: Nothing was logged on either side", ai_tasks.summary(r)["prompt"])
        self.assertIn("Self-check: the starts LENS found agree with Windows' own uptime counter (event 6013) in 17 of 17 readings",
                      report.to_html(r, 0, {"quality": True}).decode())
        old = {**r["items"][5]}          # a case analysed by an older LENS has the score only: said so, nothing made up
        for k in ("confidence_ok", "confidence_why", "confidence_short"):
            old.pop(k)
        self.assertIn("did not keep the reasons", report.to_html({**r, "items": [old]}, 0, {"details": True}).decode())


class TestWhenItWentOff(unittest.TestCase):
    def test_a_report_has_one_score_per_power_cycle(self):
        """The model's odds are not a second confidence: the printed report shows none, only who said what."""
        r = engine.analyze(parser.load(demo.build(tempfile.mkdtemp()))[0], catalog.load_config())
        r.update(id="x", case_name="x", input_paths=[])
        t8 = next(x for x in r["items"] if x["id"] == "T8")
        a = {"decision": {"status": "agree", "cause": "drive", "probability": 0.77}, "rules": "drive", "model": ["drive", 0.77], "reviewer": "drive"}
        r["ai"] = {"items": {"T8": a}, "model_v": 1, "summary": {}}
        text = report.to_html(r, 0).decode("utf-8")
        self.assertIn("Rules: ", text)
        self.assertNotIn("77%", text)
        self.assertNotIn("probability", text)
        self.assertIn(report.percent(t8), text)

    def test_6008_says_until_when_windows_was_running(self):
        """The log goes quiet at 17:50; 6008's own data says Windows was alive at 17:58: that is when it went off."""
        x = last(base() + boot(f"{ON}:00Z") + [ev(f"{ON}:20Z", KP, 41, BugcheckCode=0), ev(f"{ON}:16Z", EL, 6008, Binary=alive(17, 58))])
        self.assertEqual((x["time"], x["off_basis"], x["last_alive"]), ("2026-01-01T17:58:00.000Z", "heartbeat", "2026-01-01T17:50:00.000Z"))
        self.assertEqual(x["drive"]["before"]["anchor"], "2026-01-01T17:58:00.000Z")       # the drive window ends there too
        self.assertIn("last known running at 2026-01-01T17:58", " ".join(e["note"] for e in x["evidence_found"]))

    def test_binary_data_that_makes_no_sense_is_not_used(self):
        for raw in ("", "zz", "00", alive(17, 58)[:40], alive(17, 58, tz_min=7), alive(17, 40), alive(19, 30)):
            with self.subTest(raw[:12]):
                x = last(base() + boot(f"{ON}:00Z") + [ev(f"{ON}:20Z", KP, 41, BugcheckCode=0), ev(f"{ON}:16Z", EL, 6008, Binary=raw)])
                self.assertEqual((x["off_basis"], x["time"]), ("last_event", "2026-01-01T17:50:00.000Z"))


class TestFastStartup(unittest.TestCase):
    ask = [req(f"{OFF}:00Z", "C:\\Windows\\explorer.exe", "0x0", kind="power off"), ev(f"{OFF}:06Z", KP, 42, TargetState=6)]

    def test_a_fast_startup_shutdown_is_not_a_sleep(self):
        r = run(base() + self.ask + [ev("2026-01-02T08:00:00Z", KP, 107, TargetState=6), ev("2026-01-02T08:00:01Z", KB, 27, BootType=1),
                                     ev("2026-01-02T08:00:12Z", PT, 1, SleepTime="2026-01-01T18:00:06Z", WakeTime="2026-01-02T08:00:00Z", TargetState=6)])
        x = transitions(r)[-1]
        self.assertEqual((len(transitions(r)), x["type"], x["subtype"], x["confidence"]), (2, "shutdown", "Fast Startup (kernel hibernated)", 1.0))
        self.assertEqual([i for i in r["items"] if i["type"] == "sleep"], [])

    def test_a_failed_fast_startup_is_not_a_hard_shutdown(self):
        """The next start could not use the saved state, so Windows started from scratch and calls the shutdown unclean (41,
        6008). Kernel-Boot 29 says what really happened, also when the shutdown's own event 42 is missing."""
        start = boot("2026-01-02T08:00:00Z") + [ev("2026-01-02T08:00:20Z", KP, 41, BugcheckCode=0), ev("2026-01-02T08:00:16Z", EL, 6008)]
        failed = [ev("2026-01-02T08:00:01Z", KB, 29, level=2, FailureStatus="0xC00000D4")]
        for name, before, after, want in (
                ("all logged", self.ask, failed, ("shutdown", 0.9, ["fast_not_resumed"])),
                ("42 missing", self.ask[:1], failed, ("shutdown", 0.8, ["fast_not_resumed", "no_42_fast"])),
                ("nothing of the shutdown logged", [], failed, ("shutdown", 0.8, ["fast_not_resumed", "no_42_fast"])),
                ("29 missing: it can be either", self.ask, [], ("unknown", 0, ["fast_unfinished"]))):
            with self.subTest(name):
                x = last(base() + before + start + after)
                self.assertEqual((x["type"], x["confidence"], keys(x)), want)

    def test_kernel_boot_27_can_be_missing(self):       # as reported for Windows 11
        for start in ([ev("2026-01-02T08:00:00Z", KP, 107, TargetState=6)], [ev("2026-01-02T08:00:00Z", KP, 107)],
                      [ev("2026-01-02T08:00:12Z", PT, 1, SleepTime="2026-01-01T18:00:06Z", WakeTime="2026-01-02T08:00:00Z")]):
            r = run(base() + self.ask + start + [ev("2026-01-02T09:00:00Z", SCM, 7036)])
            x = transitions(r)[-1]
            self.assertEqual((len(transitions(r)), x["type"], x["subtype"]), (2, "shutdown", "Fast Startup (kernel hibernated)"))

    def test_the_next_start_could_not_use_it(self):
        """Kernel-Boot 29 with 41 and 6008: the user did shut it down. The saved state was lost, not the shutdown."""
        x = last(base() + self.ask + boot("2026-01-02T08:00:00Z") + [ev("2026-01-02T08:00:01Z", KB, 29, FailureStatus="0xC00000D4"),
                 ev("2026-01-02T08:00:05Z", KP, 41, BugcheckCode=0), ev("2026-01-02T08:00:16Z", EL, 6008)])
        self.assertEqual((x["type"], x["subtype"], keys(x)), ("shutdown", "Fast Startup shutdown, next start failed", ["fast_not_resumed"]))
        self.assertTrue(any("read back from the system drive" in f["text"] and f["severity"] == "warn" for f in x["flags"]))
        # without 29 nothing says whether the shutdown had finished: no verdict, and the reason
        x = last(base() + self.ask + boot("2026-01-02T08:00:00Z") + [ev("2026-01-02T08:00:05Z", KP, 41, BugcheckCode=0), ev("2026-01-02T08:00:16Z", EL, 6008)])
        self.assertEqual((x["type"], keys(x)), ("unknown", ["fast_unfinished"]))

    def test_a_later_wake_is_no_start(self):
        """One Fast Startup shutdown has one start: a sleep's wake with no target state, hours later, stays a wake."""
        r = run(base() + self.ask + [ev("2026-01-02T08:00:00Z", KP, 107, TargetState=6), ev("2026-01-02T08:00:01Z", KB, 27, BootType=1),
                                     ev("2026-01-02T12:00:00Z", KP, 42, TargetState=4), ev("2026-01-02T13:00:00Z", KP, 107)])
        self.assertEqual((len(transitions(r)), len([i for i in r["items"] if i["type"] == "sleep"])), (2, 1))


class TestStarts(unittest.TestCase):
    def test_a_start_seen_only_by_41_and_6008(self):
        """An export of errors only has no 12 or 6005: the unclean shutdowns are still found."""
        evs = [ev("2026-01-01T09:00:00Z", "disk", 153, level=3), ev(f"{ON}:20Z", KP, 41, level=1, BugcheckCode=0), ev(f"{ON}:36Z", EL, 6008, level=2),
               ev("2026-01-03T09:00:20Z", KP, 41, level=1, BugcheckCode=0x9F), ev("2026-01-03T09:00:30Z", EL, 6008, level=2)]
        r = run(evs)
        self.assertEqual([(x["type"], x["subtype"], x["confidence"]) for x in transitions(r)],
                         [("hard", "Power loss / hang / forced reset", 0.9), ("hard", "Crash (bugcheck 0x9F)", 0.9)])
        self.assertEqual(keys(transitions(r)[0]), ["boot_not_logged"])
        self.assertTrue(r["integrity"]["filtered"])               # and the case says normal shutdowns can't be seen in it

    def test_a_start_proven_by_the_stop_before_it(self):
        x = last(base() + [req(f"{OFF}:00Z", "x.exe", "0x0", kind="power off"), ev(f"{OFF}:08Z", EL, 6006), ev(f"{OFF}:10Z", KG, 13),
                           ev("2026-01-02T08:00:00Z", SCM, 7036), ev("2026-01-02T09:00:00Z", SCM, 7036)])
        self.assertEqual((x["type"], keys(x), x["boot_time"]), ("shutdown", ["boot_not_logged"], "2026-01-02T08:00:00.000Z"))

    def test_the_event_log_service_restarted_is_no_boot(self):
        evs = base() + [ev(f"{OFF}:00Z", EL, 6006), ev(f"{OFF}:05Z", EL, 6009), ev(f"{OFF}:05Z", EL, 6005),
                        ev(f"{OFF}:06Z", EL, 6013, param5=10 * 3600 + 6), ev("2026-01-01T19:00:00Z", SCM, 7036)]
        r = run(evs)
        self.assertEqual((r["counts"]["boots"], len(r["integrity"]["boot_check"]["log_restarts"])), (1, 1))
        evs[-2].data["param5"] = "6"            # the counter says Windows just started: a boot, then
        self.assertEqual(run(evs)["counts"]["boots"], 2)

    def test_a_quick_restart_keeps_its_own_stop_events(self):
        """12 lost and only 40 s off: the start must not be placed before the stop events of the restart itself."""
        x = last(base() + [req(f"{OFF}:00Z", "x.exe", "0x0"), ev(f"{OFF}:08Z", EL, 6006), ev(f"{OFF}:10Z", KG, 13),
                           ev(f"{OFF}:50Z", KB, 27, BootType=0), ev("2026-01-01T18:01:05Z", EL, 6005)])
        self.assertEqual((x["type"], x["confidence"], x["boot_time"]), ("restart", 1.0, "2026-01-01T18:00:50.000Z"))

    def test_a_cancelled_shutdown_did_not_end_the_session(self):
        x = last(boot("2026-01-01T08:00:00Z") + [req("2026-01-01T12:00:00Z", "x.exe", "0x0", kind="restart"), ev("2026-01-01T12:20:00Z", SCM, 7036)]
                 + boot("2026-01-01T12:30:00Z") + [ev("2026-01-01T12:30:20Z", KP, 41, BugcheckCode=0), ev("2026-01-01T12:30:30Z", EL, 6008)])
        self.assertEqual((x["type"], x["subtype"]), ("hard", "Power loss / hang / forced reset"))       # not "hung restart"
        self.assertTrue(any("cancelled or blocked" in f["text"] for f in x["flags"]))
        self.assertIsNone(x["software"]["initiator"])


class TestSleep(unittest.TestCase):
    def one(self, evs):
        return next(x for x in run(base() + evs + [ev("2026-01-01T22:00:00Z", SCM, 7036)])["items"] if x["type"] == "sleep")

    def test_scores(self):
        enter, wake = ev("2026-01-01T19:00:00Z", KP, 42, TargetState=4), ev("2026-01-01T20:00:00Z", KP, 107, TargetState=4)
        rep = ev("2026-01-01T20:00:12Z", PT, 1, SleepTime="2026-01-01T19:00:00Z", WakeTime="2026-01-01T20:00:00Z", TargetState=4)
        for name, evs, score, why in (("start and wake", [enter, wake], 100, []), ("start, wake and report", [enter, wake, rep], 100, []),
                                      ("start missing", [wake, rep], 90, ["sleep_entry_missing"]), ("wake missing", [enter, rep], 90, ["wake_missing"]),
                                      ("only the report", [rep], 80, ["sleep_entry_missing", "wake_missing"]),
                                      ("only the wake", [wake], 60, ["sleep_start_unknown"]), ("only the start", [enter], 70, ["wake_guessed"]),
                                      ("Modern Standby", [ev("2026-01-01T19:00:00Z", KP, 506), ev("2026-01-01T20:00:00Z", KP, 507)], 100, [])):
            with self.subTest(name):
                x = self.one(evs)
                self.assertEqual((round(x["confidence"] * 100), sorted(keys(x))), (score, sorted(why)))

    def test_standby_that_turned_into_hibernate_is_one_sleep(self):
        r = run(base() + [ev("2026-01-01T19:00:00Z", KP, 506), ev("2026-01-01T21:00:00Z", KP, 42, TargetState=5),
                          ev("2026-01-02T08:00:00Z", KB, 27, BootType=2), ev("2026-01-02T08:00:01Z", KP, 107, TargetState=5)])
        sl = [x for x in r["items"] if x["type"] == "sleep"]
        self.assertEqual([(x["kind"], x["subtype"], x["confidence"]) for x in sl], [("hibernate", "Modern Standby, then hibernate (S4)", 1.0)])


class TestCauses(unittest.TestCase):
    def test_battery_and_heat_are_named(self):
        for eid, trigger in ((524, "battery"), (86, "heat")):
            hard = last(base() + [ev(f"{OFF}:00Z", KP, eid, level=2)] + boot(f"{ON}:00Z") + [ev(f"{ON}:20Z", KP, 41, BugcheckCode=0), ev(f"{ON}:30Z", EL, 6008)])
            soft = last(base() + [ev(f"{OFF}:00Z", KP, eid, level=2), ev(f"{OFF}:08Z", EL, 6006), ev(f"{OFF}:10Z", KG, 13)] + boot("2026-01-01T19:30:00Z"))
            with self.subTest(trigger):
                self.assertEqual((hard["type"], hard["software"]["trigger"], hard["software"]["strength"]), ("hard", trigger, "likely"))
                self.assertEqual((soft["type"], soft["software"]["trigger"]), ("shutdown", trigger))

    def test_battery_left_is_shown(self):
        x = last(base() + [ev(f"{OFF}:00Z", KP, 105, AcOnline="false", RemainingCapacity=4100, FullChargeCapacity=52000)] + boot(f"{ON}:00Z")
                 + [ev(f"{ON}:20Z", KP, 41, BugcheckCode=0)])
        self.assertTrue(any("8% charged" in t for t in x["software"]["reasons"]), x["software"]["reasons"])

    def test_crashes_that_are_not_faults_are_named(self):
        for code, name in ((0x1C8, "Power button long-press (crash 0x1C8)"), (0xE2, "Crash started by hand (0xE2)"), (0x7A, "Crash (bugcheck 0x7A)")):
            x = last(base() + boot(f"{ON}:00Z") + [ev(f"{ON}:20Z", KP, 41, BugcheckCode=code), ev(f"{ON}:30Z", EL, 6008)])
            self.assertEqual((x["type"], x["subtype"]), ("hard", name))


class TestUptimeCheck(unittest.TestCase):
    """LENS's boots against Windows' own uptime counter (6013), which no rule reads."""

    def test_agrees_and_disagrees(self):
        good = base() + [ev("2026-01-01T12:00:00Z", EL, 6013, param5=4 * 3600)]
        self.assertEqual({k: v for k, v in run(good)["integrity"]["boot_check"].items() if k in ("readings", "agree", "off")},
                         {"readings": 1, "agree": 1, "off": []})
        bad = base() + [ev("2026-01-01T12:00:00Z", EL, 6013, param5=3600)]         # it says there was a start at 11:00
        check = run(bad)["integrity"]["boot_check"]
        self.assertEqual((check["agree"], check["off"][0]["says"][:16]), (0, "2026-01-01T11:00"))

    def test_running_on_through_a_fast_startup_and_before_the_log(self):
        evs = base() + TestFastStartup.ask + [ev("2026-01-02T08:00:00Z", KP, 107, TargetState=6), ev("2026-01-02T08:00:01Z", KB, 27, BootType=1),
                                              ev("2026-01-02T12:00:00Z", EL, 6013, param5=28 * 3600)]
        self.assertEqual(run(evs)["integrity"]["boot_check"]["agree"], 1)
        early = [ev("2026-01-01T08:00:00Z", SCM, 7036), ev("2026-01-01T12:00:00Z", EL, 6013, param5=50 * 3600)]
        check = run(early)["integrity"]["boot_check"]
        self.assertEqual((check["readings"], check["early"]), (0, 1))


if __name__ == "__main__":
    unittest.main()
