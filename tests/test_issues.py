"""Issues by name (lens/issues.py) and what the team knows of them (lens/known.py): the events written as Windows writes them, what
LENS calls each, how it counts them over a case, what it makes of them for a claim, and the names a team gives.
Run with:  python -m unittest discover -s tests -v"""
import csv
import html
import io
import json
import os
import re
import shutil
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
import zipfile
from http.server import ThreadingHTTPServer
from itertools import combinations
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import winsim  # noqa: E402
from lens import ai_tasks, brief, catalog, decision, demo, engine, issues, known, ml, parser, report, server, store  # noqa: E402
from test_compare import Case, day, points, unclean  # noqa: E402
from test_engine import KP, SAMSUNG, WD, app, boot, ev, hard_cycle, inv, run, transitions  # noqa: E402

GUESS = re.compile(r"\b((?:un)?likely|possibl[ey]|probabl[ey]|maybe|perhaps|suspect\w*|might|seems?)\b", re.I)
GB = 2 ** 30


def demo_logs():
    with tempfile.TemporaryDirectory() as d:
        return parser.load(demo.build(d))


def wer(t, event, *p, dump=""):
    """Windows Error Reporting 1001: bucket, type, event name, response, cab, P1 ... P10, files. An Information event."""
    return app(t, "Windows Error Reporting", 1001, level=4, **{f"param{i}": v for i, v in enumerate(
        ["", "0", event, "Not available", "0", *p, *[""] * (10 - len(p)), dump], 1)})


def low_memory(t, *held, used=33.6, limit=34.3, paged=0.4, nonpaged=0.5, tag="MmSt"):
    d = {"SystemCommitCharge": int(used * GB), "SystemCommitLimit": int(limit * GB), "PagedPoolUsage": int(paged * GB),
         "NonPagedPoolUsage": int(nonpaged * GB), "PagedPoolInfo.Tag_1.Name": "CM31", "NonPagedPoolInfo.Tag_1.Name": tag}
    for i, (name, gb) in enumerate(held, 1):
        d.update({f"Process_{i}.Name": name, f"Process_{i}.CommitCharge": int(gb * GB)})
    return ev(t, "Microsoft-Windows-Resource-Exhaustion-Detector", 2004, level=3, **d)


def crashed(t, name, code="c0000005", module="ntdll.dll", path=""):
    return app(t, "Application Error", 1000, AppName=name, AppVersion="1.0", ModuleName=module, ExceptionCode=code, AppPath=path)


def hung(t, name):
    return app(t, "Application Hang", 1002, param1=name, param2="1.0")


def esent(t, eid, secs, path=r"C:\ProgramData\Microsoft\Search\Data\edb.jtx"):
    return app(t, "ESENT", eid, level=3, **dict(zip((f"param{i}" for i in range(1, 9)), (
        "svchost", "3184,R,98", "DS_Token_DB: ", path, "4096 (0x0000000000001000)", "4096 (0x00001000)", secs, "15"))))


def failure(before=(), after=(), **k41):
    """A power cycle that ends in a hard shutdown at 10:00, as LENS reads it."""
    return transitions(run(hard_cycle([inv("2026-01-01T08:00:03Z", 0, SAMSUNG), *before], after, **k41)))[1]


class Names(unittest.TestCase):
    """What an event is called: by its provider, its ID and its fields; never by its level or its text."""

    def first(self, *evs, **k41):
        t = failure(evs, **k41)
        return t["issues"][0] if t["issues"] else None

    def test_radar(self):
        for name in ("RADAR_PRE_LEAK_64", "RADAR_PRE_LEAK_WOW64", "radar_pre_leak_64"):
            x = self.first(wer("2026-01-01T09:20:00Z", name, "game.exe", "2.1", "10.0.22631.2.0.0"))
            self.assertEqual((x["key"], x["kind"], x["name"], x["to"], x["when"]),
                             ("leak|game.exe", "leak", "Memory leak reported: game.exe", "the makers of game.exe", "40 min before it went off"))
            self.assertEqual(x["facts"], f"{name}, version 2.1")
        self.assertEqual(self.first(wer("2026-01-01T09:20:00Z", "RADAR_PRE_LEAK_64", "Explorer.EXE"))["to"], "Microsoft")

    def test_low_on_memory_names_what_holds_it(self):
        x = self.first(low_memory("2026-01-01T09:50:00Z", ("game.exe", 27.9), ("game.exe", 1.1), ("dwm.exe", 0.4)))
        self.assertEqual((x["key"], x["who"], x["facts"]), ("memory|game.exe", "game.exe", "33.6 GB of 34.3 GB in use, 29.0 GB of it by game.exe"))
        x = self.first(low_memory("2026-01-01T09:50:00Z", ("game.exe", 1.0), nonpaged=22, tag="NvNl"))      # a driver leaks: no process shows it
        self.assertEqual((x["name"], x["to"]), ("Low on memory: Windows' nonpaged pool (tag NvNl)", "the maker of the driver with that pool tag"))
        x = self.first(ev("2026-01-01T09:50:00Z", "Srv", 2019, level=2))
        self.assertEqual((x["kind"], x["name"]), ("memory", "Low on memory: Windows' nonpaged pool"))
        self.assertEqual(self.first(ev("2026-01-01T09:50:00Z", "Microsoft-Windows-Resource-Exhaustion-Detector", 2004, level=3))["kind"], "memory")

    def test_the_real_shape_of_event_2004(self):
        """Through the parser, from the XML that Event Viewer saves."""
        evs, _, _ = demo_logs()
        d = next(e for e in evs if e.eid == 2004).data
        use = issues.memory_use(d)
        self.assertEqual([(n, issues.gb(b)) for n, b, _ in use["top"][:2]], [("demo-editor.exe", "27.9 GB"), ("explorer.exe", "614 MB")])
        self.assertEqual((issues.gb(use["used"]), issues.gb(use["limit"])), ("33.6 GB", "34.3 GB"))

    def test_live_dumps_by_their_code(self):
        for p1, kind, name in (("141", "driver", "Display driver stopped responding: 0x141 VIDEO_ENGINE_TIMEOUT_DETECTED"),
                               ("1a8", "driver", "Display driver stopped responding: 0x1A8 VIDEO_DXGKRNL_BLACK_SCREEN_LIVEDUMP"),
                               ("15e", "kernel", "Kernel problem: 0x15E BUGCODE_NDIS_DRIVER_LIVE_DUMP"), ("abc", "kernel", "Kernel problem: 0xABC")):
            x = self.first(wer("2026-01-01T09:58:00Z", "LiveKernelEvent", p1))
            self.assertEqual((x["kind"], x["name"]), (kind, name))
        t = failure(after=[wer("2026-01-01T10:06:00Z", "LiveKernelEvent", "144")])      # Windows files it after the next start
        x = next(x for x in t["issues"] if x["kind"] == "kernel")
        self.assertEqual((x["ago_s"], x["when"]), (None, "reported 60 s after the next start"))

    def test_a_slow_disk_seen_by_an_app(self):
        for eid, said in ((507, "a read took 36 s"), (508, "a write took 36 s"), (533, "a read or write not finished after 36 s")):
            x = self.first(esent("2026-01-01T09:58:00Z", eid, 36))
            self.assertEqual((x["key"], x["facts"]), ("slowio", rf"{said} · svchost, C:\ProgramData\Microsoft\Search\Data\edb.jtx"))
        self.assertIsNone(self.first(esent("2026-01-01T09:30:00Z", 508, 36)))        # half an hour before: not of that moment

    def test_a_write_that_waited_while_the_pc_slept(self):
        woke = [ev("2026-01-01T09:20:00Z", KP, 42, TargetState=4), ev("2026-01-01T09:54:00Z", KP, 107),
                ev("2026-01-01T09:54:05Z", "Microsoft-Windows-Power-Troubleshooter", 1, SleepTime="2026-01-01T09:20:00Z", WakeTime="2026-01-01T09:54:00Z")]
        t = failure(woke + [esent("2026-01-01T09:54:10Z", 508, 2050)])
        self.assertEqual(([x["key"] for x in t["issues"]], t["drive"]["cause"]), ([], "no_evidence"))
        t = failure(woke + [esent("2026-01-01T09:59:00Z", 508, 40)])        # and one that began well after it woke counts
        self.assertEqual(([x["key"] for x in t["issues"]], t["drive"]["cause"]), (["slowio"], "possible"))

    def test_a_file_that_could_not_be_read(self):
        x = self.first(crashed("2026-01-01T09:58:00Z", "tool.exe", "c0000006", path=r"C:\Tools\tool.exe"))
        self.assertEqual((x["key"], x["cause"], x["facts"]), ("inpage|tool.exe", "drive", r"exception c0000006, C:\Tools\tool.exe"))
        x = self.first(crashed("2026-01-01T09:58:00Z", "tool.exe", "c0000006", path=r"\\server\share\tool.exe"))     # its reads never touch the drive
        self.assertEqual((x["key"], x["cause"]), ("crash|tool.exe", "software"))
        old = {"param1": r"C:\Data\mail.pst", "param2": "Outlook", "param3": "Outlook", "param4": "C000009C", "param5": "3"}
        x = self.first(app("2026-01-01T09:58:00Z", "Application Error", 1005, **old))
        self.assertEqual((x["key"], x["facts"]), ("inpage|outlook", r"error 0xc000009c, bad sectors on the drive, C:\Data\mail.pst"))
        x = self.first(app("2026-01-01T09:58:00Z", "Application Error", 1005, **{**old, "param1": r"\\server\mail\mail.pst"}))
        self.assertEqual(x["kind"], "crash")

    def test_the_display_and_the_rest(self):
        x = self.first(ev("2026-01-01T09:59:00Z", "Display", 4101, level=3, param1="nvlddmkm"))
        self.assertEqual((x["name"], x["to"]), ("Display driver stopped responding: nvlddmkm", "the maker of the graphics driver"))
        self.assertEqual(self.first(hung("2026-01-01T09:59:00Z", "game.exe"))["name"], "App stopped responding: game.exe")
        self.assertEqual(self.first(crashed("2026-01-01T09:59:00Z", "game.exe"))["name"], "App crashed: game.exe")

    def test_nothing_to_explain(self):
        """A stop that somebody asked for has no issues, however much was logged before it."""
        r = run(day(1, hung("2026-01-01T17:58:00Z", "game.exe")) + day(2))
        self.assertEqual([(t["type"], t["issues"], t["others"], t["claim"]) for t in transitions(r)[1:]], [("shutdown", [], [], None)])


class Counting(Case):
    """An issue is compared: before the hard shutdowns, and before the normal stops."""

    def days(self, hard, normal, before_hard=lambda d: [], before_ok=lambda d: []):
        """`hard` days that end in a hard shutdown at 12:00, then `normal` ones."""
        out = []
        for d in range(1, hard + normal + 1):
            end = d <= hard      # an Application event every hour: that log covers every stop, too
            mid = [app(f"2026-01-{d:02d}T{h:02d}:30:00Z", "SecurityCenter", 1, level=4) for h in range(8, 12 if end else 18)] \
                + ([ev(f"2026-01-{d:02d}T12:00:00Z", "Service Control Manager", 7036)] if end else [])
            out += day(d, *(before_hard(d) if end else before_ok(d)), *mid, stop=not end)
            if 1 < d <= hard + 1:
                out += unclean(d)
        return self.case(out + boot(f"2026-01-{hard + normal + 1:02d}T08:00:00Z"))

    def test_what_comes_before_both_goes_last_and_decides_nothing(self):
        r = self.days(2, 6, lambda d: [hung(f"2026-01-{d:02d}T11:58:00Z", "busy.exe"), low_memory(f"2026-01-{d:02d}T11:50:00Z", ("game.exe", 20))],
                      lambda d: [hung(f"2026-01-{d:02d}T17:58:00Z", "busy.exe")])
        t = next(t for t in r["items"] if t["type"] == "hard")
        self.assertEqual([(x["key"], x["tells"], x["hard"], x["ok"]) for x in t["issues"]],
                         [("memory|game.exe", True, [2, 2], [0, 6]), ("hang|busy.exe", False, [2, 2], [6, 6])])
        self.assertEqual(t["issues"][1]["counted"], "before all 2 hard shutdowns and all of the 6 normal stops")
        self.assertEqual((t["claim"]["to"], t["claim"]["issue"]), ("away", "memory|game.exe"))

    def test_a_leak_counts_only_where_it_goes_with_the_failures(self):
        """Windows reported it hours before, and never that the memory ran out (2004)."""
        leak = lambda d: [wer(f"2026-01-{d:02d}T09:10:00Z", "RADAR_PRE_LEAK_64", "game.exe", "2.1")]     # noqa: E731
        t = next(t for t in self.days(2, 5, leak)["items"] if t["type"] == "hard")
        self.assertEqual((t["claim"]["to"], t["claim"]["issue"], t["software"]["trigger"], t["software"]["strength"]), ("away", "leak|game.exe", "leak", "possible"))
        self.assertIn("Memory leak reported: game.exe, 3 h before it went off. The drive logged nothing in the last 60 s. Take it up with the makers of game.exe.", t["claim"]["text"])
        self.assertIn("event 2004 would say so", t["claim"]["open"])
        for r in (self.days(2, 5, leak, leak), self.days(2, 1, leak)):       # before the normal stops too; or too few of them to tell
            t = next(t for t in r["items"] if t["type"] == "hard")
            self.assertEqual((t["claim"]["to"], t["claim"]["issue"], t["software"]["trigger"]), ("open", "leak|game.exe", "none"))
            self.assertIn("Memory leak reported: game.exe, 3 h before it went off.", t["claim"]["text"])

    def odd(self, d, at="11:55:00", eid=77):
        return ev(f"2026-01-{d:02d}T{at}Z", "VendorHealth", eid, level=3)

    def test_an_unknown_event_that_goes_with_the_failures(self):
        r = self.days(4, 12, lambda d: [self.odd(d)])
        t = next(t for t in r["items"] if t["type"] == "hard")
        x = t["issues"][0]
        self.assertEqual((x["key"], x["name"], x["pattern"], x["counted"]),
                         ("event|vendorhealth|77", "VendorHealth 77", True, "before all 4 hard shutdowns and none of the 12 normal stops"))
        self.assertEqual((t["claim"]["to"], t["claim"]["issue"]), ("open", ""))         # LENS has no rule for it: it decides nothing by itself
        self.assertIn("**VendorHealth 77** [T2, T3, T4, T5]: logged before all 4 hard shutdowns and none of the 12 normal stops.", points(brief.case(r), "before"))

    def test_one_that_chance_explains_is_only_listed(self):
        for hard, before_ok in ((1, lambda d: []), (4, lambda d: [self.odd(d, "17:55:00")] if d % 2 else [])):
            r = self.days(hard, 12, lambda d: [self.odd(d)] if d < 3 else [], before_ok)
            t = next(t for t in r["items"] if t["type"] == "hard")
            self.assertEqual(([x["key"] for x in t["issues"]], [x["key"] for x in t["others"]]), ([], ["event|vendorhealth|77"]))

    def test_many_unknown_events_make_no_pattern_by_chance(self):
        """Two hundred events that Windows logs at random, before everything alike: none is taken for a pattern."""
        import random
        rnd = random.Random(5)
        spread = lambda d, h: [self.odd(d, f"{h}:{rnd.randrange(46, 60):02d}:{rnd.randrange(60):02d}", 1000 + rnd.randrange(200)) for _ in range(12)]     # noqa: E731
        for _ in range(5):
            r = self.days(4, 10, lambda d: spread(d, 11), lambda d: spread(d, 17))
            self.assertEqual([x["key"] for t in r["items"] for x in t.get("issues") or []], [])

    def test_the_last_event_before_a_hard_shutdown_is_no_sign(self):
        """Without 6008's heartbeat the time a PC died is that of its last event: that event was picked for being the last."""
        out = []
        for d in range(1, 16):
            end = d <= 4
            out += day(d, *([self.odd(d, "12:00:00")] if end else []), stop=not end)
            if 1 < d <= 5:
                out += unclean(d)[1:]
        t = next(t for t in self.case(out)["items"] if t["type"] == "hard")
        self.assertEqual([x["key"] for x in t["issues"]], [])


class Claims(unittest.TestCase):
    """What LENS says was logged, and where that points: to the drive, elsewhere, or nowhere yet."""

    def check(self, t, to, *words, issue=None):
        c = t["claim"]
        self.assertEqual(c["to"], to, c)
        for w in words:
            self.assertIn(w, c["text"] + " " + c["open"])
        if issue is not None:
            self.assertEqual(c["issue"], issue)
        self.assertEqual(GUESS.findall(" ".join(c.values())), [])

    def test_the_drive_stays_in(self):
        reset = ev("2026-01-01T09:59:40Z", "stornvme", 129, level=3, param1=r"\Device\RaidPort0")
        self.check(failure([reset]), "drive", "The drive logged reset to device ×1 in the last 60 s.", issue="drive|reset to device")
        self.check(failure([reset, hung("2026-01-01T09:59:50Z", "game.exe")]), "drive", "Logged as well: app stopped responding: game.exe, 10 s before it went off.")
        self.check(failure([low_memory("2026-01-01T09:50:00Z", ("game.exe", 28)), reset]), "drive", "Logged as well: low on memory: game.exe")
        self.check(failure(BugcheckCode=0x7A, BugcheckParameter2="0xffffffffc000009c"), "drive", "Crash 0x7A", issue="bugcheck|0x7a")
        self.check(failure([esent("2026-01-01T09:58:00Z", 508, 36)]), "drive", "Slow disk, 120 s before it went off".replace("120 s", "2 min"), issue="slowio")
        self.check(failure([crashed("2026-01-01T09:58:00Z", "tool.exe", "c0000006", path=r"C:\Tools\tool.exe")]), "drive", "Its file could not be read: tool.exe")

    def test_it_points_elsewhere(self):
        self.check(failure([wer("2026-01-01T09:20:00Z", "RADAR_PRE_LEAK_64", "game.exe", "2.1"), low_memory("2026-01-01T09:51:00Z", ("game.exe", 28)),
                            hung("2026-01-01T09:59:30Z", "game.exe")]), "away",
                   "game.exe: memory leak reported 40 min before, memory nearly full 9 min before (33.6 GB of 34.3 GB in use, 28.0 GB of it by game.exe) "
                   "and stopped responding 30 s before it went off. The drive logged nothing in the last 60 s. Take it up with the makers of game.exe.",
                   issue="memory|game.exe")
        self.check(failure(BugcheckCode=0x116), "away", "Crash 0x116", "the graphics driver")
        self.check(failure(BugcheckCode=0xE2), "away", "Crash 0xE2", "Who it was is not in the log.")
        self.check(failure([ev("2026-01-01T09:59:00Z", "Display", 4101, level=3, param1="nvlddmkm")]), "away", "Display driver stopped responding: nvlddmkm")

    def test_another_drive_had_the_trouble(self):
        bad = [ev(f"2026-01-01T09:59:{s}Z", "disk", 153, level=3, param1=r"\Device\Harddisk1\DR1") for s in (20, 30)]
        t = failure([inv("2026-01-01T08:00:04Z", 1, WD), *bad])
        self.check(t, "away", "Another drive (WDC PC SN730 SDBQNTY-512G) had the trouble: I/O retried ×2 in the last 60 s. The Samsung drive logged nothing.")

    def test_still_open(self):
        self.check(failure([wer("2026-01-01T09:20:00Z", "RADAR_PRE_LEAK_64", "game.exe", "2.1")]), "open", "Memory leak reported: game.exe, 40 min before it went off.",
                   "event 2004 would say so", issue="leak|game.exe")
        self.check(failure(), "open", "No warning or error was logged right before it, by the drive or by Windows.", "A power cut and a system drive that stops answering look the same")
        self.check(failure([hung("2026-01-01T09:59:30Z", "game.exe")]), "open", "App stopped responding: game.exe", "an app also stops when its drive does not answer")
        self.check(failure(BugcheckCode=0x9F), "open", "Crash 0x9F DRIVER_POWER_STATE_FAILURE", "A storage driver, such as stornvme.sys, points to the drive.")
        self.check(failure(BugcheckCode=0x124, BugcheckParameter1="0x4"), "open", "Crash 0x124", "An NVMe drive is a PCI Express device too")
        self.check(failure([crashed("2026-01-01T09:59:30Z", "game.exe")]), "open", "App crashed: game.exe")

    def test_an_undetermined_one(self):
        """Records are missing before the next start: how the session ended is not in the log, so nothing points anywhere."""
        evs = hard_cycle([low_memory("2026-01-01T09:50:00Z", ("game.exe", 28))])
        for i, e in enumerate(evs):
            e.rid = 100 + i + (40 if e.time.isoformat()[11:16] >= "10:05" else 0)
        t = transitions(run([e for e in evs if e.eid != 41]))[1]
        self.assertEqual(t["type"], "unknown")
        self.check(t, "open", "The log does not show how this session ended. Logged before it: low on memory: game.exe, 10 min before it went off.")

    def test_a_restart_that_nobody_asked_for(self):
        """lsass.exe crashed and Windows restarted itself: an orderly restart, and still something to decide."""
        evs, src, _ = demo_logs()
        t = next(t for t in engine.analyze(evs, catalog.load_config(), src)["items"] if t["id"] == "T16")
        self.assertEqual((t["type"], t["issues"][0]["name"]), ("restart", "System process crashed: lsass.exe"))
        self.check(t, "away", "System process crashed: lsass.exe")


class OneVoice(unittest.TestCase):
    """The cause and LENS's sentence come from one decision: whatever was logged, they do not contradict each other."""
    WHEA = "Microsoft-Windows-WHEA-Logger"
    SIGNS = {
        "reset": lambda: [ev("2026-01-01T09:59:30Z", "stornvme", 129, level=3, DeviceName=r"\Device\RaidPort0")],
        "other drive": lambda: [inv("2026-01-01T09:00:00Z", 1, WD), ev("2026-01-01T09:59:30Z", "disk", 153, level=3, DeviceName=r"\Device\Harddisk1\DR1")],
        "pcie": lambda: [ev("2026-01-01T09:59:20Z", OneVoice.WHEA, 17, level=3, ErrorSource=4, PrimaryDeviceName=r"PCI\VEN_8086&DEV_0001")],
        "pcie samsung": lambda: [ev("2026-01-01T09:59:20Z", OneVoice.WHEA, 17, level=3, ErrorSource=4, PrimaryDeviceName=r"PCI\VEN_144D&DEV_A80A")],
        "memory": lambda: [low_memory("2026-01-01T09:55:00Z", ("game.exe", 28))],
        "leak": lambda: [wer("2026-01-01T09:20:00Z", "RADAR_PRE_LEAK_64", "game.exe", "2.1")],
        "hang": lambda: [hung("2026-01-01T09:59:30Z", "game.exe")],
        "crash": lambda: [crashed("2026-01-01T09:59:30Z", "game.exe")],
        "critical": lambda: [crashed("2026-01-01T09:59:40Z", "lsass.exe")],
        "slow": lambda: [esent("2026-01-01T09:58:00Z", 508, "35")],
        "unread": lambda: [crashed("2026-01-01T09:59:30Z", "game.exe", "c0000006")],
        "battery": lambda: [ev("2026-01-01T09:59:50Z", KP, 524, level=1)],
        "heat": lambda: [ev("2026-01-01T09:59:50Z", KP, 86, level=1)],
        "unknown warning": lambda: [ev("2026-01-01T09:59:10Z", "DockHealth", 77, level=3)]}

    def test_every_pair_of_signs_with_every_kind_of_crash(self):
        seen = set()
        for pair in [()] + [(a,) for a in self.SIGNS] + list(combinations(self.SIGNS, 2)):
            for code in (0, 0x9F, 0x124, 0x7A, 0x116, 0xE2, 0x133):
                evs = sorted((e for s in pair for e in self.SIGNS[s]()), key=lambda e: e.time)
                t = failure(evs, BugcheckCode=code)
                to, cause, both = t["claim"]["to"], decision.rule_cause(t), " ".join((t["claim"]["text"], t["claim"]["open"]))
                with self.subTest(signs=pair, code=hex(code)):
                    seen.add((to, cause))
                    self.assertIn((to, cause), {("drive", "drive"), ("away", "software"), ("away", "power"), ("away", "user"), ("away", "drive"),
                                                ("open", "unknown"), ("open", "software")})
                    self.assertEqual((to, cause) == ("away", "drive"), "Another drive" in both)
                    self.assertNotRegex(both, GUESS)
                    if cause == "power":                      # only what says so: a log with nothing in it does not
                        self.assertTrue({"battery", "heat"} & set(pair))
        self.assertEqual(len(seen), 7)

    def test_no_sign_no_cause(self):
        for kw, word in ({"SleepInProgress": 4}, "did not wake up"), ({"LongPowerButtonPressDetected": "true"}, "power button"), ({}, "No warning or error was logged"):
            t = failure(**kw)
            self.assertEqual((t["claim"]["to"], decision.rule_cause(t)), ("open", "unknown"), t["subtype"])
            self.assertIn(word, t["claim"]["text"] + t["subtype"])


class NoGuess(unittest.TestCase):
    def test_hundreds_of_random_failures(self):
        """A simulated PC goes through 300 shutdowns, crashes and power losses. Every failure gets its sentence, none of them
        guesses, and none points away from the drive when the drive had logged something."""
        r = engine.analyze(winsim.PC(31, lang="ko", tz_h=9).live(300).numbered(), catalog.load_config())
        seen = 0
        for t in transitions(r):
            c = t["claim"]
            self.assertEqual(bool(c), issues.to_decide(t), t["id"])
            if not c:
                continue
            seen += 1
            said = " ".join([c["text"], c["open"]] + [x["name"] + " " + x["facts"] + " " + x["counted"] for x in t["issues"] + t["others"]])
            self.assertEqual(GUESS.findall(said), [], said)
            if c["to"] == "away":
                self.assertEqual(t["drive"]["before"]["drive_state"], "healthy")
        self.assertGreater(seen, 60)
        for line in brief.lines(brief.case(r)):
            self.assertEqual(GUESS.findall(line), [], line)


class Team(Case):
    """The team's name for an issue: given once, shown wherever the same issue was logged."""

    def setUp(self):
        store.ROOT = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, store.ROOT, True)

    def leaky(self, cid, pc="PC-1", exe="game.exe", *more):
        evs = hard_cycle([inv("2026-01-01T08:00:03Z", 0, SAMSUNG), wer("2026-01-01T09:50:00Z", "RADAR_PRE_LEAK_64", exe, "2.1"), *more])
        for e in evs:
            e.computer = pc
        return self.case(evs, cid)

    def item(self, cid):
        return next(t for t in known.load(cid)["items"] if t["type"] == "hard")

    def test_named_once_shown_everywhere(self):
        self.leaky("a", "PC-1")
        self.leaky("b", "PC-2")
        self.leaky("c", "PC-3", "other.exe")
        known.name("leak|game.exe", "Memory leak reported: game.exe", "RADAR pre-leak", "SSD-123", "software", "Ana", user="ana")
        for cid in "ab":
            t = self.item(cid)
            self.assertEqual({k: t["issues"][0]["team"][k] for k in ("name", "ticket", "by")}, {"name": "RADAR pre-leak", "ticket": "SSD-123", "by": "Ana"})
            self.assertIn("The team knows it as RADAR pre-leak (SSD-123).", t["claim"]["text"])
            self.assertEqual(t["issues"][0]["seen"]["pcs"], 1)
        x = self.item("c")["issues"][0]            # another app's leak is not the same issue: the same kind
        self.assertNotIn("team", x)
        self.assertEqual((x["like"]["name"], x["like"]["issue"]), ("RADAR pre-leak", "Memory leak reported: game.exe"))
        self.assertIn("The team knows it as RADAR pre-leak (SSD-123).", " ".join(points(brief.case(known.load("a")), "before")))

    def test_a_named_leak_whose_memory_ran_out(self):
        """The card goes by the leak then, and must not ask for what the log has: event 2004."""
        self.leaky("a", "PC-1", "game.exe", low_memory("2026-01-01T09:55:00Z", ("game.exe", 28)))
        self.leaky("b", "PC-2", "game.exe")
        known.name("leak|game.exe", "Memory leak reported: game.exe", "RADAR pre-leak", "SSD-123", "software", "Ana", user="ana")
        a, b = self.item("a")["claim"], self.item("b")["claim"]
        self.assertEqual((a["issue"], b["issue"]), ("leak|game.exe", "leak|game.exe"))
        self.assertIn("memory nearly full 5 min before", a["text"])
        self.assertTrue(a["open"].startswith(issues.KINDS["memory"].open), a["open"])
        self.assertTrue(b["open"].startswith(issues.KINDS["leak"].open), b["open"])

    def test_the_team_has_the_last_word_on_whose_it_was(self):
        self.leaky("a", "PC-1", "game.exe", hung("2026-01-01T09:59:30Z", "game.exe"), low_memory("2026-01-01T09:55:00Z", ("game.exe", 28)))
        self.assertEqual(self.item("a")["claim"]["to"], "away")
        known.name("hang|game.exe", "App stopped responding: game.exe", "Firmware stall", "SSD-7", "drive", "Ben", user="ben")
        c = self.item("a")["claim"]
        self.assertEqual((c["to"], c["issue"]), ("drive", "hang|game.exe"))
        self.assertIn("The team knows it as Firmware stall (SSD-7).", c["text"])

    def said(self, cid, cause, by="Ana", issue=""):
        r = known.load(cid)
        t = next(t for t in r["items"] if t["type"] == "hard")
        decision.confirm(cid, r, t["id"], cause, by=by, user=by.lower(), issue=issue)
        return self.item(cid)

    def test_an_engineers_answer_has_the_last_word(self):
        self.leaky("a", "PC-1", "game.exe", low_memory("2026-01-01T09:55:00Z", ("game.exe", 28)))
        log = self.item("a")["claim"]
        self.assertEqual((log["to"], log["cause"]), ("away", "software"))
        self.assertEqual(self.said("a", "software")["claim"], log)                                   # they agree: LENS's own words
        c = self.said("a", "drive")["claim"]
        self.assertEqual((c["to"], c["text"], c["issue"]), ("drive", "Ana says it was the drive.", ""))
        self.assertEqual(c["open"], "From the log alone: " + log["text"])
        self.assertEqual(decision.rule_cause(self.item("a")), "software")                            # the rules' own verdict is not changed by it
        c = self.said("a", "software", issue="leak|game.exe")["claim"]                               # not the one LENS goes by
        self.assertEqual((c["to"], c["text"], c["issue"]), ("away", "Ana says it was software: memory leak reported: game.exe.", "leak|game.exe"))
        known.name("leak|game.exe", "Memory leak reported: game.exe", "RADAR pre-leak", "SSD-1", "software", "Ana", user="ana")
        self.assertIn("**RADAR pre-leak (SSD-1)** [T2]: the team's name for memory leak reported: game.exe.", points(brief.case(known.load("a")), "before"))
        c = self.said("a", "unknown", by="Ben")["claim"]
        self.assertEqual((c["to"], c["text"]), ("open", "Ben could not tell what it was."))
        self.case(hard_cycle([]), "q")                                                               # nothing logged: open, until someone knows
        self.assertEqual((self.item("q")["claim"]["to"], self.item("q")["claim"]["cause"]), ("open", "unknown"))
        c = self.said("q", "power")["claim"]
        self.assertEqual((c["to"], c["text"]), ("away", "Ana says it was the power."))

    def test_another_drive_is_told_from_the_drive_of_the_claim(self):
        evs = [inv("2026-01-01T08:00:03Z", 0, SAMSUNG), inv("2026-01-01T08:00:04Z", 1, WD),
               ev("2026-01-01T09:59:30Z", "disk", 153, level=3, DeviceName=r"\Device\Harddisk1\DR1")]
        self.case(hard_cycle(evs), "w")
        row = lambda: next(x for x in decision.case_view("w", known.load("w"))["items"] if x["type"] == "hard")      # noqa: E731
        self.assertEqual((row()["claim"]["to"], row()["decision"]["cause"], row()["decision"]["label"]), ("away", "drive", "Another drive"))
        self.said("w", "drive")                                                                      # yes: that other drive
        self.assertEqual((row()["claim"]["to"], row()["decision"]["status"], row()["decision"]["label"]), ("away", "confirmed", "Another drive"))
        self.assertNotIn("label", next(x for x in decision.case_view("w", known.load("w"))["items"] if x["type"] != "hard")["decision"])

    def test_a_name_teaches_the_model(self):
        """What the team says of an issue is in the examples of every case that has it; the other cases' are left alone."""
        self.case(hard_cycle([ev("2026-01-01T09:55:00Z", "DockHealth", 77, level=3)]), "a")
        self.case(hard_cycle([]), "b")
        cause = lambda cid: next(x["cause"] for x in decision.case_examples(cid) if x["cycle"] == "T2")              # noqa: E731
        self.assertEqual((cause("a"), cause("b")), ("unknown", "unknown"))
        made = os.stat(os.path.join(store._dir("b"), "features.json")).st_mtime_ns
        known.name("event|dockhealth|77", "DockHealth 77", "Dock firmware bug", "", "power", "Ana", user="ana")
        self.assertEqual((cause("a"), cause("b")), ("power", "unknown"))
        self.assertIn("team:power", next(x["f"] for x in decision.case_examples("a") if x["cycle"] == "T2"))
        self.assertEqual(os.stat(os.path.join(store._dir("b"), "features.json")).st_mtime_ns, made)
        known.forget("event|dockhealth|77", user="ana")
        self.assertEqual(cause("a"), "unknown")

    def test_an_update_of_lens_trains_the_model_once(self):
        self.leaky("a", "PC-1")
        decision.ensure_model()
        folder = decision.models_dir()
        ix = ml.versions(folder)
        ix["versions"][-1]["fv"] = ml.FEATURES_V - 1                   # as a LENS from before the update left it
        ml.write_json(os.path.join(folder, "index.json"), ix)
        decision._up_to_date.discard(folder)
        with mock.patch.object(decision, "learn", wraps=decision.learn) as learn:
            for _ in range(3):
                self.assertIsNotNone(decision.ensure_model())
        self.assertEqual([c.args for c in learn.call_args_list], [("LENS was updated",)])
        self.assertEqual([(e["v"], e.get("fv")) for e in ml.versions(folder)["versions"]], [(1, ml.FEATURES_V - 1), (2, ml.FEATURES_V)])

    def test_an_event_without_a_rule_becomes_an_issue(self):
        odd = ev("2026-01-01T09:55:00Z", "VendorHealth", 77, level=3)
        self.case(hard_cycle([inv("2026-01-01T08:00:03Z", 0, SAMSUNG), odd]), "a")
        t = self.item("a")
        self.assertEqual(([x["key"] for x in t["issues"]], [x["key"] for x in t["others"]]), ([], ["event|vendorhealth|77"]))
        known.name("event|vendorhealth|77", "VendorHealth 77", "Dock firmware bug", "DOCK-9", "software", "Ana", user="ana")
        t = self.item("a")
        self.assertEqual(([x["key"] for x in t["issues"]], t["others"], t["claim"]["to"]), (["event|vendorhealth|77"], [], "away"))
        self.assertEqual(t["claim"]["text"], "VendorHealth 77, 5 min before it went off. The drive logged nothing in the last 60 s. The team knows it as Dock firmware bug (DOCK-9).")

    def test_a_colleague_is_not_overwritten_unseen(self):
        first = known.name("leak|game.exe", "x", "RADAR pre-leak", by="Ana", user="ana", seen="")
        with self.assertRaises(known.Named) as c:
            known.name("leak|game.exe", "x", "Something else", by="Ben", user="ben", seen="")
        self.assertEqual((c.exception.entry["name"], known.book()[0]["name"]), ("RADAR pre-leak", "RADAR pre-leak"))
        with self.assertRaises(known.Named):
            known.forget("leak|game.exe", user="ben", seen="")
        known.name("leak|game.exe", "x", "Leak in game", by="Ben", user="ben", seen=first["when"])      # one who saw it may
        self.assertEqual([(e["name"], e["before"][0]["name"]) for e in known.book()], [("Leak in game", "RADAR pre-leak")])
        self.assertTrue(known.forget("leak|game.exe", user="ben"))
        self.assertEqual(known.book(), [])

    def test_what_is_refused(self):
        for bad in (("", "x", "n"), ("nonsense|x", "x", "n"), ("leak|a", "x", "  "), ("leak|a", "x", "n", "", "moon")):
            with self.assertRaises(ValueError):
                known.name(*bad)

    def test_many_at_once(self):
        ts = [threading.Thread(target=known.name, args=(f"leak|app{i}.exe", "x", f"Leak {i}")) for i in range(40)]
        [t.start() for t in ts], [t.join() for t in ts]
        self.assertEqual(sorted(e["name"] for e in known.book()), sorted(f"Leak {i}" for i in range(40)))

    def test_a_pc_counts_once(self):
        for cid, pc in (("a", "PC-1"), ("b", "PC-2"), ("b2", "pc-2"), ("d", "PC-4")):
            self.leaky(cid, pc)
        self.assertEqual(self.item("a")["issues"][0]["seen"]["pcs"], 2)
        store.delete("d")
        self.assertEqual(self.item("a")["issues"][0]["seen"]["pcs"], 1)

    def test_a_case_from_before_stays_as_it_was(self):
        r = {"items": [{"id": "T1", "type": "hard"}]}
        self.assertEqual(known.put(json.loads(json.dumps(r)), "x"), r)

    def exported(self, cid):
        """The power cycle that failed, in each kind of report: the table's columns, and the text of the HTML / PDF page."""
        r = known.load(cid)
        t = next(t for t in r["items"] if t["type"] == "hard")
        row = next(x for x in csv.DictReader(io.StringIO(report.to_csv(r).decode("utf-8-sig"))) if x["ID"] == t["id"])
        with zipfile.ZipFile(io.BytesIO(report.to_xlsx(r))) as z:
            sheets = html.unescape(" ".join(z.read(n).decode() for n in z.namelist() if n.endswith(".xml")))
        page = report.to_html(r).decode()
        part = page[page.index("<h4>Logged before it</h4>"):][:1500]
        return t, row, sheets, html.unescape(re.sub(r"<[^>]+>", " ", part))

    def test_the_reports_say_it_too(self):
        self.leaky("a", "PC-1", "game.exe", low_memory("2026-01-01T09:55:00Z", ("game.exe", 28)))
        t, row, sheets, page = self.exported("a")
        c = t["claim"]
        self.assertEqual(row["Logged before it"], f"{c['text']} {c['open']}")
        for said in (c["text"], c["open"]):
            self.assertIn(said, sheets)
            self.assertIn(said, page)
        self.assertEqual([x.split(",")[0] for x in row["Issues logged before it"].split("; ")],
                         ["Low on memory: game.exe", "Memory leak reported: game.exe"])
        self.assertIn("Logged as well: Memory leak reported: game.exe", page)
        known.name("leak|game.exe", "Memory leak reported: game.exe", "RADAR pre-leak", "SSD-123", "software", "Ana", user="ana")
        self.said("a", "drive", by="Ben")                        # the team's name, and the engineer's word beside the log's own
        t, row, sheets, page = self.exported("a")
        self.assertIn("RADAR pre-leak (SSD-123) - Memory leak reported: game.exe", row["Issues logged before it"])
        for text in (row["Logged before it"], sheets, page):
            self.assertIn("Ben says it was the drive.", text)
            self.assertIn("From the log alone: game.exe: memory leak reported", text)

    def test_no_verdict_for_the_claim_anywhere(self):
        """The user took it out on 2026-12-24: the page, every kind of report and what the AI is asked say what was logged, and no more."""
        self.leaky("a", "PC-1", "game.exe", low_memory("2026-01-01T09:55:00Z", ("game.exe", 28)))
        old = store.load_result("a")                                       # as saved until then
        for t in old["items"]:
            if t.get("claim"):
                t["claim"]["lead"] = "Still open"
        with mock.patch.object(store, "load_result", return_value=old):
            r = known.load("a")
        t = next(t for t in r["items"] if t["type"] == "hard")
        decision.save_review("a", t["id"], {"cause": "software", "technical": "t", "for_claim": "Points away from the drive."})
        self.assertEqual(decision.case_ai("a")["reviews"][t["id"]], {"cause": "software", "technical": "t"})
        decision.save_summary("a", {"technical": "- **What happened:** x\n- **For the claim:** keep it in\n- **The drive:** y", "simple": "- z"})
        r["ai"] = {**server.Handler._ai_for_report("a", r)}
        self.assertEqual(r["ai"]["summary"]["technical"], "- **What happened:** x\n- **The drive:** y")      # nor in a summary from before
        with zipfile.ZipFile(io.BytesIO(report.to_xlsx(r))) as z:
            sheets = " ".join(z.read(n).decode() for n in z.namelist() if n.endswith(".xml"))
        made = json.loads(report.to_json(r))
        self.assertEqual(next(x for x in made["items"] if x["id"] == t["id"])["logged_before"], {"text": t["claim"]["text"], "open": t["claim"]["open"]})
        self.assertIn("claim", t)                                          # the export is a copy: the case itself is not changed
        for name, text in {"case": json.dumps(r), "bullets": "\n".join(brief.lines(brief.case(r))), "html": report.to_html(r).decode(), "csv": report.to_csv(r).decode("utf-8-sig"),
                           "xlsx": sheets, "json": json.dumps(made), "review": ai_tasks.review(r, t["id"])["prompt"], "summary": ai_tasks.summary(r)["prompt"],
                           "chat": ai_tasks.CHAT_STYLE + str(ai_tasks.chat_context(r, t["id"]))}.items():
            self.assertNotRegex(text.lower(), r"for the claim|points away from|drive in the claim|still open", name)

    def test_a_restart_nobody_asked_for_is_on_the_overview(self):
        evs, src, _ = demo_logs()
        r = engine.analyze(evs, catalog.load_config(), src)
        self.assertIn("**System process crashed: lsass.exe** [T16]: logged before a restart nobody asked for.", points(brief.case(r), "before"))


class Routes(Case):
    def setUp(self):
        store.ROOT = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, store.ROOT, True)
        self.case(hard_cycle([inv("2026-01-01T08:00:03Z", 0, SAMSUNG), wer("2026-01-01T09:50:00Z", "RADAR_PRE_LEAK_64", "game.exe", "2.1")]), "a")
        h = ThreadingHTTPServer(("127.0.0.1", 0), type("Quiet", (server.Handler,), {"log_message": lambda *a: None}))
        threading.Thread(target=h.serve_forever, daemon=True).start()
        self.addCleanup(h.server_close)
        self.addCleanup(h.shutdown)
        self.url = f"http://127.0.0.1:{h.server_address[1]}/api/"

    def call(self, path, body=None):
        req = urllib.request.Request(self.url + path, json.dumps(body).encode() if body is not None else None, {"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req) as a:
                return a.status, json.loads(a.read())
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read())

    def test_name_rename_remove(self):
        on = {"case": "a", "cycle": "T2", "key": "leak|game.exe"}
        code, r = self.call("ai/issues", {**on, "name": "RADAR pre-leak", "ticket": "SSD-123", "cause": "software", "seen": ""})
        self.assertEqual((code, r["row"]["issues"][0]["team"]["name"], r["issues"][0]["from"]["cycle"]), (200, "RADAR pre-leak", "T2"))
        self.assertIn("SSD-123", r["row"]["claim"]["text"])
        when = r["issues"][0]["when"]
        self.assertEqual(self.call("ai/issues", {"key": "leak|game.exe", "name": "Leak", "seen": when})[1]["issues"][0]["issue"], "Memory leak reported: game.exe")
        self.assertEqual([e["name"] for e in self.call("ai/issues")[1]], ["Leak"])
        self.assertEqual(self.call("ai/issues", {"key": "leak|game.exe", "name": None})[1]["issues"], [])
        self.assertEqual(self.call("ai/issues", {**on, "key": "leak|nope.exe", "name": "x"}), (400, {"error": "Choose the issue first"}))

    def test_an_answer_with_its_issue(self):
        code, r = self.call("ai/confirm", {"case": "a", "cycle": "T2", "cause": "software", "issue": "leak|game.exe", "called": "RADAR pre-leak", "ticket": "SSD-123", "seen": ""})
        self.assertEqual((code, r["row"]["confirmed"]["issue"], r["row"]["issues"][0]["team"]["cause"], r["named"]),
                         (200, {"key": "leak|game.exe", "name": "Memory leak reported: game.exe"}, "software", None))
        self.assertEqual(self.call("ai/confirm", {"case": "a", "cycle": "T2", "cause": "software", "issue": "leak|x"})[0], 400)
        self.assertNotIn("user", self.call("ai/issues")[1][0])
        past = decision.similar(next(e for e in decision.library())["features"])
        self.assertEqual(past[0]["issue"]["key"], "leak|game.exe")                   # the reviewer is shown what it was


class WithTheAI(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        evs, src, _ = demo_logs()
        cls.r = engine.analyze(evs, catalog.load_config(), src)
        cls.q = ai_tasks.review(cls.r, "T17", past=[{"case_name": "HP 1", "cycle": "T4", "cause": "software", "similarity": 0.8, "desc": "hard shutdown",
                                                    "note": "", "issue": {"key": "leak|x.exe", "name": "Memory leak reported: x.exe"}}])

    def answer(self, **more):
        e = {x["name"].split(":")[0]: x["event"] for x in self.q["issues"].values()}["Low on memory"]
        return json.dumps({"verdict": "hard", "cause": "software", "issue": "I1", "confidence": 0.8, "reasons": [{"text": "Memory was full.", "events": [e]}],
                           "technical_summary": "t", "simple_summary": "s", **more})

    def check(self, **more):
        return ai_tasks.check("review", self.answer(**more), self.q)

    def test_the_reviewer_reads_the_issues_by_name(self):
        p = self.q["prompt"]
        self.assertIn("I1 | Low on memory: demo-editor.exe | 33.6 GB of 34.3 GB in use, 27.9 GB of it by demo-editor.exe | 9 min before it went off | "
                      "before 1 of 6 hard shutdowns and none of the 8 normal stops | event E10", p)
        self.assertIn("RADAR_PRE_LEAK_64", p)
        self.assertIn("it was: Memory leak reported: x.exe", p)
        self.assertNotIn(next(t for t in self.r["items"] if t["id"] == "T17")["claim"]["text"], p)      # LENS's own sentence is not told: a second opinion, not an echo

    def test_what_it_decides_is_checked(self):
        c = self.check()
        self.assertEqual((c["issue"]["key"], c["problems"]), ("memory|demo-editor.exe", []))
        for more, why in (({"issue": "I9"}, "The issue it names is not one of this power cycle's"),
                          ({"issue": "I2"}, "none of its reasons cites that issue's event"),
                          ({"reasons": [{"text": "x", "events": ["E99"]}]}, "not in this power cycle's lists")):
            c = self.check(**more)
            self.assertTrue(any(why in x for x in c["problems"]), (more, c["problems"]))

    def test_the_summary_and_the_chat_have_them_too(self):
        s = ai_tasks.summary(self.r)["prompt"]
        self.assertIn("ISSUES BY NAME", s)
        self.assertIn("what was logged: demo-editor.exe: memory leak reported", s)
        c = str(ai_tasks.chat_context(self.r, "T17"))
        self.assertIn("ISSUES BY NAME", c)
        self.assertIn("what was logged: demo-editor.exe: memory leak reported", c)
        self.assertIn("say first what the log points to", ai_tasks.CHAT_STYLE)

    def test_names_of_people_and_pcs_stay_masked(self):
        r = json.loads(json.dumps(self.r))
        x = next(t for t in r["items"] if t["id"] == "T17")["issues"][0]
        x["team"] = {"name": f"Leak on {r['computer']}", "ticket": "", "cause": "software", "by": "Ana", "when": ""}
        self.assertNotIn(r["computer"], ai_tasks.review(r, "T17")["prompt"])


if __name__ == "__main__":
    unittest.main()
