"""LENS's verdicts against the truth: a simulated PC (tests/winsim.py) goes through hundreds of random shutdowns, crashes,
power losses and sleeps, writes the events Windows logs for them, and every verdict is compared with what really happened -
with complete logs, in other languages, with events missing and with stretches of the log lost.
Run with:  python -m unittest discover -s tests -v"""
import collections
import os
import re
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import winsim  # noqa: E402
from lens import catalog, engine  # noqa: E402

# what happened -> how LENS says it went (the start of a verdict's detail)
SAYS = {"shutdown": ("Full shutdown", "Shutdown"), "restart": ("Restart",), "fast": ("Fast Startup",),
        "fast_failed": ("Fast Startup shutdown, next start failed",), "crash": ("Crash (bugcheck 0x",),
        "power": ("Power loss / hang", "Unexpected shutdown"), "button": ("Power button long-press",),
        "hang": ("Shutdown started but did not complete",), "hang_button": ("Power button long-press after a hung",),
        "sleep_power": ("Did not wake from sleep",), "standby_power": ("Did not wake from sleep",),
        "hibernate_failed": ("Did not resume from hibernate",), "sleep_button": ("Power button long-press - did not wake",)}
SURE = 0.8          # a verdict with this much confidence must not be wrong


def compare(pc, events):
    """-> counts of what LENS got right and wrong, and its result."""
    r = engine.analyze(events, catalog.load_config())
    left = [x for x in r["items"] if x["type"] != "sleep"]
    c = collections.Counter(cycles=len(pc.truth), first=1)

    def apart(x, truth):     # a power cycle is found by its start, or by when it went off if the start was not logged
        return min(abs(x["boot_ts"] - truth["on"]), abs(x["off_ts"] - truth["off"]) if x["off_ts"] else 1e9)

    for truth in pc.truth:
        x = min(left, key=lambda t: apart(t, truth), default=None)
        if x is None or apart(x, truth) > 400:
            c["not found"] += 1
            continue
        left.remove(x)
        if x["type"] == "unknown":
            c["undecided"] += 1
        elif x["subtype"] == engine.EITHER and truth["type"] in ("shutdown", "restart"):
            c["either"] += 1        # it stopped normally, and LENS says that the log does not say which of the two
        elif x["type"] != truth["type"]:
            c["wrong"] += 1
            c["surely wrong"] += x["confidence"] >= SURE
        else:
            c["right"] += 1
            c["how"] += x["subtype"].startswith(SAYS[truth["what"]])
            c["scored as due"] += (x["confidence"] == 1.0) == truth["plain"]
            if truth["type"] == "hard":
                c["hard"] += 1
                c["off time"] += abs(x["off_ts"] - truth["off"]) <= 90
    c["invented"] = len(left) - 1       # besides the boot the log starts with
    return c, r


class TestAgainstTheTruth(unittest.TestCase):
    def test_complete_logs(self):
        """Everything Windows logs is there: every verdict is right, in any language and time zone."""
        for lang, tz, no_27 in (("en", 5.5, 0), ("ko", 9, 0.5), ("de", 1, 0)):
            with self.subTest(lang):
                pc = winsim.PC(21, lang=lang, tz_h=tz, no_27=no_27).live(300)
                c, r = compare(pc, pc.numbered())
                self.assertEqual((c["right"], c["how"], c["invented"]), (300, 300, 0), c)
                self.assertEqual(c["off time"], c["hard"])
                self.assertEqual(c["scored as due"], 300)       # 100%, but for the few whose log leaves a question: 90%
                self.assertGreaterEqual(min(x["confidence"] for x in r["items"][1:] if x["type"] != "sleep"), 0.9)
                self.assertGreaterEqual(min(x["confidence"] for x in r["items"] if x["type"] == "sleep"), 0.8)     # one never woke
                chk = r["integrity"]["boot_check"]              # and Windows' own uptime counter agrees with every start
                self.assertEqual((chk["agree"], chk["off"]), (chk["readings"], []))
                self.assertGreater(chk["readings"], 200)

    def test_full_marks_name_only_events_that_are_there(self):
        """100% says which events prove it: each of them is in the log, between the start before this stop and the one after."""
        pc = winsim.PC(26, miss=0.02).live(300)
        evs = pc.numbered()
        r = engine.analyze(evs, catalog.load_config())
        cycles, full = [x for x in r["items"] if x["type"] != "sleep"], 0
        for a, x, b in zip(cycles, cycles[1:], cycles[2:]):
            if x["confidence"] < 1:
                continue
            full += 1
            named = re.findall(r"\d+", x["confidence_short"])
            here = {str(e.eid) for e in evs if a["boot_ts"] <= e.time.timestamp() <= (b["off_ts"] or b["boot_ts"])}
            self.assertTrue(named and set(named) <= here, (x["confidence_short"], sorted(here)))
            self.assertEqual(named, re.findall(r"\b\d+\b", x["confidence_ok"]), x["confidence_ok"])
        self.assertGreater(full, 200)

    def test_events_missing_here_and_there(self):
        """One event in twenty was never logged: never the wrong kind, and no start that never was."""
        pc = winsim.PC(22, miss=0.05).live(300)
        c, _ = compare(pc, pc.numbered())
        self.assertEqual((c["wrong"], c["invented"]), (0, 0), c)
        self.assertGreaterEqual(c["right"], 295)
        self.assertGreater(c["how"], 290)

    def test_stretches_of_the_log_lost(self):
        """Parts of the log are gone: what LENS can't know it leaves open. It is never wrong."""
        for seed in (23, 24, 25):
            with self.subTest(seed):
                pc = winsim.PC(seed).live(300)
                c, _ = compare(pc, pc.lose(0.004))
                self.assertEqual(c["wrong"], 0, c)
                self.assertGreater(c["right"], 270)


if __name__ == "__main__":
    unittest.main()
