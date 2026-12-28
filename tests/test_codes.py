"""The numbers inside Windows' events, read as Microsoft documents them: Microsoft's own examples, and what a verdict does
with each (lens/codes.py)."""
import os
import re
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from lens import bugchecks, catalog, codes, decision, engine, ml   # noqa: E402
from test_engine import KP, ev, hard_cycle, run, transitions   # noqa: E402


def dump(eid, *at):
    """The driver's record in a disk event: its own event number at 0x0C, and the bytes given as (offset, value)."""
    raw = bytearray(0x48)
    raw[0x0C:0x10] = (0x80040000 + eid).to_bytes(4, "little")
    for i, v in at:
        raw[i] = v
    return raw.hex().upper()


def crash(code, *params, **more):
    t = transitions(run(hard_cycle(BugcheckCode=code, **{f"BugcheckParameter{i + 1}": f"0x{p:x}" for i, p in enumerate(params)}, **more)))[1]
    return t


class CrashCodes(unittest.TestCase):
    def test_only_codes_whose_page_names_storage_point_at_the_drive(self):
        for code in (0x7A, 0x77, 0x7B, 0xED, 0x24, 0x23, 0xF0, 0x140, 0xEB, 0x6B, 0xC0000221):
            self.assertTrue(codes.crash_says(code, [])[0], hex(code))
        for code in (0xF4, 0xEF, 0x9F, 0x133, 0x154, 0xA0, 0x124, 0xD1, 0x50, 0x1E, 0x3B, 0x1A, None, 0):
            self.assertIsNone(codes.crash_says(code, []), code)

    def test_the_status_inside_a_page_that_could_not_be_read(self):
        for status, drive, words in ((0xC000009C, True, "bad sectors"), (0xC000009D, True, "not connected"), (0xC000016A, True, "bad sectors"),
                                     (0xC0000185, True, "I/O error"), (0xC000009A, False, "out of memory")):
            for wide in (status, 0xFFFFFFFF00000000 | status):      # as a 32-bit and a 64-bit Windows write it
                for code, p in ((0x7A, [0xFFFFF6FC40001230, wide, 0, 0]), (0x77, [wide, wide, 0, 0])):
                    says = codes.crash_says(code, p)
                    self.assertEqual((says[0], words in says[1]), (drive, True), (hex(code), says))
        self.assertEqual(codes.crash_says(0x77, [1, 0, 0, 0xFFFF8000])[0], False)        # a damaged page in memory: RAM
        self.assertEqual(codes.crash_says(0x7A, [0, 0, 0, 0])[0], True)                  # no status: what the page says of the code

    def test_the_hibernation_file(self):
        self.assertEqual([bool(codes.crash_says(0xA0, [p])) for p in (0x108, 0x10A, 0x10E, 0x109, 0x1, 0x2, 0)], [True] * 3 + [False] * 4)

    def test_what_a_verdict_does_with_them(self):
        for code, params, cause, label in ((0x7A, (0, 0xC000009C, 0, 0), "likely", "Crash points at the drive"),
                                           (0x7A, (0, 0xC000009A, 0, 0), "no_evidence", "No drive problem logged"),
                                           (0xF4, (3, 0, 0, 0), "no_evidence", "No drive problem logged"),
                                           (0x9F, (3, 0, 0, 0), "no_evidence", "No drive problem logged"),
                                           (0xA0, (0x10A, 0xA, 0, 0), "likely", "Crash points at the drive")):
            t = crash(code, *params)
            self.assertEqual((t["drive"]["cause"], t["drive"]["cause_label"]), (cause, label), (hex(code), params))
            self.assertEqual("bug:drive" in ml.features(t), cause == "likely")
        said = " ".join(crash(0x7A, 0, 0xFFFFFFFFC000009C, 0, 0)["drive"]["points"])
        self.assertIn("Crash code 0x7A KERNEL_DATA_INPAGE_ERROR: a memory page could not be read back from the drive: bad sectors", said)
        self.assertIn("The crash was no drive fault", " ".join(crash(0x7A, 0, 0xC000009A, 0, 0)["drive"]["points"]))

    def test_the_parameters_from_the_crash_report(self):
        """Event 41 can have the code without its parameters: the report (1001) has them in its text."""
        text = "The computer has rebooted from a bugcheck.  The bugcheck was: 0x0000007a (0xfffff6fc40001230, 0xffffffffc000009c, 0x0, 0x1)."
        self.assertEqual(codes.bugcheck_params({}, text), [0xFFFFF6FC40001230, 0xFFFFFFFFC000009C, 0, 1])
        self.assertEqual(codes.bugcheck_params({"BugcheckParameter1": "0x3", "BugcheckParameter2": "10"}, text), [3, 10, 0, 0])
        self.assertEqual(codes.bugcheck_params({}, "0x7a, no brackets"), [])

    def test_every_crash_has_its_name(self):
        """Windows' own names, as Microsoft lists them; a code that is on no list has none."""
        for code, name in ((0x6B, "PROCESS1_INITIALIZATION_FAILED"), (0xEB, "DIRTY_MAPPED_PAGES_CONGESTION"), (0x7A, "KERNEL_DATA_INPAGE_ERROR"),
                           (0xEF, "CRITICAL_PROCESS_DIED"), (0x1C8, "MANUALLY_INITIATED_POWER_BUTTON_HOLD")):
            self.assertEqual(catalog.crash_code(code), f"0x{code:X} {name}")
        self.assertIn("Crash code 0x6B PROCESS1_INITIALIZATION_FAILED: Windows failed to start", " ".join(crash(0x6B)["drive"]["points"]))
        self.assertGreater(len(bugchecks.NAMES), 350)
        self.assertEqual([k for k, v in bugchecks.NAMES.items() if not re.fullmatch(r"[A-Z][A-Z0-9_]+", v)], [])
        self.assertEqual(catalog.crash_code(0xDEADBEE), "0xDEADBEE")

    def test_the_team_can_add_a_code(self):
        cfg = catalog.load_config()
        cfg["storage_bugchecks"] = {"0x154": "seen with our own firmware"}
        t = transitions(engine.analyze(hard_cycle(BugcheckCode=0x154), cfg))[1]
        self.assertEqual(t["drive"]["cause"], "likely")


class RawData(unittest.TestCase):
    """The driver's record in disk 153 and 51: Microsoft's own two write-ups of it."""
    HEAD = "0F01040004002C000000000099000480" + "00" * 24      # as in the write-up; what lies between is not read

    def test_microsofts_examples_of_153(self):
        # "Interpreting Event 153 Errors": its two dumps end in 0022042A and 00000A2A (SCSI status, SRB status, command)
        self.assertEqual(codes.io_says(153, self.HEAD + "0022042A"), "Write: it came back with an error")
        self.assertEqual(codes.io_says(153, self.HEAD + "00000A2A"), "Write: the drive could not be reached")
        self.assertEqual(codes.io_says(153, self.HEAD + "0002042A"), "Write: the drive reported an error")
        self.assertEqual(codes.io_says(153, self.HEAD + "00000928"), "Read: no answer in time")

    def test_microsofts_example_of_51(self):
        # its page decodes status 02 (check condition), SRB 84 (error, sense valid), a write, sense 06/29: a reset
        self.assertEqual(codes.io_says(51, dump(51, (0x38, 0x02), (0x39, 0x84), (0x3D, 0x29), (0x3E, 0x06), (0x40, 0x2A))),
                         "Write: the drive was reset meanwhile")
        self.assertEqual(codes.io_says(51, dump(51, (0x38, 0x02), (0x39, 0x84), (0x3E, 0x03), (0x40, 0x28))),
                         "Read: bad sectors (the drive reported a medium error)")
        self.assertEqual(codes.io_says(51, dump(51, (0x38, 0x02), (0x39, 0x04), (0x3E, 0x03), (0x40, 0x28))),
                         "Read: the drive reported an error")      # the sense bytes are not marked valid: not read

    def test_what_is_not_that_record_is_not_read(self):
        ok = dump(153, (0x2A, 0x09), (0x2B, 0x2A))
        self.assertEqual(codes.io_says(153, ok), "Write: no answer in time")
        for eid, raw in ((51, ok), (153, ok[:40]), (153, ""), (153, "zz"), (153, None), (7, ok), (153, dump(153, (0x2A, 0x3F)))):
            self.assertEqual(codes.io_says(eid, raw), "", (eid, raw))

    def test_it_is_said_with_the_power_cycle(self):
        bad = ev("2026-01-01T09:59:40Z", "disk", 153, level=3, param1="\\Device\\Harddisk0\\DR0", Binary=dump(153, (0x2A, 0x09), (0x2B, 0x2A)))
        d = transitions(run(hard_cycle([bad])))[1]["drive"]
        self.assertIn("What Windows recorded of the failed I/O before power-off: Write: no answer in time x1.", d["points"])
        self.assertTrue(d["before"]["events"][-1]["fields"].startswith("Write: no answer in time"))
        self.assertNotIn("Binary", d["before"]["events"][-1]["fields"])


class NoCrashDump(unittest.TestCase):
    """Event 41 with code 0 is no proof that there was no crash when Windows had nowhere to write one (volmgr 46, 49), and there was
    one when it failed to write it (161): Microsoft names no other reason to write a dump than a Stop error."""

    def why(self, *extra, **data):
        t = transitions(run(hard_cycle(list(extra), **data)))[1]
        return t, {w["key"] for w in t["confidence_why"]}

    def test_the_score_says_so(self):
        plain, keys = self.why()
        self.assertNotIn("no_dump", keys)
        for eid in (46, 49):
            t, keys = self.why(ev("2026-01-01T09:00:00Z", "volmgr", eid, level=2))
            self.assertIn("no_dump", keys)
            self.assertLess(t["confidence"], plain["confidence"])
            self.assertEqual(t["drive"]["cause"], "no_evidence")       # a page-file message, no drive problem
        t, keys = self.why(ev("2026-01-01T09:00:00Z", "volmgr", 46, level=2), BugcheckCode=0x7A)
        self.assertNotIn("no_dump", keys)                              # the code is there: nothing is in doubt

    def test_a_dump_that_failed_means_it_crashed(self):
        failed = ev("2026-01-01T10:05:12Z", "volmgr", 161, level=2, param1="Dump file creation failed due to error during dump creation.")
        run_ = lambda **k: transitions(run(hard_cycle([ev("2026-01-01T09:59:00Z", "Service Control Manager", 7036)], after=[failed], **k)))[1]  # noqa: E731
        t = run_()
        self.assertEqual((t["type"], t["subtype"], [w["key"] for w in t["confidence_why"]]), ("hard", engine.NO_CODE, ["crash_no_code", "only_41"]))
        self.assertEqual(decision.rule_cause(t), "unknown")            # which crash is not known: not called a power loss
        self.assertEqual(engine.crash_text(t), "its code was not saved")
        t = run_(PowerButtonTimestamp=1, LongPowerButtonPressDetected="true")      # stuck in the crash, then held off: both are said
        self.assertIn("long-press", t["subtype"])
        self.assertTrue(any("it had crashed before it went off" in f["text"] for f in t["flags"]))
        t = run_(BugcheckCode=0x7A)                                    # 41 has the code: nothing to add
        self.assertEqual(t["subtype"], "Crash (bugcheck 0x7A)")


if __name__ == "__main__":
    unittest.main()
