"""Run with:  python -m unittest discover -s tests -v"""
import json
import os
import re
import sys
import tempfile
import unittest
import zipfile
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from lens import catalog, demo, engine, parser, reference, report, store  # noqa: E402
from lens import auth  # noqa: E402
auth.ENABLED = False   # the sign-in is tested on its own: tests/test_auth.py
from lens.models import Event, parse_time  # noqa: E402


def ev(t, prov, eid, chan="System", rid=None, level=4, **data):
    return Event(time=parse_time(t), channel=chan, provider=prov, eid=eid, rid=rid, level=level, data={k: str(v) for k, v in data.items()})


KG, KP, EL = "Microsoft-Windows-Kernel-General", "Microsoft-Windows-Kernel-Power", "EventLog"
STP = "Microsoft-Windows-Storage-Storport/Operational"
PART = "Microsoft-Windows-Partition/Diagnostic"
SAMSUNG = {"Model": "SAMSUNG MZVL2512HCJQ-00B00", "SerialNumber": "S6DEMO0001", "BusType": 17}
WD = {"Model": "WDC PC SN730 SDBQNTY-512G", "SerialNumber": "WD-DEMO-0002", "BusType": 17}


def inv(t, disk, drive):
    return ev(t, "Microsoft-Windows-Partition", 1006, chan=PART, DiskNumber=disk, **drive)


def storport(t, eid=549, level=3, **ident):
    return ev(t, "Microsoft-Windows-StorPort", eid, chan=STP, level=level, Port=0, Opcode=42, **ident)


def app(t, prov, eid, level=2, **data):
    return ev(t, prov, eid, chan="Application", level=level, **data)


def req(t, process, code, kind="restart", comment=""):
    """User32 1074 as Windows writes it: unnamed params, process with ' (COMPUTER)' appended."""
    return ev(t, "User32", 1074, param1=f"{process} (PC)", param2="PC", param3="", param4=code, param5=kind,
              param6=comment, param7="PC\\user")


def clean_cycle(before=(), stop=True, after=()):
    """Session ends with an orderly stop at 18:00:10 (13 + 6006), next boot 18:01 -> restart."""
    return (boot("2026-01-01T08:00:00Z") + [ev("2026-01-01T17:30:00Z", "Service Control Manager", 7036)] + list(before)
            + ([ev("2026-01-01T18:00:09Z", KG, 13), ev("2026-01-01T18:00:10Z", EL, 6006)] if stop else [])
            + boot("2026-01-01T18:01:00Z") + list(after))


def boot(t, bt=0):
    return [ev(t, KG, 12), ev(t, "Microsoft-Windows-Kernel-Boot", 27, BootType=bt), ev(t, EL, 6005)]


def hard_cycle(before=(), after=(), **k41):
    """Session ends 10:00:00 with no stop events, boot 10:05 logs 41; extra events go before / after."""
    fields = {"BugcheckCode": 0, "PowerButtonTimestamp": 0, "SleepInProgress": 0, **k41}
    return (boot("2026-01-01T08:00:00Z") + list(before) + [ev("2026-01-01T10:00:00Z", "Service Control Manager", 7036)]
            + boot("2026-01-01T10:05:00Z") + [ev("2026-01-01T10:05:20Z", KP, 41, **fields)] + list(after))


def run(events):
    return engine.analyze(events, catalog.load_config())


def transitions(r):
    return [x for x in r["items"] if x["type"] != "sleep"]


class DemoScenario(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        events, cls.sources, _ = parser.load(demo.build(cls.tmp))   # one by one, as the UI does: Partition too
        cls.r = engine.analyze(events, catalog.load_config(), cls.sources)

    def test_files_parsed(self):
        self.assertTrue(all(s["error"] is None for s in self.sources))
        self.assertEqual(len(self.sources), 4)
        # Event Viewer's XML export carries each message; the demo has none for Storport and Partition events
        got = {s["file"]: (s["messages"], s["events"]) for s in self.sources}
        self.assertEqual(got["System.xml"][0], got["System.xml"][1])
        self.assertEqual((got["Storport-Operational.xml"][0], got["Partition-Diagnostic.xml"][0]), (0, 0))

    def test_drive_brief(self):
        """The drive in the panel and the exports: what was logged, on which drive; no question and no guess."""
        got = {t["id"]: " ".join(t["drive"]["points"]) for t in self.r["items"]}
        self.assertEqual(got["T3"], "No drive warnings or errors in the 60 s before power-off or after boot.")
        self.assertEqual(got["T2"], got["T3"] + " No Storport log covers this time: only the System log's drive events could be read.")
        drive = "on the Samsung drive (SAMSUNG MZVL21T0HDEMO-00B00): "
        self.assertEqual(got["T5"], f"10 drive warnings or errors in the 60 s before power-off, {drive}I/O retried x5, First I/O error in "
                                    f"a period x3, Reset to device x2. 1 drive warning or error in the first 60 s after boot, {drive}"
                                    "First I/O error in a period x1. 2 of the 10 before power-off name no drive: the Samsung drive is the "
                                    "only drive in this boot. The one after boot names no drive: the Samsung drive is the only drive in "
                                    "this boot.")
        self.assertEqual(got["T7"], "4 hardware warnings or errors in the 60 s before power-off, in events that name no drive: "
                                    "Corrected PCIe error x4. Healthy after boot.")      # 0x9F: its page names no storage
        self.assertIn("2 drive warnings or errors in the 60 s before sleep, none of them tied to the Samsung drive", got["S3"])
        self.assertIn("The log does not show how this session ended", got["T10"])
        self.assertTrue(got["T1"].startswith("The log has nothing before this boot."))
        self.assertEqual([k for k, b in got.items() if re.search(r"\?|\b(likely|possibl[ey]|probably|maybe|might|may)\b", b, re.I)], [])

    def test_nothing_shown_is_a_guess(self):
        """Every label, reason and note of a verdict says what is logged or that it is not: none hedges."""
        said = []
        for x in self.r["items"]:
            d, s = x["drive"], x["software"]
            said += [x["subtype"], d["cause_label"], d["effect_label"], d["highlight_label"], s["label"], s["strength_label"] or ""]
            said += d["reasons"] + d["points"] + s["reasons"] + [f["text"] for f in x["flags"]] + [w["text"] for w in x["confidence_why"]]
        self.assertEqual([t for t in said if re.search(r"\b(likely|possibl[ey]|probabl[ey]|maybe|perhaps|suspect\w*)\b", t, re.I)], [])

    def test_every_transition_classified_as_expected(self):
        got = {t["id"]: t for t in transitions(self.r)}
        self.assertEqual(len(got), len(demo.EXPECTED_TRANSITIONS))
        for tid, typ, sub in demo.EXPECTED_TRANSITIONS:
            with self.subTest(tid):
                self.assertEqual(got[tid]["type"], typ, got[tid]["subtype"])
                self.assertIn(sub.lower(), got[tid]["subtype"].lower())

    def test_sleep_episodes(self):
        sl = [x for x in self.r["items"] if x["type"] == "sleep"]
        self.assertEqual(len(sl), 5)
        self.assertEqual(sum(1 for x in sl if x["kind"] == "hibernate"), 1)
        self.assertTrue(any(x["open"] for x in sl))
        rebuilt = [x for x in sl if any(w["key"] == "sleep_entry_missing" for w in x["confidence_why"])]
        self.assertEqual(len(rebuilt), 2)        # their start comes from the wake report, and the score says so

    def test_drive_correlation(self):
        t5 = next(t for t in self.r["items"] if t["id"] == "T5")
        self.assertEqual(t5["drive"]["state"], "reset")
        self.assertIn("Reset to device", t5["drive"]["before"]["counts"])

    def test_drive_cause_and_effect(self):
        d = {x["id"]: x["drive"] for x in self.r["items"]}
        for tid, cause in [("T5", "likely"), ("T8", "likely"), ("T7", "possible"), ("T9", "no_evidence"),
                           ("T10", "unknown"), ("T1", "unknown"), ("T11", "unknown"), ("T2", "n/a"), ("S1", "n/a")]:
            with self.subTest(tid):
                self.assertEqual(d[tid]["cause"], cause)
                # only a hard shutdown with a quiet log is told that a drive that froze could not log it
                self.assertEqual(any("froze, its last events were never saved" in x for x in d[tid]["points"]), cause == "no_evidence")
        self.assertEqual(d["T5"]["effect"], "warnings")
        self.assertEqual(d["T5"]["before"]["events"][-1]["offset_s"], -17.0)
        self.assertEqual(self.r["counts"]["drive_likely"], 2)

    def test_quality(self):
        q = self.r["integrity"]
        self.assertEqual(len(q["record_gaps"]), 1)
        self.assertEqual(q["record_gaps"][0]["missing"], 37)
        self.assertEqual(len(q["time_changes"]), 1)
        self.assertEqual(q["missing_channels"], [])
        self.assertEqual(self.r["disks"][0]["Model"], demo.SSD["Model"])

    def test_samsung_drive_identified(self):
        d = {x["id"]: x["drive"] for x in self.r["items"]}
        self.assertEqual((d["T5"]["highlight"], d["T8"]["highlight"]), ("yes", "yes"))
        self.assertTrue(any("on the Samsung drive" in x for x in d["T5"]["points"]))
        self.assertEqual(self.r["counts"]["hl_suspect"], 2)
        # the USB drive's error is pinned on it, the NTFS error (two drives present) on nothing
        s3 = d["S3"]
        self.assertEqual(s3["highlight"], "unknown")
        self.assertEqual({e["hl"] for e in s3["before"]["events"] if e["state"] != "info"}, {"no", ""})
        self.assertTrue(any(x.startswith("Other drive (WDC") for x in s3["reasons"]))
        disks = {x["Model"]: x for x in self.r["disks"]}
        self.assertEqual(len(disks), 2)   # Storport's "SAMSUNG MZVL21T0" + other serial format = the same drive
        self.assertTrue(disks[demo.SSD["Model"]]["highlight"])
        self.assertFalse(disks[demo.USB["Model"]]["highlight"])
        bases = {(e["hl"], e["dev_basis"].split(" - ")[0]) for e in self.r["storage_events"]}
        self.assertTrue({("yes", "named in the event"), ("yes", "Disk 0 in the Partition inventory"),
                         ("probably", "only drive in this boot"), ("no", "Disk 1 in the Partition inventory")} <= bases)
        # its normal activity is kept too: the Storport events naming it and the healthy-volume checks at boot
        normal = {(e["eid"], e["hl"]) for e in self.r["storage_events"] if e["state"] == "info"}
        self.assertTrue({(505, "yes"), (1006, "yes"), (98, "probably")} <= normal)

    def test_software_triggers(self):
        sw = {x["id"]: x["software"] for x in self.r["items"]}
        for tid, trig, strength in demo.EXPECTED_TRIGGERS:
            with self.subTest(tid):
                self.assertEqual((sw[tid]["trigger"], sw[tid]["strength"]), (trig, strength), sw[tid]["reasons"])
        self.assertEqual(sw["T3"]["initiator"]["process"], "TrustedInstaller.exe")
        self.assertEqual(sw["T3"]["confidence"], 1.0)
        self.assertTrue(any(x.startswith("The drive had problems right before it too (Drive reset)") for x in sw["T8"]["reasons"]))
        self.assertTrue(any("lsass.exe" in x for x in sw["T16"]["reasons"]))
        self.assertIn("10 min after boot: Crash report: blue screen x1", sw["T7"]["reasons"])
        self.assertEqual(sw["S1"]["trigger"], "n/a")

    def test_app_lists_run_from_one_power_cycle_to_the_next(self):
        sw = {x["id"]: x["software"] for x in self.r["items"]}
        after7, before8 = sw["T7"]["after"], sw["T8"]["before"]
        self.assertEqual((after7["until"], before8["since"]), ("T8", "T7"))
        # one stretch, listed with both: the blue-screen report right after T7's boot, the hangs right before T8
        self.assertEqual([e["eid"] for e in after7["events"]], [1001, 1002, 1002])
        self.assertEqual([e["idx"] for e in after7["events"]], [e["idx"] for e in before8["events"]])
        # the verdict still reads the minutes before power-off, and says what came earlier
        self.assertEqual(sw["T8"]["trigger"], "hang")
        self.assertIn("Earlier, since T7 boot: Crash report: blue screen x1", sw["T8"]["reasons"])
        self.assertEqual((sw["T1"]["before"], sw["T17"]["after"]["until"]), (None, None))   # the ends of the log
        self.assertEqual(sw["T9"]["before"]["since"], "S3")   # S4 never resumed: T9's list starts at the wake before it

    def test_exports(self):
        html = report.to_html(self.r, 330)
        self.assertIn(b"LENS power-cycle report", html)
        self.assertIn(b"Power cycle details", html)
        self.assertIn(b"Trigger:</span> <b>", html)
        self.assertIn(b"10 drive warnings or errors in the 60 s before power-off, on the Samsung drive (SAMSUNG MZVL21T0HDEMO-00B00): I/O retried x5", html)   # T5
        self.assertNotRegex(html.decode(), r"(?i)caused it\?|\bprobably\b|likely cause|\bpossibly\b")
        self.assertIn(b"class='sam'", html)
        x = report.to_xlsx(self.r)
        with zipfile.ZipFile(__import__("io").BytesIO(x)) as z:
            self.assertIn("xl/worksheets/sheet2.xml", z.namelist())
            wb = z.read("xl/workbook.xml").decode()
            for sheet in ("Drive windows", "Software windows", "Software events"):
                self.assertIn(sheet, wb)
            self.assertIn('s="2"', z.read("xl/worksheets/sheet3.xml").decode())   # Samsung rows filled
        self.assertTrue(report.to_csv(self.r).startswith("﻿ID".encode("utf-8")))
        json.loads(report.to_json(self.r))

    def test_exports_leave_account_names_out(self):
        acc = {x["id"]: x["software"]["initiator"] for x in self.r["items"] if (x.get("software") or {}).get("initiator")}
        self.assertEqual((acc["T2"]["user"], acc["T2"]["account_kind"]), ("DEMO\\engineer", "user"))
        self.assertEqual((acc["T3"]["user"], acc["T3"]["account_kind"]), ("NT AUTHORITY\\SYSTEM", "system"))
        hidden = report.redact(self.r)
        with zipfile.ZipFile(__import__("io").BytesIO(report.to_xlsx(hidden))) as z:
            xlsx = "".join(z.read(n).decode() for n in z.namelist() if n.startswith("xl/worksheets/"))
        for text in (report.to_csv(hidden).decode("utf-8"), report.to_html(hidden).decode("utf-8"), xlsx,
                     json.dumps(json.loads(report.to_json(hidden)))):
            self.assertNotIn("engineer", text)              # the person's account: hidden everywhere
            self.assertIn("[user account]", text)
            self.assertIn("SYSTEM", text)                   # Windows' own account is no person: kept
        self.assertIn("DEMO\\engineer · user account", report.to_csv(self.r).decode("utf-8"))   # kept when asked for
        self.assertEqual(acc["T2"]["user"], "DEMO\\engineer")                                     # the case is untouched


class Rules(unittest.TestCase):
    def test_clean_shutdown_with_6006_missing_still_clean(self):
        e = boot("2026-01-01T08:00:00Z") + [
            ev("2026-01-01T18:00:00Z", "User32", 1074, param5="power off"),
            ev("2026-01-01T18:00:10Z", KG, 13),
        ] + boot("2026-01-02T08:00:00Z")
        t = transitions(run(e))[1]
        self.assertEqual(t["type"], "shutdown")
        self.assertIn("Event log stopped (6006)", t["evidence_missing"])

    def test_restart_inferred_from_gap(self):
        e = boot("2026-01-01T08:00:00Z") + [ev("2026-01-01T18:00:00Z", KG, 13), ev("2026-01-01T18:00:01Z", EL, 6006)] + \
            boot("2026-01-01T18:01:00Z")
        t = transitions(run(e))[1]
        self.assertEqual(t["type"], "restart")
        self.assertEqual([w["key"] for w in t["confidence_why"]], ["kind_gap_clear"])     # said to be a guess

    def test_fast_startup(self):
        e = boot("2026-01-01T08:00:00Z") + [ev("2026-01-01T18:00:00Z", "User32", 1074, param5="restart"),
                                            ev("2026-01-01T18:00:02Z", KG, 13), ev("2026-01-01T18:00:03Z", EL, 6006)] + \
            boot("2026-01-01T18:01:00Z", bt=1)
        t = transitions(run(e))[1]
        self.assertEqual(t["type"], "shutdown")
        self.assertIn("Fast Startup", t["subtype"])

    def test_41_subtypes(self):
        for fields, expect in [({"BugcheckCode": 239}, "Crash"), ({"PowerButtonTimestamp": 1}, "long-press"),
                               ({"SleepInProgress": 1}, "sleep"), ({}, "Power loss")]:
            base = {"BugcheckCode": 0, "PowerButtonTimestamp": 0, "SleepInProgress": 0}
            base.update(fields)
            e = boot("2026-01-01T08:00:00Z") + [ev("2026-01-01T10:00:00Z", "Service Control Manager", 7036)] + \
                boot("2026-01-01T10:05:00Z") + [ev("2026-01-01T10:05:20Z", KP, 41, **base)]
            t = transitions(run(e))[1]
            with self.subTest(expect):
                self.assertEqual(t["type"], "hard")
                self.assertIn(expect.lower(), t["subtype"].lower())

    def test_hang_during_shutdown(self):
        e = boot("2026-01-01T08:00:00Z") + [ev("2026-01-01T18:00:00Z", "User32", 1074, param5="power off")] + \
            boot("2026-01-01T18:20:00Z") + [ev("2026-01-01T18:20:20Z", KP, 41, BugcheckCode=0)]
        t = transitions(run(e))[1]
        self.assertEqual(t["type"], "hard")
        self.assertIn("did not complete", t["subtype"])

    def test_silent_end_has_no_verdict(self):
        """No stop event, and no 41 or 6008 at the next start: nothing in the log says how it ended, so LENS does not either."""
        e = boot("2026-01-01T08:00:00Z") + [ev("2026-01-01T10:00:00Z", "Service Control Manager", 7036)] + \
            boot("2026-01-01T10:30:00Z")
        t = transitions(run(e))[1]
        self.assertEqual((t["type"], t["subtype"], t["confidence"]), ("unknown", engine.NOT_LOGGED, 0))
        self.assertIn("Nothing was logged on either side", t["confidence_why"][0]["text"])
        self.assertTrue(t["needs_review"])

    def test_older_case_reads_with_todays_words(self):
        old = {"items": [{"type": "hard", "subtype": "Inferred: no stop events before boot",
                          "flags": [{"severity": "warn", "text": "Inferred: log ends with no stop events and no 41/6008 on boot"}]},
                         {"type": "hard", "subtype": "Power lost during sleep (inferred)", "flags": []}],
               "hard_breakdown": {"Inferred: no stop events before boot": 1, "Power lost during sleep (inferred)": 1,
                                  "Power lost during sleep/hibernate": 2}}
        r = engine.upgrade(old)
        self.assertEqual([x["subtype"] for x in r["items"]], [engine.SILENT_END, engine.SILENT_SLEEP])
        self.assertEqual(r["items"][0]["flags"][0]["text"], engine.SILENT_END_FLAG)
        self.assertEqual(r["hard_breakdown"], {engine.SILENT_END: 1, engine.SILENT_SLEEP: 3})

    def test_sleep_rebuilt_from_pt1_only(self):
        e = boot("2026-01-01T08:00:00Z") + [ev("2026-01-01T13:00:12Z", "Microsoft-Windows-Power-Troubleshooter", 1,
                                               SleepTime="2026-01-01T12:00:00Z", WakeTime="2026-01-01T13:00:00Z", WakeSourceText="Lid")]
        sl = [x for x in run(e)["items"] if x["type"] == "sleep"]
        self.assertEqual(len(sl), 1)
        self.assertEqual(sl[0]["duration_s"], 3600)
        self.assertEqual(sl[0]["wake_source"], "Lid")

    def test_window_lists_informational_storport_events(self):
        t = transitions(run(hard_cycle([ev("2026-01-01T09:59:30Z", "Microsoft-Windows-StorPort", 505, chan=STP,
                                           Port=0, Opcode=42)])))[1]
        pre = t["drive"]["before"]
        self.assertEqual((pre["state"], pre["info_count"]), ("healthy", 1))
        self.assertEqual(pre["events"][0]["offset_s"], -30.0)
        self.assertIn("Opcode=42 (WRITE(10))", pre["events"][0]["fields"])
        self.assertEqual((t["drive"]["cause"], t["drive"]["cause_label"]), ("no_evidence", "No drive problem logged"))

    def test_drive_window_lists_every_event(self):
        """No cap on a power cycle's drive lists (they once stopped at 300)."""
        t = transitions(run(hard_cycle([storport(f"2026-01-01T09:59:{s:02d}Z", eid=505, level=4) for s in range(10, 59)
                                         for _ in range(8)])))[1]
        pre = t["drive"]["before"]
        self.assertEqual((pre["total"], len(pre["events"])), (392, 392))

    def test_drive_and_app_lists_keep_every_event(self):
        """No cap: the Drive and Apps & updates tabs list all of them (a case once kept at most 5,000 of each)."""
        t0 = datetime(2026, 1, 1, 8, 10, tzinfo=timezone.utc)
        at = lambda i: (t0 + timedelta(seconds=i)).strftime("%Y-%m-%dT%H:%M:%SZ")
        n = 5100   # 08:10 to 09:35, before the power-off at 10:00
        r = run(hard_cycle([storport(at(i), eid=505, level=4) for i in range(n)] + [storport(at(i)) for i in range(0, n, 51)]
                           + [app(at(i), "Application Error", 1000, AppName="demo.exe") for i in range(n)]))
        self.assertEqual(len(r["storage_events"]), n + 100)
        self.assertEqual(sum(e["state"] != "info" for e in r["storage_events"]), 100)
        self.assertEqual(sum(e["eid"] == 1000 for e in r["software_events"]), n)
        self.assertEqual([e["idx"] for e in r["storage_events"]], sorted(e["idx"] for e in r["storage_events"]))

    def test_drive_reset_before_hard_shutdown_is_likely_cause(self):
        t = transitions(run(hard_cycle([ev("2026-01-01T09:59:40Z", "stornvme", 129, level=3)])))[1]
        self.assertEqual(t["drive"]["cause"], "likely")
        self.assertIn("Reset to device x1", t["drive"]["reasons"][0])

    def test_storage_bugcheck_and_drive_missing_after_boot(self):
        t = transitions(run(hard_cycle(after=[ev("2026-01-01T10:05:30Z", "disk", 157, level=3)], BugcheckCode=0x7A)))[1]
        self.assertEqual(t["drive"]["cause"], "likely")
        self.assertTrue(any("KERNEL_DATA_INPAGE_ERROR" in x for x in t["drive"]["reasons"]))
        self.assertEqual(t["drive"]["effect"], "missing")

    def test_platform_errors_alone_are_only_possible(self):
        t = transitions(run(hard_cycle([ev("2026-01-01T09:59:40Z", "Microsoft-Windows-WHEA-Logger", 18, level=2)])))[1]
        self.assertEqual(t["drive"]["cause"], "possible")

    def test_drive_errors_during_orderly_shutdown(self):
        e = boot("2026-01-01T08:00:00Z") + [
            ev("2026-01-01T17:59:50Z", "Microsoft-Windows-Ntfs", 140, level=2),
            ev("2026-01-01T18:00:00Z", "User32", 1074, param5="power off"),
            ev("2026-01-01T18:00:10Z", KG, 13), ev("2026-01-01T18:00:11Z", EL, 6006),
        ] + boot("2026-01-02T08:00:00Z")
        d = transitions(run(e))[1]["drive"]
        self.assertEqual((d["cause"], d["before"]["state"]), ("n/a", "error"))
        self.assertEqual(d["cause_label"], "Stopped normally")
        self.assertIn("The shutdown completed, so these did not cause it; check for failed writes or flushes.", d["points"])

    def test_xml_parser_unnamed_and_userdata(self):
        xml = ('<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Name="EventLog"/>'
               '<EventID Qualifiers="32768">6008</EventID><Level>2</Level><TimeCreated SystemTime="2026-01-01T10:00:00.1234567Z"/>'
               '<EventRecordID>7</EventRecordID><Channel>System</Channel><Computer>PC</Computer></System>'
               '<EventData><Data>10:00:00</Data><Data>01-01-2026</Data></EventData></Event>'
               '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Name="Microsoft-Windows-Eventlog"/>'
               '<EventID>104</EventID><Level>4</Level><TimeCreated SystemTime="2026-01-01T11:00:00Z"/><EventRecordID>8</EventRecordID>'
               '<Channel>System</Channel></System><UserData><LogFileCleared xmlns="x"><SubjectUserName>admin</SubjectUserName>'
               '<Channel>System</Channel></LogFileCleared></UserData></Event>')
        evs = parser.parse_xml_text(xml, "t.xml")
        self.assertEqual(evs[0].data["param1"], "10:00:00")
        self.assertEqual(evs[0].eid, 6008)
        self.assertEqual(evs[1].data["SubjectUserName"], "admin")

    def test_message_read_with_each_event(self):
        """RenderedXml / Event Viewer's "Save as XML" carry what the General tab says; it travels with the event."""
        def xml(rid, extra=""):
            return ('<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System>'
                    '<Provider Name="Microsoft-Windows-TerminalServices-Printers"/><EventID>1111</EventID><Level>2</Level>'
                    f'<TimeCreated SystemTime="2019-06-20T17:00:45Z"/><EventRecordID>{rid}</EventRecordID>'
                    '<Channel>Microsoft-Windows-TerminalServices-Printers/Admin</Channel></System>'
                    f'<UserData><EventXML xmlns="x"><Param1>hpfax1</Param1></EventXML></UserData>{extra}</Event>')
        words = ("Driver hpfax1 required for printer HP LJ300-400 color MFP M375-M475 Series Fax is unknown. \r\n"
                 "Contact the administrator to install the driver before you log in again.\r\n\r\n\r\n")
        e = parser.parse_xml_text(xml(1, f'<RenderingInfo Culture="en-US"><Message>{words}</Message><Level>Error</Level>'
                                         '</RenderingInfo>') + xml(2, '<RenderingInfo Culture="en-US"><Level>Error</Level>'
                                                                       '</RenderingInfo>') + xml(3), "t.xml")
        self.assertEqual(e[0].msg, "Driver hpfax1 required for printer HP LJ300-400 color MFP M375-M475 Series Fax is "
                                   "unknown.\nContact the administrator to install the driver before you log in again.")
        self.assertEqual((e[0].data, e[1].msg, e[2].msg), ({"Param1": "hpfax1"}, "", ""))   # no message: none made up
        self.assertEqual(Event.from_dict(e[0].to_dict()).msg, e[0].msg)
        self.assertNotIn("msg", e[1].to_dict())
        self.assertEqual(parser._message("started at system time ‎2026-01-01T08:00:00Z."),
                         "started at system time 2026-01-01T08:00:00Z.")
        # wevtutil stopped part way: the events read before it are kept
        cut = "<Events>" + xml(1, f"<RenderingInfo><Message>{words}</Message></RenderingInfo>") + xml(2)[:120]
        self.assertEqual([x.rid for x in parser.parse_xml_text(cut, "t.xml", partial=True)], [1])
        with self.assertRaises(Exception):
            parser.parse_xml_text(cut, "t.xml")

    def test_volume_healthy_is_normal_activity(self):
        """Ntfs 98 is logged as Information when a volume mounts healthy, and as an error when it needs repair."""
        e = hard_cycle(after=[ev("2026-01-01T10:05:05Z", "Microsoft-Windows-Ntfs", 98, level=4, DriveName="C:")])
        r = run(e)
        d = transitions(r)[1]["drive"]
        self.assertEqual((d["after"]["state"], d["after"]["info_count"], d["effect"]), ("healthy", 1, "none"))
        self.assertEqual([(x["label"], x["state"]) for x in r["storage_events"]], [("Volume checked - healthy", "info")])
        bad = transitions(run(hard_cycle(after=[ev("2026-01-01T10:05:05Z", "Microsoft-Windows-Ntfs", 98, level=2)])))[1]
        self.assertEqual(bad["drive"]["after"]["state"], "error")

    def test_storage_providers_normal_activity_is_kept(self):
        """Information events of storage drivers are the drive's normal activity: listed, never a problem."""
        r = run(hard_cycle([storport("2026-01-01T09:59:30Z", eid=505, level=4, VendorId="NVMe", ProductId="Samsung SSD 980 PRO"),
                            ev("2026-01-01T09:59:40Z", "stornvme", 1, level=4)]))
        self.assertEqual([(x["eid"], x["state"], x["hl"]) for x in r["storage_events"]], [(505, "info", "yes"), (1, "info", "probably")])
        t = transitions(r)[1]
        self.assertEqual((t["drive"]["before"]["state"], t["drive"]["cause"]), ("healthy", "no_evidence"))
        self.assertEqual(r["counts"]["hl_events"], 0)


class WhichDrive(unittest.TestCase):
    """Tie storage events to a drive and highlight Samsung."""

    def drive(self, events, k=1):
        return transitions(run(events))[k]["drive"]

    def test_storport_event_naming_samsung(self):
        d = self.drive(hard_cycle([storport("2026-01-01T09:59:40Z", VendorId="NVMe", ProductId="Samsung SSD 980 PRO",
                                            SerialNumber="S69ENX0R000001")]))
        e = d["before"]["events"][0]
        self.assertEqual((e["hl"], e["vendor"], e["dev_basis"]), ("yes", "Samsung", "named in the event"))
        self.assertEqual((d["cause"], d["highlight"], d["highlight_label"]), ("possible", "yes", "Samsung drive"))
        self.assertTrue(d["points"][0].startswith("1 drive warning or error in the 60 s before power-off, on the Samsung drive (Samsung SSD 980 PRO): "),
                        d["points"][0])

    def test_samsung_part_number_without_the_name(self):
        e = self.drive(hard_cycle([storport("2026-01-01T09:59:40Z", ProductId="MZVL2512HCJQ-00B00")]))["before"]["events"][0]
        self.assertEqual((e["hl"], e["vendor"]), ("yes", "Samsung"))

    def test_other_vendor_is_not_highlighted(self):
        d = self.drive(hard_cycle([storport("2026-01-01T09:59:40Z", VendorId="NVMe", ProductId="WDC PC SN730 SDBQ")]))
        self.assertEqual((d["highlight"], d["before"]["events"][0]["vendor"]), ("no", "Western Digital"))
        self.assertIn(", on another drive (WDC PC SN730 SDBQ), not the Samsung drive: ", d["points"][0])

    def test_disk_number_through_the_inventory(self):
        e = hard_cycle([inv("2026-01-01T08:00:05Z", 0, SAMSUNG), inv("2026-01-01T08:00:05Z", 1, WD),
                        ev("2026-01-01T09:59:30Z", "disk", 153, level=3, param1="\\Device\\Harddisk1\\DR1"),
                        ev("2026-01-01T09:59:40Z", "disk", 7, level=2, param1="\\Device\\Harddisk0\\DR0"),
                        ev("2026-01-01T09:59:50Z", "stornvme", 129, level=3, param1="\\Device\\RaidPort0")])
        got = {x["eid"]: (x["hl"], x["dev_basis"]) for x in self.drive(e)["before"]["events"] if x["state"] != "info"}
        self.assertEqual(got[153], ("no", "Disk 1 in the Partition inventory"))
        self.assertEqual(got[7], ("yes", "Disk 0 in the Partition inventory"))
        self.assertEqual(got[129][0], "")    # two drives in this boot: an unnamed reset is not guessed

    def test_disk_numbers_follow_each_boot(self):
        # the two drives swap disk numbers between boots; the event uses the numbering of its own boot
        e = (boot("2026-01-01T08:00:00Z") + [inv("2026-01-01T08:00:05Z", 0, SAMSUNG), inv("2026-01-01T08:00:05Z", 1, WD)]
             + boot("2026-01-01T09:00:00Z") + [inv("2026-01-01T09:00:05Z", 0, WD), inv("2026-01-01T09:00:05Z", 1, SAMSUNG),
                                              ev("2026-01-01T09:59:40Z", "disk", 7, level=2, param1="\\Device\\Harddisk0\\DR0"),
                                              ev("2026-01-01T10:00:00Z", "Service Control Manager", 7036)]
             + boot("2026-01-01T10:05:00Z") + [ev("2026-01-01T10:05:20Z", KP, 41, BugcheckCode=0)])
        x = [x for x in transitions(run(e))[2]["drive"]["before"]["events"] if x["eid"] == 7][0]
        self.assertEqual((x["hl"], x["vendor"]), ("no", "Western Digital"))

    def test_unnamed_event_is_probably_the_only_drive(self):
        d = self.drive(hard_cycle([inv("2026-01-01T08:00:05Z", 0, SAMSUNG),
                                   ev("2026-01-01T09:59:50Z", "stornvme", 129, level=3, param1="\\Device\\RaidPort0")]))
        e = [x for x in d["before"]["events"] if x["eid"] == 129][0]
        self.assertEqual((e["hl"], e["dev_basis"]), ("probably", "only drive in this boot"))
        self.assertEqual((d["cause"], d["highlight"]), ("likely", "probably"))
        self.assertRegex(d["points"][0], r", on the Samsung drive \(.+\): Reset to device x1\.$")
        self.assertIn("The one before power-off names no drive: the Samsung drive is the only drive in this boot.", d["points"])

    def test_two_drives_in_one_window_are_counted_apart(self):
        d = self.drive(hard_cycle([inv("2026-01-01T08:00:05Z", 0, SAMSUNG), inv("2026-01-01T08:00:05Z", 1, WD)]
                                  + [ev(f"2026-01-01T09:59:{s}Z", "disk", 153, level=3, param1=f"\\Device\\Harddisk{n}\\DR{n}")
                                     for s, n in ((20, 0), (30, 1), (40, 1))]))
        self.assertTrue(d["points"][0].startswith("3 drive warnings or errors in the 60 s before power-off, 1 of them on the Samsung drive: "),
                        d["points"][0])

    def test_without_inventory_no_disk_is_guessed(self):
        """Only the Partition log says which drive a disk number is. Without it, an event is the only drive's while the logs name
        no other disk - or nobody's."""
        named = storport("2026-01-01T08:30:00Z", level=4, eid=505, ProductId="Samsung SSD 980")
        d = self.drive(hard_cycle([named, ev("2026-01-01T09:59:30Z", "disk", 153, level=3, param1="\\Device\\Harddisk1\\DR1"),
                                   ev("2026-01-01T09:59:40Z", "disk", 153, level=3, param1="\\Device\\Harddisk0\\DR0")]))
        got = [(x["dev_basis"].split(" - ")[0], x["hl"]) for x in d["before"]["events"]]
        self.assertEqual(got, [("not identified", ""), ("not identified", "")])
        self.assertIn("only the Partition log says which drive Disk 0 is", d["before"]["events"][1]["dev_basis"])
        nameless = ev("2026-01-01T09:59:50Z", "Microsoft-Windows-Ntfs", 50, level=2, DriveName="E:")     # it can be the other disk's
        for others, want in (([], "probably"), ([ev("2026-01-01T09:00:00Z", "disk", 51, level=3, param1="\\Device\\Harddisk1\\DR1")], "")):
            d = self.drive(hard_cycle([named, nameless] + others))
            self.assertEqual([x["hl"] for x in d["before"]["events"]], [want])

    def test_whea_names_a_pci_device_but_is_never_guessed(self):
        d = self.drive(hard_cycle([inv("2026-01-01T08:00:05Z", 0, SAMSUNG),
                                   ev("2026-01-01T09:59:30Z", "Microsoft-Windows-WHEA-Logger", 17, level=3,
                                      PrimaryDeviceName="PCI\\VEN_8086&DEV_A33C"),
                                   ev("2026-01-01T09:59:40Z", "Microsoft-Windows-WHEA-Logger", 17, level=3,
                                      PrimaryDeviceName="PCI\\VEN_8086&DEV_A33C",   # root port first, SSD behind it
                                      SecondaryDeviceName="PCI\\VEN_144D&DEV_A80A&SUBSYS_A801144D")]))
        got = [(x["hl"], x["dev_basis"]) for x in d["before"]["events"] if x["eid"] == 17]
        self.assertEqual(got, [("", "not identified"), ("yes", "PCI device VEN_144D in the event")])

    def test_serial_formats_of_one_drive_merge(self):
        r = run(hard_cycle([inv("2026-01-01T08:00:05Z", 0, SAMSUNG),
                            storport("2026-01-01T08:30:00Z", eid=505, level=4, VendorId="NVMe", ProductId="SAMSUNG MZVL2512",
                                     SerialNumber="0025_3881_0000_0001.")]))
        self.assertEqual([x["Model"] for x in r["disks"]], [SAMSUNG["Model"]])

    def test_highlight_vendor_is_configurable(self):
        cfg = catalog.load_config()
        cfg["highlight_vendor"] = "Western Digital"
        r = engine.analyze(hard_cycle([storport("2026-01-01T09:59:40Z", ProductId="WDC PC SN730")]), cfg)
        self.assertEqual((r["highlight_vendor"], transitions(r)[1]["drive"]["highlight"]), ("Western Digital", "yes"))


class SoftwareTrigger(unittest.TestCase):
    """What triggered a power cycle on the software side."""

    def sw(self, events, k=1):
        return transitions(run(events))[k]["software"]

    def test_reason_codes(self):
        self.assertEqual(engine._reason(0x80020010), ("update", "Operating System: Service pack (planned)", True))
        self.assertEqual(engine._reason(0x80040002)[0], "installer")
        self.assertEqual(engine._reason(0x10007)[:2], ("hardware", "Hardware: Disk (unplanned)"))
        self.assertEqual(engine._reason(0x500FF)[0], None)
        self.assertEqual(engine._reason(None), (None, "", False))

    def test_no_reason_given(self):
        # shutdown /r without /d: 0x800000FF, "No title for this reason could be found" - no "Other: None" anywhere
        self.assertEqual([engine.no_reason(c) for c in (0x0, 0x800000FF, 0xFF, 0x80000000, 0x500FF, 0x80020003, None)],
                         [True, True, True, True, False, False, False])
        e = req("2026-01-01T18:00:00Z", "C:\\Windows\\System32\\shutdown.exe", "0x800000ff")
        e.data["param3"] = "No title for this reason could be found"
        s = self.sw(clean_cycle([e]))
        self.assertEqual((s["initiator"]["process"], s["initiator"]["reason_text"], s["initiator"]["reason_decoded"]),
                         ("shutdown.exe", "", ""))
        self.assertFalse(any(x.startswith("Reason given") for x in s["reasons"]))
        # a case analysed before: upgrade() drops it, and says today's labels
        old = {"items": [{"software": {"label": "No software evidence", "strength_label": "Can't tell",
                                       "reasons": ["Reason given: No title [0x800000FF = Other: None (planned)]", "x"],
                                       "initiator": {"reason_code": "0x800000FF", "reason": "No title",
                                                     "reason_text": "No title [0x800000FF = Other: None (planned)]",
                                                     "reason_decoded": "Other: None (planned)"}}}],
               "trigger_labels": {"none": "No software evidence", "not_logged": "Not logged", "user": "User request"}}
        new = engine.upgrade(old)
        sw = new["items"][0]["software"]
        self.assertEqual((sw["label"], sw["strength_label"], sw["reasons"], sw["initiator"]["reason_text"]),
                         ("No trigger found", "Undetermined", ["x"], ""))
        self.assertEqual(new["trigger_labels"], {"none": "No trigger found", "not_logged": "Request not logged", "user": "User request"})

    def test_user_restart(self):
        s = self.sw(clean_cycle([req("2026-01-01T18:00:00Z", "C:\\Windows\\Explorer.EXE", "0x0")]))
        self.assertEqual((s["trigger"], s["strength"], s["confidence"]), ("user", "confirmed", 0.85))
        self.assertEqual(s["initiator"]["process"], "Explorer.EXE")

    def test_update_and_restart_from_start_menu(self):
        # the user's shell asks, but the reason code says servicing -> Windows Update
        s = self.sw(clean_cycle([req("2026-01-01T18:00:00Z", "C:\\Windows\\system32\\winlogon.exe", "0x80020010")]))
        self.assertEqual((s["trigger"], s["label"]), ("update", "Windows Update"))

    def test_vendor_tools(self):
        for proc in ("C:\\Program Files\\Dell\\CommandUpdate\\dcu-cli.exe", "C:\\Program Files\\Samsung\\Samsung Magician\\SamsungMagician.exe"):
            with self.subTest(proc):
                s = self.sw(clean_cycle([req("2026-01-01T18:00:00Z", proc, "0x80040001")]))
                self.assertEqual((s["trigger"], s["confidence"]), ("vendor", 0.85))

    def test_installer_backed_by_msi_events(self):
        s = self.sw(clean_cycle([app("2026-01-01T17:58:00Z", "MsiInstaller", 1038, level=4, param1="Demo App"),
                                 req("2026-01-01T18:00:00Z", "C:\\Windows\\System32\\msiexec.exe", "0x80040002")]))
        self.assertEqual((s["trigger"], s["confidence"]), ("installer", 1.0))
        self.assertTrue(any("Installer needs a restart" in x for x in s["reasons"]))

    def test_service_recovery_restart_without_1074(self):
        s = self.sw(clean_cycle([ev("2026-01-01T17:59:00Z", "Service Control Manager", 7031, level=1, param1="Demo Service",
                                    param2="1", param3="0", param4="2", param5="Restart the computer.")]))
        self.assertEqual((s["trigger"], s["strength"]), ("service", "likely"))

    def test_clean_stop_without_1074_is_not_logged(self):
        s = self.sw(clean_cycle())
        self.assertEqual((s["trigger"], s["strength"], s["confidence"]), ("not_logged", "unknown", None))

    def test_whose_account_asked(self):
        kinds = {u: engine.account_kind(u) for u in ("DEMO\\engineer", "engineer@corp.example", "NT AUTHORITY\\SYSTEM",
                                                     "NT-AUTORITÄT\\SYSTEM", "AUTORITE NT\\Système", "NT AUTHORITY\\LOCAL SERVICE",
                                                     "NT SERVICE\\TrustedInstaller", "CORP\\PC01$", "")}
        self.assertEqual(list(kinds.values()), ["user", "user", "system", "system", "system", "service", "service", "computer", ""])
        s = self.sw(clean_cycle([req("2026-01-01T18:00:00Z", "C:\\Users\\jdoe\\Downloads\\setup.exe", 0x80040002)]))
        self.assertEqual((s["initiator"]["user"], s["initiator"]["account_label"]), ("PC\\user", "user account"))
        r = report.redact(engine.analyze(clean_cycle([req("2026-01-01T18:00:00Z", "C:\\Users\\jdoe\\Downloads\\setup.exe", 0x80040002)]),
                                         catalog.load_config()))
        init = transitions(r)[1]["software"]["initiator"]
        self.assertEqual((init["user"], init["path"]), ("[user account]", "C:\\Users\\[user account]\\Downloads\\setup.exe"))

    def test_pending_update_makes_a_bare_restart_possible(self):
        s = self.sw(clean_cycle([ev("2026-01-01T12:00:00Z", "Microsoft-Windows-WindowsUpdateClient", 21, updateTitle="KB5000001")]))
        self.assertEqual((s["trigger"], s["strength"]), ("update", "possible"))

    def test_critical_process_crash_before_bugcheck(self):
        s = self.sw(hard_cycle([app("2026-01-01T09:59:50Z", "Application Error", 1000, param1="csrss.exe", param7="c0000005")],
                               BugcheckCode=0xEF))
        self.assertEqual((s["trigger"], s["strength"], s["confidence"]), ("critical", "likely", 0.7))

    def test_hang_with_drive_problems_is_a_possible_symptom(self):
        s = self.sw(hard_cycle([ev("2026-01-01T09:59:40Z", "stornvme", 129, level=3),
                                app("2026-01-01T09:59:45Z", "Application Hang", 1002, param1="explorer.exe")],
                               PowerButtonTimestamp=1))
        self.assertEqual((s["trigger"], s["strength"], s["confidence"]), ("hang", "possible", 0.2))
        self.assertTrue(any("apps and services stop when their drive does" in x for x in s["reasons"]))

    def test_update_still_installing_at_power_loss(self):
        start = ev("2026-01-01T09:50:00Z", "Microsoft-Windows-WindowsUpdateClient", 43, updateTitle="Update (KB5000002)")
        self.assertEqual(self.sw(hard_cycle([start]))["trigger"], "update_running")
        done = ev("2026-01-01T09:55:00Z", "Microsoft-Windows-WindowsUpdateClient", 19, updateTitle="Update (KB5000002)")
        self.assertEqual(self.sw(hard_cycle([start, done]))["trigger"], "none")

    def test_shutdown_requested_but_hung(self):
        e = boot("2026-01-01T08:00:00Z") + [req("2026-01-01T18:00:00Z", "C:\\Windows\\servicing\\TrustedInstaller.exe", "0x80020003"),
                                            ev("2026-01-01T18:00:30Z", "Service Control Manager", 7043, level=2, param1="Demo Service")] + \
            boot("2026-01-01T18:20:00Z") + [ev("2026-01-01T18:20:20Z", KP, 41, BugcheckCode=0)]
        t = transitions(run(e))[1]
        self.assertEqual((t["type"], t["software"]["trigger"], t["software"]["strength"]), ("hard", "update", "confirmed"))
        self.assertTrue(any("never finished" in x for x in t["software"]["reasons"]))
        self.assertIn("Held up by: Demo Service", t["software"]["reasons"])

    def test_app_lists_keep_the_nearest_events(self):
        cfg = catalog.load_config()
        cfg["settings"]["software_list_max"] = 2
        crash = lambda t: app(f"2026-01-01T{t}:00Z", "Application Error", 1000, AppName="demo.exe")   # noqa: E731
        r = engine.analyze(hard_cycle([crash(t) for t in ("08:30", "09:00", "09:30", "09:50")],
                                      [crash(t) for t in ("10:06", "10:07", "10:08")]), cfg)
        sw = transitions(r)[1]["software"]
        pre, post = sw["before"], sw["after"]
        self.assertEqual((pre["since"], pre["total"], [e["time"][11:16] for e in pre["events"]]), ("T1", 4, ["09:30", "09:50"]))
        self.assertEqual((post["until"], post["total"], [e["time"][11:16] for e in post["events"]]), (None, 3, ["10:06", "10:07"]))
        self.assertEqual((sw["trigger"], sw["strength"]), ("crash", "possible"))   # only 09:50 is within the 15 min
        self.assertIn("Earlier, since T1 boot: Application crashed x3", sw["reasons"])

    def test_verdict_stops_at_the_power_cycle_before(self):
        # a crash before T2; the PC then runs 50 s after T2's boot and loses power again (T3)
        evs = hard_cycle([app("2026-01-01T09:55:00Z", "Application Error", 1000, AppName="demo.exe")],
                         [ev("2026-01-01T10:05:50Z", "Service Control Manager", 7036)])
        r = run(evs + boot("2026-01-01T10:09:00Z") + [ev("2026-01-01T10:09:20Z", KP, 41, BugcheckCode=0)])
        t2, t3 = (t["software"] for t in transitions(r)[1:])
        self.assertEqual((t2["trigger"], t2["after"]["until"], t2["after"]["total"]), ("crash", "T3", 0))
        # T3's list starts at T2's boot and is empty, so the crash before T2 is not T3's trigger
        self.assertEqual((t3["before"]["since"], t3["before"]["total"], t3["trigger"]), ("T2", 0, "none"))
        self.assertTrue(t3["reasons"][0].startswith("No app crash or hang, failed update or service failure in the 50s since T2 boot"))
        self.assertFalse(any("demo.exe" in x for x in t3["reasons"]))

    def test_quiet_app_log_and_battery_context(self):
        s = self.sw(hard_cycle([ev("2026-01-01T09:00:00Z", KP, 105, AcOnline="false"), app("2026-01-01T09:30:00Z", "Demo", 1, level=4)]))
        self.assertEqual((s["trigger"], s["strength"]), ("none", "none"))
        self.assertTrue(any("Running on battery" in x for x in s["reasons"]))

    def test_tagging_reads_named_and_unnamed_fields(self):
        r = run(hard_cycle([
            app("2026-01-01T09:00:00Z", "Application Error", 1000, AppName="demo.exe", ModuleName="demo.dll", ExceptionCode="c0000409"),
            app("2026-01-01T09:01:00Z", "Application Error", 1000, param1="old.exe", param4="ntdll.dll", param7="c0000005"),
            app("2026-01-01T09:02:00Z", ".NET Runtime", 1026, param1="Application: tool.exe\nException Info: System.IO.IOException"),
            app("2026-01-01T09:03:00Z", "Windows Error Reporting", 1001, level=4, param1="0", param2="5", param3="BlueScreen",
                param4="", param5="0", param6="7a"),
            ev("2026-01-01T09:04:00Z", "Service Control Manager", 7031, level=1, param1="Demo", param4="1", param5="Restart the service")]))
        got = [(e["kind"], e["subject"], e["detail"]) for e in r["software_events"]]
        self.assertEqual(got, [("crash", "demo.exe", "module demo.dll, exception c0000409"),
                               ("crash", "old.exe", "module ntdll.dll, exception c0000005"),
                               ("crash", "tool.exe", "System.IO.IOException"),
                               ("bluescreen", "0x7A KERNEL_DATA_INPAGE_ERROR", ""),
                               ("crash", "Demo", "recovery action: Restart the service")])


class Folders(unittest.TestCase):
    """From a folder only System, Application, Storport (Operational, Health) and Partition (Diagnostic) are read."""

    def test_only_the_five_logs_are_read_from_a_folder(self):
        read = ["System.evtx", "Application.evtx", "Microsoft-Windows-Storage-Storport%4Operational.evtx",
                "Microsoft-Windows-Storage-Storport%4Health.evtx", "Storport.evtx", "PC01_System (1).evtx",
                "Microsoft-Windows-Partition%4Diagnostic.evtx", "Partition.evtx"]
        skip = ["Security.evtx", "Setup.evtx", "Intel-GFX-Info%4System.evtx",
                "Microsoft-Windows-Application-Experience%4Program-Telemetry.evtx",
                "Microsoft-Windows-Storage-Storport%4Admin.evtx", "Microsoft-Windows-Ntfs%4Operational.evtx"]
        tmp = tempfile.mkdtemp()
        os.makedirs(os.path.join(tmp, "sub"))
        for n in read + skip + ["notes.txt"]:
            open(os.path.join(tmp, "sub" if n == "Storport.evtx" else "", n), "w").close()
        files, skipped = parser.expand_paths([tmp])
        self.assertEqual(sorted(map(os.path.basename, files)), sorted(read))
        self.assertEqual(sorted(map(os.path.basename, skipped)), sorted(skip))
        one = os.path.join(tmp, "Setup.evtx")   # a log given by itself is always read
        self.assertEqual(parser.expand_paths([one]), ([one], []))

    def test_demo_folder(self):
        tmp = tempfile.mkdtemp()
        demo.build(tmp)
        _, sources, skipped = parser.load([tmp])
        self.assertEqual(sorted(s["file"] for s in sources), ["Application.xml", "Partition-Diagnostic.xml", "Storport-Operational.xml", "System.xml"])
        self.assertEqual(skipped, [])


class TimelineLogs(unittest.TestCase):
    """The timeline line: every event's time and log, in order, and short rows for any stretch of them."""

    @classmethod
    def setUpClass(cls):
        cls.root, store.ROOT = store.ROOT, tempfile.mkdtemp()
        cls.events, sources, _ = parser.load(demo.build(tempfile.mkdtemp()))
        store.save("tl", engine.analyze(cls.events, catalog.load_config(), sources), cls.events)

    @classmethod
    def tearDownClass(cls):
        store.ROOT = cls.root

    def test_index_gives_every_event_its_time_and_log(self):
        warm = store.event_index("tl")   # kept from the analysis
        with store._lock:
            store._cache.clear()
        ix = store.event_index("tl")     # read back from disk, as after a restart
        self.assertEqual(ix, warm)
        ms, t = [], ix["t0"]
        for d in ix["d"]:
            t += d
            ms.append(t)
        epoch = datetime(1970, 1, 1, tzinfo=timezone.utc)
        self.assertEqual(ms, [(e.time - epoch) // timedelta(milliseconds=1) for e in self.events])
        kinds = {"system": "s", "application": "a", "storport": "p"}
        self.assertEqual(ix["k"], "".join(kinds.get(engine.channel_kind(e.channel), "o") for e in self.events))

    def test_rows_say_what_each_event_is(self):
        rows = store.event_rows("tl", 0, 5)
        self.assertEqual([r["idx"] for r in rows], [0, 1, 2, 3, 4])
        i41 = next(e.idx for e in self.events if e.eid == 41)
        r41 = store.event_rows("tl", i41, i41 + 1)[0]
        self.assertEqual((r41["label"], r41["eid"]), ("Unclean shutdown reported", 41))   # the ID is not repeated
        self.assertTrue(r41["text"].startswith("The system has rebooted without cleanly shutting down first"))   # its message
        self.assertEqual(r41["msg"], next(e.msg for e in self.events if e.eid == 41))
        i505 = next(e.idx for e in self.events if e.eid == 505)   # no message: its key fields
        r505 = store.event_rows("tl", i505, i505 + 1)[0]
        self.assertIn("MiniportName=stornvme", r505["text"])
        self.assertNotIn("msg", r505)
        sw = next(e for e in self.events if e.software and e.software["subject"])
        self.assertIn(sw.software["subject"], store.event_rows("tl", sw.idx, sw.idx + 1)[0]["text"])
        self.assertEqual(store.event_rows("tl", len(self.events), len(self.events) + 9), [])
        # a range's lists: rows by index, wherever they are
        self.assertEqual([r["idx"] for r in store.event_rows_at("tl", [i505, 3, len(self.events), -1])], [i505, 3])
        # an event LENS has no rule for is named by what its ID means; a driver's own event by what the driver said
        i7036 = next(e.idx for e in self.events if e.eid == 7036)
        self.assertEqual(store.event_rows("tl", i7036, i7036 + 1)[0]["label"], "Service started or stopped")
        i527 = next(e.idx for e in self.events if e.eid == 527)
        r527 = store.event_rows("tl", i527, i527 + 1)[0]
        self.assertEqual((r527["label"], r527["text"]), ("Miniport event (warning)", "Command timed out (demo)"))

    def test_blocks_give_back_every_event_as_saved(self):
        n = len(self.events)
        for i in sorted({0, store.BLOCK - 1, store.BLOCK, store.BLOCK + 1, n // 2, n - 1}):
            self.assertEqual(store.events_around("tl", i, 0), [json.loads(json.dumps(self.events[i].to_dict()))])
        whole = store.events_around("tl", n // 2, n)     # across every block, clipped at both ends
        self.assertEqual([e["idx"] for e in whole], list(range(n)))

    def test_find_events_by_time_and_tag(self):
        sw = [e for e in self.events if e.software]
        a, b = sw[1], sw[-2]
        got = store.find_events("tl", a.to_dict()["time"], b.to_dict()["time"], "software", limit=5000)
        self.assertEqual([e["idx"] for e in got], [e.idx for e in sw if a.ts <= e.ts <= b.ts])
        self.assertEqual(got[0]["label"], a.software["label"])             # short: the tag, without the data
        last = store.find_events("tl", None, None, "software", limit=3, last=True)
        self.assertEqual([e["idx"] for e in last], [e.idx for e in sw[-3:]])
        for end in (False, True):   # limit 0: all of them, as the panel's "Show earlier / later events" asks
            self.assertEqual(len(store.find_events("tl", None, None, "software", limit=0, last=end)), len(sw))
        self.assertTrue(all("demo.exe" in json.dumps(e) for e in store.find_events("tl", text="DEMO.EXE")))

    def test_event_ids_count_each_id_once(self):
        ids = {(s["k"], s["p"], s["e"]): s for s in store.event_ids("tl")}
        kinds = {"system": "s", "application": "a", "storport": "p"}
        want = {}
        for e in self.events:
            want.setdefault((kinds.get(engine.channel_kind(e.channel), "o"), e.provider, e.eid), []).append(e)
        self.assertEqual(set(ids), set(want))
        for key, evs in want.items():
            s = ids[key]
            self.assertEqual((s["n"], s["er"], s["wa"], s["f"], s["l"]),
                             (len(evs), sum(e.level in (1, 2) for e in evs), sum(e.level == 3 for e in evs), evs[0].idx, evs[-1].idx))
        # what the worst of them says: an unexpected shutdown's own words; the driver's description, counted
        self.assertTrue(ids[("s", "EventLog", 6008)]["m"].startswith("The previous system shutdown at"))
        self.assertEqual(ids[("p", "Microsoft-Windows-StorPort", 527)]["said"], [["Command timed out (demo)", 1]])
        self.assertNotIn("said", ids[("p", "Microsoft-Windows-StorPort", 505)])

    def test_case_saved_by_an_earlier_version_is_read(self):
        """One gzip stream and no index: rewritten as blocks with its index the first time it is opened."""
        d = os.path.join(store.ROOT, "old")
        os.makedirs(d)
        rows = [e.to_dict() for e in self.events]
        import gzip
        with gzip.open(os.path.join(d, "events.jsonl.gz"), "wt", encoding="utf-8") as fh:
            for r in rows:
                fh.write(json.dumps(r, ensure_ascii=False) + "\n")
        self.assertEqual(store.event_index("old"), store.event_index("tl"))
        self.assertTrue(os.path.isfile(os.path.join(d, "events.idx.json")))
        self.assertEqual(store.event_ids("old"), store.event_ids("tl"))
        self.assertEqual(store.event_rows("old", 0, 300), store.event_rows("tl", 0, 300))
        with gzip.open(os.path.join(d, "events.jsonl.gz"), "rt", encoding="utf-8") as fh:   # still one gzip file to any reader
            self.assertEqual([json.loads(line) for line in fh], json.loads(json.dumps(rows)))
        with store._lock:
            store._cache.clear()
        self.assertEqual(store.event_rows("old", 290, 300), store.event_rows("tl", 290, 300))   # its index, read back


class References(unittest.TestCase):
    """What each event ID means: the References tab, and the meaning shown when an ID is clicked."""

    def test_every_event_id_lens_uses_has_a_meaning(self):
        cfg = catalog.load_config()
        named = reference.titles(cfg)
        ids = [(p, e) for pairs in cfg["signals"].values() for p, e in pairs]
        ids += [(p, e) for p, e, *_ in cfg["storage_events"] if e != "*"] + [(p, e) for p, e, *_ in cfg["software_events"]]
        self.assertEqual([x for x in ids if (x[0].lower(), int(x[1])) not in named], [])
        for k, provs, eid, title, text in reference.REFERENCE:
            self.assertIn(k, "sap")
            self.assertTrue(title and len(title) <= 40 and text.endswith((".", ")")), (provs, eid))

    def test_runs_of_ids_and_several_drivers(self):
        named = reference.titles()
        self.assertEqual(named[("microsoft-windows-storport", 527)], "Miniport event (warning)")
        self.assertEqual(named[("microsoft-windows-storport", 567)], "Miniport event (information)")
        self.assertEqual(named[("storahci", 129)], named[("stornvme", 129)])
        self.assertNotIn(("microsoft-windows-storport", 566), named)

    def test_team_adds_and_replaces_lines(self):
        cfg = {**catalog.load_config(), "references": [["s", "EventLog", 6005, "Log service up", "Ours."],
                                                       ["a", "Our App", "10-11", "Our event", "Ours too."], ["bad"]]}
        rows = reference.table(cfg)
        self.assertEqual([r[3] for r in rows if r[1] == "EventLog" and r[2] == 6005], ["Log service up"])
        self.assertEqual(reference.titles(cfg)[("our app", 11)], "Our event")
        self.assertEqual(len(rows), len(reference.REFERENCE) + 1)

    def test_what_lens_uses_an_id_for(self):
        cfg = catalog.load_config()
        self.assertEqual(reference.use_of(KP, 41, cfg), "Power cycles: Unclean shutdown reported")
        self.assertIn("Reset to device (reset)", reference.use_of("storahci", 129, cfg))
        self.assertIn("normal activity", reference.use_of("Microsoft-Windows-Ntfs", 98, cfg))
        self.assertTrue(reference.use_of("Microsoft-Windows-StorPort", 999, cfg).startswith("Drive: "))
        self.assertEqual(reference.use_of("Service Control Manager", 7036, cfg), "")

    def test_storage_event_without_a_rule_is_named_by_its_meaning(self):
        r = run(hard_cycle([storport("2026-01-01T09:59:30Z", eid=527), storport("2026-01-01T09:59:31Z", eid=999)]))
        self.assertEqual([x["label"] for x in r["storage_events"]], ["Miniport event (warning)", "Storport event 999"])


class XmlInPieces(unittest.TestCase):
    """XML is read a piece at a time: the events must not depend on where the pieces break."""

    @classmethod
    def setUpClass(cls):
        folder = tempfile.mkdtemp()
        demo.build(folder)
        with open(os.path.join(folder, "System.xml"), encoding="utf-8") as fh:
            cls.text = fh.read()

    def test_same_events_whatever_the_piece_size(self):
        whole = [e.to_dict() for e in parser.parse_xml_text(self.text, "System.xml")]
        for size in (1, 97, 4096):
            pieces = (self.text[i:i + size] for i in range(0, len(self.text), size))
            self.assertEqual([e.to_dict() for e in parser._parse_pieces(pieces, "x/System.xml")], whole)

    def test_byte_order_mark_declaration_and_no_root(self):
        body = self.text.split("<Events>", 1)[1].rsplit("</Events>", 1)[0]
        n = len(parser.parse_xml_text(self.text, "a"))
        self.assertEqual(len(parser.parse_xml_text("\ufeff<?xml version='1.0' encoding='utf-8'?>\n" + body, "a")), n)
        path = os.path.join(tempfile.mkdtemp(), "Saved.xml")
        with open(path, "w", encoding="utf-8-sig") as fh:
            fh.write('<?xml version="1.0" encoding="utf-8"?>' + self.text)
        self.assertEqual(len(parser.parse_xml_file(path)), n)
        self.assertEqual(parser.parse_xml_text("", "a"), [])

    def test_text_that_stops_part_way(self):
        cut = self.text[:self.text.index("</Event>", 20000) + 300]
        got = parser.parse_xml_text(cut, "a", partial=True)
        self.assertEqual(len(got), cut.count("</Event>"))
        with self.assertRaises(Exception):
            parser.parse_xml_text(cut, "a")

    def test_times_read_without_strptime_match(self):
        for t in ("2026-09-03T09:02:17.5000000Z", "2026-09-03T09:02:17Z", "2026-09-03 09:02:17.123Z", "2026-12-31T23:59:59.9999999Z"):
            slow = datetime.strptime(t.replace(" ", "T")[:26].rstrip("Z").ljust(26, "0") if "." in t else t.rstrip("Z"),
                                     "%Y-%m-%dT%H:%M:%S.%f" if "." in t else "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc)
            self.assertEqual(parse_time(t), slow)
        self.assertEqual(parse_time("2026-09-03T09:02:17.500+05:30"), datetime(2026, 9, 3, 3, 32, 17, 500000, tzinfo=timezone.utc))
        with self.assertRaises(ValueError):
            parse_time("2026-13-03T09:02:17Z")


class Progress(unittest.TestCase):
    """What the progress view shows while LENS analyzes: the log it reads, its steps, and Cancel."""

    def setUp(self):
        self.root, store.ROOT = store.ROOT, tempfile.mkdtemp()
        self.calls = []

    def tearDown(self):
        store.ROOT = self.root

    def record(self, step, **info):
        self.calls.append((step, info))

    def test_reading_says_which_log_and_how_far(self):
        files = demo.build(tempfile.mkdtemp())
        events, _, _ = parser.load(files, self.record)
        self.assertEqual({s for s, _ in self.calls}, {"read"})
        self.assertEqual([i["file"] for _, i in self.calls if i["frac"] == 0.0],
                         [os.path.basename(f) for f in files])   # each log as it starts, in order
        self.assertTrue(all(i["n"] == len(files) for _, i in self.calls))
        done = [i["all"] for _, i in self.calls]                 # through all of them, by size: only forward
        self.assertEqual(done, sorted(done))
        self.assertEqual(done[-1], 1.0)
        self.assertEqual(self.calls[-1][1]["events"], len(events))

    def test_analysis_says_each_step_in_turn(self):
        events, sources, _ = parser.load(demo.build(tempfile.mkdtemp()))
        r = engine.analyze(events, catalog.load_config(), sources, self.record)
        steps = [s for k, (s, _) in enumerate(self.calls) if k == 0 or self.calls[k - 1][0] != s]
        self.assertEqual(steps, ["merge", "classify", "correlate", "review"])
        found = self.calls[-1][1]
        self.assertEqual((found["power_cycles"], found["sleeps"]), (17, 5))
        self.assertEqual(found["power_cycles"] + found["sleeps"], len(r["items"]))
        self.assertEqual(run(list(events))["counts"], r["counts"])   # the same verdicts with or without it

    def test_cancel_stops_before_the_case_is_saved(self):
        from lens import server
        job, files = server.Job(), demo.build(tempfile.mkdtemp())

        def stop_on_second_log(step, **info):
            if step == "read" and info["i"] == 1:
                job.cancel()
            job(step, **info)
        with self.assertRaises(server.Cancelled):   # not taken for a broken log by the readers' error handling
            server.run_analysis(files, "stopped", None, stop_on_second_log)
        self.assertEqual(job.state["file"], os.path.basename(files[0]))
        self.assertEqual(store.list_cases(), [])
        r = server.run_analysis(files, "whole", None, server.Job())   # and a job that is not stopped saves its case
        self.assertEqual([c["id"] for c in store.list_cases()], [r["id"]])

    def test_progress_and_cancel_over_the_local_api(self):
        import threading
        import urllib.error
        import urllib.request
        from http.server import ThreadingHTTPServer
        from lens import server
        reached, release = threading.Event(), threading.Event()

        class Held(server.Job):   # waits at the classify step until the test has looked
            def __call__(self, step, **info):
                super().__call__(step, **info)
                if step == "classify":
                    reached.set()
                    release.wait(10)
        class Quiet(server.Handler):
            def log_message(self, *args):
                pass
        httpd = ThreadingHTTPServer(("127.0.0.1", 0), Quiet)
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        url, job_class, server.Job = f"http://127.0.0.1:{httpd.server_address[1]}", server.Job, Held

        def call(path, body=None):
            req = urllib.request.Request(url + path, data=None if body is None else json.dumps(body).encode(),
                                         headers={"Content-Type": "application/json"})
            try:
                with urllib.request.urlopen(req, timeout=20) as resp:
                    return resp.status, json.loads(resp.read())
            except urllib.error.HTTPError as err:
                return err.code, json.loads(err.read())
        try:
            out = {}
            t = threading.Thread(target=lambda: out.update(r=call("/api/demo", {"job": "job-1"})))
            t.start()
            self.assertTrue(reached.wait(20))
            self.assertEqual(call("/api/progress/job-1"), (200, {"step": "classify", "events": 551}))
            self.assertEqual(call("/api/progress/job-1/cancel", {}), (200, {"ok": True}))
            release.set()
            t.join(20)
            self.assertEqual(out["r"], (409, {"error": "Analysis stopped", "cancelled": True}))
            self.assertEqual(call("/api/progress/job-1")[0], 404)   # forgotten once it ended
            self.assertEqual(call("/api/progress/job-1/cancel", {}), (200, {"ok": False}))
            self.assertEqual(store.list_cases(), [])
            status, r = call("/api/demo", {"job": "job-2"})   # held, then let through: a case like any other
            self.assertFalse(any("more" in x for x in r["items"]))      # as it is read later, with what the team knows (known.load)
            self.assertEqual((status, r["counts"]["power_cycles"]), (200, 17))
            self.assertEqual(call("/api/demo", {"job": "../../x"})[0], 200)   # an id that is not one is ignored
            self.assertEqual(len(store.list_cases()), 1)   # the demo run again replaced its earlier case
        finally:
            server.Job = job_class
            release.set()
            httpd.shutdown()
            httpd.server_close()


class ChosenExports(unittest.TestCase):
    """An export of some power cycles and some parts: PDF, HTML, Excel, CSV, JSON - from the report code and the API."""

    @classmethod
    def setUpClass(cls):
        events, sources, _ = parser.load(demo.build(tempfile.mkdtemp()))
        cls.r = json.loads(json.dumps(engine.analyze(events, catalog.load_config(), sources)))   # as saved

    def sheets(self, xlsx):
        with zipfile.ZipFile(__import__("io").BytesIO(xlsx)) as z:
            return re.findall(r'<sheet name="([^"]+)"', z.read("xl/workbook.xml").decode())

    def test_some_power_cycles(self):
        two = report.select(self.r, ["T8", "T5", "nope"])
        self.assertEqual([x["id"] for x in two["items"]], ["T5", "T8"])                  # the case's order
        self.assertEqual((two["counts"], len(self.r["items"])), (self.r["counts"], 22))   # the case itself untouched
        self.assertEqual(report.scope_text(two), "2 of 22 power cycles: T5, T8")
        self.assertIs(report.select(self.r, None), self.r)
        html = report.to_html(two).decode()
        self.assertIn("This report: 2 of 22 power cycles: T5, T8", html)
        self.assertEqual(re.findall(r"class='cid'>(\w+)<", html), ["T5", "T8"] * 2)   # table, then details
        self.assertEqual(len(report.to_csv(two).decode("utf-8-sig").strip().splitlines()), 3)
        self.assertEqual([x["id"] for x in json.loads(report.to_json(two))["items"]], ["T5", "T8"])
        with zipfile.ZipFile(__import__("io").BytesIO(report.to_xlsx(two))) as z:
            self.assertIn("2 of 22 power cycles: T5, T8", z.read("xl/worksheets/sheet1.xml").decode())

    def test_some_parts(self):
        self.assertEqual(self.sheets(report.to_xlsx(self.r)), ["Summary", "Power cycles", "Drive windows", "Software windows",
                                                               "Storage events", "Software events", "Coverage"])   # all, as before
        self.assertEqual(self.sheets(report.to_xlsx(self.r, include={"cycles": 1, "details": 1})),
                         ["Power cycles", "Drive windows", "Software windows"])
        self.assertEqual(self.sheets(report.to_xlsx(self.r, include={})), ["Summary"])   # a workbook needs a sheet
        html = report.to_html(self.r, include={"summary": True}).decode()
        self.assertIn("Hard shutdowns by kind", html)
        for part in ("Power cycle details", "Log coverage", "Every drive warning"):
            self.assertNotIn(part, html)
        html = report.to_html(self.r).decode()   # the report's usual parts: no whole-log lists
        self.assertNotIn("Every drive warning and error", html)
        self.assertIn("Every drive warning and error", report.to_html(self.r, include={"drive": 1}).decode())
        self.assertIn("Every app, update and service event", report.to_html(self.r, include={"apps": 1}).decode())

    def test_details_hold_everything_the_panel_shows(self):
        t5 = report.to_html(report.select(self.r, ["T5"]), include={"details": 1}).decode()
        self.assertIn("129 Reset to device", t5)
        self.assertIn("1006 Disk inventory", t5)                          # normal activity too, as the panel lists it
        self.assertIn("10 drive warnings or errors in the 60 s before power-off, on the Samsung drive (SAMSUNG MZVL21T0HDEMO-00B00): ", t5)
        self.assertIn("<h4>Confidence</h4>", t5)
        self.assertIn("Before power-off · since T4 boot", t5)              # the app lists, as the panel names them
        t3 = report.to_html(report.select(self.r, ["T3"]), include={"details": 1}).decode()   # an orderly restart
        self.assertIn("No drive warnings or errors in the 60 s before power-off or after boot.", t3)
        self.assertIn("Requested by</i> TrustedInstaller.exe", t3)
        self.assertIn("Update installation started", t3)                  # every app event, not only the problems
        self.assertEqual(report.include_of({"overview": 1, "logs": 1}),
                         {"summary": True, "cycles": False, "details": False, "drive": True, "apps": True, "quality": True, "ai": True})
        self.assertFalse(report.include_of({"logs": 1})["ai"])

    def test_pdf_from_a_browser_on_the_pc(self):
        from lens import pdf
        real = pdf.browser
        try:
            pdf.browser = lambda: None
            with self.assertRaises(pdf.Unavailable):
                pdf.html_to_pdf(b"<p>x</p>")
        finally:
            pdf.browser = real
        if not pdf.browser():
            self.skipTest("no Edge or Chrome here")
        out = pdf.html_to_pdf(report.to_html(report.select(self.r, ["T5"])))
        self.assertTrue(out.startswith(b"%PDF"))

    def test_the_pdf_browser_is_kept_off_the_network(self):
        """A browser asks its maker's servers for this and that whenever it starts: the one that prints a claim's report must not."""
        from unittest import mock

        from lens import pdf
        asked = []

        def run(args, **_):
            asked.extend(args)
            with open(next(a for a in args if a.startswith("--print-to-pdf=")).split("=", 1)[1], "wb") as fh:
                fh.write(b"%PDF" + b" " * 100)
        html = report.to_html(self.r)
        with mock.patch.object(pdf, "browser", lambda: "a browser"), mock.patch.object(pdf.subprocess, "run", run):
            self.assertTrue(pdf.html_to_pdf(html).startswith(b"%PDF"))
        for switch in ("--host-resolver-rules=MAP * ~NOTFOUND", "--no-proxy-server", "--disable-background-networking", "--disable-component-update"):
            self.assertIn(switch, asked)
        self.assertTrue(asked[-1].startswith("file:"), asked[-1])
        self.assertNotRegex(html.decode(), r"(?i)(?:src|href)=[\"']?https?:|url\([\"']?https?:|@import")       # and the report asks for nothing

    def test_export_over_the_local_api(self):
        import threading
        import urllib.error
        import urllib.request
        from http.server import ThreadingHTTPServer
        from lens import pdf, server
        root, store.ROOT = store.ROOT, tempfile.mkdtemp()
        store.save("c1", self.r, [])

        class Quiet(server.Handler):
            def log_message(self, *args):
                pass
        httpd = ThreadingHTTPServer(("127.0.0.1", 0), Quiet)
        threading.Thread(target=httpd.serve_forever, daemon=True).start()

        def post(body):
            req = urllib.request.Request(f"http://127.0.0.1:{httpd.server_address[1]}/api/cases/c1/export",
                                         data=json.dumps(body).encode(), headers={"Content-Type": "application/json"})
            try:
                with urllib.request.urlopen(req, timeout=60) as resp:
                    return resp.status, resp.headers.get("Content-Disposition"), resp.read()
            except urllib.error.HTTPError as err:
                return err.code, None, json.loads(err.read())
        real = pdf.browser
        try:
            code, name, body = post({"format": "csv", "ids": ["T5"], "tz": 330})
            self.assertEqual((code, name), (200, 'attachment; filename="LENS_c1_T5.csv"'))
            self.assertEqual(len(body.decode("utf-8-sig").strip().splitlines()), 2)
            code, name, body = post({"format": "xlsx", "ids": ["T5", "T8"], "include": {"cycles": True}})
            self.assertEqual((code, name, self.sheets(body)), (200, 'attachment; filename="LENS_c1_2-of-22.xlsx"',
                                                               ["Power cycles", "AI decisions"]))   # the AI's verdict goes with the table
            self.assertEqual(post({"format": "html"})[1], 'attachment; filename="LENS_c1.html"')   # all of them
            self.assertEqual(post({"format": "pdf", "ids": "T5"})[0], 400)
            self.assertEqual(post({"format": "doc"})[0], 400)
            pdf.browser = lambda: None   # no Edge or Chrome: the page is told to print the report itself
            code, _, body = post({"format": "pdf", "ids": ["T5"]})
            self.assertEqual((code, body["print"]), (501, True))
        finally:
            pdf.browser = real
            store.ROOT = root
            httpd.shutdown()
            httpd.server_close()


class RecentCases(unittest.TestCase):
    """The sidebar's list: each case's small summary, never its whole result; the demo run again replaces its case."""

    def setUp(self):
        self.root, store.ROOT = store.ROOT, tempfile.mkdtemp()

    def tearDown(self):
        store.ROOT = self.root

    def test_the_list_reads_summaries_and_follows_the_result(self):
        from lens import server
        r = server.run_analysis(demo.build(tempfile.mkdtemp()), "Mine")
        d, summary = os.path.join(store.ROOT, r["id"]), os.path.join(store.ROOT, r["id"], "summary.json")
        want = json.loads(json.dumps([{"id": r["id"], "name": "Mine", "computer": r["computer"], "generated": r["generated"],
                                       "counts": r["counts"], "coverage": r["coverage"], "demo": False}]))
        self.assertTrue(os.path.isfile(summary))        # written with the case
        self.assertEqual(store.list_cases(), want)
        os.remove(summary)                              # a case saved before summaries: read once, then kept
        store._sums.clear()                             # (as after a start)
        self.assertEqual(store.list_cases(), want)
        self.assertTrue(os.path.isfile(summary))
        res = store.load_result(r["id"])
        res["case_name"] = "Renamed"                    # a result that changed: its summary follows
        with open(os.path.join(d, "result.json"), "w", encoding="utf-8") as fh:
            json.dump(res, fh)
        self.assertEqual(store.list_cases()[0]["name"], "Renamed")
        with open(summary, "w", encoding="utf-8") as fh:   # a broken summary is not an error
            fh.write("{")
        self.assertEqual(store.list_cases()[0]["name"], "Renamed")
        os.makedirs(os.path.join(store.ROOT, "empty-folder"))
        self.assertEqual([c["id"] for c in store.list_cases()], [r["id"]])

    def test_running_the_demo_again_replaces_only_the_demo(self):
        from lens import server
        demo_dir = os.path.join(store.ROOT, "_demo_logs")   # where "Try demo data" writes its logs
        first = server.run_analysis(demo.build(demo_dir), "Demo one")["id"]
        mine = server.run_analysis(demo.build(tempfile.mkdtemp()), "Mine")["id"]   # the same logs elsewhere: a user's case
        again = server.run_analysis(demo.build(demo_dir), "Demo two")["id"]
        self.assertEqual({c["id"]: c["demo"] for c in store.list_cases()}, {first: True, mine: False, again: True})
        self.assertEqual(store.drop_demos(again), [first])
        self.assertEqual(sorted(c["id"] for c in store.list_cases()), sorted([mine, again]))
        self.assertFalse(os.path.exists(os.path.join(store.ROOT, first)))
        self.assertEqual(store.drop_demos(again), [])


class Robustness(unittest.TestCase):
    def test_random_and_malformed_events_never_crash(self):
        import random
        rnd = random.Random(7)
        cfg = catalog.load_config()
        known = [(p, e) for pairs in cfg["signals"].values() for p, e in pairs]
        known += [(p, e) for p, e, *_ in cfg["software_events"]] + [(p, e) for p, e, *_ in cfg["storage_events"] if e != "*"]
        known += [("Microsoft-Windows-StorPort", 549), ("Microsoft-Windows-Partition", 1006), ("Random", 1)]
        values = ["", "0", "2", "0x0", "0x80020003", "garbage", "\\Device\\Harddisk3\\DR3", "PCI\\VEN_144D&DEV_1",
                  "Samsung SSD", "MZVL2512HCJQ", "2026-01-01T00:00:00Z", "not a time", "-1", "99999999999999999999", "Ω☃"]
        keys = ["param1", "param4", "param5", "param6", "DiskNumber", "Model", "ProductId", "SerialNumber", "BootType",
                "BugcheckCode", "SleepTime", "WakeTime", "TargetState", "AppName", "updateTitle", "AcOnline", "NewTime", "OldTime"]
        chans = ["System", "Application", STP, PART, "Setup", ""]
        for _ in range(30):
            evs = []
            for i in range(rnd.randint(0, 400)):
                prov, eid = rnd.choice(known)
                t = f"2026-01-{rnd.randint(1, 3):02d}T{rnd.randint(0, 23):02d}:{rnd.randint(0, 59):02d}:{rnd.randint(0, 59):02d}Z"
                data = {rnd.choice(keys): rnd.choice(values) for _ in range(rnd.randint(0, 5))}
                evs.append(Event(time=parse_time(t), channel=rnd.choice(chans), provider=prov, eid=int(eid),
                                 rid=rnd.choice([None, i, i * 2]), level=rnd.randint(0, 5), data=data))
            r = engine.analyze(evs, cfg)
            json.loads(report.to_json(r))
            report.to_html(r, 330), report.to_xlsx(r, -300), report.to_csv(r)


if __name__ == "__main__":
    unittest.main()
