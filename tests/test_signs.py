"""Signs of trouble that Windows logs quietly, late or in other words: the storage driver's own summaries, a hardware error logged at the
next start, the watchdog's reset, a storage adapter's driver that LENS does not know by name, a crash without a code - and events with
"disk" in their name that are no trouble at all. The events are written as Windows writes them.
Run with:  python -m unittest discover -s tests -v"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from lens import brief, catalog, decision, engine, learning, reference, store  # noqa: E402
from test_compare import Case, points  # noqa: E402
from test_engine import KP, SAMSUNG, STP, WD, app, ev, hard_cycle, inv, run, transitions  # noqa: E402
from test_issues import GUESS, failure  # noqa: E402
from test_patterns import at, failed, history  # noqa: E402

WHEA = "Microsoft-Windows-WHEA-Logger"
STEPS = "256us, 1ms, 4ms, 16ms, 64ms, 128ms, 256ms, 2000ms, 6000ms, 10000ms, 20000ms, 20000+ms"      # Windows 11
SOON = "2026-01-01T09:59:30Z"            # 30 s before failure()'s hard shutdown; the next start is at 10:05


def summary(eid, t=SOON, **d):
    return ev(t, "Microsoft-Windows-StorPort", eid, chan=STP, level=4, VendorId="NVMe", ProductId=SAMSUNG["Model"], SerialNumber=SAMSUNG["SerialNumber"], **d)


def whea(t, eid, vendor="", names=True, level=2):
    """A hardware error, with the PCI device it is about; names: the newer Windows' version of the event, which has the device's name."""
    d = {"ErrorSource": 4}
    if vendor:
        d.update(PortType=4, Bus="0x0", Device="0x1d", Function="0x0", VendorID=vendor, DeviceID="0xa80a")
        if names:
            d.update(PrimaryDeviceName=f"PCI\\VEN_{vendor[2:].upper()}&DEV_A80A&SUBSYS_00000000&REV_00", SecondaryDeviceName="")
    return ev(t, WHEA, eid, level=level, **d)


class Facts(unittest.TestCase):
    def tearDown(self):
        for x in getattr(self, "said", []):
            self.assertNotRegex(x, GUESS)

    def fails(self, *before, after=(), **k41):
        t = failure(before, after, **k41)
        self.said = getattr(self, "said", []) + [t["claim"]["text"], t["claim"]["open"], *t["drive"]["points"]]
        return t


class TheDriversSummaries(Facts):
    """Storport 504, 505 and 506 are Information whatever they count."""

    def test_errors_and_timeouts(self):
        t = self.fails(summary(504, TotalErrors=20, TotalReadWriteErrors=12, TimeoutsInMiniport=4))
        self.assertEqual((t["claim"]["to"], t["drive"]["cause_label"]), ("drive", "Drive warnings"))
        self.assertEqual(t["claim"]["text"], "The drive logged errors in the Storport summary ×1 in the last 60 s.")
        self.assertIn("The Storport summary logged before power-off counts 12 read/write errors, 4 timeouts: when they happened is not in it.", t["drive"]["points"])
        self.assertEqual([(x["name"], x["facts"]) for x in t["issues"]], [("Errors in the Storport summary", "12 read/write errors, 4 timeouts")])

    def test_a_summary_without_trouble_is_normal_activity(self):
        clean = [summary(504, TotalErrors=37, TotalReadWriteErrors=0, TimeoutsInMiniport=0, HierarchicalResetSuccessCount=0),       # only commands the drive does not know
                 summary(505, IoLatencyBuckets=STEPS, BucketIoSuccess1=90_000, BucketIoSuccess9=3, DeviceQueueIoWaitExceededTimeoutCount=0),
                 summary(506, UnitQueueTimeoutCount=0, AdapterQueueTimeoutCount=0, HwQueueTimeoutCount=0, QosGuaranteeThreshold_s=2, QosGuaranteeFailures=5), summary(504)]
        t, plain = self.fails(*clean), self.fails()
        self.assertEqual((t["claim"], t["drive"]["cause_label"], t["issues"], t["others"]), (plain["claim"], plain["drive"]["cause_label"], [], []))
        self.assertEqual({e["state"] for e in run(hard_cycle(clean))["storage_events"] if e["eid"] in (504, 505, 506)}, {"info"})

    def test_slow_requests(self):
        for name, d, words in (("Windows 11", {"IoLatencyBuckets": STEPS, "BucketIoSuccess12": 2, "BucketIoFailed11": 1}, "3 requests that took over 10 s"),
                               ("Windows 10", {"IoLatencyBuckets": "256us, 1ms, 4ms, 16ms, 64ms, 128ms, 256ms, 512ms, 1000ms, 10000ms, 20000ms, 20000+ms", "BucketIoSuccess12": 1},
                                "1 request that took over 20 s"),
                               ("past the timeout", {"IoLatencyBuckets": STEPS, "DeviceQueueIoWaitExceededTimeoutCount": 1}, "1 request that waited past the timeout"),
                               ("a guaranteed time", None, "4 requests that took over 25 s")):
            with self.subTest(name):
                t = self.fails(summary(505, **d) if d else summary(506, QosGuaranteeThreshold_s=25, QosGuaranteeFailures=4))
                self.assertEqual([x["facts"] for x in t["issues"]], [words])
        for steps in ("", "fast, slow", "1ms, 20000+ms, "):             # steps that cannot be read count for nothing
            self.assertEqual(self.fails(summary(505, IoLatencyBuckets=steps, BucketIoSuccess12=9, BucketIoSuccess2=0))["issues"], [])

    def test_earlier_in_the_session(self):
        t = self.fails(summary(504, "2026-01-01T08:40:00Z", TotalReadWriteErrors=12))
        self.assertEqual(t["claim"]["to"], "open")
        self.assertEqual(t["claim"]["text"], "The drive logged nothing in the last 60 s. Earlier in that session: errors in the Storport summary, 80 min before it went off.")


class AfterTheRestart(Facts):
    """A fatal hardware error cannot be logged while it happens: Windows writes it down at the next start."""

    def test_it_is_told_with_the_failure_before_it(self):
        at_start = [inv("2026-01-01T10:05:05Z", 0, SAMSUNG)]
        t = self.fails(after=[*at_start, whea("2026-01-01T10:05:12Z", 18)])
        self.assertEqual((t["claim"]["to"], t["drive"]["cause_label"]), ("open", "Hardware errors"))
        self.assertEqual(t["claim"]["text"], "A hardware error that names no Samsung device was logged: fatal hardware error, reported 12 s after the next start. "
                                             "The drive logged nothing in the last 60 s.")
        t = self.fails(after=[*at_start, whea("2026-01-01T10:05:12Z", 16, "0x144d")])
        self.assertEqual((t["claim"]["to"], t["claim"]["text"]), ("drive", "A hardware error names the Samsung device: fatal PCIe error, reported 12 s after the next start."))
        t = self.fails(after=[*at_start, whea("2026-01-01T10:05:12Z", 17, "0x144d", level=3)])       # a corrected one is no failure
        self.assertNotIn("after the next start", t["claim"]["text"])

    def test_the_overview(self):
        for vendor, names in (("0x144d", "the"), ("0x8086", "no"), ("", "no")):
            r = run(history("nnnnnhn", lambda d, e: [inv(at(d, "08:00:03"), 0, SAMSUNG)], after=lambda d: [whea(at(d, "08:00:12"), 16 if vendor else 18, vendor)]))
            self.assertIn(f"**Fatal hardware error (WHEA)** [T7]: Windows logged it after the restart. It names {names} Samsung device.", points(brief.case(r), "before"))

    def test_it_is_told_once(self):
        """The record lies in the next session. When that one fails as well, it is not a sign of that failure too."""
        def fails(ends, *times):
            r = run(history(ends, lambda d, e: [inv(at(d, "08:00:03"), 0, SAMSUNG)] + [whea(at(7, t), 18) for t in times if d == 7]))
            return [("next start" in t["claim"]["text"], [round(x["ago_s"] / 3600) for x in t["others"]]) for t in failed(r)], points(brief.case(r), "before")
        told, over = fails("nnnnnhhn", "08:00:12")
        self.assertEqual(told, [(True, []), (False, [])])
        self.assertEqual(over[:2], ["**Fatal hardware error (WHEA)** [T7]: Windows logged it after the restart. It names no Samsung device.",
                                    "**No drive or software problem logged right before** [T8]. A PC or a drive that stops at once logs nothing."])
        self.assertEqual(fails("nnnnnhhn", "08:00:12", "10:00:00")[0], [(True, []), (False, [2])])            # that one is of its own session
        self.assertEqual(fails("nnnnnnhn", "08:00:12")[0], [(False, [4])])                                    # no failure before it to tell of

    def test_an_old_record_logged_at_every_start_tells_nothing(self):
        """Some firmware hands Windows the same record again at each start: that one is not of this failure."""
        old = lambda d, e=None: [whea(at(d, "08:00:12"), 18)]                                                                    # noqa: E731
        r = run(history("nnnnnhnnn", old))
        t = failed(r)[0]
        self.assertEqual((t["claim"]["text"], t["drive"]["cause_label"]), ("No warning or error was logged right before it, by the drive or by Windows.", "No drive problem logged"))
        self.assertEqual(points(brief.case(r), "before")[0], "**No drive or software problem logged right before** [T7]. A PC or a drive that stops at once logs nothing.")

    def test_the_watchdog(self):
        dog = lambda d: [ev(at(d, "08:00:12"), KP, 142, level=1, ResetReasonMask="0x4")]                                          # noqa: E731
        r = run(history("nnnnnhn", after=dog))
        t = failed(r)[0]
        self.assertEqual(t["claim"]["text"], "No warning or error was logged right before it, by the drive or by Windows. "
                                             "The PC had stopped responding, and its hardware watchdog reset it (Kernel-Power 142).")
        self.assertNotIn("power cut", t["claim"]["open"])                 # the PC had power: it had stopped responding
        self.assertIn("**Reset by the hardware watchdog** [T7]: the PC had stopped responding. No drive or software problem was logged right before.", points(brief.case(r), "before"))

    def test_a_vendors_number_is_no_drive(self):
        """The older event has only the maker's PCI number: Intel's root port was listed as a drive, and Samsung's own number as another drive."""
        numbers = [whea(SOON, 17, "0x8086", names=False, level=3)]
        self.assertEqual([d["Model"] for d in run(hard_cycle([inv("2026-01-01T08:00:03Z", 0, SAMSUNG), *numbers]))["disks"]], [SAMSUNG["Model"]])
        t = self.fails(whea(SOON, 17, "0x144d", names=False, level=3))
        self.assertEqual((t["claim"]["to"], [x["facts"] for x in t["issues"]]), ("drive", ["names Samsung"]))
        r = run(hard_cycle([*numbers, ev("2026-01-01T09:59:31Z", "disk", 153, level=3, param1=r"\Device\Harddisk0\DR0")]))              # no list of the drives
        self.assertEqual(r["disks"], [])
        self.assertIn("in events that name no drive", " ".join(transitions(r)[1]["drive"]["points"]))


class ByAnotherName(Facts, Case):
    """Which events are the drive's, and which only sound like it."""

    def test_the_driver_of_any_storage_adapter(self):
        """AMD's and Intel's RAID drivers log a drive's reset under their own names, about the port that Windows gave the adapter."""
        for driver in ("rcraid", "amdsata", "iaVROC", "secnvme", "somevendor9"):
            t = self.fails(ev(SOON, driver, 129, level=3, param1=r"\Device\RaidPort1"))
            name = f"Reset to device ({driver})"
            self.assertEqual((t["claim"]["to"], [x["name"] for x in t["issues"]], t["drive"]["before"]["counts"]), ("drive", [name], {name: 1}))
        for driver in ("uaspstor", "iscsiprt", "vhdmp"):                    # USB, network and virtual drives
            t = self.fails(ev(SOON, driver, 129, level=3, param1=r"\Device\RaidPort1"))
            self.assertEqual((t["claim"]["to"], t["issues"], len(t["others"])), ("open", [], 1), driver)
        for name, p in (("a volume", r"\Device\HarddiskVolume3"), ("no port", "x"), ("nothing", "")):
            t = self.fails(ev(SOON, "somevendor9", 129, level=3, param1=p))
            self.assertEqual(t["issues"], [], name)

    def test_the_event_ids_tab_knows_it_too(self):
        self.case(hard_cycle([ev(SOON, "somevendor9", 129, level=3, param1=r"\Device\RaidPort0"), ev(SOON, "othervendor", 129, level=3, param1="x")]))
        cfg = catalog.load_config()
        use = {s["p"]: reference.use_of(s["p"], s["e"], cfg, None, s) for s in store.event_ids("c")}
        self.assertTrue(use["somevendor9"])
        self.assertFalse(use["othervendor"])

    def test_a_learned_meaning_does_not_hide_it(self):
        """Nor does the AI get asked about it: what the port says is a rule, and the rules come first."""
        cfg = catalog.load_config()
        cfg["storage_events"].append(["rcraid", 129, "A name the AI gave it", "learned"])
        t = transitions(engine.analyze(hard_cycle([ev(SOON, "rcraid", 129, level=3, param1=r"\Device\RaidPort1")]), cfg))[1]
        self.assertEqual((t["claim"]["to"], t["drive"]["before"]["counts"]), ("drive", {"Reset to device (rcraid)": 1}))
        self.case(hard_cycle([ev(SOON, "rcraid", 129, level=3, param1=r"\Device\RaidPort1"), ev(SOON, "othervendor", 129, level=3, param1="x")]))
        self.assertEqual({x["provider"] for x in decision.new_event_types("c")} & {"rcraid", "othervendor"}, {"othervendor"})
        self.assertEqual({s["p"] for s, *_ in learning._open_types("c")} & {"rcraid", "othervendor"}, {"othervendor"})

    def test_what_only_sounds_like_the_drive(self):
        """158: two disks with one ID, as clones have. The Virtual Disk Service's event 1: "can be safely ignored" (Microsoft)."""
        plain = self.fails()
        for name, e in {"disk 158": ev(SOON, "disk", 158, level=3, param1=r"\Device\Harddisk1\DR1"), "VDS": ev(SOON, "Virtual Disk Service", 1, level=2, param1="x"),
                        "VDS Basic Provider": ev(SOON, "VDS Basic Provider", 1, level=2, param1="x"),
                        "a disk tool": app(SOON, "DemoDiskCleaner", 5, level=2, param1="x")}.items():
            t = self.fails(e)
            self.assertEqual((t["drive"]["cause"], t["claim"]["to"]), (plain["drive"]["cause"], "open"), name)
            self.assertEqual(t["drive"]["before"]["counts"], {}, name)

    def test_windows_own_word_that_a_drive_fails(self):
        t = self.fails(ev(SOON, "Microsoft-Windows-DiskDiagnostic", 1, level=2, DiskNumber=0))
        self.assertEqual(t["claim"]["to"], "drive")

    def test_a_service_that_hung(self):
        """Service Control Manager 7011: %1 is how long Windows waited, %2 the service."""
        def said(**d):
            r = run(hard_cycle([ev("2026-01-01T09:50:00Z", "Service Control Manager", 7011, level=2, **d)]))
            return next((e["subject"], e["detail"]) for e in r["software_events"] if e["eid"] == 7011)
        self.assertEqual(said(param1="30000", param2="DemoSvc"), ("DemoSvc", "no answer within 30 s"))
        self.assertEqual(said(param1="30000")[0], "")                       # never the number as its name


class ACrashWithoutItsCode(Facts):
    """volmgr 161: Windows crashed, and could not write its memory to the drive. The code was in that dump."""
    CRASH = staticmethod(lambda: ev("2026-01-01T10:05:12Z", "volmgr", 161, level=2, param1=r"\Device\HarddiskVolume3"))

    def test_alone(self):
        t = self.fails(after=[self.CRASH()])
        self.assertEqual(t["claim"]["to"], "open")
        self.assertTrue(t["claim"]["text"].startswith("Windows crashed"), t["claim"]["text"])
        self.assertNotIn("No warning or error", t["claim"]["text"])

    def test_with_what_the_drive_logged(self):
        t = self.fails(ev(SOON, "disk", 153, level=3, param1=r"\Device\Harddisk0\DR0"), after=[self.CRASH()])
        self.assertEqual(t["claim"]["to"], "drive")
        self.assertIn("I/O retried ×1 in the last 60 s", t["claim"]["text"])


if __name__ == "__main__":
    unittest.main()
