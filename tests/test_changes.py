"""What came in the days before a hard shutdown: what was installed or updated before the first one (lens/changes.py), and what the drive
had logged by then (lens/issues.py). Both are facts beside the verdict, which they never change.
Run with:  python -m unittest discover -s tests -v"""
import copy
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from lens import ai_tasks, brief, changes, engine, issues, report  # noqa: E402
from test_compare import points  # noqa: E402
from test_engine import KG, KP, SAMSUNG, WD, app, ev, inv, run, storport  # noqa: E402
from test_issues import GUESS, esent  # noqa: E402
from test_patterns import at, failed, history  # noqa: E402

CU = "2025-08 Cumulative Update for Windows 11 Version 24H2 for x64-based Systems (KB5063878)"


def installed(d, title, t="09:00:00"):
    return ev(at(d, t), "Microsoft-Windows-WindowsUpdateClient", 19, updateTitle=title, updateGuid="{1}", updateRevisionNumber=1)


def service(d, name, path=r"C:\Program Files\Demo\x.exe", t="09:10:00"):
    return ev(at(d, t), "Service Control Manager", 7045, ServiceName=name, ImagePath=path, ServiceType="user mode service", StartType="auto start", AccountName="LocalSystem")


def device(d, what, version, provider="Demo Corp", oem="true", status="0x0"):
    return ev(at(d, "09:20:00"), "Microsoft-Windows-UserPnp", 20001, DriverName="oem7.inf", DriverVersion=version, DriverProvider=provider,
              DeviceInstanceID=r"PCI\x", IsDriverOEM=oem, InstallStatus=status, DriverDescription=what)


def msi(d, eid, *v):
    return app(at(d, "09:30:00"), "MsiInstaller", eid, level=4, **{f"param{i}": x for i, x in enumerate(v, 1)})


def package(d, name, state, t):
    return ev(at(d, t), "Microsoft-Windows-Servicing", 2, chan="Setup", PackageIdentifier=name, IntendedPackageStateTextized=state)


class BeforeTheFirstFailure(unittest.TestCase):
    """Nine good days, then hard shutdowns: what was new by then?"""
    ENDS = "n" * 9 + "hh"

    def case(self, before, ends=ENDS, drive=lambda d: SAMSUNG, build=lambda d: None):
        events = history(ends, lambda d, e: [inv(at(d, "08:00:03"), 0, drive(d))] + before(d))
        for e in events:                          # Windows names its own build at every start
            if e.eid == 12 and build(int(e.data.get("StartTime", e.time.strftime("%Y-%m-%dT"))[8:10])):
                e.data.update(MajorVersion=10, MinorVersion=0, BuildVersion=26100, QfeVersion=build(e.time.day))
        return run(events)

    def told(self, r):
        """What is said before the first hard shutdown; nothing is ever said before another one."""
        first, *more = failed(r)
        self.assertFalse([t["id"] for t in more if t.get("changes")])
        line = [p for p in points(brief.case(r), "before") if "Installed or updated" in p]
        xs = first.get("changes") or []
        self.assertEqual(len(line), 1 if xs else 0)
        self.assertEqual("Installed or updated in the " in first["claim"]["text"], bool(xs))
        for p in line:
            self.assertIn(f"before the first failure** [{first['id']}]: ", p)
            self.assertNotRegex(p, GUESS)
        return [x["name"] for x in xs]

    def test_an_update_the_day_before(self):
        r = self.case(lambda d: [installed(d, CU)] if d == 9 else [])
        self.assertEqual(self.told(r), [f"Update installed: {CU}"])
        t = failed(r)[0]
        self.assertTrue(t["claim"]["text"].endswith(f" Installed or updated in the 7 days before this first failure: {CU} (27 h before)."), t["claim"]["text"])
        x = t["changes"][0]
        self.assertEqual((x["provider"], x["eid"]), ("Microsoft-Windows-WindowsUpdateClient", 19))
        self.assertEqual(issues.ago(x["ago_s"]), "27 h")

    def test_the_verdict_stays_as_it_was(self):
        """The same log with and without the update: what kind of shutdown, its cause and its confidence are the same."""
        a, b = (failed(self.case(lambda d: [installed(d, CU)] if d == day else []))[0] for day in (9, 0))
        for k in ("type", "subtype", "confidence", "confidence_why", "flags", "needs_review"):
            self.assertEqual(a[k], b[k], k)
        for k in ("to", "cause", "open"):
            self.assertEqual(a["claim"][k], b["claim"][k], k)
        self.assertEqual(a["claim"]["text"].split(" Installed or updated")[0], b["claim"]["text"])
        for k in ("cause", "cause_label", "effect_label", "points"):
            self.assertEqual(a["drive"][k], b["drive"][k], k)

    def test_windows_itself(self):
        def build(d):
            return 4946 if d >= 9 else 1742
        r = self.case(lambda d: [installed(d, CU)] if d == 9 else [], build=build)
        self.assertEqual(self.told(r), ["Windows updated: 26100.1742 to 26100.4946", f"Update installed: {CU}"])
        r = self.case(lambda d: [installed(d, CU + " (26100.4946)")] if d == 9 else [], build=build)         # the title says it: once is enough
        self.assertEqual(self.told(r), [f"Update installed: {CU} (26100.4946)"])

    def test_a_driver(self):
        new = [device(8, "Demo NVMe Controller", "3.3.0.2003"), service(8, "demonvme", r"\SystemRoot\System32\drivers\demonvme.sys"),
               installed(8, "Demo - SCSIAdapter - 3.3.0.2003")]
        self.assertEqual(self.told(self.case(lambda d: new if d == 8 else [])), ["Driver installed: Demo NVMe Controller 3.3.0.2003", "Driver installed: demonvme"])
        own = [device(8, "Disk drive", "10.0.26100.1", provider="Microsoft", oem="false"), device(8, "Broken driver", "1.0", status="0x800f0203")]
        self.assertEqual(self.told(self.case(lambda d: own if d == 8 else [])), [])                         # Windows' own, and one that failed

    def test_the_drives_firmware(self):
        r = self.case(lambda d: [], drive=lambda d: {**SAMSUNG, "Revision": "GXA7601Q" if d >= 8 else "GXA7401Q"})
        self.assertEqual(self.told(r), [f"Drive firmware changed: GXA7401Q to GXA7601Q ({SAMSUNG['Model']})"])
        r = self.case(lambda d: [], drive=lambda d: {**(WD if d >= 8 else SAMSUNG)})                        # another drive, not another firmware
        self.assertEqual(self.told(r), [])

    def test_software(self):
        new = [msi(8, 1033, "Demo Tool", "2.1", "1033", "0", "Demo Corp"), msi(8, 11707, "Product: Demo Tool -- Installation completed successfully."),
               msi(8, 1033, "Broken Tool", "1.0", "1033", "1603", "Demo Corp"),
               msi(8, 1036, "Demo Office", "16.0", "1033", "Security Update for Demo Office (KB5002222)", "0", "Demo Corp")]
        self.assertEqual(self.told(self.case(lambda d: new if d == 8 else [])),
                         ["Software installed: Demo Tool 2.1", "Software installed: Security Update for Demo Office (KB5002222)"])
        korean = [msi(8, 11707, "제품: 데모 도구 -- 설치가 완료되었습니다.")]
        self.assertEqual(self.told(self.case(lambda d: korean if d == 8 else [])), ["Software installed: 데모 도구"])

    def test_a_package_counts_once_it_is_installed(self):
        got = [package(9, "KB5063878", "Staged", "09:00:00"), package(9, "KB5063878", "Installed", "09:01:00"), package(9, "KB5000001", "Absent", "09:02:00")]
        self.assertEqual(self.told(self.case(lambda d: got if d == 9 else [])), ["Update installed: KB5063878"])

    def test_what_comes_all_the_time_is_no_change(self):
        daily = lambda d: [installed(d, f"Security Intelligence Update for Microsoft Defender Antivirus - KB2267602 (Version 1.417.{d}.0)"),      # noqa: E731
                           installed(d, "9NBLGGH4NNS1-Microsoft.DesktopAppInstaller"), service(d, f"MpKsl{d:02d}3f2a1b")]
        self.assertEqual(self.told(self.case(daily)), [])
        self.assertEqual(self.told(self.case(lambda d: [msi(d, 1033, "Demo Agent", f"1.{d}", "1033", "0", "Demo Corp")])), [])       # installed anew every day

    def test_only_when_it_tells_something(self):
        for name, ends, day in (("more than 7 days before", self.ENDS, 2), ("it failed from the start", "hhnnnh", 1), ("too few good stops before", "nnhh", 2)):
            with self.subTest(name):
                self.assertEqual(self.told(self.case(lambda d: [installed(d, CU)] if d == day else [], ends)), [])
        r = self.case(lambda d: [installed(d, CU)] if d == 8 else [], "n" * 9)
        self.assertEqual((failed(r), [p for p in points(brief.case(r), "before") if "Installed" in p]), ([], []))

    def test_many_at_once(self):
        new = [service(9, f"Tool{x} Service", t=f"09:{i:02d}:00") for i, x in enumerate("abcdef")] + [installed(9, CU)]
        r = self.case(lambda d: new if d == 9 else [])
        self.assertEqual(len(self.told(r)), 7)                                     # all of them in the power cycle's panel
        line = next(p for p in points(brief.case(r), "before") if "Installed" in p)
        self.assertTrue(line.endswith(" and 4 more."), line)                       # the Overview names three

    def test_events_with_missing_or_odd_fields(self):
        odd = [ev(at(8, "09:00:00"), "Microsoft-Windows-WindowsUpdateClient", 19), ev(at(8, "09:00:01"), "Service Control Manager", 7045), device(8, "", ""),
               ev(at(8, "09:00:02"), "Microsoft-Windows-UserPnp", 20001), msi(8, 1033), msi(8, 1036, "x"), msi(8, 11707), package(8, "", "Installed", "09:00:03"),
               ev(at(8, "09:00:04"), "Microsoft-Windows-Servicing", 2, chan="Setup")]
        self.told(self.case(lambda d: copy.deepcopy(odd) if d == 8 else []))         # nothing is made up of them, and nothing breaks
        for e in odd:
            self.assertFalse((changes.read(e) or changes.Change("", "", "x", "")).name.strip() == "", e.data)

    def test_it_is_in_every_export(self):
        r = self.case(lambda d: [installed(d, CU)] if d == 9 else [])
        r["brief"] = brief.case(r)
        for text in (report.to_html(r).decode(), report.to_csv(r).decode("utf-8")):
            self.assertIn("KB5063878", text)


class TheDaysBefore(unittest.TestCase):
    """The drive's warnings before the last minute, over the seven days before a hard shutdown."""

    def case(self, ends, before, drives=(SAMSUNG,)):
        return run(history(ends, lambda d, e: [inv(at(d, f"08:00:0{3 + i}"), i, x) for i, x in enumerate(drives)] + before(d)))

    @staticmethod
    def retried(d, n, disk=0, t="09:00:{:02d}"):
        return [ev(at(d, t.format(i)), "disk", 153, level=3, param1=rf"\Device\Harddisk{disk}\DR{disk}") for i in range(n)]

    def told(self, r, n=0):
        t = failed(r)[n]
        for x in (t["claim"]["text"], *points(brief.case(r), "before")):
            self.assertNotRegex(x, GUESS)
        return [(x["name"], x["n"], x["counted"]) for x in t.get("days") or []]

    def test_a_case_notes_the_days_that_were_read(self):
        """The page tells a case that an earlier LENS analysed by this, and offers to analyse it again (web/app.js: oldCase)."""
        self.assertEqual(self.case("nnh", lambda d: [])["settings"]["days_before"], 7)
        with open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "web", "app.js"), encoding="utf-8") as fh:
            self.assertIn('"days_before" in (c.settings', fh.read())

    def test_four_days_of_warnings_then_a_failure(self):
        r = self.case("n" * 11 + "h", lambda d: self.retried(d, 5) if 8 <= d <= 11 else [])
        self.assertEqual(self.told(r), [("I/O retried", 20, "20 × in the 7 days before it went off, none in the other 4 days of the log")])
        t = failed(r)[0]
        self.assertEqual((t["claim"]["to"], t["drive"]["cause_label"]), ("open", "No drive problem logged"))        # the verdict is the last minute's
        self.assertEqual(t["claim"]["text"], "No warning or error was logged right before it, by the drive or by Windows. "
                                             "In the 7 days before: I/O retried ×20, the last one 27 h before it went off.")
        self.assertEqual(points(brief.case(r), "before")[0],
                         "**Drive warnings or errors in the 7 days before** [T13]: I/O retried ×20, the last one 27 h before it went off. "
                         "No drive or software problem was logged right before.")

    def test_a_drive_that_logs_the_same_all_the_time(self):
        self.assertEqual(self.told(self.case("n" * 20 + "h", lambda d: self.retried(d, 5))), [])
        much = self.told(self.case("n" * 20 + "h", lambda d: self.retried(d, 50 if d >= 18 else 2)))
        self.assertEqual(much, [("I/O retried", 206, "206 × in the 7 days before it went off, 28 × in the other 13 days of the log")])

    def test_a_log_that_is_shorter(self):
        r = self.case("nnnnh", lambda d: self.retried(d, 2))
        self.assertEqual(self.told(r), [("I/O retried", 10, "10 × in the 4 days before it went off")])
        self.assertIn("In the 4 days before: I/O retried ×10", failed(r)[0]["claim"]["text"])

    def test_whose_drive_it_was(self):
        def before(d):
            return self.retried(d, 5, disk=1) if 8 <= d <= 11 else []
        self.assertEqual(self.told(self.case("n" * 11 + "h", before, (SAMSUNG, WD))), [])                  # another drive's
        r = self.case("n" * 11 + "h", before, ())
        self.assertEqual(len(self.told(r)), 1)
        self.assertIn("I/O retried ×20 (they name no drive), the last one 27 h", failed(r)[0]["claim"]["text"])

    def test_each_warning_is_told_once(self):
        """What came before one failure belongs to that one, not to every failure of the week after."""
        r = self.case("n" * 9 + "hnnh", lambda d: self.retried(d, 3) if d in (7, 8) else [])
        self.assertEqual([len(self.told(r, i)) for i in (0, 1)], [1, 0])
        r = self.case("n" * 9 + "hnnh", lambda d: self.retried(d, 3) if d in (8, 12) else [])
        self.assertEqual([[x[1] for x in self.told(r, i)] for i in (0, 1)], [[3], [3]])

    def test_with_what_came_later(self):
        """Three days of warnings and one in the last minute: the verdict is the last minute's, the days are said beside it."""
        def before(d):
            return self.retried(d, 3) + ([ev(at(d, "11:59:30"), "disk", 153, level=3, param1=r"\Device\Harddisk0\DR0")] if d == 12 else []) if d >= 10 else []
        t = failed(self.case("n" * 11 + "h", before))[0]
        self.assertEqual(t["claim"]["to"], "drive")
        self.assertEqual(t["claim"]["text"], "The drive logged I/O retried ×1 in the last 60 s. In the 7 days before: I/O retried ×9, the last one 3 h before it went off.")

    def test_slow_reads_count_and_other_events_do_not(self):
        r = self.case("n" * 11 + "h", lambda d: [esent(at(d, "09:00:00"), 508, "25")] if d in (9, 10) else [])
        self.assertEqual([x[:2] for x in self.told(r)], [("Slow disk", 2)])
        quiet = lambda d: [app(at(d, "09:00:00"), "SomeTool", 77, level=3), storport(at(d, "09:01:00"), 523, SAMSUNG)] if 8 <= d <= 11 else []      # noqa: E731
        self.assertEqual(self.told(self.case("n" * 11 + "h", quiet)), [])

    def test_the_verdict_stays_as_it_was(self):
        a = failed(self.case("n" * 11 + "h", lambda d: self.retried(d, 5) if 8 <= d <= 11 else []))[0]
        b = failed(self.case("n" * 11 + "h", lambda d: []))[0]
        for k in ("type", "subtype", "confidence", "confidence_why", "flags", "needs_review", "issues", "others"):
            self.assertEqual(a[k], b[k], k)
        self.assertEqual([a["claim"][k] for k in ("to", "cause", "open")], [b["claim"][k] for k in ("to", "cause", "open")])

    def test_nothing_new_where_there_is_nothing(self):
        r = self.case("n" * 11 + "h", lambda d: [])
        self.assertFalse([k for t in r["items"] for k in ("days", "changes") if k in t])          # an export of such a case is as it was

    def test_what_the_ai_reads_of_it(self):
        r = self.case("n" * 11 + "h", lambda d: self.retried(d, 5) if 8 <= d <= 11 else [])
        q = ai_tasks.review(r, failed(r)[0]["id"])
        line = next(x for x in q["prompt"].splitlines() if "disk 153" in x)
        self.assertRegex(line, r"^E\d+ \| ")                                                     # an event it can cite
        self.assertIn("20 × in the 7 days before it went off, none in the other 4 days of the log", line)
        self.assertNotIn("in the days before", ai_tasks.review(self.case("n" * 11 + "h", lambda d: []), "T13")["prompt"])

    def test_a_case_from_an_earlier_lens(self):
        """Its power cycles have neither: it opens as it was until it is analysed again."""
        t = failed(self.case("n" * 11 + "h", lambda d: self.retried(d, 5) if 8 <= d <= 11 else []))[0]
        old = {k: v for k, v in t.items() if k not in ("days", "changes")}
        self.assertEqual(issues.decide(old)["text"], "No warning or error was logged right before it, by the drive or by Windows.")


if __name__ == "__main__":
    unittest.main()
