"""People's names (lens/people.py): whom a log names, and that none of them is in a question to the AI or in an export without account
names - with their domain or without, in a service's name, a folder, a SID, an e-mail address, or cut short. Every name here is made up.
Run with:  python -m unittest discover -s tests -v"""
import io
import json
import os
import sys
import threading
import unittest
import urllib.request
import zipfile
from http.server import ThreadingHTTPServer
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from lens import ai_tasks, brief, decision, known, people, report, server, store  # noqa: E402
from test_compare import Case  # noqa: E402
from test_engine import SAMSUNG, app, ev, inv  # noqa: E402
from test_patterns import at, history  # noqa: E402

SID = "S-1-5-21-1111111111-2222222222-3333333333-1001"
NAMES = ("omar.tester", "lena", "ravi.tester", "jane.tester", "kim", "김민수", SID[:30], "corp.example")
SYSTEM = {"NT AUTHORITY\\SYSTEM", "NT AUTHORITY\\LOCAL SERVICE"}


def dcom(t, name, domain="CORP"):
    """DistributedCOM 10016, which Windows logs every day: who asked, in fields without names."""
    return ev(t, "Microsoft-Windows-DistributedCOM", 10016, level=3, **dict(zip((f"param{i}" for i in range(1, 12)), (
        "application-specific", "Local", "Activation", "{2593F8B9-4EAF-457C-B68A-50F6B8EA6B54}", "{15C20B67-12E7-4BB6-92BB-7AFF07997402}",
        domain, name, SID, "LocalHost (Using LRPC)", "Unavailable", "Unavailable"))))


def find(*events):
    return people.find(((e.provider, e.eid, e.data) for e in events), lambda a: a in SYSTEM)


class WhomALogNames(unittest.TestCase):
    def test_the_fields_that_hold_an_account(self):
        t = "2026-01-01T09:00:00Z"
        for name, e, who in (
                ("10016", dcom(t, "omar.tester"), ["CORP\\omar.tester"]),
                ("1074", ev(t, "User32", 1074, param1="explorer.exe (PC)", param2="PC", param4="0x0", param5="restart", param7="CORP\\jane.tester"), ["CORP\\jane.tester"]),
                ("logon", ev(t, "Microsoft-Windows-Security-Auditing", 4624, TargetUserName="kim", TargetDomainName="CORP", SubjectUserName="PC-77$", SubjectDomainName="CORP"), ["CORP\\kim"]),
                ("a task", ev(t, "Microsoft-Windows-TaskScheduler", 100, UserContext="CORP\\kim"), ["CORP\\kim"]),
                ("a service of this PC's own account", ev(t, "Service Control Manager", 7038, param1="DemoSvc", param2=".\\lena"), ["lena"]),
                ("a folder", app(t, "Application Error", 1000, AppPath=r"C:\Users\ravi.tester\AppData\Local\x.exe"), ["ravi.tester"]),
                ("a folder of two words", app(t, "X", 1, param1=r"C:\Users\Lena Tester\AppData\x.exe"), ["Lena Tester"]),
                ("an address", app(t, "Outlook", 36, param1=r"D:\mail\lena@corp.example.com.ost"), ["lena@corp.example.com.ost"]),
                ("Windows' own", ev(t, "Service Control Manager", 7045, ServiceName="x", AccountName="LocalSystem", User="NT AUTHORITY\\SYSTEM", UserName="DWM-1"), []),
                ("nobody's folder", app(t, "X", 1, param1=r"C:\Users\Public\x", param2=r"C:\Users\Default\y", param3=r"C:\Users\defaultuser0\z"), []),
                ("no account", ev(t, "X", 1, UserName="-", UserData="x", SubjectUserName="", TargetUserName=SID, OtherUser="PC-77$"), [])):
            with self.subTest(name):
                self.assertEqual([x for x in find(e) if x != "-"], who)

    def test_one_person_is_one_account(self):
        t = "2026-01-01T09:00:00Z"
        folder = app(t, "X", 1, param1=r"C:\Users\omar.tester\x")
        self.assertEqual(find(folder, folder, folder, dcom(t, "omar.tester"), dcom(t, "OMAR.TESTER")), ["CORP\\omar.tester"])


class OutOfAText(unittest.TestCase):
    ACCOUNTS = ["CORP\\omar.tester", "CORP\\김민수", "Lena Tester", "mark", "Samsung", "lena@corp.example.com.ost", "PC-77\\drive"]        # <1> to <7>

    def setUp(self):
        self.names = people.Names(self.ACCOUNTS, lambda who: f"<{self.ACCOUNTS.index(who) + 1}>" if who else "<?>")

    def test_wherever_it_stands(self):
        for text, out in (
                (r"to the user CORP\omar.tester SID (" + SID + ")", "to the user <1> SID (<?>)"),
                ("Backup of omar.tester.", "Backup of <1>."),
                ("OMAR.TESTER and omar.tester2, xomar.tester", "<1> and omar.tester2, xomar.tester"),
                (r"CORP\newcomer logged on", "<?> logged on"),                               # a colleague that no field names
                (r"CORP\share\file.txt", r"CORP\share\file.txt"),
                ("Lena Tester's laptop", "<3>'s laptop"),
                ("write to jane@mail.example.com", "write to <?>"),
                ("lena@corp.example.com.ost", "<6>"),
                ("사용자 CORP\\김민수에게, 김민수의 백업", "사용자 <2>에게, <2>의 백업"),
                (rf"\Registry\User\{SID}_Classes", r"\Registry\User\<?>_Classes"),
                (r"NT AUTHORITY\SYSTEM S-1-5-18 S-1-5-32-544", r"NT AUTHORITY\SYSTEM S-1-5-18 S-1-5-32-544"),
                (r"PCI\VEN_144D&DEV_A80A \Device\Harddisk0\DR0 @oem7.inf,%x%", r"PCI\VEN_144D&DEV_A80A \Device\Harddisk0\DR0 @oem7.inf,%x%")):
            with self.subTest(text):
                self.assertEqual(self.names(text), out)

    def test_an_account_called_like_a_word_lens_uses(self):
        """It goes where it can only be the account; LENS's own sentence stays whole."""
        for text in ("The Samsung drive logged I/O retried", "mark it", "No drive or software problem"):
            self.assertEqual(self.names(text), text)
        self.assertEqual(self.names(r"param1=mark param2=x, PC-77\drive"), "param1=<4> param2=x, <7>")

    def test_a_name_that_was_cut_short(self):
        for text, out in ((r"param1=C:\Outlook\lena@co param2=x", r"param1=C:\Outlook\<6> param2=x"), (r"param1=C:\Outlook\lena@corp.ex param2=x", r"param1=C:\Outlook\<?> param2=x"),
                          ("sync for omar.te…", "sync for <1>…"), ("param1=omar.tes", "param1=<1>"), (r"C:\Windows\omega", r"C:\Windows\omega")):
            with self.subTest(text):
                self.assertEqual(self.names(text), out)
        self.assertNotIn("omar", self.names(r"param1=CORP\omar.te…"))

    def test_folders(self):
        hide = people.PROFILE.sub(lambda m: m.group(1) + "?", r"C:\Users\Lena Tester\x C:\users\ravi\y file:///C:/Users/ravi/z \\pc\Users\kim C:\Users\ravi (2 files)")
        self.assertEqual(hide, r"C:\Users\?\x C:\users\?\y file:///C:/Users/?/z \\pc\Users\? C:\Users\? (2 files)")

    def test_nobody(self):
        self.assertEqual(people.Names([], str)("nothing to hide: 100 %"), "nothing to hide: 100 %")


class NothingLeavesThePC(Case):
    """Three failures, each with what names people in real logs before it."""

    def setUp(self):
        def before(d, end):
            out = [inv(at(d, "08:00:03"), 0, SAMSUNG)]
            if end == "h":
                out += [dcom(at(d, "11:58:00"), "omar.tester"), app(at(d, "11:57:00"), "Outlook", 36, level=3,
                                                                    param1=r"C:\Users\ravi.tester\AppData\Local\Microsoft\Outlook\lena@corp.example.com.ost"),
                        app(at(d, "11:58:30"), "SomeTool", 77, level=3, param1="CORP\\김민수", param2="signed in"),
                        ev(at(d, "11:59:00"), "Service Control Manager", 7031, level=2, param1="Backup of omar.tester", param2="2"),
                        ev(at(d, "11:59:01"), "Service Control Manager", 7034, level=2, param1="Sync for jane.tester", param2="1")]
            return out
        events = history("nnhnnhnnh", before)
        for e in events:
            if e.eid == 1074:
                e.data["param7"] = "CORP\\jane.tester"
        self.r = self.case(events)
        self.hard = [t for t in self.r["items"] if t["type"] == "hard"]
        self.rows = {x["idx"]: x for x in store.find_events("c", None, None, None, "", 0)}

    def clean(self, text, where):
        self.assertEqual([n for n in NAMES if n.lower() in text.lower()], [], where)

    def test_questions_to_the_ai(self):
        types = store.event_ids("c")
        asked = {t["id"]: ai_tasks.review(self.r, t["id"], rows=self.rows) for t in self.r["items"]}
        asked["summary"] = ai_tasks.summary(self.r)
        for s in types:
            asked[f"{s['p']} {s['e']}"] = ai_tasks.explain(self.r, s, self.rows.get(s["f"]))
        for x, q in asked.items():
            self.clean(q["prompt"], x)
            self.clean(json.dumps(q.get("tags") or {}, ensure_ascii=False), x)
        chat = ai_tasks.chat_context(self.r, self.hard[0]["id"], question="DCOM Outlook SomeTool backup", types=types, others=self.rows)
        self.clean(chat["text"], "chat")
        self.assertIn("[USER-", chat["text"])
        legend = dict(map(tuple, asked["Microsoft-Windows-DistributedCOM 10016"]["masked"]))
        self.assertIn("CORP\\omar.tester", legend.values())                                    # the page, on this PC, can say who it is
        self.assertIn("omar.tester", ai_tasks.explain(self.r, next(s for s in types if s["e"] == 10016), self.rows[next(s for s in types if s["e"] == 10016)["f"]], mask=False)["prompt"])

    def test_a_person_has_the_same_token_in_every_question(self):
        def token(q):
            return next((t for t, who in q["masked"] if who == "CORP\\omar.tester"), None)
        got = {token(ai_tasks.review(self.r, t["id"], rows=self.rows)) for t in self.hard} | {token(ai_tasks.summary(self.r))}
        self.assertEqual(len(got - {None}), 1, got)

    def test_exports(self):
        self.r["brief"] = brief.case(self.r)
        out = people.cleaner(self.r)(self.r)
        self.assertEqual(out, {k: v for k, v in report.redact(self.r).items() if k != "account_names"})
        x = report.redact(self.r)
        with zipfile.ZipFile(io.BytesIO(report.to_xlsx(x))) as z:
            xlsx = "".join(z.read(n).decode("utf-8") for n in z.namelist() if n.endswith(".xml"))
        every = {"summary": 1, "cycles": 1, "details": 1, "drive": 1, "apps": 1, "quality": 1}
        for name, text in {"html": report.to_html(x, include=every).decode(), "csv": report.to_csv(x).decode("utf-8"), "json": report.to_json(x).decode(), "xlsx": xlsx}.items():
            self.clean(text, name)
            self.assertIn("Backup of [user account]", text, name)
        self.assertIn("Backup of omar.tester", report.to_html(self.r, include=every).decode())           # kept when it is asked for
        self.assertNotIn("people", self.r)                                                               # no list of names in any of them

    def test_exports_as_they_are_downloaded(self):
        """Through LENS's own server, with what the AI said in them: its answer can name whoever the question's events are about."""
        class Quiet(server.Handler):
            def log_message(self, *args):
                pass
        httpd = ThreadingHTTPServer(("127.0.0.1", 0), Quiet)
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        self.addCleanup(httpd.server_close)
        self.addCleanup(httpd.shutdown)

        def post(**body):
            q = urllib.request.Request(f"http://127.0.0.1:{httpd.server_address[1]}/api/cases/c/export", data=json.dumps(body).encode(), headers={"Content-Type": "application/json"})
            with urllib.request.urlopen(q, timeout=30) as a:
                return a.read().decode("utf-8", "replace")
        said = {"technical": "- The backup of omar.tester stopped 60 s before.", "simple": "CORP\\jane.tester should look."}
        for fmt in ("html", "json"):
            text = post(format=fmt, ids=[t["id"] for t in self.hard], ai_label="All power cycles", ai_summary=said)
            self.clean(text, fmt)
            self.assertIn("The backup of [user account] stopped 60 s before.", text)
        self.assertIn("The backup of omar.tester stopped 60 s before.", post(format="html", names=True, ai_label="All power cycles", ai_summary=said))
        self.clean(post(format="csv"), "csv")

    def test_what_the_ai_said_and_who_answered(self):
        hide = people.cleaner(self.r)
        said = hide({"items": {"T4": {"said": {"technical": "The backup of omar.tester stopped"}, "confirmed": {"by": "jane.tester", "note": "asked CORP\\김민수"}}}})
        self.assertEqual(said["items"]["T4"], {"said": {"technical": "The backup of [user account] stopped"}, "confirmed": {"by": "jane.tester", "note": "asked [user account]"}})

    def test_an_answer_that_goes_with_another_cases_question(self):
        """An engineer's answer is shown to the AI beside power cycles like it, in other cases too: there nobody knows these names."""
        key = next(x["key"] for x in self.hard[0]["issues"] if "omar.tester" in x["name"])
        e = decision.confirm("c", self.r, self.hard[0]["id"], "software", "", "Ana", issue=key)
        self.assertEqual(e["issue"], {"key": key, "name": "Service failed: Backup of [user account]"})
        self.clean(json.dumps({k: v for k, v in e.items() if k not in ("issue", "features")}, ensure_ascii=False), "answer")

    def test_the_names_are_read_once(self):
        with mock.patch.object(store, "every", wraps=store.every) as every:
            first = people.of(self.r)
            self.assertEqual((sorted(first)[:2], people.of(self.r), every.call_count), (["CORP\\jane.tester", "CORP\\omar.tester"], first, 1))
            people.of({**self.r, "generated": "later"})                  # analysed again: read again
            self.assertEqual(every.call_count, 2)
            self.assertEqual(people.of({"items": []}), [])               # not a case that was saved
            self.assertEqual(every.call_count, 2)
        store.delete("c")
        self.assertEqual(people.of(self.r), [])                          # deleted meanwhile: no error, and no folder comes back
        self.assertFalse(os.path.exists(store._dir("c")))

    def test_the_result_itself_is_as_it_was(self):
        """Nobody's name is taken out of the case that the team works with."""
        self.assertIn("Backup of omar.tester", json.dumps(known.load("c"), ensure_ascii=False))


if __name__ == "__main__":
    unittest.main()
