"""What LENS changes on the Windows PC that hosts it (lens/pc.py, host/*.cmd), with a stand-in for Windows' own programs: the exact
commands, the task's XML, what is said, and that all of it can be taken back. That Windows itself takes them is not tested here.
Run with:  python -m unittest discover -s tests -v"""
import contextlib
import io
import os
import re
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import xml.etree.ElementTree as ET
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from lens import __main__ as cli  # noqa: E402
from lens import ai, auth, certs, host, pc, store, team, work  # noqa: E402

NS = "{http://schemas.microsoft.com/windows/2004/02/mit/task}"
WHO = r"S-1-5-21-1-2-3-1001|CORP\sample"


class Windows:
    """Its firewall and its Task Scheduler, as far as LENS uses them. .did: every command that changes something."""

    def __init__(self, blocks=(), networks=("DomainAuthenticated",), refuses=()):
        self.did, self.port, self.task, self.on, self.blocks, self.networks, self.refuses = [], None, None, False, list(blocks), networks, refuses
        self.started = lambda: None

    def run(self, tool, *args, **env):
        if tool.endswith("powershell.exe"):
            script = args[-1]
            if "Remove-NetFirewallRule" in script:
                self.did.append("unblock")
                self.blocks = []
                return 0, ""
            return 0, "\r\n".join([f"network {n}" for n in self.networks] + [f"block {b}" for b in self.blocks])
        if tool == "whoami.exe":
            return 0, '"corp\\sample","S-1-5-21-1-2-3-1001"'
        words = [a for a in args]
        if any(r in words for r in self.refuses):
            return 1, "Access is denied."
        if tool == "netsh.exe":
            assert words[:2] == ["advfirewall", "firewall"] and words[3] == "rule" and words[4] == "name=LENS-team", words
            if words[2] == "show":
                return (0, f"Regelname: LENS-team\r\nLokaler Port: {self.port}\r\nRemoteport: Beliebig") if self.port else (1, "Keine Regeln")
            self.did.append(" ".join(words[2:]))
            had, self.port = self.port, next((w[10:] for w in words if w.startswith("localport=")), None)
            return (0 if had or self.port else 1), "Ok."
        assert tool == "schtasks.exe" and words[words.index("/TN") + 1] == "LENS-team", (tool, words)
        what = words[0]
        if what == "/Query":
            return (0, self.task.replace("<Settings>", "<Settings>" + ("" if self.on else "<Enabled>false</Enabled>"))) if self.task else (1, "ERROR")
        self.did.append(" ".join(w for w in words if not w.endswith(".xml")))
        if what == "/Create":
            with open(words[words.index("/XML") + 1], "rb") as fh:
                raw = fh.read()
            assert raw[:2] in (b"\xff\xfe", b"\xfe\xff")           # UTF-16, as the file says of itself
            self.task, self.on = raw.decode("utf-16"), True
        elif not self.task:
            return 1, "ERROR: The system cannot find the file specified."
        elif what == "/Delete":
            self.task = None
        elif what == "/Change":
            self.on = "/ENABLE" in words
        elif what == "/Run":
            self.started()
        return 0, "SUCCESS"


class OnWindows(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        t = self.tmp.name
        self.win = Windows()
        self.asked = []
        auth.ENABLED, self.was = True, auth.ENABLED
        for what in (mock.patch.object(store, "ROOT", os.path.join(t, "cases")), mock.patch.object(host, "CONFIG", os.path.join(t, "lens_host.json")),
                     mock.patch.object(host, "HERE", t), mock.patch.object(ai, "SETTINGS", os.path.join(t, "lens_ai.json")),
                     mock.patch.object(host, "addresses", return_value=["10.1.2.3"]), mock.patch.object(pc, "WINDOWS", True),
                     mock.patch.object(pc, "_run", lambda *a, **k: self.win.run(*a, **k)), mock.patch.object(pc, "_pythons", return_value="python.exe"),
                     mock.patch.object(pc, "is_admin", return_value=True), mock.patch.object(host, "_ask", self.answer),
                     mock.patch.object(pc, "folder", return_value=(True, t))):
            what.start()
            self.addCleanup(what.stop)
        self.addCleanup(self.tmp.cleanup)
        self.addCleanup(lambda: setattr(auth, "ENABLED", self.was))
        os.makedirs(store.ROOT)
        team.add("sample.user", True)
        self.answers = []

    def answer(self, text):
        self.asked.append(text)
        return self.answers.pop(0) if self.answers else ""

    def say(self, *args, code=None):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            try:
                cli.main(["setup", *args])
                got = None
            except SystemExit as exc:
                got = exc.code
        self.assertEqual(got is None, code is None, got)
        return out.getvalue() + (got if isinstance(got, str) else "")


class TestTheFirewall(OnWindows):
    def test_the_rule(self):
        self.assertIn("the other PCs in. They open https://10.1.2.3:8765", self.say("open", "--for", WHO))
        self.assertEqual(self.win.did, ["delete rule name=LENS-team",
                                        "add rule name=LENS-team dir=in action=allow protocol=TCP localport=8765 profile=domain,private"])
        self.assertTrue(pc.port_open(8765))
        self.assertFalse(pc.port_open(876) or pc.port_open(9000))         # a rule for another port does not count
        host.save_config({**host.config(), "port": 9000})
        self.say("open", "--for", WHO)
        self.assertTrue(pc.port_open(9000) and not pc.port_open(8765))
        self.assertEqual(pc.command(*pc.rule(8765)).split(" ")[0], "netsh")

    def test_a_rule_that_blocks_python_is_named_and_goes_only_on_a_yes(self):
        self.win.blocks = [r"TCP Query User{1}C:\py\python.exe", r"UDP Query User{2}C:\py\python.exe"]
        self.answers = [""]                                                # Enter alone: it stays
        out = self.say("open", "--for", WHO)
        self.assertTrue(r"TCP Query User{1}C:\py\python.exe" in out and "still there" in out)
        self.assertNotIn("unblock", self.win.did)
        self.answers = ["y"]
        out = self.say("open", "--for", WHO)
        self.assertIn("unblock", self.win.did)
        self.assertNotIn("still there", out)

    def test_finding_no_rule_never_means_all_rules(self):
        self.assertRegex(pc._BLOCKING, r"^\$b = @\(foreach \(\$f in @\(Get-NetFirewallApplicationFilter -Program .*\)\) \{ \$f \| Get-NetFirewallRule")
        with mock.patch.object(pc, "_powershell") as ps:
            pc.unblock()
        self.assertTrue(ps.call_args[0][0].endswith("foreach ($r in $b) { Remove-NetFirewallRule -Name $r.Name }"))

    def test_a_public_network_is_said(self):
        self.win.networks = ("Public",)
        self.assertIn("a public one, and there the rule does not count", self.say("open", "--for", WHO))
        self.win.networks = ("Public", "DomainAuthenticated")
        self.assertNotIn("a public one", self.say("open", "--for", WHO))

    def test_windows_refuses(self):
        self.win.refuses = ("add",)
        out = self.say("open", "--for", WHO)
        self.assertTrue("Access is denied." in out and "netsh advfirewall firewall add rule name=LENS-team" in out and "Done" not in out)

    def test_who_is_no_administrator(self):
        with mock.patch.object(pc, "is_admin", return_value=False), mock.patch.object(pc, "_as_admin", return_value=False) as ask:
            out = self.say("open", code=1)
            ask.assert_called_once_with("open", "--for", r"S-1-5-21-1-2-3-1001|corp\sample")
            self.assertTrue("ask your IT team" in out and "localport=8765" in out and r"corp\sample" in out)
            self.assertIn("ask your IT team", self.say("open", "--for", WHO, code=1))       # the second window asks no third time
            ask.assert_called_once()
        with mock.patch.object(pc, "is_admin", return_value=False), mock.patch.object(pc, "_as_admin", return_value=True):
            self.assertIn("the rest is in the window that opens then", self.say("open"))
        self.assertEqual(self.asked, ["  Press Enter here when that window is closed. "])
        self.assertEqual(self.win.did, [])

    def test_the_menu_needs_no_rights_only_its_changes_do(self):
        me = r"S-1-5-21-1-2-3-1001|corp\sample"
        with mock.patch.object(pc, "is_admin", return_value=False), mock.patch.object(pc, "_as_admin", return_value=False) as ask, \
                mock.patch.object(host, "check", return_value=[(True, "Python", "3.12.1")]):
            self.answers = ["5", "3", ""]                                  # look, and stop a LENS that runs in a window
            out = self.say()
            self.assertTrue("[ok] Python: 3.12.1" in out and "LENS is stopped" in out)
            ask.assert_not_called()
            self.answers = ["1", ""]                                       # No, or nobody here is an administrator: what to ask IT for
            out = self.say()
            self.assertTrue("localport=8765" in out and "shell:startup" in out)
            self.win.task, self.win.on = pc.task_xml(WHO), True
            ask.return_value = True
            self.answers = ["2", "", "3", "", "4", "", ""]                 # each in a window of its own, then back to the menu
            self.say()
        self.assertEqual([c.args for c in ask.call_args_list], [(x, "--for", me) for x in ("open", "background", "stop", "undo")])
        self.assertEqual(self.win.did, [])

    def test_the_check_says_how_it_stands(self):
        rows = lambda: {w: (ok, how) for ok, w, how in host.check(jira=False)}      # noqa: E731
        now = rows()
        self.assertEqual((now["Windows' firewall"][0], now["In the background"][0], now["LENS's folder"][0]), (False, None, True))
        self.assertIn("no rule for LENS: host\\setup.cmd, number 1", now["Windows' firewall"][1])
        pc.open_port(8765)
        self.assertEqual(rows()["Windows' firewall"], (True, "lets the other PCs in on TCP port 8765"))
        self.win.blocks = ["TCP Query User{1}python.exe"]
        self.assertFalse(rows()["Windows' firewall"][0])
        self.win.task, self.win.on = pc.task_xml(WHO), True
        self.assertEqual(rows()["In the background"], (True, "from every log on of this Windows user"))
        self.win.on = False
        self.assertIsNone(rows()["In the background"][0])

    def test_the_first_start_lets_them_in_before_windows_asks_by_itself(self):
        self.answers = ["y"]
        with contextlib.redirect_stdout(io.StringIO()):
            pc.at_the_first_start(8765)
            self.assertTrue(pc.port_open(8765))
            pc.at_the_first_start(8765)                                    # it is open: nothing to ask
        self.assertEqual(len(self.asked), 1)
        self.win, self.asked, self.answers = Windows(), [], ["y"]
        with mock.patch.object(pc, "is_admin", return_value=False), mock.patch.object(pc, "_as_admin", return_value=True), contextlib.redirect_stdout(io.StringIO()):
            pc.at_the_first_start(8765)                                    # in another window: LENS goes on when that one is closed
        self.assertEqual(self.asked[1:], ["  Press Enter here when that window is closed. "])
        self.win = Windows()
        self.answers = ["n"]
        pc.at_the_first_start(8765)
        self.assertEqual(self.win.did, [])


class TestTheBackground(OnWindows):
    def serve(self):
        """What the task starts: LENS itself, on this PC only."""
        real = host.open_server
        with mock.patch.object(host, "open_server", lambda cfg, address="", console=False: real(cfg, "127.0.0.1", console)):
            host.host("", False)

    def begin(self):
        self.out = io.StringIO()
        th = threading.Thread(target=self.serve, daemon=True)
        th.start()
        self.addCleanup(lambda: (host.stop(), th.join(10)))

    def port(self):
        import socket
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            host.save_config({**host.config(), "port": s.getsockname()[1]})

    def test_the_task(self):
        t = ET.fromstring(pc.task_xml(WHO, 1766500000).encode("utf-16"))
        one = lambda path: t.find("./" + "/".join(NS + p for p in path.split("/")))      # noqa: E731
        self.assertEqual([x.tag.replace(NS, "") for x in t], ["RegistrationInfo", "Triggers", "Principals", "Settings", "Actions"])
        self.assertEqual(one("Triggers/LogonTrigger/UserId").text, "S-1-5-21-1-2-3-1001")
        self.assertEqual([x.tag.replace(NS, "") for x in one("Triggers/TimeTrigger")], ["StartBoundary", "Repetition"])      # in the schema's order
        self.assertEqual(one("Triggers/TimeTrigger/Repetition/Interval").text, "PT1M")
        self.assertIsNone(one("Triggers/TimeTrigger/Repetition/Duration"))      # none: for ever
        self.assertEqual({x.tag.replace(NS, ""): x.text for x in one("Settings")},
                         {"MultipleInstancesPolicy": "IgnoreNew", "DisallowStartIfOnBatteries": "false", "StopIfGoingOnBatteries": "false",
                          "ExecutionTimeLimit": "PT0S", "Priority": "5"})
        self.assertEqual((one("Principals/Principal/LogonType").text, one("Principals/Principal/RunLevel").text), ("InteractiveToken", "LeastPrivilege"))
        self.assertEqual(one("Actions").get("Context"), one("Principals/Principal").get("id"))
        self.assertIn("host --no-browser", one("Actions/Exec/Arguments").text)
        self.assertTrue(os.path.isfile(one("Actions/Exec/Command").text))
        with mock.patch.object(pc, "HERE", r"C:\Tom & Jerry's <LENS>"):
            t = ET.fromstring(pc.task_xml(WHO).encode("utf-16"))
            self.assertEqual(t.find(f"./{NS}Actions/{NS}Exec/{NS}WorkingDirectory").text, r"C:\Tom & Jerry's <LENS>")
            self.assertTrue(t.find(f"./{NS}Actions/{NS}Exec/{NS}Arguments").text.startswith('"'))

    def test_it_starts_stops_and_goes(self):
        self.port()
        self.win.started = self.begin
        out = self.say("background", "--for", WHO)
        self.assertIn("Done: LENS runs in the background. https://10.1.2.3:", out)
        self.assertEqual(self.win.did, ["/Create /TN LENS-team /XML /F", "/Run /TN LENS-team"])
        self.assertTrue(host.running() and host.health(host.config()["port"])["lens"] and pc.background() == "on")
        self.assertFalse([n for n in os.listdir(tempfile.gettempdir()) if re.fullmatch(r"lens-.*\.xml", n)])      # nothing left behind
        with mock.patch.object(host.webbrowser, "open") as opened, contextlib.redirect_stdout(io.StringIO()) as said:
            host.host()                                                    # started once more by hand: it opens the one that runs
        self.assertIn("LENS runs already", said.getvalue())
        opened.assert_called_once()
        self.assertIn("LENS is stopped, and stays so", self.say("stop", "--for", WHO))
        self.assertFalse(host.running() or host.health(host.config()["port"])["up"])
        self.assertEqual((pc.background(), self.win.did[-1]), ("off", "/Change /TN LENS-team /DISABLE"))
        self.say("undo", "--for", WHO)
        self.assertEqual((pc.background(), self.win.task, self.win.port), ("", None, None))
        with open(os.path.join(store.ROOT, "_log", "lens.log"), encoding="utf-8") as fh:
            log = fh.read()
        self.assertTrue(log.index("serves on port") < log.index("LENS was asked to stop") < log.index("LENS stopped"))

    def test_it_does_not_start_and_says_why(self):
        self.port()
        os.makedirs(os.path.join(store.ROOT, "_log"))

        def fails():
            with open(host.background_log(), "a", encoding="utf-8") as fh:
                fh.write("Port 8765 cannot be opened (in use)\n")
        self.win.started = fails
        with mock.patch.object(pc, "START_S", 0.1):
            out = self.say("background", "--for", WHO)
        self.assertTrue("LENS did not start" in out and "Port 8765 cannot be opened (in use)" in out and "Done" not in out)

    def test_the_menu(self):
        self.answers = ["1", "7", "5", "4", ""]
        with mock.patch.object(host, "check", return_value=[(True, "Python", "3.12.1"), (None, "Daily copy", "later"), (False, "Samsung Jira", "no")]):
            out = self.say("--for", WHO)
        shown = re.findall(r"Let the other PCs in +(\w+)", out)
        self.assertEqual(shown, ["not", "done", "done", "done", "not"])
        self.assertIn("  [ok] Python: 3.12.1\n  [--] Daily copy: later\n  [no] Samsung Jira: no\n\n  People open: https://", out)
        self.assertIn(r"from every log on of CORP\sample", out)
        self.assertIsNone(self.win.port)

    def test_without_a_window_everything_said_goes_to_a_file(self):
        with mock.patch.object(sys, "stdout", None), mock.patch.object(sys, "stderr", None):
            host._no_window()
            print("LENS did not start: port in use")
            print("and an error", file=sys.stderr)
            sys.stdout.close()
        self.assertIn("LENS did not start: port in use\nand an error", host.last_words())
        r = subprocess.run([sys.executable, "-c", "import sys; sys.stdout = sys.stderr = None\n"      # as pythonw does it
                            f"sys.path.insert(0, {ROOT!r})\nfrom lens import host, store; from lens.__main__ import main\n"
                            f"store.ROOT = {store.ROOT!r}; host.CONFIG = {host.CONFIG!r}\nopen(host.CONFIG, 'w').write('{{')\nmain(['host', '--no-browser'])"],
                           capture_output=True, text=True, timeout=60)
        self.assertEqual((r.returncode, r.stderr), (1, ""))
        self.assertIn("lens_host.json is not valid JSON", host.last_words())

    def test_its_processes_have_a_standard_output(self):
        d = self.tmp.name
        for n in ("python.exe", "pythonw.exe"):
            open(os.path.join(d, n), "w").close()
        with mock.patch.object(sys, "executable", os.path.join(d, "pythonw.exe")):
            self.assertEqual(work._python(), os.path.join(d, "python.exe"))
        with mock.patch.object(sys, "executable", os.path.join(d, "python.exe")):
            self.assertEqual(work._python(), os.path.join(d, "python.exe"))
            self.assertIn("pythonw.exe</Command>", pc.task_xml(WHO))


class TestTheFiles(OnWindows):
    FILES = ("host/start-lens.cmd", "host/setup.cmd", "host/for-the-team/trust-certificate.cmd", "update-lens.cmd")

    def text(self, name):
        with open(os.path.join(ROOT, name), "rb") as fh:
            return fh.read()

    def test_windows_can_read_them(self):
        for n in self.FILES:
            raw = self.text(n)
            raw.decode("ascii")
            self.assertEqual(raw.count(b"\n"), raw.count(b"\r\n"), n)
            self.assertTrue(raw.startswith(b"@echo off\r\n"), n)

    def test_they_name_what_there_is(self):
        start, setup, trust, update = (self.text(n).decode() for n in self.FILES)
        self.assertIn("(\r\n  %PY% run_lens.py update %*\r\n", update)
        self.assertTrue('set "DO=host"' in start and "run_lens.py %DO%" in start and 'start-lens.cmd" setup %*' in setup)
        self.assertIn("LENS-certificate.cer", trust)
        self.assertIn("'CN=LENS on *'", trust)
        with mock.patch.object(host.socket, "gethostname", return_value="TEST-PC"):
            c = host.certificate(host.config())
            self.assertEqual(sorted(os.listdir(host.for_the_team(host.config(), c))), ["LENS-certificate.cer", "LENS.url"])
        self.assertEqual(self.subject(c["cert"]), "LENS on TEST-PC")
        with open(os.path.join(host.HERE, "host", "for-the-team", "LENS-certificate.cer"), "rb") as fh:
            self.assertEqual(certs.prints(fh.read())["sha1"], c["sha1"])
        with open(os.path.join(host.HERE, "host", "for-the-team", "LENS.url"), "rb") as fh:
            self.assertEqual(fh.read(), b"[InternetShortcut]\r\nURL=https://10.1.2.3:8765/\r\n")
        host.for_the_team(host.config(), {**c, "own": False})                      # the company's certificate: nothing to trust
        self.assertEqual(os.listdir(os.path.join(host.HERE, "host", "for-the-team")), ["LENS.url"])
        said = "".join(open(os.path.join(ROOT, "lens", f), encoding="utf-8").read() for f in ("pc.py", "host.py", "certs.py"))
        for n in set(re.findall(r"host(?:\\\\|/)([\w-]+(?:(?:\\\\|/)[\w-]+)?\.cmd)", said)):
            self.assertTrue(os.path.isfile(os.path.join(ROOT, "host", *re.split(r"\\\\|/", n))), n)

    @staticmethod
    def subject(cert):
        import ssl
        return dict(x[0] for x in ssl._ssl._test_decode_cert(cert)["subject"])["commonName"]

    def test_git_leaves_their_line_ends(self):
        self.assertIn("*.cmd -text", self.text(".gitattributes").decode())

    def test_a_good_place_for_lens(self):
        mock.patch.stopall()
        with mock.patch.dict(os.environ, {"OneDrive": os.path.dirname(pc.HERE)}):
            self.assertIn("is in OneDrive", pc.folder()[1])
        with mock.patch.dict(os.environ, {"OneDrive": pc.HERE + "-other"}):
            self.assertEqual(pc.folder(), (True, pc.HERE))


if __name__ == "__main__":
    unittest.main()
