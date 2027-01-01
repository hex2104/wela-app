"""PUSH.cmd's work, tried with repositories on this PC in place of the DS GitHub:  python tools/test_kit.py"""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(HERE, "tools"))
sys.dont_write_bytecode = True
import kit  # noqa: E402

ME = ("Team Member", "team.member@example.com")


class Office(unittest.TestCase):
    """A fresh copy of the folder, a PC whose Git knows a name, and an empty repository."""
    name = ME

    def setUp(self):
        tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True) if sys.version_info >= (3, 10) else tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.top = os.path.realpath(tmp.name)
        self.kit, self.hub, self.home = (os.path.join(self.top, x) for x in ("kit with space", "hub.git", "home"))
        os.makedirs(self.home)
        shutil.copytree(HERE, self.kit, ignore=shutil.ignore_patterns(".git", "LENS*", "state.json", "ai-data", "__pycache__"))
        self.env = {**os.environ, "HOME": self.home, "USERPROFILE": self.home, "GIT_CONFIG_NOSYSTEM": "1", "PYTHONDONTWRITEBYTECODE": "1", "PYTHONIOENCODING": "utf-8"}
        for k in ("GIT_CONFIG_GLOBAL", "XDG_CONFIG_HOME"):
            self.env.pop(k, None)
        if self.name:
            self.git(self.top, "config", "--global", "user.name", self.name[0])
            self.git(self.top, "config", "--global", "user.email", self.name[1])
        self.git(self.top, "init", "-q", "--bare", self.hub)
        self.lens = os.path.join(self.kit, "LENS")

    def git(self, at, *args) -> str:
        p = subprocess.run(["git", "-C", at, *args], env=self.env, capture_output=True, text=True, encoding="utf-8")
        self.assertEqual(p.returncode, 0, p.stderr)
        return p.stdout.strip()

    def start(self, *answers, ok=True) -> str:
        """Starts it as PUSH.cmd does, and types these answers."""
        p = subprocess.run([sys.executable, os.path.join("tools", "kit.py")], cwd=self.kit, env=self.env, input="\n".join(answers) + "\n" if answers else "",
                           capture_output=True, text=True, encoding="utf-8", timeout=300)
        self.assertNotIn("Traceback", p.stdout + p.stderr, p.stdout + p.stderr)
        self.assertEqual(p.returncode, 0 if ok else 1, p.stdout + p.stderr)
        return p.stdout

    def at(self, branch="main") -> str:
        return self.git(self.hub, "rev-parse", branch)

    def log(self, fmt, *what) -> list:
        return self.git(self.hub, "log", "--reverse", f"--format={fmt}", *what).splitlines()


class TestSixSteps(Office):
    def test_all_of_it(self):
        said = self.start("", self.hub, "")                       # the name is right, the address, send
        self.assertIn("STEP 1 OF 6", said)
        self.assertEqual(len(self.log("%s", "main")), 3)
        firsts = [3]
        for n in range(2, 6):
            said = self.start("")
            self.assertIn(f"STEP {n} OF 6", said)
            firsts.append(len(self.log("%s", "main")))
        self.assertEqual(firsts, [3, 6, 10, 13, 18])
        self.assertEqual(self.git(self.hub, "tag").splitlines(), [t for t, _ in kit.STEPS[:5]])
        before = self.at()
        said = self.start("20", "4", "0,5", "20", "18", "0", "e", "", "")           # the numbers, no score, send
        self.assertIn("STEP 6 OF 6", said)
        self.assertEqual(self.git(self.hub, "merge-base", before, "main"), before)          # nothing that was there has changed
        self.assertEqual(self.at("v1.0.0"), self.at())

        days = self.log("%ad", "--date=short", "main")
        self.assertEqual((days[0], days == sorted(days)), ("2026-12-03", True))
        self.assertEqual({x for x in self.log("%an <%ae>|%cn <%ce>", "main")}, {"{0} <{1}>|{0} <{1}>".format(*ME)})
        self.assertEqual(self.log("%s", "main")[-1], "docs: the team's own numbers for KPI and ROI")
        self.assertNotRegex(self.git(self.hub, "log", "--format=%B", "main").lower(), "co-authored|generated with")

        readme, page = (self.git(self.hub, "show", f"main:{x}") for x in ("README.md", "docs/kpi-roi.md"))
        self.assertIn("**0.5 hours with LENS** and 4 by hand", readme)
        self.assertIn("**18 of 20**, and blamed the drive wrongly in 0", readme)
        self.assertIn("| 1 Hours for a claim | 4 | 2 or less | **0.5** | estimated by", page)
        self.assertIn("| Hours saved | 17.5 | 39 | 70 |", page)
        self.assertIn("| **Net hours** | **1.5** | **31** | **66** |", page)
        self.assertNotIn("Not measured yet", page)

        said = self.start("")                                      # once more: nothing to do
        self.assertIn("All 6 steps are on GitHub", said)
        self.assertIn("Nothing new to send", said)
        was = self.at()
        said = self.start("1", "25", "", "", "", "", "", "c", "")           # one number has changed
        self.assertIn("with 25 claims a month", self.git(self.hub, "show", "main:README.md"))
        self.assertIn("(counted by the team", self.git(self.hub, "show", "main:README.md"))
        self.assertEqual(self.git(self.hub, "rev-parse", "main~1"), was)

        with open(os.path.join(self.lens, "docs", "pitch.md"), "a", encoding="utf-8") as fh:
            fh.write("\nOne more line.\n")
        with open(os.path.join(self.lens, "docs", "새 페이지.md"), "w", encoding="utf-8") as fh:
            fh.write("# New\n")
        said = self.start("3", "docs: one more line in the pitch", "")
        self.assertIn("3  send what you changed in the LENS folder: docs/pitch.md, docs/새 페이지.md", said)
        self.assertEqual(self.log("%s", "main")[-1], "docs: one more line in the pitch")

        fresh = os.path.join(self.top, "fresh")                    # as a reviewer gets it
        self.git(self.top, "clone", "-q", "-b", "main", self.hub, fresh)
        p = subprocess.run([sys.executable, "main.py", "analyze", "sample_data", "--out", "report.html"], cwd=fresh, env=self.env, capture_output=True, text=True, encoding="utf-8")
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        for m in ("test_docs.py", "test_sample.py", "test_cli.py"):
            p = subprocess.run([sys.executable, "-W", "ignore", "-m", "unittest", "discover", "-s", "tests", "-p", m], cwd=fresh, env=self.env, capture_output=True, text=True, encoding="utf-8")
            self.assertEqual(p.returncode, 0, p.stderr)

    def test_stopping_sends_nothing(self):
        for answers in (("",), ("", self.hub), ("n",)):           # the window is closed at a question, or n is typed
            self.start(*answers, ok=False)
            self.assertEqual(self.git(self.hub, "for-each-ref"), "")
        self.assertIn("STEP 1 OF 6", self.start(""))              # the address is known by now

    def test_all_in_one_day_with_everything_skipped(self):
        self.start("", self.hub, "")
        for _ in range(4):
            self.start("")
        self.start("", "", "", "", "", "")
        self.assertIn("not measured yet", self.git(self.hub, "show", "main:README.md"))
        self.assertNotIn("the team's own numbers", "\n".join(self.log("%s", "main")))
        self.assertEqual(self.at(), self.at("v1.0.0"))


    def test_with_the_line_ends_of_windows(self):
        """Git for Windows gives files the line ends of Windows. In the repository only the lines with the numbers change."""
        self.git(self.top, "config", "--global", "core.autocrlf", "true")
        self.start("", self.hub, "")
        for _ in range(4):
            self.start("")
        said = self.start("20", "4", "0.5", "0", "c", "", "")
        self.assertIn("The README says now:\n  In the team's daily work (counted by the team", said)
        with open(os.path.join(self.lens, "README.md"), "rb") as fh:
            self.assertIn(b"\r\n", fh.read())
        self.assertNotIn("\r", self.git(self.hub, "show", "main:README.md"))
        self.assertEqual(self.git(self.hub, "show", "--numstat", "--format=", "main", "--", "README.md"), "1\t1\tREADME.md")
        self.assertEqual(self.git(self.lens, "status", "--porcelain"), "")

    def test_starting_over_with_another_name(self):
        self.start("", self.hub, "")
        self.start("")
        os.remove(os.path.join(self.kit, "tools", "state.json"))
        said = self.start("n", "Min Jee", "", "", self.hub, "YES", "")
        self.assertIn("STEP 1 OF 6", said)
        self.assertTrue(os.path.isdir(self.lens + "-before-1"))
        self.start("")
        self.assertEqual(set(self.log("%an", "main")), {"Min Jee"})
        for tag, _ in kit.STEPS[:2]:                               # its tags are the new ones too
            self.assertEqual(self.git(self.hub, "log", "-1", "--format=%an", tag), "Min Jee")


class TestScore(Office):
    def test_codemate_is_scored(self):
        """With LENS's own stand-in for the CodeMate proxy, where the real one usually is."""
        self.start("", self.hub, "")
        for _ in range(4):
            self.start("")
        said = self.start("", "", "", "", "y", "", "")                      # no proxy on this PC, and no folder typed: on without a score
        self.assertIn("All 6 steps are there", said)
        self.assertIn("Not scored yet", self.git(self.hub, "show", "main:docs/ai-eval.md"))
        folder = os.path.join(self.home, "LENS", "proxy", "opencode-openai-shim")
        proxy = subprocess.Popen([sys.executable, os.path.join(self.lens, "tests", "fake_proxy.py"), "--folder", folder, "--port", "0", "--delay", "0"], env=self.env,
                                 stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT)
        try:
            for _ in range(100):
                if os.path.isfile(os.path.join(folder, "settings.json")):
                    break
                time.sleep(0.1)
            time.sleep(0.5)
            was = self.at()
            said = self.start("2", "n")                                      # a score nobody wants in the repository
            self.assertIn("Nothing new to send", said)
            self.assertEqual((self.at(), self.git(self.lens, "status", "--porcelain")), (was, ""))
            said = self.start("2", "", "")
        finally:
            proxy.kill()
            proxy.wait()
        self.assertEqual(self.log("%s", "main")[-1], "docs: CodeMate's score on the sample")
        page = self.git(self.hub, "show", "main:docs/ai-eval.md")
        self.assertIn("| Answers that are the JSON asked for, with reasons | 16 of 16 |", page)
        said = self.start("2")                                               # the proxy is gone by now
        self.assertIn("No score this time", said)
        self.assertEqual(self.git(self.lens, "status", "--porcelain"), "")


class TestOtherRepositories(Office):
    def theirs(self, branch="main"):
        """A repository made with a README."""
        at = os.path.join(self.top, "theirs")
        self.git(self.top, "init", "-q", at)
        self.git(at, "symbolic-ref", "HEAD", f"refs/heads/{branch}")
        with open(os.path.join(at, "README.md"), "w") as fh:
            fh.write("# team-alpha-lens\n")
        self.git(at, "add", "-A")
        self.git(at, "commit", "-q", "-m", "Initial commit")
        self.git(at, "push", "-q", self.hub, branch)
        self.git(self.hub, "symbolic-ref", "HEAD", f"refs/heads/{branch}")
        return at

    def test_one_made_with_a_readme(self):
        self.theirs()
        was = self.at()
        said = self.start("", self.hub, "no", ok=False)
        self.assertIn("The repository is not empty", said)
        self.assertEqual(self.at(), was)
        self.start("YES", "")
        self.assertEqual(len(self.log("%s", "main")), 3)
        self.assertIn("STEP 2 OF 6", self.start(""))

    def test_one_whose_branch_is_master(self):
        self.theirs("master")
        self.start("", self.hub, "YES", "")
        self.start("")
        self.assertEqual(self.git(self.hub, "for-each-ref", "--format=%(refname)", "refs/heads"), "refs/heads/master")
        self.assertEqual(len(self.log("%s", "master")), 6)

    def test_somebody_changed_it_in_between(self):
        self.start("", self.hub, "")
        at = os.path.join(self.top, "other")
        self.git(self.top, "clone", "-q", "-b", "main", self.hub, at)
        with open(os.path.join(at, "new.txt"), "w") as fh:
            fh.write("x")
        self.git(at, "add", "-A")
        self.git(at, "commit", "-q", "-m", "a colleague's change")
        self.git(at, "push", "-q", "origin", "main")
        was = self.at()
        said = self.start("", ok=False)
        self.assertIn("something that LENS does not know", said)
        self.assertEqual(self.at(), was)

    def test_a_rule_that_refuses(self):
        hook = os.path.join(self.hub, "hooks", "pre-receive")
        with open(hook, "w", newline="\n") as fh:
            fh.write("#!/bin/sh\necho 'commits need a ticket'\nexit 1\n")
        os.chmod(hook, 0o755)
        said = self.start("", self.hub, "", ok=False)
        self.assertIn("has a rule that refuses this", said)
        self.assertIn("commits need a ticket", said)
        os.remove(hook)
        self.assertIn("STEP 1 OF 6", self.start(""))

    def test_wrong_addresses(self):
        said = self.start("", "https://github.com/somebody/lens.git", "lens", os.path.join(self.top, "home"), "y", self.hub, "")
        self.assertIn("That is the public GitHub", said)
        self.assertIn("That is not a repository's address", said)
        self.assertIn("There is no repository at that address", said)
        self.assertEqual(len(self.log("%s", "main")), 3)


class TestWithoutAName(Office):
    name = None

    def test_it_is_asked_for(self):
        said = self.start("Min Ji", "min.ji@example.com", "n", "Min Jee", "", "", self.hub, "")
        self.assertIn("Min Ji <min.ji@example.com>", said)
        self.assertEqual(set(self.log("%an <%ae>", "main")), {"Min Jee <min.ji@example.com>"})


class TestWords(unittest.TestCase):
    def test_git_errors(self):
        for err, want in (("fatal: unable to access 'https://x/': Could not resolve host: x", "company's network"),
                          ("remote: Repository not found.\nfatal: repository 'https://x/a/b.git/' not found", "no repository at that address"),
                          ("remote: Invalid username or password.\nfatal: Authentication failed for 'https://x/a/b.git/'", "did not take the sign-in"),
                          ("fatal: unable to access 'https://x/': The requested URL returned error: 403", "did not take the sign-in"),
                          ("remote: error: GH006: Protected branch update failed for refs/heads/main.", "has a rule"),
                          ("! [remote rejected] main -> main (refusing to allow a Personal Access Token to create or update workflow `.github/workflows/ci.yml` without `workflow` scope)", "boxes repo and workflow"),
                          ("! [rejected] main -> main (fetch first)", "changed the repository just now"), ("something else", "something else")):
            self.assertIn(want, kit.plain(err))

    def test_pages(self):
        for a, want in (("https://github.example.com/team/lens.git", "https://github.example.com/team/lens"), ("git@github.example.com:team/lens.git", "https://github.example.com/team/lens"),
                        ("ssh://git@github.example.com:22/team/lens.git", "https://github.example.com/team/lens")):
            self.assertEqual(kit.page({"address": a}), want)

    def test_what_is_typed(self):
        for said, want in (("1,000", "1000"), ("1,200.5", "1200.5"), ("0,5", "0.5"), ("2.5", "2.5"), ("12", "12"), ("1,5", "1.5"), ("", "")):
            self.assertEqual(kit.typed(said), want)

    def test_addresses(self):
        from unittest import mock
        for said in ("https://github.example.com/team/lens.git", "https://github.example.com/team/lens.git/", "https://me:secret@github.example.com/team/lens.git"):
            with mock.patch.object(kit, "ask", lambda *a: said), mock.patch.object(kit, "save"):
                self.assertEqual(kit.address({}), "https://github.example.com/team/lens.git")
        for said in ("https://github.example.com/team/lens", "https://github.example.com/team/lens/tree/main/docs", "https://github.example.com/team/lens?tab=readme-ov-file#lens"):
            with mock.patch.object(kit, "ask", lambda *a: said), mock.patch.object(kit, "save"):
                self.assertEqual(kit.address({}), "https://github.example.com/team/lens")

    def test_the_numbers(self):
        from datetime import date
        cases = [(0.5, 0.5, 16.0), (0.75, 0.75, 8.0), (1.0, 1.0, 4.0)]
        short, long = kit.blocks({}, cases, date(2027, 1, 6))
        self.assertTrue("not measured yet" in short and "Not measured yet" in long)
        short, long = kit.blocks({"by_hand": 3.0, "with_lens": 1.0}, cases, date(2027, 1, 6))       # no claims a month: no return
        self.assertNotIn("What it gives back", long)
        self.assertIn("| 3 | 1.5 or less | **1** | estimated by the team's engineers, January 2027 | not noted |", long)
        short, long = kit.blocks({"closed": 4, "right": 3}, cases, date(2027, 1, 6))
        self.assertIn("**3 of 4** (75%)", long)
        short, long = kit.blocks({"claims": 2.0, "by_hand": 1.0, "with_lens": 2.0, "counted": True}, cases, date(2027, 1, 6))      # LENS slower than by hand: said as it is
        self.assertIn("| Pays from, claims in a month | never | never | never |", long)
        self.assertIn("**-16.5**", long)

    def test_the_name_goes_on_every_commit_and_nowhere_else(self):
        blob = b"author Somebody <a@b> 1 +0000\n"
        s = b"blob\nmark :1\ndata %d\n%s\ncommit refs/heads/main\nauthor A <a@b> 5 +0530\ncommitter B <c@d> 6 +0530\ndata 2\nhi\n" % (len(blob), blob)
        out = kit.with_name(s, "N", "n@e")
        self.assertIn(blob, out)
        self.assertIn(b"author N <n@e> 5 +0530\ncommitter N <n@e> 6 +0530\n", out)


if __name__ == "__main__":
    unittest.main(verbosity=1)
