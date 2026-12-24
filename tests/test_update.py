"""update-lens.cmd (lens/update.py): the newest version by Git. A repository on this disk stands in for GitHub."""
from __future__ import annotations

import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from lens import disk, host, store, update  # noqa: E402

PROGRAM = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ME = {"GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.com", "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.com",
      "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull}


@unittest.skipUnless(shutil.which("git"), "Git is not on this PC")
class TestUpdate(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        """The program as it is, in a repository of its own with one version."""
        cls.tmp = tempfile.TemporaryDirectory()
        cls.first = os.path.join(cls.tmp.name, "first")
        os.makedirs(cls.first)
        for f in ("run_lens.py", "update-lens.cmd", ".gitignore", ".gitattributes"):
            shutil.copy(os.path.join(PROGRAM, f), cls.first)
        for d in ("lens", "web"):
            shutil.copytree(os.path.join(PROGRAM, d), os.path.join(cls.first, d), ignore=shutil.ignore_patterns("__pycache__"))
        cls.git(cls.first, "init", "-q")
        cls.git(cls.first, "checkout", "-q", "-b", "ai-integration")
        cls.git(cls.first, "add", "-A")
        cls.git(cls.first, "commit", "-q", "-m", "one")

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    @staticmethod
    def git(at, *args):
        p = subprocess.run(["git", "-C", at, *args], capture_output=True, text=True, env={**os.environ, **ME})
        if p.returncode:
            raise AssertionError(p.stderr)
        return p.stdout.strip()

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = os.path.join(tmp.name, "Some One")                                       # Windows' user folder: a name with a space
        self.hub, self.app, self.data = os.path.join(tmp.name, "hub"), os.path.join(self.home, "LENS", "lens-app"), os.path.join(self.home, "LENS-data")
        self.git(tmp.name, "clone", "-q", self.first, self.hub)
        self.git(tmp.name, "clone", "-q", self.hub, self.app)
        self.answers = Path(self.data, "cases", "_ai", "library.json")
        self.answers.parent.mkdir(parents=True)
        self.answers.write_text('[{"case": "a", "cycle": "T1", "cause": "drive"}]')

    def publish(self, title, path="web/new.txt", text=""):
        p = Path(self.hub, path)
        p.write_text(text or title, encoding="utf-8")
        self.git(self.hub, "add", "-A")
        self.git(self.hub, "commit", "-q", "-m", title)
        return self.git(self.hub, "rev-parse", "HEAD")

    def update(self, *args, **env):
        p = subprocess.run([sys.executable, "-B", "run_lens.py", "--data", self.data, "update", *args, "--only"], cwd=self.app, capture_output=True, text=True,
                           encoding="utf-8", timeout=90, env={**os.environ, **ME, "PYTHONIOENCODING": "utf-8", **env})
        self.assertNotIn("Traceback", p.stderr)
        return p.returncode, p.stdout + p.stderr

    def at(self):
        return self.git(self.app, "rev-parse", "HEAD")

    def test_an_update(self):
        code, said = self.update()
        self.assertEqual((code, "is the newest version" in said), (0, True), said)
        Path(self.app, "lens_ai.json").write_text('{"backend": "cli"}')
        os.makedirs(os.path.join(self.app, "proxy", "opencode-openai-shim"))                 # the proxy can be in the program's folder
        Path(self.app, "proxy", "opencode-openai-shim", "settings.json").write_text("mine")
        self.publish("A first thing")
        new = self.publish("A second thing")
        code, said = self.update()
        self.assertEqual((code, self.at()), (0, new), said)
        self.assertIn("LENS is updated", said)
        self.assertTrue(said.index("A second thing") < said.index("A first thing"))
        self.assertTrue(Path(self.app, "web", "new.txt").is_file())
        self.assertEqual(json.loads(self.answers.read_text())[0]["cause"], "drive")
        self.assertEqual(Path(self.app, "proxy", "opencode-openai-shim", "settings.json").read_text(), "mine")
        self.assertEqual(json.loads(Path(self.data, "lens_ai.json").read_text())["backend"], "cli")
        self.assertEqual(len(os.listdir(Path(self.data, "cases", "_backup"))), 1)            # a copy was made first
        self.assertEqual(self.git(self.app, "status", "--porcelain", "--untracked-files=no"), "")

    def test_the_program_the_proxy_and_the_data_side_by_side(self):
        """LENS/lens-app, LENS/proxy, and LENS-data in the user folder: an update changes the first one only."""
        shim = Path(self.home, "LENS", "proxy", "opencode-openai-shim")
        (shim / "workdir").mkdir(parents=True)
        for name, text in (("shim.mjs", "// the proxy"), ("settings.json", '{"ShimPort": 8123, "ShimKey": "test-key"}'), ("start.ps1", "# start")):
            (shim / name).write_text(text)
        seen = lambda top: {str(p.relative_to(top)): (p.stat().st_mtime_ns, p.read_bytes() if p.is_file() else b"") for p in sorted(Path(top).rglob("*"))}      # noqa: E731
        proxy, answers = seen(shim.parent), self.answers.read_bytes()
        env = {k: v for k, v in os.environ.items() if k != "LENS_DATA"}
        env.update(ME, HOME=self.home, USERPROFILE=self.home, PYTHONIOENCODING="utf-8")

        def lens(*args):
            p = subprocess.run([sys.executable, "-B", *args], cwd=self.app, capture_output=True, text=True, encoding="utf-8", timeout=90, env=env)
            self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
            return p.stdout.strip()
        for step in ("One", "Two"):
            new = self.publish(step)
            self.assertIn("LENS is updated", lens("run_lens.py", "update", "--only"))
            self.assertEqual(self.at(), new)
            self.assertEqual(seen(shim.parent), proxy)                                       # not a byte of it, nor its time
            self.assertEqual(self.answers.read_bytes(), answers)
        lens("run_lens.py", "update", "back", "--only")
        self.assertEqual(seen(shim.parent), proxy)
        found, port, where, inside = lens("-c", "from lens import data, proxy; data.use(); f, how = proxy.find_folder(); print(f, proxy.port_of(f), data.now(), "
                                                "repr(data.proxy_inside()), sep='\\n')").split("\n")
        self.assertTrue(os.path.samefile(found, shim))
        self.assertTrue(os.path.samefile(where, self.data))
        self.assertEqual((port, inside), ("8123", "''"))
        self.assertEqual(sorted(os.listdir(self.home)), ["LENS", "LENS-data"])
        self.assertEqual(sorted(os.listdir(os.path.join(self.home, "LENS"))), ["lens-app", "proxy"])

    def test_a_version_that_does_not_start_is_taken_back(self):
        was = self.at()
        self.publish("Broken", "lens/server.py", "this is not Python")
        code, said = self.update()
        self.assertEqual((code, self.at()), (1, was), said)
        self.assertIn("does not start on this PC. LENS is back", said)
        self.assertEqual(self.update("back")[0], 1)                                          # there is no version before to go to
        good = self.publish("Mended", "lens/server.py", Path(self.first, "lens", "server.py").read_text(encoding="utf-8"))
        self.assertEqual((self.update()[0], self.at()), (0, good))

    def test_back_and_on_again(self):
        was = self.at()
        self.assertIn("There is no version to go back to", self.update("back")[1])
        bad = self.publish("Not to your liking")
        self.update()
        self.assertEqual(self.at(), bad)
        code, said = self.update("back")
        self.assertEqual((code, self.at()), (0, was), said)
        self.assertFalse(Path(self.app, "web", "new.txt").exists())
        code, said = self.update()                                                           # a double-click does not bring it again
        self.assertEqual((code, self.at()), (0, was), said)
        self.assertIn("You went back from the newest version", said)
        better = self.publish("Better")
        self.assertEqual((self.update()[0], self.at()), (0, better))
        self.update("back")
        self.assertEqual(self.at(), was)
        self.assertTrue(self.answers.is_file())

    def test_what_somebody_changed_is_not_taken_away(self):
        was = self.at()
        Path(self.app, "web", "app.css").write_text("mine")
        self.publish("New", "web/app.css", "theirs")
        code, said = self.update()
        self.assertEqual((code, self.at(), Path(self.app, "web", "app.css").read_text()), (1, was, "mine"), said)
        self.assertIn("web/app.css", said)
        self.git(self.app, "restore", ".")
        Path(self.app, "web", "new.txt").write_text("a file of mine")                        # one that Git does not know, in the way
        self.publish("In the way")
        code, said = self.update()
        self.assertEqual((code, self.at(), Path(self.app, "web", "new.txt").read_text()), (1, was, "a file of mine"), said)
        self.git(self.app, "add", "-A")
        self.git(self.app, "commit", "-q", "-m", "mine")
        mine = self.at()
        code, said = self.update()
        self.assertEqual((code, self.at(), "changes of its own" in said), (1, mine, True), said)

    def test_not_while_lens_is_open(self):
        was = self.at()
        self.publish("New")
        for name in ("one", "team"):
            it = disk.Only(os.path.join(self.data, "cases", "_auth", f"{name}.lock"))
            self.assertTrue(it.take())
            try:
                code, said = self.update()
            finally:
                it.drop()
            self.assertEqual((code, self.at(), "LENS is open" in said), (1, was, True), said)

    def test_lens_starts_as_it_ran_before(self):
        """Alone; for a team in the window; for a team in the background. Also when there was nothing to update, or no network."""
        alone, window, background = [], ["host"], ["setup", "background"]
        config = os.path.join(self.data, "lens_host.json")
        for team, task, want in ((False, "", alone), (False, "on", alone), (True, "", window), (True, "on", background), (True, "off", background)):
            for said in (["LENS is updated"], update.Problem("GitHub did not answer")):
                with self.subTest(team=team, task=task, said=said):
                    Path(config).write_text("{}") if team else Path(config).unlink(missing_ok=True)
                    with mock.patch.object(host, "CONFIG", config), mock.patch.object(store, "ROOT", os.path.join(self.data, "cases")), \
                            mock.patch.object(update, "newest", side_effect=[said]), mock.patch.object(update.pc, "background", return_value=task), \
                            mock.patch.object(update.subprocess, "call", return_value=0) as call, mock.patch.object(host, "_ask") as ask, \
                            redirect_stdout(io.StringIO()):
                        self.assertEqual(update.run(), 0)
                    self.assertEqual(call.call_args[0][0][1:], [os.path.join(update.HERE, "run_lens.py"), *want])
                    self.assertEqual(ask.called, want == background)

    def test_windows_says_no_to_the_background(self):
        """The window stays open with the reason: update-lens.cmd waits after an error, and LENS does not ask on top of it."""
        config = os.path.join(self.data, "lens_host.json")
        Path(config).write_text("{}")
        with mock.patch.object(host, "CONFIG", config), mock.patch.object(store, "ROOT", os.path.join(self.data, "cases")), \
                mock.patch.object(update, "newest", return_value=["x"]), mock.patch.object(update.pc, "background", return_value="off"), \
                mock.patch.object(update.subprocess, "call", return_value=1), mock.patch.object(host, "_ask") as ask, redirect_stdout(io.StringIO()):
            self.assertEqual(update.run(), 1)
        self.assertFalse(ask.called)

    def test_no_git_no_clone_no_network(self):
        was = self.at()
        code, said = self.update(PATH=os.path.join(self.data, "nothing"))
        self.assertEqual((code, "Git is not on this PC" in said), (1, True), said)
        shutil.move(self.hub, self.hub + "-gone")
        code, said = self.update()
        self.assertEqual((code, self.at(), "No update." in said), (1, was, True), said)
        shutil.move(os.path.join(self.app, ".git"), os.path.join(self.data, "git"))
        code, said = self.update()
        self.assertEqual((code, "came from a ZIP" in said, "git clone -b ai-integration https://github.com/" in said), (1, True, True), said)
        self.assertNotIn("%", said)          # %USERPROFILE% is for Command Prompt only: elsewhere Git makes a folder of that name


if __name__ == "__main__":
    unittest.main()
