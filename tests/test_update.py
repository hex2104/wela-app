"""update-lens.cmd (lens/update.py): the newest version by Git. A repository on this disk stands in for GitHub."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from lens import disk  # noqa: E402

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
        self.hub, self.app, self.data = (os.path.join(tmp.name, n) for n in ("hub", "LENS", "LENS-data"))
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


if __name__ == "__main__":
    unittest.main()
