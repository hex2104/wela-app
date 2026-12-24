"""LENS's data outside the program (lens/data.py): a new version goes on with the same cases, answers and model."""
from __future__ import annotations

import hashlib
import io
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import unittest
import urllib.request
import zipfile
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from lens import ai, catalog, data, decision, disk, host, known, learning, ml, pc, server, store, team, work  # noqa: E402
from test_engine import hard_cycle, run  # noqa: E402

PROGRAM = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def write(path, obj):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(obj if isinstance(obj, str) else json.dumps(obj))


def read(path):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def prints(d):
    """Every file with what is in it; not the locks, which say nothing."""
    return {os.path.relpath(os.path.join(p, f), d): hashlib.sha256(Path(p, f).read_bytes()).hexdigest()
            for p, _, names in os.walk(d) for f in names if not f.endswith(".lock") and f != data.TAKEN}


class Places(unittest.TestCase):
    """A program's folder and a data folder, both empty and neither the real one."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.here, self.to = os.path.join(tmp.name, "lens-app"), os.path.join(tmp.name, "LENS-data")
        self.old, self.new = os.path.join(self.here, "cases"), os.path.join(self.to, "cases")
        os.makedirs(self.here)
        for what in (mock.patch.dict(os.environ, {data.OWN: self.to}), mock.patch.object(data, "HERE", self.here), mock.patch.object(store, "ROOT", self.old),
                     mock.patch.object(ai, "SETTINGS", os.path.join(self.here, "lens_ai.json")), mock.patch.object(catalog, "FOLDER", self.here),
                     mock.patch.object(host, "CONFIG", os.path.join(self.here, "lens_host.json")), mock.patch.object(learning, "AUTO", False)):
            what.start()
            self.addCleanup(what.stop)

    def start(self):
        """LENS starts, as a program that has just been unpacked."""
        store.ROOT = self.old
        store._cache.clear()
        with redirect_stdout(io.StringIO()):
            return data.use()

    def case(self, cid, cause="software", by="Ana"):
        """A case with an engineer's answer, where LENS keeps them now."""
        r = run(hard_cycle([]))
        r["case_name"], r["input_paths"], r["id"] = cid, [], cid
        store.save(cid, r, [])
        t = next(t["id"] for t in r["items"] if t["type"] == "hard")
        decision.confirm(cid, known.load(cid), t, cause, by=by, user=by.lower())
        return t

    def answers(self):
        return {(e["case"], e["cause"], e["by"]) for e in decision.library()}


class TestTakingOver(Places):
    def test_the_first_start_takes_everything_over(self):
        for cid in "ab":
            self.case(cid)
        decision.ensure_model()
        known.name("leak|game.exe", "Memory leak reported: game.exe", "RADAR pre-leak", "SSD-1", "software", "Ana", user="ana")
        write(os.path.join(self.here, "lens_ai.json"), {"backend": "cli"})
        write(os.path.join(self.here, "lens_config.json"), {"highlight_vendor": "Other"})
        before, v = prints(self.old), decision.version()
        said = self.start()
        self.assertTrue(len(said) == 1 and self.to in said[0], said)
        self.assertEqual(prints(self.new), before)
        self.assertFalse(os.path.exists(self.old))
        self.assertEqual((store.ROOT, data.now()), (self.new, self.to))
        self.assertEqual(self.answers(), {("a", "software", "Ana"), ("b", "software", "Ana")})
        self.assertEqual((decision.version(), v is not None), (v, True))
        self.assertEqual((ai.settings()["backend"], catalog.load_config()["highlight_vendor"]), ("cli", "Other"))
        self.assertEqual(self.start(), [])                                 # and it is told once

    def test_a_new_version_in_place_of_the_old_one(self):
        """What the user does: delete the program's folder, unpack the new one, start it."""
        self.case("a")
        self.start()
        self.case("b", "drive")
        decision.ensure_model()
        kept = prints(self.new)
        shutil.rmtree(self.here)
        os.makedirs(self.here)
        self.assertEqual(self.start(), [])
        self.assertEqual(prints(self.new), kept)
        self.assertEqual(self.answers(), {("a", "software", "Ana"), ("b", "drive", "Ana")})
        self.assertEqual([c["id"] for c in store.list_cases()], ["b", "a"])

    def test_a_first_start_with_nothing_to_take(self):
        self.assertEqual(self.start(), [])
        self.assertTrue(os.path.isdir(self.to))
        os.makedirs(os.path.join(self.old, "_log"))                        # an old version that was only looked at
        self.assertEqual(self.start(), [])
        self.assertFalse(os.path.exists(self.new))

    def other_disk(self):
        """LENS-data is on another disk than the program: Windows cannot move a folder there, only copy it."""
        real = os.replace

        def replace(a, b):
            if a == self.old:
                raise OSError(18, "Invalid cross-device link")
            return real(a, b)
        return mock.patch.object(os, "replace", replace)

    def test_a_file_held_open_for_a_moment(self):
        """On Windows a virus scanner does that: the folder is moved all the same, not copied."""
        self.case("a")
        real, left = os.replace, [2]

        def replace(a, b):
            if a == self.old and left[0]:
                left[0] -= 1
                raise PermissionError(13, "The process cannot access the file")
            return real(a, b)
        with mock.patch.object(os, "replace", replace), mock.patch.object(shutil, "copytree", side_effect=AssertionError):
            self.assertEqual(len(self.start()), 1)
        self.assertFalse(os.path.exists(self.old))

    def test_another_disk(self):
        self.case("a")
        before = prints(self.old)
        with self.other_disk():
            self.assertEqual(len(self.start()), 1)
        self.assertEqual((prints(self.new), prints(self.old)), (before, before))
        self.assertTrue(os.path.isfile(os.path.join(self.old, data.TAKEN)))
        store.delete("a")
        self.assertEqual(self.start(), [])                                 # what was deleted since does not come back
        self.assertFalse(os.path.exists(os.path.join(self.new, "a")))

    def test_what_cannot_be_finished_leaves_everything_as_it_was(self):
        self.case("a")
        before = prints(self.old)
        real = shutil.copy2

        def full(a, b, **k):
            if a.endswith("result.json"):
                raise OSError(28, "No space left on device")
            return real(a, b, **k)

        def short(a, b, **k):                                              # it says nothing, and the copy is not whole
            out = real(a, b, **k)
            if a.endswith("result.json"):
                Path(b).write_bytes(b"")
            return out

        for broken in (full, short):
            with self.other_disk(), mock.patch.object(shutil, "copytree", lambda a, b: self.tree(a, b, broken)):
                with self.assertRaises(data.Problem) as e:
                    self.start()
            self.assertIn("Nothing was deleted", str(e.exception))
            self.assertEqual(prints(self.old), before)
            self.assertEqual([n for n in os.listdir(self.to) if n.startswith("cases")], [])
            self.assertEqual(store.ROOT, self.old)
        self.assertEqual(len(self.start()), 1)                             # there is room again
        self.assertEqual(prints(self.new), before)

    @staticmethod
    def tree(a, b, how):
        for d, _, files in os.walk(a):
            to = os.path.join(b, os.path.relpath(d, a))
            os.makedirs(to, exist_ok=True)
            for f in files:
                how(os.path.join(d, f), os.path.join(to, f))

    def test_not_while_lens_runs(self):
        self.case("a")
        before = prints(self.old)
        for name in ("one", "team"):
            it = disk.Only(os.path.join(self.old, "_auth", f"{name}.lock"))
            self.assertTrue(it.take())
            with self.assertRaises(data.Problem) as e:
                self.start()
            it.drop()
            self.assertIn("still runs", str(e.exception))
        self.assertEqual(prints(self.old), before)
        self.assertFalse(os.path.exists(self.new))

    def test_a_folder_that_cannot_be_made(self):
        write(os.path.join(os.path.dirname(self.to), "a-file"), "x")
        with mock.patch.dict(os.environ, {data.OWN: os.path.join(os.path.dirname(self.to), "a-file", "LENS-data")}):
            with self.assertRaises(data.Problem) as e:
                self.start()
        self.assertIn("--data", str(e.exception))

    def test_the_programs_own_folder_can_still_be_used(self):
        self.case("a")
        with mock.patch.dict(os.environ, {data.OWN: self.here}):
            self.assertEqual(self.start(), [])
        self.assertEqual((store.ROOT, self.answers()), (self.old, {("a", "software", "Ana")}))
        self.assertEqual(server.Handler._kept(None), "")


class TestBothPlaces(Places):
    """The new version was started before the old cases were copied: LENS-data has something already."""

    def both(self):
        for cid in ("same", "old1", "old2"):
            self.case(cid, "software", "Ana")
        known.name("leak|game.exe", "Memory leak reported: game.exe", "RADAR pre-leak", "SSD-1", "software", "Ana", user="ana")
        known.name("leak|b.exe", "Memory leak reported: b.exe", "old name", "", "software", "Ana", user="ana")
        team.add("old.user", True)
        write(os.path.join(self.old, "_auth", "certificate.pem"), "old")
        write(os.path.join(self.old, "_auth", "certificate-key.pem"), "old")
        write(os.path.join(self.old, "_auth", "sessions.json"), {"x": 1})
        write(os.path.join(self.old, "_ai", "evidence", "old1.json"), {"n": 1})
        for _ in range(3):
            decision.retrain()
        store.ROOT = self.new
        store._cache.clear()
        for cid in ("same", "new1"):
            self.case(cid, "drive", "Ben")
        known.name("leak|b.exe", "Memory leak reported: b.exe", "new name", "", "software", "Ben", user="ben")
        team.add("new.user", True)
        write(os.path.join(self.new, "_auth", "certificate.pem"), "new")
        decision.retrain()

    def test_what_is_missing_comes_and_nothing_is_replaced(self):
        self.both()
        before, v = prints(self.new), decision.version()
        self.assertEqual(len(self.start()), 1)
        self.assertEqual(self.answers(), {("same", "drive", "Ben"), ("new1", "drive", "Ben"), ("old1", "software", "Ana"), ("old2", "software", "Ana")})
        self.assertEqual({c["id"] for c in store.list_cases()}, {"same", "new1", "old1", "old2"})
        self.assertEqual({e["key"]: e["name"] for e in known.book()}, {"leak|game.exe": "RADAR pre-leak", "leak|b.exe": "new name"})
        after = prints(self.new)
        lists = {os.path.join("_ai", n) for n in data.LISTS}
        self.assertEqual({k: x for k, x in after.items() if k in before and k not in lists}, {k: x for k, x in before.items() if k not in lists})
        self.assertEqual([p["user"] for p in team.people()], ["new.user"])                 # nobody taken off the list comes back
        self.assertFalse(os.path.exists(os.path.join(self.new, "_auth", "certificate-key.pem")))      # not one half of a pair
        self.assertFalse(os.path.exists(os.path.join(self.new, "_auth", "sessions.json")))
        self.assertTrue(os.path.isfile(os.path.join(self.new, "_ai", "evidence", "old1.json")))
        self.assertEqual(decision.version(), v)                                            # the model in use stays ...
        self.assertEqual(sorted(os.listdir(decision.models_dir())), ["index.json", "v1.json"])      # (with no version of the other's among its own)
        self.assertEqual(decision.pending(), 2)
        decision.retrain()
        cur = ml.versions(decision.models_dir())["versions"][-1]
        self.assertEqual(cur["gold"], 4)                                                   # ... and learns from what came
        self.assertEqual(self.start(), [])

    def test_a_list_that_cannot_be_read_stops_it_before_it_begins(self):
        for place in (self.old, self.new):
            self.both()
            write(os.path.join(place, "_ai", "library.json"), "{ half")
            before = prints(self.new)
            with self.assertRaises(data.Problem) as e:
                self.start()
            self.assertIn("library.json cannot be read", str(e.exception))
            self.assertEqual(prints(self.new), before)
            shutil.rmtree(self.old)
            shutil.rmtree(self.to)
            store.ROOT = self.old
            store._cache.clear()

    def test_settings_there_are_not_replaced(self):
        write(os.path.join(self.here, "lens_host.json"), {"port": 9001})
        write(os.path.join(self.here, "lens_ai.json"), {"backend": "cli"})
        write(os.path.join(self.to, "lens_host.json"), {"port": 9002})
        self.start()
        self.assertEqual((host.config()["port"], ai.settings()["backend"]), (9002, "cli"))


class TestWithIt(Places):
    def test_a_worker_reads_the_same_settings(self):
        self.start()
        write(os.path.join(self.to, "lens_config.json"), {"highlight_vendor": "Other"})
        into = os.path.join(self.new, "_new", "x")
        os.makedirs(into)
        p = work._start({"do": "analyse", "paths": [], "demo": True, "into": into, "at": store.stamp()})
        out = [json.loads(x) for x in p.stdout.read().decode("utf-8").splitlines()]
        p.wait(60)
        p.stdout.close()
        self.assertEqual(out[-1]["step"], "done", out[-1])
        self.assertEqual(read(os.path.join(into, "result.json"))["highlight_vendor"], "Other")

    def test_a_copy_for_every_day_for_one_person_too(self):
        self.start()
        self.assertEqual(host.daily(), "")                                 # nothing learned yet: nothing to copy
        self.case("a")
        also = os.path.join(self.to, "second")
        got = host.daily(also)
        self.assertEqual((os.path.dirname(got), len(os.listdir(also))), (also, 1))
        with zipfile.ZipFile(os.path.join(self.new, "_backup", os.listdir(os.path.join(self.new, "_backup"))[0])) as z:
            self.assertIn("_ai/library.json", z.namelist())
        self.assertEqual(host.daily(also), "")                             # one a day
        self.assertEqual(len(os.listdir(also)), 1)

    def test_a_relative_certificate_is_looked_for_beside_the_settings(self):
        self.start()
        for n in ("c.pem", "k.pem"):
            write(os.path.join(self.to, n), "x")
        with mock.patch.object(host, "_look", return_value={}):
            c = host.certificate({"certificate": "c.pem", "key": "k.pem"})
        self.assertEqual((c["cert"], c["key"]), (os.path.join(self.to, "c.pem"), os.path.join(self.to, "k.pem")))

    def test_the_proxy_inside_the_program_is_told(self):
        self.start()
        inside, beside = os.path.join(self.here, "proxy", "opencode-openai-shim"), os.path.join(os.path.dirname(self.here), "proxy")
        for at, told in ((inside, True), (beside, False), (None, False)):
            with mock.patch.object(ai, "_proxy", return_value={"folder": at}):
                self.assertEqual(data.proxy_inside(), at if told else "")
                self.assertEqual("take it along" in data.lines(), told)
        self.assertIn(self.to, data.lines())

    def test_windows_is_told_where_the_data_is(self):
        self.start()
        self.assertIn(f"--data {self.to} host --no-browser", pc.task_xml("S-1-5-21|x"))
        with mock.patch.object(data, "usual", return_value=self.to):       # the usual place of this Windows user needs no word
            self.assertNotIn("--data", pc.task_xml("S-1-5-21|x"))
            self.assertEqual(pc._data(True), ["--data", self.to])          # but for a window that can be another user's
        with mock.patch.dict(os.environ, {"OneDrive": os.path.dirname(self.to)}):
            self.assertIn("is in OneDrive", pc.folder(self.to)[1])

    def test_the_usual_place_is_the_users_own_folder(self):
        with mock.patch.dict(os.environ, {data.OWN: ""}):
            self.assertEqual(data.folder(), os.path.join(os.path.expanduser("~"), "LENS-data"))
        with mock.patch.dict(os.environ, {data.OWN: f' "{self.to}" '}):    # as somebody types it into Windows
            self.assertEqual(data.folder(), self.to)


class TestForReal(unittest.TestCase):
    """The program itself, unpacked, used, deleted and unpacked again."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.app, self.to = os.path.join(tmp.name, "wela-app"), os.path.join(tmp.name, "my data")

    def unpack(self):
        shutil.rmtree(self.app, ignore_errors=True)
        os.makedirs(self.app)
        shutil.copy(os.path.join(PROGRAM, "run_lens.py"), self.app)
        for d in ("lens", "web"):
            shutil.copytree(os.path.join(PROGRAM, d), os.path.join(self.app, d), ignore=shutil.ignore_patterns("__pycache__"))

    def lens(self, *args, **env):
        return subprocess.run([sys.executable, "-B", "run_lens.py", *args], cwd=self.app, capture_output=True, text=True, encoding="utf-8", timeout=60,
                              env={**{k: v for k, v in os.environ.items() if k != data.OWN}, "PYTHONIOENCODING": "utf-8", **env})

    def test_delete_unpack_start(self):
        self.unpack()
        write(os.path.join(self.app, "cases", "_ai", "library.json"), [{"case": "a", "cycle": "T1", "cause": "drive"}])
        write(os.path.join(self.app, "cases", "a", "result.json"), {"id": "a"})
        p = self.lens("--data", self.to, "backup", "--all")
        self.assertEqual((p.returncode, "are now in " + self.to in p.stdout), (0, True), p.stdout + p.stderr)
        self.unpack()                                                      # the new version
        for how in (("--data", self.to, "backup"), ("backup",)):
            p = self.lens(*how, **({} if "--data" in how else {data.OWN: self.to}))
            self.assertEqual((p.returncode, "are now in" in p.stdout), (0, False), p.stdout + p.stderr)
            with zipfile.ZipFile(p.stdout.strip()) as z:
                self.assertEqual(json.loads(z.read("_ai/library.json"))[0]["cause"], "drive")
        self.assertFalse(os.path.exists(os.path.join(self.app, "cases")))

    def test_two_starts_use_one_lens(self):
        self.unpack()
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        first = subprocess.Popen([sys.executable, "-B", "run_lens.py", "--data", self.to, "serve", "--no-browser", "--port", str(port)], cwd=self.app,
                                 stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, encoding="utf-8", env={**os.environ, "PYTHONUNBUFFERED": "1"})
        try:
            said = "".join(first.stdout.readline() for _ in range(5))
            self.assertIn(self.to, said)
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/health", timeout=10) as r:
                self.assertTrue(json.load(r)["ok"])
            p = self.lens("--data", self.to, "serve", "--no-browser", "--port", str(port))
            self.assertEqual(p.returncode, 1)
            self.assertIn(f"LENS runs already: http://127.0.0.1:{port}/", p.stderr)
        finally:
            first.kill()
            first.communicate()

    def test_the_demo_logs_need_no_data_folder(self):
        self.unpack()
        p = self.lens("demo", os.path.join(self.app, "logs"), **{data.OWN: self.to})
        self.assertEqual((p.returncode, os.path.exists(self.to)), (0, False), p.stderr)


if __name__ == "__main__":
    unittest.main()
