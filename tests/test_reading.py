"""Reading .evtx logs through Windows' wevtutil (here a stand-in, tests/fake_wevtutil.py): the events first and Windows' words
for them later, damaged logs, other languages, stopping, and a case that is deleted or analysed again meanwhile.
Run with:  python -m unittest discover -s tests -v"""
import os
import sys
import tempfile
import time
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

import winsim  # noqa: E402
from lens import auth, brief, messages, parser, report, server, store  # noqa: E402

auth.ENABLED = False


def verdicts(r):
    return [(x["id"], x["type"], x["subtype"], x["time"], x["confidence"], x["drive"]["state"]) for x in r["items"]]


class Reading(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.folder = tempfile.mkdtemp()
        pc = winsim.PC(31, lang="ko", tz_h=9).live(20)
        cls.events = pc.numbered()
        by = {"System": [], winsim.STP: []}
        for e in cls.events:
            by[e.channel].append(e)
        cls.paths = []
        for name, channel in (("System", "System"), ("Storport", winsim.STP)):
            for end in ("evtx", "xml"):
                p = os.path.join(cls.folder, f"{name}.{end}")
                winsim.xml(by[channel], p, messages=True)
                if end == "evtx":
                    cls.paths.append(p)
        cls.system = by["System"]

    def setUp(self):
        self.root, store.ROOT = store.ROOT, tempfile.mkdtemp()
        self.log = os.path.join(store.ROOT, "calls.txt")
        patches = [mock.patch.object(parser, "WINDOWS", True), mock.patch.dict(os.environ, {"FAKE_LOG": self.log}),
                   mock.patch.object(parser, "_tool", lambda: [sys.executable, os.path.join(HERE, "fake_wevtutil.py")]),
                   mock.patch.object(parser, "_parse_evtx_powershell", side_effect=RuntimeError("no PowerShell here"))]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)

    def tearDown(self):
        for cid in list(messages._run):
            messages.stop(cid)
        store.ROOT = self.root

    def calls(self, what="qe"):
        with open(self.log, encoding="utf-8") as fh:
            return [x.strip() for x in fh if x.startswith(what)]

    def finish(self, cid, seconds=30):
        until = time.time() + seconds
        while messages.start(cid)["state"] == "reading":
            self.assertLess(time.time(), until, "the messages were not read in time")
            time.sleep(0.02)
        return messages.state(cid)

    # ---- the events first
    def test_a_case_does_not_wait_for_windows_words(self):
        r = server.run_analysis(self.paths, "claim")
        self.assertEqual({c.split("/f:")[1].split()[0] for c in self.calls()}, {"xml"})     # nothing was worded yet
        self.assertEqual(r["event_count"], len(self.events))
        same = server.run_analysis([p.replace(".evtx", ".xml") for p in self.paths], "as xml")
        self.assertEqual(verdicts(r), verdicts(same))          # the words change no verdict
        self.assertEqual(messages.state(same["id"]), {"state": "none"})      # an XML export brings its own
        cid = r["id"]
        self.assertEqual(messages.state(cid)["state"], "todo")
        self.assertFalse(any(e.get("msg") for e in store.events_around(cid, 50, 50)))

        done = self.finish(cid)
        self.assertEqual((done["state"], done["added"]), ("done", len(self.events)))
        evs = store.events_around(cid, 0, len(self.events))
        self.assertEqual([e["msg"] for e in evs], [f"{e['provider']} says {e['eid']}" for e in evs])
        self.assertEqual({x["m"] for x in store.event_ids(cid) if x["e"] == 41}, {f"{winsim.KP} says 41"})
        self.assertTrue(store.find_events(cid, text="Kernel-Power says 41"))        # and a search finds them
        self.assertEqual([e["idx"] for e in evs], list(range(len(evs))))

    def test_text_in_any_language_arrives_whole(self):
        r = server.run_analysis(self.paths, "claim")
        kinds = {e["data"]["param5"] for e in store.events_around(r["id"], 0, 10 ** 6) if e["eid"] == 1074}
        self.assertEqual(kinds, set(winsim.WORDS["ko"]))

    def test_a_wevtutil_that_does_not_know_uni(self):
        with mock.patch.dict(os.environ, {"FAKE_NO_UNI": "1"}):
            events, sources, _ = parser.load(self.paths)
        self.assertEqual((len(events), [s["error"] for s in sources]), (len(self.events), [None, None]))

    def test_an_event_opened_first_gets_its_words_at_once(self):
        cid = server.run_analysis(self.paths, "claim")["id"]
        e = next(x for x in store.events_around(cid, 0, 10 ** 6) if x["eid"] == 41)
        self.assertEqual(messages.one(cid, e), f"{winsim.KP} says 41")
        self.assertIn(f"/q:*[System[(EventRecordID={e['rid']})]]", self.calls()[-1])
        self.assertIsNone(messages.one(cid, {**e, "source": "Elsewhere.evtx"}))

    def test_progress_only_goes_forward(self):
        seen = []
        events, sources, _ = parser.load(self.paths, lambda step, **i: seen.append(i))
        self.assertEqual([s["file"] for s in sources], ["System.evtx", "Storport.evtx"])       # the order they were given in
        self.assertEqual([x["all"] for x in seen], sorted(x["all"] for x in seen))
        self.assertEqual((seen[-1]["all"], seen[-1]["events"]), (1.0, len(events)))

    # ---- what can go wrong
    def test_a_damaged_log_keeps_what_was_read(self):
        bad = self.system[400].rid
        with mock.patch.dict(os.environ, {"FAKE_BAD": f"xml:{bad}"}):
            r = server.run_analysis(self.paths[:1], "claim")
        self.assertEqual(r["event_count"], 400)
        cut = r["integrity"]["cut_files"][0]
        self.assertEqual((cut["file"], cut["cut"], cut["events"]), ("System.evtx", "The event log file is corrupted.", 400))
        self.assertEqual(cut["until"][:19], winsim.z(self.system[399].ts)[:19])
        self.assertEqual(r["integrity"]["unreadable_files"], [])

    def test_a_log_that_cannot_be_read_at_all(self):
        with mock.patch.dict(os.environ, {"FAKE_BAD": f"xml:{self.system[0].rid}"}):
            with self.assertRaises(ValueError) as why:
                server.run_analysis(self.paths[:1], "claim")
        self.assertIn("The event log file is corrupted", str(why.exception))

    def cut(self, at, tail="", name="System.xml"):
        """An XML export of the System log that ends (or is damaged) inside its event number `at`."""
        with open(os.path.join(self.folder, "System.xml"), encoding="utf-8") as fh:
            whole = fh.read()
        i = -1
        for _ in range(at + 1):
            i = whole.index("<Event ", i + 1)
        path = os.path.join(tempfile.mkdtemp(), name)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(whole[:i + 60] + (tail + whole[i + 60:] if tail else ""))
        return path

    def test_an_xml_export_that_was_cut_short(self):
        """A copy that stopped part way, or a damaged one: everything before that place is read, and the report says so."""
        whole = server.run_analysis([os.path.join(self.folder, "System.xml")], "whole")
        for name, tail in (("cut short", ""), ("damaged part way", "<<")):
            with self.subTest(name):
                r = server.run_analysis([self.cut(400, tail)], "claim")
                self.assertEqual(r["event_count"], 400)
                cut = r["integrity"]["cut_files"][0]
                self.assertEqual((cut["file"], cut["events"], cut["until"][:19]), ("System.xml", 400, winsim.z(self.system[399].ts)[:19]))
                self.assertEqual(r["integrity"]["unreadable_files"], [])
                n = len(r["items"]) - 2                        # what came before is judged as in the whole log
                self.assertGreater(n, 3)
                self.assertEqual(verdicts(r)[:n], verdicts(whole)[:n])
                self.assertIn("System.xml is damaged or cut short: 400 events of it could be read, up to ", report.to_html(r).decode())
                self.assertIn("Could not be read in full: System.xml", str(brief.case(r)))
        self.assertFalse(whole["integrity"]["cut_files"])

    def test_an_xml_file_that_is_no_log(self):
        for name, text in (("cut inside its first event", self.cut(0)), ("another file", "<html><p>no log"), ("empty", ""), ("not XML", "PK\x03\x04 zip")):
            with self.subTest(name):
                path = text
                if name[:3] != "cut":
                    path = os.path.join(tempfile.mkdtemp(), "System.xml")
                    with open(path, "w", encoding="utf-8") as fh:
                        fh.write(text)
                with self.assertRaises(ValueError):
                    server.run_analysis([path], "claim")
        self.assertEqual(store.list_cases(), [])

    def test_words_go_on_after_one_windows_does_not_have(self):
        cid, bad = server.run_analysis(self.paths, "claim")["id"], self.system[300]
        with mock.patch.dict(os.environ, {"FAKE_BAD": f"RenderedXml:{bad.rid}"}):
            self.assertEqual(self.finish(cid)["state"], "done")
        silent = [e for e in store.events_around(cid, 0, 10 ** 6) if not e.get("msg")]
        self.assertEqual([(e["rid"], e["channel"]) for e in silent], [(bad.rid, "System")])

    def test_stopping_does_not_wait_for_windows(self):
        job = server.Job()

        def stop_in_the_first_log(step, **info):
            if info.get("events"):
                job.cancel()
            job(step, **info)
        t = time.time()
        with self.assertRaises(server.Cancelled):
            server.run_analysis(self.paths, "stopped", None, stop_in_the_first_log)
        self.assertLess(time.time() - t, 10)
        self.assertEqual(store.list_cases(), [])

    def test_a_case_deleted_or_closed_meanwhile(self):
        with mock.patch.dict(os.environ, {"FAKE_WAIT_MS": "3"}):
            a, b = (server.run_analysis(self.paths, n)["id"] for n in "ab")
            self.assertEqual((messages.start(a)["state"], messages.start(b)["state"]), ("reading", "reading"))
            messages.stop(b)               # waiting for its turn behind a
            messages.stop(a)               # in the middle of a log
            self.assertEqual(messages._run, {})
            store.delete(a)
            self.assertFalse(os.path.exists(os.path.join(store.ROOT, a)))
        self.assertEqual(messages.state(b)["state"], "todo")          # as when LENS was closed: it starts again
        self.assertEqual(self.finish(b)["state"], "done")

    def test_analysed_again_the_words_stay(self):
        r = server.run_analysis(self.paths, "claim")
        self.finish(r["id"])
        n = len(self.calls())
        server.run_analysis(self.paths, "claim", case_id=r["id"])
        self.assertEqual(messages.state(r["id"])["state"], "done")
        self.assertTrue(all(e.get("msg") for e in store.events_around(r["id"], 0, 10 ** 6)))
        self.assertEqual({c.split("/f:")[1].split()[0] for c in self.calls()[n:]}, {"xml"})

    def test_output_in_every_encoding(self):
        text = "<Events>다시 시작 é</Events>"
        for name, raw in (("utf-16 with its mark", b"\xff\xfe" + text.encode("utf-16-le")), ("utf-16", text.encode("utf-16-le")),
                          ("utf-8", text.encode("utf-8"))):
            with self.subTest(name):         # cut at every place, also inside a character
                for k in range(2, len(raw) - 1):
                    self.assertEqual("".join(parser._decoded([raw[:k], raw[k:]])).lstrip("\ufeff"), text)
        with mock.patch("locale.getpreferredencoding", return_value="cp949"):      # an old console: the PC's code page
            raw = text.replace(" é", "").encode("cp949")
            for k in range(1, len(raw) - 1):
                self.assertEqual("".join(parser._decoded([raw[:k], raw[k:]])), text.replace(" é", ""))


if __name__ == "__main__":
    unittest.main()
