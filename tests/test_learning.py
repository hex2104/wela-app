"""How LENS learns unknown event types (lens/learning.py) and how its model learns from engineers (lens/decision.py).
The PCs here are simulated (tests/winsim.py) and the AI is a stand-in (tests/fake_proxy.py): this shows that the loop does
what it is meant to, not how good CodeMate's answers are.
Run with:  python -m unittest discover -s tests -v"""
import json
import math
import os
import random
import sys
import tempfile
import time
import unittest
from collections import Counter

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from lens import ai, catalog, decision, demo, engine, learning, ml, proxy, server, store  # noqa: E402
from lens.models import Event  # noqa: E402
import winsim  # noqa: E402
from fake_proxy import FakeProxy  # noqa: E402

FILTER, AGENT = "Contoso-NtfsGuard", "Contoso-Update-Agent"      # made up: LENS has no rule for either


def pc_logs(seed: int, folder: str, name: str = "", sign: float = 0.85, chatter: float = 120) -> str:
    """A simulated PC's System log. Before `sign` of its hard shutdowns the filter driver logs an error; the agent logs one
    about every `chatter` seconds whatever happens."""
    pc = winsim.PC(seed=seed, stops={"shutdown": 5, "restart": 5, "power": 4, "button": 2}).live(26)
    r, more = random.Random(seed), []

    def add(ts, prov, eid):
        more.append(Event(time=winsim.utc(ts), channel="System", provider=prov, eid=eid, rid=None, level=2, computer="SIM-PC",
                          data={"param1": "x"}))
    on = pc.events[0].ts
    for t in pc.truth:
        if t["type"] == "hard" and r.random() < sign:
            add(t["off"] - r.uniform(8, 45), FILTER, 500)
        at = on + r.expovariate(1 / chatter)
        while at < t["off"]:
            add(at, AGENT, 42)
            at += r.expovariate(1 / chatter)
        on = t["on"]
    pc.events = sorted(pc.events + more, key=lambda e: e.ts)
    for e in pc.events:
        e.computer = name or f"SIM-PC-{seed}"
    path = os.path.join(folder, f"pc{seed}{name}.xml")
    winsim.xml(pc.numbered(), path, messages=True)
    return path


class Store(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.saved = (store.ROOT, ai.SETTINGS, learning.AUTO)
        learning.AUTO = False
        store.ROOT, ai.SETTINGS = os.path.join(self.tmp.name, "cases"), os.path.join(self.tmp.name, "lens_ai.json")

    def tearDown(self):
        store.ROOT, ai.SETTINGS, learning.AUTO = self.saved
        self.tmp.cleanup()

    def case(self, seed, **kw):
        r = server.run_analysis([pc_logs(seed, self.tmp.name, **kw)], f"PC {seed}")
        learning.observe(r["id"], r)
        return r

    def answer(self, prov, eid, n=2, **say):
        for _ in range(n):
            out = learning.add_answer({"log": "s", "provider": prov, "eid": eid},
                                      {"title": "T", "meaning": "M", "category": "storage", "severity": "error", "drive_related": True,
                                       "confidence": 0.8, **say}, "test", f"{prov} disk")
        return out


class TestTheTest(unittest.TestCase):
    """The statistics, against their own definition."""

    def chance(self, n1, n0, k):
        """(windows before failures that hold the event, how likely that is) when it has nothing to do with failures."""
        lo, hi = max(0, k - n0), min(n1, k)
        w = {a: math.comb(n1, a) * math.comb(n0, k - a) for a in range(lo, hi + 1)}
        return [(a, v / sum(w.values())) for a, v in w.items()]

    def test_without_a_link_the_evidence_is_one_on_average(self):
        for n1, n0, k in ((3, 20, 4), (6, 40, 12), (1, 9, 1), (10, 10, 10)):
            for odds in learning.ODDS:
                self.assertAlmostEqual(sum(p * math.exp(learning.log_lr(a, n1, k - a, n0, odds)) for a, p in self.chance(n1, n0, k)), 1, 9)
            self.assertLessEqual(sum(p * learning.e_values([(a, n1, k - a, n0)])[0] for a, p in self.chance(n1, n0, k)), 1 + 1e-9)

    def test_a_table_that_can_only_be_one_way_says_nothing(self):
        for t in ((0, 5, 0, 20), (5, 5, 20, 20), (3, 5, 0, 0), (0, 0, 4, 9)):
            self.assertEqual(learning.log_lr(*t, 10), 0)
        self.assertEqual(learning.log_lr(3, 4, 0, 40, 10) > 5, True)

    def test_many_types_at_once_need_more(self):
        self.assertEqual(learning.enough({"a": 25}, 1), {"a"})
        self.assertEqual(learning.enough({"a": 25}, 10), set())           # one of ten looked at: 200 is needed
        self.assertEqual(learning.enough({"a": 150, "b": 120, "c": 1}, 10), {"a", "b"})   # two together: 100 each

    def test_two_answers_have_to_agree(self):
        v = {"title": "x", "category": "storage", "severity": "error", "drive_related": True, "confidence": 0.9}
        self.assertFalse(learning.merge([v])["agree"])
        got = learning.merge([v, {**v, "severity": "warning", "confidence": 0.5, "title": "y"}])
        self.assertEqual((got["agree"], got["severity"], got["title"], got["drive_related"]), (True, "warning", "x", True))   # the milder one
        app = {**v, "category": "app", "drive_related": False}
        self.assertFalse(learning.merge([v, app])["agree"])
        self.assertEqual(learning.merge([v, app, app])["group"], "software")
        self.assertFalse(learning.merge([v, app, {**v, "severity": "info"}])["agree"])      # three different ones


class TestEvidence(Store):
    def test_what_is_counted_is_what_was_logged(self):
        r = self.case(1)
        ev = learning.observe(r["id"])
        kinds = Counter(k for _, k, _ in ev["units"])
        self.assertEqual(kinds["F"], sum(1 for x in r["items"] if x["type"] == "hard" and x["off_ts"]))
        self.assertEqual(kinds["S"], sum(1 for x in r["items"] if x["type"] in ("shutdown", "restart") and x["off_ts"]))
        t = ev["types"]["contoso-ntfsguard|500"]
        self.assertTrue(t["near"])
        self.assertTrue(all(ev["units"][i][1] == "F" for i in t["near"]), t)
        self.assertNotIn("SIM-PC", json.dumps(ev))                        # the PC's name is not kept
        self.assertFalse(any(k.startswith(("eventlog|", "microsoft-windows-kernel-power|")) for k in ev["types"]))   # LENS's own

    def test_the_last_event_is_no_sign_for_being_the_last(self):
        """Without a 6008 the time a PC went off is its last event: a chatty event would come "right before" most failures."""
        events = [Event(time=winsim.utc(1_770_000_000 + s), channel="System", provider=AGENT, eid=42, rid=None, level=2, computer="A", data={})
                  for s in range(0, 7200, 600)]
        r = {"computer": "A", "items": [{"id": "T1", "type": "hard", "off_ts": events[-1].ts, "off_basis": "last_event", "boot_ts": events[-1].ts + 60}]}
        w = learning._windows(r, 60, 900)[0]
        self.assertLess(w["to"], events[-1].ts)
        r["items"][0]["heartbeat_ts"] = events[-1].ts - 20                # with one, the window hangs on no event at all
        self.assertEqual(learning._windows(r, 60, 900)[0]["to"], events[-1].ts + 40)
        r["items"][0]["heartbeat_ts"] = events[-1].ts - 4000              # one that stopped long before is none
        self.assertLess(learning._windows(r, 60, 900)[0]["to"], events[-1].ts)

    def test_the_same_logs_twice_count_once(self):
        a = self.case(1)
        one = learning.count(learning.pool(), "contoso-ntfsguard|500", "near")
        b = server.run_analysis([os.path.join(self.tmp.name, "pc1.xml")], "again")
        learning.observe(b["id"], b)
        self.assertNotEqual(a["id"], b["id"])
        self.assertEqual(learning.count(learning.pool(), "contoso-ntfsguard|500", "near"), one)

    def test_it_stays_when_the_case_is_deleted_and_the_demo_teaches_nothing(self):
        r = self.case(1)
        before = learning.count(learning.pool(), "contoso-ntfsguard|500", "near")
        store.delete(r["id"])
        self.assertEqual(learning.count(learning.pool(), "contoso-ntfsguard|500", "near"), before)
        d = server.run_analysis(demo.build(os.path.join(store.ROOT, "_demo_logs")), "Demo case")
        self.assertIsNone(learning.observe(d["id"], d))
        self.assertFalse(os.path.exists(os.path.join(learning._evidence_dir(), d["id"] + ".json")))


class TestStanding(Store):
    def status(self, prov, eid):
        r = next(x for x in learning.rows() if x["provider"] == prov and x["eid"] == eid)
        return r["status"], r["why"]

    def test_the_logs_decide_whether_a_type_counts(self):
        self.case(1, sign=1)
        self.answer(FILTER, 500)
        self.answer(AGENT, 42)
        st, why = self.status(FILTER, 500)
        self.assertEqual(st, "trial")                                     # strong, but one PC
        self.assertRegex(why, r"^Before \d+ of \d+ hard shutdowns, and 0 of \d+ times the PC ran normally\..*one PC only")
        self.assertFalse(any(e[0] == FILTER for e in catalog.load_config()["storage_events"]))
        for seed in range(2, 7):
            self.case(seed)
        learning.settle()
        self.assertEqual(self.status(FILTER, 500)[0], "active")
        self.assertEqual(self.status(AGENT, 42)[0], "routine")            # the AI called both a drive error: the logs differ
        cfg = catalog.load_config()
        self.assertTrue(any(e[0] == FILTER for e in cfg["storage_events"]))
        self.assertFalse(any(e[0] == AGENT for e in cfg["storage_events"]))
        # and the loop closes: the next analysis of a PC uses it
        r = server.run_analysis([os.path.join(self.tmp.name, "pc1.xml")], "again")
        seen = [x for x in r["items"] if x["type"] == "hard" and any(e["provider"] == FILTER for e in (x["drive"]["before"] or {}).get("events") or [])]
        self.assertTrue(seen)
        self.assertTrue(all(x["drive"]["before"]["drive_state"] == "warning" for x in seen))      # a warning at most

    def test_an_engineer_has_the_last_word(self):
        self.case(1)
        self.answer(FILTER, 500)
        self.assertEqual(learning.decide(FILTER, 500, "active", "Ana")["status"], "active")
        learning.settle()
        self.assertEqual(self.status(FILTER, 500), ("active", "Counted by Ana"))
        learning.decide(FILTER, 500, "rejected", "Ana")
        for seed in range(2, 7):
            self.case(seed)
        learning.settle()
        self.assertEqual(self.status(FILTER, 500)[0], "rejected")         # whatever the logs say since
        learning.decide(FILTER, 500, "auto")
        self.assertEqual(self.status(FILTER, 500)[0], "active")           # handed back to them
        with self.assertRaises(ValueError):
            learning.decide(FILTER, 501, "active")
        with self.assertRaises(ValueError):
            learning.decide(FILTER, 500, "maybe")

    def test_what_the_ai_calls_harmless_is_shown_when_the_logs_say_otherwise(self):
        for seed in range(1, 7):
            self.case(seed)
        self.answer(FILTER, 500, severity="info", drive_related=False)
        st, why = self.status(FILTER, 500)
        self.assertEqual(st, "noted")
        self.assertIn("the logs do not", why)
        self.assertTrue(decision.public_type(learning.rows()[0])["ask"])
        got = learning.decide(FILTER, 500, "active", "Ana")
        self.assertEqual((got["status"], got["severity"]), ("active", "warning"))

    def test_a_drive_event_has_to_speak_of_a_drive(self):
        for seed in range(1, 7):
            self.case(seed)
        for _ in range(2):
            learning.add_answer({"log": "s", "provider": "Contoso-Thing", "eid": 7}, {"title": "T", "category": "storage", "severity": "error",
                                "drive_related": True}, "test", "Contoso-Thing something went wrong")
        self.assertFalse(learning.rows()[0]["names_drive"])
        for text, is_drive in (("The driver detected a controller error on \\Device\\Harddisk0", True), ("디스크 오류", True), ("Printer jammed", False)):
            self.assertEqual(learning.names_a_drive(text), is_drive)

    def test_one_that_an_earlier_lens_learned_is_watched_again(self):
        learning.write_json(catalog.learned_path(), [{"provider": FILTER, "eid": 500, "log": "s", "title": "Old", "meaning": "m",
                            "category": "storage", "severity": "error", "drive_related": True, "status": "active", "time": "2026-12-01T00:00:00+00:00"}])
        self.assertFalse(any(e[0] == FILTER for e in catalog.load_config()["storage_events"]))
        learning.settle()
        self.assertEqual(self.status(FILTER, 500)[0], "trial")


class TestLoop(Store):
    """The loop in the background, asking the stand-in AI through the proxy."""

    def setUp(self):
        super().setUp()
        folder = os.path.join(self.tmp.name, "proxy", "opencode-openai-shim")
        self.fake = FakeProxy(folder).start()
        proxy._pings.clear()
        ai.save_settings({"backend": "proxy", "proxy_folder": folder})
        self.assertTrue(ai.check()["ok"])
        learning.AUTO = True

    def tearDown(self):
        learning.AUTO = False
        self.wait()
        self.fake.stop()
        proxy._pings.clear()
        super().tearDown()

    def wait(self, s=30):
        end = time.time() + s
        while learning._thread is not None:
            self.assertLess(time.time(), end, "the loop never ended")
            time.sleep(0.02)

    def asked(self):
        return [c["prompt"] for c in self.fake.calls if "AN EVENT ID FROM" in c["prompt"]]

    def test_it_identifies_checks_and_uses_new_events_by_itself(self):
        runs = [server.run_analysis([pc_logs(s, self.tmp.name)], f"PC {s}") for s in range(1, 7)]
        self.assertEqual(learning.rows(), [])
        for r in runs:
            learning.wake(r["id"])
        self.wait()
        got = {(r["provider"], r["eid"]): r for r in learning.rows()}
        self.assertEqual({k: r["status"] for k, r in got.items()}[(FILTER, 500)], "active")
        self.assertEqual(got[(AGENT, 42)]["status"], "routine")
        self.assertEqual((got[(FILTER, 500)]["asked"], got[(AGENT, 42)]["asked"]), (2, 2))
        self.assertEqual(len(self.asked()), 4)                            # two each, once for all six cases
        self.assertEqual(sum("second, separate check" in p for p in self.asked()), 2)
        for p in self.asked():                                            # the AI is never told what LENS counted
            self.assertNotRegex(p, r"hard shutdown|ran normally")
            self.assertNotIn("SIM-PC", p)
        learning.wake(runs[0]["id"])
        self.wait()
        self.assertEqual(len(self.asked()), 4)                            # settled: not asked again

    def test_a_person_goes_first(self):
        r = server.run_analysis([pc_logs(1, self.tmp.name)], "PC 1")
        self.fake.set_modes("slow")                                       # an answer takes 30 s
        learning.wake(r["id"])
        for _ in range(500):
            if learning._busy.get("job") and self.fake.calls and "AN EVENT ID FROM" in self.fake.calls[-1]["prompt"]:
                break
            time.sleep(0.02)
        self.assertEqual(learning.state()["now"]["case"], r["id"])
        t0 = time.time()
        with learning.people_first():
            self.fake.set_modes("")
            out = ai.ask("What is event 41?", task="ask")
            self.assertTrue(out["ok"], out)
            self.assertLess(time.time() - t0, 6)
            n = len(self.asked())
            time.sleep(0.4)
            self.assertEqual(len(self.asked()), n)                        # and none starts meanwhile
        self.wait()
        self.assertEqual({x["asked"] for x in learning.rows()}, {2})      # the one stopped was asked again

    def test_paused_it_counts_but_asks_nothing(self):
        r = server.run_analysis([pc_logs(1, self.tmp.name)], "PC 1")
        self.assertTrue(learning.pause(True)["paused"])
        learning.wake(r["id"])
        self.wait()
        self.assertEqual(self.asked(), [])
        self.assertTrue(learning.pool())
        learning.pause(False)
        learning.wake(r["id"])
        self.wait()
        self.assertTrue(self.asked())

    def test_an_answer_it_cannot_read_is_given_up_on(self):
        r = server.run_analysis([pc_logs(1, self.tmp.name)], "PC 1")
        self.fake.set_modes("badjson")
        learning.wake(r["id"])
        self.wait()
        self.assertEqual(learning.rows(), [])
        self.assertEqual(len(self.asked()), 2 * learning.TRIES)
        learning.wake(r["id"])
        self.wait()
        self.assertEqual(len(self.asked()), 2 * learning.TRIES)


class TestModel(Store):
    """One correction teaches at once, without unlearning what was right."""

    def rows(self, n, cause, f, case="A", **kw):
        return [{"f": {"bias": 1.0, **{k: 1.0 for k in f}, f"x{i % 2}": 1.0}, "features": {"bias": 1.0, **{k: 1.0 for k in f}, f"x{i % 2}": 1.0}, "w": 1.0,
                 "sure": 1.0, "rules": cause, "cause": cause, "reviewer": None, "case": case, **kw} for i in range(n)]

    def test_an_answer_reaches_the_power_cycles_like_it(self):
        silver = self.rows(30, "power", ("asleep", "cold", "s1")) + self.rows(30, "power", ("awake", "warm", "s2"))
        gold = [{**x, "cause": "drive"} for x in self.rows(2, "power", ("asleep", "cold", "s1"))]
        m = ml.train(decision.examples(silver, gold))
        self.assertEqual({m.top(x["f"])[0] for x in silver[:30]}, {"drive"})
        self.assertEqual({m.top(x["f"])[0] for x in silver[30:]}, {"power"})     # and not those that are not

    def test_how_far_a_voice_is_trusted_comes_from_the_answers(self):
        start = decision.trust([])
        self.assertAlmostEqual(start["rules"]["power"]["power"], 0.85)
        wrong = [{"cause": "drive", "rules": "power", "reviewer": "drive"}] * 30
        got = decision.trust(wrong)
        self.assertGreater(got["rules"]["power"]["drive"], 0.7)            # "power" of the rules is now often the drive
        self.assertGreater(got["reviewer"]["drive"]["drive"], start["reviewer"]["drive"]["drive"])

    def test_an_answer_that_corrects_the_model_retrains_it_at_once(self):
        r = self.case(1)
        decision.ensure_model()
        hard = next(x for x in r["items"] if x["type"] == "hard")
        rule = decision.rule_cause(hard)
        decision.confirm(r["id"], r, hard["id"], rule)
        self.assertFalse(decision.corrects(r["id"], hard["id"]))
        decision.confirm(r["id"], r, hard["id"], "software")
        self.assertTrue(decision.corrects(r["id"], hard["id"]))
        h = server.Handler.__new__(server.Handler)      # a request nobody is signed in for: the page's own word on who it is
        h.headers = {}
        out = h._confirm({"case": r["id"], "cycle": hard["id"], "cause": "software", "by": "Ana"})
        self.assertTrue(out["trained"]["promoted"], out["trained"])
        self.assertFalse(decision.corrects(r["id"], hard["id"]))

    def test_the_score_on_cases_it_has_not_seen(self):
        gold = self.rows(4, "drive", ("a",), "A") + self.rows(4, "drive", ("a",), "B")
        for e in gold:
            e["rules"] = "power"
        got = decision.unseen(self.rows(10, "power", ("b",), "C"), gold)
        self.assertEqual((got["n"], got["rules"], got["model"]), (8, 0, 8))
        self.assertIsNone(decision.unseen([], gold[:4]))                  # one case only: nothing it has not seen

    def test_the_demo_teaches_only_while_there_is_nothing_else(self):
        d = server.run_analysis(demo.build(os.path.join(store.ROOT, "_demo_logs")), "Demo case")
        self.assertEqual(len(decision.dataset()[0]), 17)
        decision.confirm(d["id"], d, "T5", "drive")
        r = self.case(1)
        silver, gold = decision.dataset()
        self.assertEqual((len(silver), gold), (sum(1 for x in r["items"] if x["type"] != "sleep"), []))

    def test_a_model_that_forgets_is_kept_aside(self):
        r = self.case(1)
        decision.ensure_model()
        for x in [x for x in r["items"] if x["type"] == "hard"][:3]:
            decision.confirm(r["id"], r, x["id"], decision.rule_cause(x))
        self.assertTrue(decision.retrain("good")["promoted"])
        train, ml.train = ml.train, lambda examples: ml.Model({"bias": [0, 0, 5, 0, 0]})   # says "user" to everything
        try:
            out = decision.retrain("bad")
        finally:
            ml.train = train
        self.assertFalse(out["promoted"])
        self.assertEqual(decision.model_card()["current"]["v"], 2)


if __name__ == "__main__":
    unittest.main()
