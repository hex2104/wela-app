"""What a reader sees of the events the AI cites - their names, never LENS's own tags E1, E2 ... - and that a log in which nothing failed is
asked about as one."""
import json
import os
import re
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.dirname(HERE), HERE]

import winsim  # noqa: E402
from lens import ai_tasks, brief, catalog, demo, engine, parser  # noqa: E402


def answer(technical, simple="s", events=("E1",)):
    return json.dumps({"verdict": "hard", "cause": "drive", "issue": "none", "confidence": 0.8, "reasons": [{"text": "x", "events": list(events)}],
                       "technical_summary": technical, "simple_summary": simple})


class TestNames(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with tempfile.TemporaryDirectory() as d:
            events, sources, _ = parser.load(demo.build(d))
        cls.r = engine.analyze(events, catalog.load_config(), sources)
        cls.it = next(x for x in cls.r["items"] if x["id"] == "T5")
        cls.q = ai_tasks.review(cls.r, "T5")
        cls.reset = [t for t, n in cls.q["names"].items() if n["eid"] == 129]

    def test_every_event_sent_has_its_name(self):
        for x in self.r["items"]:
            q = ai_tasks.review(self.r, x["id"])
            self.assertEqual(set(q["names"]), set(q["tags"]), x["id"])
            for t, n in q["names"].items():
                self.assertIn(f"{n['src']} {n['eid']}", q["tags"][t])
                self.assertTrue(n["name"], q["tags"][t])

    def test_tags_in_brackets_and_in_a_sentence(self):
        a, b = self.reset[:2]
        c = ai_tasks.check_review(answer(f"It was reset [{a}, {b}]. The last sign came after {b}, between E1 and E2.", events=[a]), self.q)
        self.assertEqual(set(c["refs"]), {a, b, "E1", "E2"})                 # also those no reason cites: they are real, not made up
        self.assertTrue(all(r["ok"] and r["idx"] is not None and r["name"] for r in c["refs"].values()))
        said = ai_tasks.in_words(c["technical"], c["refs"])
        self.assertIn("It was reset (stornvme 129). The last sign came after Reset to device (stornvme 129), between ", said)
        self.assertNotRegex(said, r"\bE\d")

    def test_a_tag_that_was_not_sent_stays_one_made_up(self):
        c = ai_tasks.check_review(answer("Seen [E999].", events=["E999"]), self.q)
        self.assertFalse(c["refs"]["E999"]["ok"])
        self.assertEqual((c["cited"], c["found"]), (1, 0))
        self.assertEqual(ai_tasks.in_words(c["technical"], c["refs"]), "Seen.")

    def test_what_only_looks_like_a_tag(self):
        text = "An E1.S drive, a PM9E1, a Xeon E5-2690, a Core I5-1240P and 0xE1."
        c = ai_tasks.check_review(answer(text), self.q)
        self.assertEqual(set(c["refs"]), {"E1"})                              # the one its reason cites
        self.assertEqual(c["technical"], text)
        self.assertEqual(ai_tasks.in_words(text, {**c["refs"], "E5": c["refs"]["E1"]}), text)

    def test_issues_and_past_cases_by_name(self):
        name = self.q["issues"]["I1"]["name"]
        c = ai_tasks.check_review(answer("It was I1, as in [P1].", "[I1]"), self.q)
        self.assertEqual((c["technical"], c["simple"]), (f"It was “{name}”, as in a past case.", f"“{name}”"))

    def test_a_review_from_before_is_read_again(self):
        a, b = self.reset[:2]
        c = ai_tasks.check_review(answer(f"Reset [{a}], then {b}.", events=[a]), self.q)
        old = {k: v for k, v in c.items() if k != "refs"}
        old["reasons"] = [{"text": r["text"], "events": [{**e, "idx": self.q["idx"].get(e["tag"])} for e in r["events"]]} for r in c["reasons"]]
        new = ai_tasks.read_again(old, self.it)
        self.assertEqual({t: (r["idx"], r["name"], r["eid"]) for t, r in new["refs"].items()}, {t: (r["idx"], r["name"], r["eid"]) for t, r in c["refs"].items()})
        self.assertNotIn("refs", old)
        old["reasons"][0]["events"][0]["idx"] = self.q["idx"]["E1"]           # the lists were numbered otherwise then: only what it kept is known
        self.assertEqual(set(ai_tasks.read_again(old, self.it)["refs"]), {a})
        self.assertIsNone(ai_tasks.read_again(None, self.it))

    def test_the_chat(self):
        ctx = ai_tasks.chat_context(self.r, "T5")
        refs = ai_tasks.check_refs(f"Reset [{self.reset[0]}] in [T5], after {self.reset[1]}; not E999.", ctx)
        self.assertEqual({t: (r["ok"], r.get("eid")) for t, r in refs.items()}, {self.reset[0]: (True, 129), self.reset[1]: (True, 129), "T5": (True, None)})

    def test_a_case_summary_has_no_event_tags(self):
        c = ai_tasks.check_summary(json.dumps({"technical": ["**A:** a reset [E5] in [T5], I2"], "simple": ["b [E1, E2]"]}), ai_tasks.summary(self.r))
        self.assertEqual(c["simple"], "- b")
        self.assertRegex(c["technical"], r"^- \*\*A:\*\* a reset in \[T5\], “[^”]+”$")


class TestNormal(unittest.TestCase):
    """LENS is for any log, also one in which nothing is wrong."""

    @staticmethod
    def pc(**stops):
        return engine.analyze(winsim.PC(7, stops=stops).live(9).numbered(), catalog.load_config())

    def test_a_case_in_which_nothing_failed(self):
        r = self.pc(shutdown=5, restart=3)
        self.assertTrue(brief.normal(r))
        asked = ai_tasks.summary(r)["prompt"]
        self.assertIn("No power cycle of this case failed", asked)
        for x in ("pattern behind the failures", "went wrong", "HARD AND UNDETERMINED"):
            self.assertNotIn(x, asked)

    def test_a_case_with_a_failure_is_asked_about_as_before(self):
        r = self.pc(shutdown=3, power=3)
        self.assertFalse(brief.normal(r))
        asked = ai_tasks.summary(r)["prompt"]
        self.assertIn("pattern behind the failures", asked)
        self.assertNotIn("No power cycle of this case failed", asked)

    def test_not_said_of_a_log_that_cannot_show_it(self):
        r = self.pc(shutdown=5, restart=3)
        self.assertFalse(brief.normal({**r, "integrity": {**r["integrity"], "filtered": True}}))
        self.assertFalse(brief.normal({**r, "items": r["items"][:1]}))        # one start, no stop
        self.assertFalse(brief.normal({**r, "items": []}))

    def test_a_power_cycle_may_be_normal(self):
        r = self.pc(shutdown=5, restart=3)
        for x in r["items"]:
            asked = ai_tasks.review(r, x["id"])["prompt"]
            self.assertIn(ai_tasks.NORMAL, asked)
            self.assertNotIn('"verdict": "hard"', asked)                      # its example answer names no failure

    def test_how_long_the_summary_is(self):
        self.assertIn(ai_tasks.CASE_LONG, ai_tasks.summary(self.pc(shutdown=5, restart=3))["prompt"])
        r = self.pc(shutdown=3, power=3)
        asked = ai_tasks.summary(r)["prompt"]
        self.assertIn(ai_tasks.CASE_LONG, asked)
        self.assertEqual(len(re.findall(r"\*\*(What happened|Logged before|The drive):\*\*", asked.split("\nTASK\n")[1])), 3)
        chosen = ai_tasks.summary(r, ids=[x["id"] for x in r["items"] if x["type"] == "hard"][:2])["prompt"]
        self.assertIn("25 words at most", chosen)                             # of chosen power cycles: short, as it was


if __name__ == "__main__":
    unittest.main()
