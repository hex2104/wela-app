"""The decision layer (lens/decision.py), the ML model (lens/ml.py), learned event types in the rules, and the whole flow
through the server against the stand-in proxy (tests/fake_proxy.py).
Run with:  python -m unittest discover -s tests -v"""
import http.client
import json
import os
import sys
import tempfile
import threading
import unittest
from http.server import ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from lens import ai, catalog, decision, demo, engine, learning, ml, parser, proxy, report, server, store  # noqa: E402
from lens import auth  # noqa: E402
auth.ENABLED = False   # the sign-in is tested on its own: tests/test_auth.py
from fake_proxy import FakeProxy  # noqa: E402


class Case(unittest.TestCase):
    """Each test: its own cases folder (models, library and learned types live in its _ai) and the demo case."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.saved = (store.ROOT, ai.SETTINGS, learning.AUTO)
        learning.AUTO = False      # the loop in the background has its own tests: tests/test_learning.py
        store.ROOT = os.path.join(self.tmp.name, "cases")
        ai.SETTINGS = os.path.join(self.tmp.name, "lens_ai.json")
        self.r = server.run_analysis(demo.build(os.path.join(self.tmp.name, "logs")), "Demo case")
        self.cid = self.r["id"]

    def tearDown(self):
        store.ROOT, ai.SETTINGS, learning.AUTO = self.saved
        self.tmp.cleanup()

    def item(self, cid):
        return next(x for x in self.r["items"] if x["id"] == cid)


class TestVoices(Case):
    def test_rule_causes(self):
        want = {"T2": "user", "T3": "software", "T5": "drive", "T7": "unknown", "T9": "unknown", "T11": "unknown",
                "T13": "software", "T15": "software", "T16": "software"}
        self.assertEqual({k: decision.rule_cause(self.item(k)) for k in want}, want)
        self.assertIsNone(decision.rule_cause(self.item("S1")))

    def test_decide(self):
        rv = {"json": True, "reasons": [{"text": "x"}], "cited": 2, "found": 2, "cause": "drive"}
        self.assertEqual(decision.decide("drive", ("drive", 0.9), rv, None)["status"], "agree")
        self.assertEqual(decision.decide("drive", ("drive", 0.9), rv, None)["probability"], 0.9)
        self.assertEqual(decision.decide("drive", ("drive", 0.9), None, None)["status"], "partial")
        self.assertEqual(decision.decide("unknown", ("unknown", 0.9), {**rv, "cause": "unknown"}, None)["status"], "review")
        self.assertEqual(decision.decide("drive", ("power", 0.6), rv, None)["status"], "review")
        self.assertEqual(decision.decide("drive", ("drive", 0.9), {**rv, "cause": "power"}, None)["status"], "review")
        bad = decision.decide("drive", ("drive", 0.9), {**rv, "found": 1}, None)   # a citation LENS never sent
        self.assertEqual(bad["status"], "review")
        self.assertIn("could not be checked", bad["why"])
        c = decision.decide("drive", ("power", 0.6), rv, {"cause": "power", "decided": None, "by": "Ana"})
        self.assertEqual((c["status"], c["cause"], c["why"]), ("confirmed", "power", "Decided by Ana"))

    def test_the_model_reads_evidence_not_verdicts(self):
        f = ml.features(self.item("T5"))
        self.assertIn("drv:reset", f)
        self.assertTrue(any(k.startswith("ev:stornvme:129") for k in f))
        self.assertFalse(any(k.startswith(("type:", "cause:", "trigger:")) for k in f))


class TestModel(Case):
    def test_first_model_learns_the_rules(self):
        view = decision.case_view(self.cid, self.r)
        self.assertEqual(view["model"]["current"]["v"], 1)
        rows = {x["id"]: x for x in view["items"]}
        self.assertEqual(len(rows), 17)                                  # the shutdowns, not the sleeps
        self.assertEqual(rows["T5"]["model"]["cause"], "drive")
        self.assertEqual(rows["T5"]["decision"]["status"], "partial")    # no AI reviewer yet
        self.assertGreaterEqual(view["model"]["current"]["agree_rules"], 0.9)
        self.assertTrue(rows["T5"]["model"]["why"])

    def test_confirmations_retrain_check_and_roll_back(self):
        decision.ensure_model()
        for cyc in ("T2", "T3", "T5", "T9"):
            decision.confirm(self.cid, self.r, cyc, decision.rule_cause(self.item(cyc)), by="Ana")
        decision.confirm(self.cid, self.r, "T15", "power", note="the site lost power", by="Ana")   # a correction
        self.assertEqual(decision.pending(), 5)
        out = decision.retrain("test")
        self.assertTrue(out["promoted"])
        self.assertEqual(out["entry"]["check"]["n"], 5)
        self.assertEqual(out["entry"]["gold"], 5)
        self.assertEqual(decision.pending(), 0)
        self.assertEqual(ml.versions(decision.models_dir())["current"], 2)
        rows = {x["id"]: x for x in decision.case_view(self.cid, self.r)["items"]}
        self.assertEqual((rows["T15"]["decision"]["status"], rows["T15"]["decision"]["cause"]), ("confirmed", "power"))
        ml.use(decision.models_dir(), 1)                                 # an engineer rolls back
        self.assertEqual(decision.model_card()["current"]["v"], 1)
        with self.assertRaises(ValueError):
            ml.use(decision.models_dir(), 9)

    def test_a_correction_is_never_turned_away_for_what_the_check_left_out(self):
        """With one small case, whichever verdict an engineer corrects, and to whatever: the new model is taken. It is tested
        without the engineer's answers, but knows what the rules said of those power cycles, as the one in use does."""
        for cyc, cause in (("T15", "power"), ("T10", "power"), ("T5", "power"), ("T11", "drive"), ("T9", "drive"), ("T16", "user")):
            with self.subTest(cyc):
                self.tearDown()
                self.setUp()
                decision.ensure_model()
                for x in [x for x in ("T2", "T3", "T5", "T9", "T12") if x != cyc][:4]:
                    decision.confirm(self.cid, self.r, x, decision.rule_cause(self.item(x)), by="Ana")
                decision.confirm(self.cid, self.r, cyc, cause, by="Ana")
                out = decision.retrain("test")
                self.assertTrue(out["promoted"], out["entry"]["check"])
                self.assertEqual(ml.current(decision.models_dir()).top(ml.features(self.item(cyc)))[0], cause)

    def test_similar_past_cases(self):
        decision.confirm(self.cid, self.r, "T8", "drive", note="resets then a forced power-off", by="Ana")
        past = decision.similar(ml.features(self.item("T5")))
        self.assertEqual(past[0]["cycle"], "T8")
        self.assertEqual(decision.similar(ml.features(self.item("T5")), exclude=(self.cid, "T8")), [])

    def test_model_round_trip(self):
        m = decision.ensure_model()
        m2 = ml.Model.from_json(json.loads(json.dumps(m.to_json())))
        f = ml.features(self.item("T5"))
        self.assertEqual(m.top(f)[0], m2.top(f)[0])


class TestLearned(Case):
    def write(self, rows):
        os.makedirs(os.path.dirname(catalog.learned_path()), exist_ok=True)
        with open(catalog.learned_path(), "w", encoding="utf-8") as fh:
            json.dump(rows, fh)

    def test_learned_types_join_the_rules_carefully(self):
        self.write([
            {"provider": "Contoso-Filter", "eid": 500, "log": "s", "title": "Filter I/O timeout", "meaning": "m",
             "category": "storage", "severity": "error", "drive_related": True, "status": "active", "backed": "logs"},
            {"provider": "Contoso-Agent", "eid": 42, "log": "a", "title": "Agent crashed", "meaning": "m",
             "category": "app", "severity": "error", "status": "active", "backed": "engineer"},
            {"provider": "Contoso-Agent", "eid": 44, "log": "a", "title": "Agent stalled", "meaning": "m",
             "category": "app", "severity": "error", "status": "trial"},
            {"provider": "Contoso-Agent", "eid": 45, "log": "a", "title": "From an earlier LENS", "meaning": "m",
             "category": "app", "severity": "error", "status": "active"},
            {"provider": "Contoso-Agent", "eid": 43, "log": "a", "title": "Agent heartbeat", "meaning": "m",
             "category": "app", "severity": "info", "status": "active"},
            {"provider": "disk", "eid": 7, "log": "s", "title": "Should not replace", "meaning": "m",
             "category": "storage", "severity": "error", "status": "active"},
            {"provider": "Contoso-Old", "eid": 1, "log": "s", "title": "Rejected", "meaning": "m",
             "category": "app", "severity": "error", "status": "rejected"}])
        cfg = catalog.load_config()
        self.assertIn(["Contoso-Filter", 500, "Filter I/O timeout", "learned"], cfg["storage_events"])
        self.assertIn(["Contoso-Agent", 42, "Agent crashed", "app", "learned"], cfg["software_events"])
        self.assertFalse(any(r[1] == 43 for r in cfg["software_events"] if r[0] == "Contoso-Agent"))   # info: meaning only
        self.assertFalse(any(r[1] in (44, 45) for r in cfg["software_events"] if r[0] == "Contoso-Agent"))   # the AI's word alone
        refs = {(r[1], r[2]): r[3] for r in cfg["references"]}
        self.assertEqual(refs[("Contoso-Agent", 43)], "Agent heartbeat")
        self.assertEqual(refs[("Contoso-Agent", 44)], "Agent stalled")   # not counted, but named
        self.assertNotIn(("disk", 7), refs)                              # never over LENS's own meaning
        self.assertIn(["contoso-agent", 43], cfg["learned_refs"])        # marked as learned in the References tab
        self.assertFalse(any(r[0] == "Contoso-Old" for r in cfg["software_events"]))
        self.assertEqual(catalog.load_config(learned=False)["software_events"], catalog.DEFAULTS["software_events"])

    def test_the_engine_counts_them_at_most_as_warnings(self):
        self.write([{"provider": "Contoso-Filter", "eid": 500, "log": "s", "title": "Filter I/O timeout",
                     "meaning": "m", "category": "storage", "severity": "error", "drive_related": True, "status": "active",
                     "backed": "logs"}])
        xml = ('<Events><Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System>'
               '<Provider Name="Contoso-Filter"/><EventID>500</EventID><Level>{lvl}</Level>'
               '<TimeCreated SystemTime="2026-09-03T10:00:0{s}.000Z"/><EventRecordID>{s}</EventRecordID>'
               '<Channel>System</Channel><Computer>X</Computer></System></Event></Events>')
        evs = parser.parse_xml_text(xml.format(lvl=2, s=1), "t.xml") + parser.parse_xml_text(xml.format(lvl=4, s=2), "t.xml")
        r = engine.analyze(evs, catalog.load_config(), [])
        states = [e["state"] for e in r["storage_events"]]
        self.assertEqual(states, ["warning"])                            # the error, capped; the information one not at all


class ProxyFlow(Case):
    """The server, with the stand-in proxy."""

    class Quiet(server.Handler):
        def log_message(self, *a):
            pass

    def setUp(self):
        super().setUp()
        self.folder = os.path.join(self.tmp.name, "proxy", "opencode-openai-shim")
        self.fake = FakeProxy(self.folder).start()
        proxy._pings.clear()
        ai.save_settings({"backend": "proxy", "proxy_folder": self.folder})
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), self.Quiet)
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def tearDown(self):
        self.httpd.shutdown()
        self.httpd.server_close()
        self.fake.stop()
        proxy._pings.clear()
        super().tearDown()

    def call(self, method, path, body=None):
        c = http.client.HTTPConnection("127.0.0.1", self.httpd.server_address[1], timeout=60)
        c.request(method, path, json.dumps(body) if body is not None else None, {"Content-Type": "application/json"})
        r = c.getresponse()
        raw = r.read()
        c.close()
        return r.status, (json.loads(raw or b"{}") if "json" in (r.getheader("Content-Type") or "") else raw)



class TestFlow(ProxyFlow):
    """Through the server, with the stand-in proxy: test, review, decide, chat, learn, confirm, retrain, export."""

    def test_everything(self):
        st, data = self.call("POST", "/api/ai/ask", {"task": "review", "case": self.cid, "cycle": "T5"})
        self.assertEqual(st, 400)                                        # case data waits for the test
        st, data = self.call("POST", "/api/ai/test", {"job": "t1"})
        self.assertTrue(data["ok"], data.get("report"))

        st, data = self.call("POST", "/api/ai/ask", {"task": "review", "case": self.cid, "cycle": "T5"})
        self.assertEqual(st, 200, data)
        row = data["row"]
        self.assertEqual((row["rules"]["cause"], row["model"]["cause"], row["reviewer"]["cause"]), ("drive", "drive", "drive"))
        self.assertEqual(row["decision"]["status"], "agree")
        self.assertTrue(all(e["idx"] is not None for rs in row["reviewer"]["reasons"] for e in rs["events"]))

        self.fake.set_modes("badcite")                                   # a citation LENS never sent: needs review
        st, data = self.call("POST", "/api/ai/ask", {"task": "review", "case": self.cid, "cycle": "T8"})
        self.assertEqual(data["row"]["decision"]["status"], "review")
        self.fake.set_modes("")

        st, data = self.call("POST", "/api/ai/chat", {"case": self.cid, "cycle": "T5", "audience": "simple",
                                                      "turns": [{"role": "user", "content": "Why did T5 happen?"}]})
        self.assertTrue(data["ok"], data)
        self.assertTrue(data["refs"])
        self.assertTrue(all(v["ok"] for v in data["refs"].values()))
        sent = self.fake.calls[-1]["messages"]
        self.assertIn("plain words", sent[0]["content"])                 # the audience is in the instructions
        self.assertIn("THE POWER CYCLE THIS QUESTION IS ABOUT", sent[1]["content"])
        self.assertNotIn(self.r["computer"], json.dumps(sent))           # masked
        for beside, pair in ((None, "T5 (failed) beside T4 (passed)"), ("T2", "T5 (failed) beside T2 (passed)"),   # as on the Compare tab
                             ("T7", "T5 (failed) beside T4 (passed)"), ("T99", "T5 (failed) beside T4 (passed)")):  # T7 failed too
            st, data = self.call("POST", "/api/ai/chat", {"case": self.cid, "cycle": "T5", **({"beside": beside} if beside else {}),
                                                          "turns": [{"role": "user", "content": "Why did T5 fail?"}]})
            self.assertEqual(st, 200, data)
            self.assertIn(pair, self.fake.calls[-1]["messages"][1]["content"])
        st, data = self.call("POST", "/api/ai/chat", {"case": self.cid, "turns": [
            {"role": "user", "content": "Why?"}, {"role": "assistant", "content": "Because."},
            {"role": "user", "content": "And T7?"}]})
        self.assertEqual([m["role"] for m in self.fake.calls[-1]["messages"]], ["system", "user", "assistant", "user"])

        st, data = self.call("POST", "/api/ai/ask", {"task": "summary", "case": self.cid})
        self.assertTrue(data["summary"]["technical"])

        new = decision.new_event_types(self.cid)
        pick = next(x for x in new if x["provider"] == "Service Control Manager")
        st, data = self.call("POST", "/api/ai/ask", {"task": "explain", "case": self.cid, "provider": pick["provider"],
                                                     "eid": pick["eid"], "log": pick["log"]})
        self.assertEqual(data["learned"]["category"], "service")
        mine = next(x for x in decision.new_event_types(self.cid) if x["eid"] == pick["eid"])
        self.assertEqual((mine["learned"]["status"], mine["learned"]["asked"]), ("trial", 1))   # one answer never counts
        st, refs = self.call("GET", "/api/reference")
        self.assertFalse(any(r[6] for r in refs))   # LENS already had a meaning for it: the learned one does not replace it

        st, data = self.call("POST", "/api/ai/summarize", {"case": self.cid, "job": "b0", "cycles": ["T9", "T10", "S1"]})
        self.assertEqual(data["ids"], ["T9", "T10"])                     # sleeps are not judged
        self.assertEqual((data["done"], data["failed"]), (3, 0))         # two reviews, then one summary of both
        self.assertTrue(data["summary"]["technical"])
        self.assertIn("THE 2 POWER CYCLES TO SUMMARIZE", self.fake.calls[-1]["prompt"])
        self.assertIn("the AI reviewer said:", self.fake.calls[-1]["prompt"])
        st, data = self.call("POST", "/api/ai/summarize", {"case": self.cid, "job": "b1", "cycles": ["T9"]})
        self.assertIsNone(data["summary"])                               # one power cycle: its review is the summary
        st, data = self.call("POST", "/api/ai/summarize", {"case": self.cid, "job": "b2",
                                                           "cycles": [x["id"] for x in self.r["items"]]})
        self.assertEqual(data["view"]["reviewed"], 17)
        st, data = self.call("POST", "/api/ai/summarize", {"case": self.cid, "job": "b3"})   # the whole case: kept
        self.assertEqual(data["view"]["summary"], data["summary"])
        self.assertEqual(decision.case_ai(self.cid)["summary"]["technical"], data["summary"]["technical"])

        for cyc in ("T2", "T3", "T9", "T12"):
            st, data = self.call("POST", "/api/ai/confirm", {"case": self.cid, "cycle": cyc, "by": "Ana",
                                                             "cause": decision.rule_cause(self.item(cyc))})
            self.assertIsNone(data["trained"])
        st, data = self.call("POST", "/api/ai/confirm", {"case": self.cid, "cycle": "T15", "cause": "power", "by": "Ana"})
        self.assertTrue(data["trained"]["promoted"])                    # the fifth answer retrains the model
        self.assertEqual(data["row"]["decision"]["status"], "confirmed")
        st, data = self.call("POST", "/api/ai/confirm", {"case": self.cid, "cycle": "T15", "cause": None})
        self.assertNotEqual(data["row"]["decision"]["status"], "confirmed")

        st, view = self.call("GET", f"/api/cases/{self.cid}/ai")
        self.assertEqual(view["counts"]["confirmed"], 4)
        st, csv = self.call("GET", f"/api/cases/{self.cid}/export.csv")
        self.assertIn("AI decision", csv.decode("utf-8-sig").splitlines()[0])
        st, page = self.call("POST", f"/api/cases/{self.cid}/export", {"format": "html", "include": {"ai": True, "cycles": True}})
        self.assertIn("AI decisions", page.decode("utf-8"))
        self.assertIn("What the AI says", csv.decode("utf-8-sig").splitlines()[0])
        # a download from the AI panel's Summary: its summary of the power cycles chosen, carried by the page
        dl = {"format": "html", "ids": ["T9", "T10"], "include": {"ai": True}, "ai_label": "AI summary of 2 power cycles",
              "ai_summary": {"technical": "Both lost power with no drive trouble first [T9].", "simple": "Power was lost twice."}}
        st, page = self.call("POST", f"/api/cases/{self.cid}/export", dl)
        page = page.decode("utf-8")
        self.assertIn("<h2>AI summary of 2 power cycles</h2>", page)
        self.assertIn("<h4>For an engineer</h4>", page)
        self.assertIn("no drive trouble first T9.", page)                # [T9] -> T9 on paper
        self.assertNotIn("<td class='cid'>T5</td>", page)                 # only the power cycles chosen
        import io, re, zipfile
        st, x = self.call("POST", f"/api/cases/{self.cid}/export", {**dl, "format": "xlsx"})
        wb = zipfile.ZipFile(io.BytesIO(x)).read("xl/workbook.xml").decode()
        self.assertEqual(re.findall(r'name="([^"]+)"', wb), ["AI summary", "AI decisions"])

        st, data = self.call("POST", f"/api/cases/{self.cid}/reanalyze", {})
        self.assertEqual(data["id"], self.cid)                            # same case: its reviews stay
        self.assertEqual(decision.case_view(self.cid, engine.upgrade(store.load_result(self.cid)))["reviewed"], 17)


if __name__ == "__main__":
    unittest.main()


class TestSleeps(ProxyFlow):
    """A sleep has the AI's button and card as every power cycle: described, asked about and exported, and not judged."""

    def test_the_ai_describes_a_sleep(self):
        self.assertTrue(self.call("POST", "/api/ai/test", {"job": "t1"})[1]["ok"])
        before = decision.case_view(self.cid, self.r)
        ids = [x["id"] for x in self.r["items"] if x["type"] == "sleep"]
        self.assertTrue(ids)
        self.assertEqual([(x["id"], x["reviewer"]) for x in before["sleeps"]], [(i, None) for i in ids])
        st, data = self.call("POST", "/api/ai/ask", {"task": "review", "case": self.cid, "cycle": ids[0]})
        self.assertEqual(st, 200, data)
        row, rv = data["row"], data["row"]["reviewer"]
        self.assertEqual((row["id"], row["type"], rv["verdict"], rv["cause"], rv["problems"]), (ids[0], "sleep", "sleep", None, []))
        self.assertTrue(rv["technical"] and rv["simple"] and rv["found"] == rv["cited"] > 0)
        self.assertTrue(all(e["idx"] is not None for rs in rv["reasons"] for e in rs["events"]))
        asked = self.fake.calls[-1]["messages"][-1]["content"]
        self.assertIn(f"You describe sleep {ids[0]}", asked)
        self.assertNotIn('"cause"', asked)
        after = decision.case_view(self.cid, self.r)
        self.assertEqual(after["sleeps"][0]["reviewer"]["technical"], rv["technical"])       # kept with the case
        self.assertEqual((after["items"], after["counts"], after["reviewed"]), (before["items"], before["counts"], 0))      # no shutdown changed
        self.assertEqual(sum(1 for x in decision.dataset()[0] if x["reviewer"]), 0)          # and the model learns nothing from it
        st, data = self.call("POST", "/api/ai/confirm", {"case": self.cid, "cycle": ids[0], "cause": "drive"})
        self.assertEqual(st, 400, data)
        st, data = self.call("POST", "/api/ai/chat", {"case": self.cid, "cycle": ids[0], "turns": [{"role": "user", "content": "What woke it?"}]})
        self.assertTrue(st == 200 and data["ok"], data)

        r = {**self.r, "ai": self.Quiet._ai_for_report(self.cid, self.r)}                    # and in what is downloaded
        cols = report._ai_cols(report._ai_of(r, ids[0]))
        self.assertIn("[E1]", rv["technical"])
        self.assertEqual((cols["What the AI says"], cols["AI decision"], cols["AI reviewer says"]),
                         (rv["technical"].replace("[E1]", "(Kernel-Power 42)"), "", ""))                              # by its name: E1 says nothing on paper
        self.assertNotIn("Rules:", report._ai_block(report._ai_of(r, ids[0])))
        self.assertIn("(Test stand-in", report._ai_block(report._ai_of(r, ids[0])))
        for i, n in ((ids[0], 1), (ids[1], 0)):                                              # one the AI has not read has no such block
            page = report.to_html(report.select(r, [i]), 0, {"details": True, "cycles": False}).decode("utf-8")
            self.assertEqual((page.count("<h4>AI review</h4>"), page.count("It went to sleep and woke")), (n, n), i)

    def test_a_citation_that_was_not_sent(self):
        self.call("POST", "/api/ai/test", {"job": "t1"})
        sid = next(x["id"] for x in self.r["items"] if x["type"] == "sleep")
        self.fake.set_modes("badcite")
        rv = self.call("POST", "/api/ai/ask", {"task": "review", "case": self.cid, "cycle": sid})[1]["row"]["reviewer"]
        self.assertIn("not in this power cycle's lists", " ".join(rv["problems"]))
        self.assertNotIn(sid, self.Quiet._ai_for_report(self.cid, self.r)["items"])


class TestOverviewSummary(ProxyFlow):
    """The Overview's AI summary: written once in the background, kept with the case, written again only when asked."""

    def wait(self, path="/api/cases/{}/ai/summary"):
        for _ in range(200):
            st, data = self.call("GET", path.format(self.cid))
            if data["state"] != "writing":
                return data
            __import__("time").sleep(0.05)
        self.fail("the summary was never written")

    def test_once(self):
        st, data = self.call("GET", f"/api/cases/{self.cid}/ai/summary")
        self.assertEqual(data["state"], "off")                           # no case data before the connection test
        self.call("POST", "/api/ai/test", {"job": "t1"})
        n = len(self.fake.calls)
        st, data = self.call("GET", f"/api/cases/{self.cid}/ai/summary")
        self.assertEqual(data["state"], "writing")                       # asked once, in the background
        data = self.wait()
        self.assertEqual(data["state"], "done")
        self.assertTrue(data["summary"]["technical"])
        self.assertEqual(data["summary"]["for"], self.r["generated"])
        asked = self.fake.calls[-1]["messages"][-1]["content"]
        self.assertIn("twice, as bullets", asked)
        self.assertIn("LENS'S OWN SUMMARY", asked)                       # the AI builds on what LENS counted
        self.assertIn("T8 (failed) beside T4 (passed)", asked)           # and on where a failure and a normal stop part
        self.assertTrue(all(x.startswith("- ") for x in data["summary"]["technical"].split("\n")), data["summary"])
        self.assertEqual(len(self.fake.calls), n + 1)
        for _ in range(3):                                               # opened again: read, nothing asked
            self.assertEqual(self.call("GET", f"/api/cases/{self.cid}/ai/summary")[1]["state"], "done")
        self.assertEqual(len(self.fake.calls), n + 1)
        self.assertEqual(decision.case_ai(self.cid)["summary"]["technical"], data["summary"]["technical"])
        st, data = self.call("POST", "/api/ai/summary/again", {"case": self.cid})
        self.assertEqual(data["state"], "writing")                       # Write again
        self.assertEqual(self.wait()["state"], "done")
        self.assertEqual(len(self.fake.calls), n + 2)

    def test_after_analysis_and_errors(self):
        self.call("POST", "/api/ai/test", {"job": "t1"})
        st, r = self.call("POST", "/api/demo", {})                       # analysed: the summary is under way already
        self.cid = r["id"]
        self.assertIn(server.summary_state(self.cid)["state"], ("writing", "done"))
        self.assertEqual(self.wait()["state"], "done")
        self.fake.stop()                                                 # the proxy went away: an error, then Try again
        proxy._pings.clear()
        st, data = self.call("POST", "/api/ai/summary/again", {"case": self.cid})
        data = data if data.get("state") != "writing" else self.wait()
        self.assertTrue(data["state"] == "off" or (data["state"] == "done" and data.get("error")), data)
        self.assertTrue(data["summary"]["technical"])                    # the last summary stays, with why no new one

    def test_what_the_team_said_since_then_is_not_in_it(self):
        self.call("POST", "/api/ai/test", {"job": "t1"})
        self.call("GET", f"/api/cases/{self.cid}/ai/summary")
        self.assertFalse(self.wait()["older"])
        self.assertEqual(self.call("POST", "/api/ai/confirm", {"case": self.cid, "cycle": "T17", "cause": "drive"})[0], 200)
        self.assertTrue(server.summary_state(self.cid)["older"])         # kept, with a line that says so: only a click asks again
        self.call("POST", "/api/ai/summary/again", {"case": self.cid})
        self.assertFalse(self.wait()["older"])

    def test_a_failed_rewrite_is_said(self):
        self.call("POST", "/api/ai/test", {"job": "t1"})
        self.assertEqual(self.call("GET", f"/api/cases/{self.cid}/ai/summary")[1]["state"], "writing")
        self.assertEqual(self.wait()["state"], "done")
        self.fake.set_modes("error")                                     # the AI fails: the old summary, and why
        self.call("POST", "/api/ai/summary/again", {"case": self.cid})
        data = self.wait()
        self.assertEqual(data["state"], "done")
        self.assertIn("OpenCode failed", data["error"])
        self.fake.set_modes("")                                          # a summary written from the AI panel clears it
        self.call("POST", "/api/ai/ask", {"task": "summary", "case": self.cid})
        self.assertNotIn("error", self.call("GET", f"/api/cases/{self.cid}/ai/summary")[1])



class TestFullLists(Case):
    """A power cycle's download holds every app event of its lists, not only the nearest the analysis keeps."""

    def test_full_lists(self):
        r = server.run_analysis(demo.build(os.path.join(self.tmp.name, "logs2")), "Short lists", {"software_list_max": 1})
        it = next(x for x in r["items"] if x["id"] == "T3")
        w = it["software"]["before"]
        self.assertTrue(w["total"] > len(w["events"]) == 1)
        server.Handler._full_lists(r["id"], r, ["T3"])
        evs = it["software"]["before"]["events"]
        self.assertEqual(len(evs), w["total"])
        self.assertTrue(all(e["offset_s"] <= 5 for e in evs))             # before the power-off it is measured from
        other = [x["software"]["before"] for x in r["items"] if x["id"] != "T3" and (x["software"]["before"] or {}).get("total", 0) > 1]
        self.assertTrue(other and all(len(w["events"]) == 1 for w in other))   # the others, not asked for, as they were
