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

from lens import ai, catalog, decision, demo, engine, ml, parser, proxy, report, server, store  # noqa: E402
from fake_proxy import FakeProxy  # noqa: E402


class Case(unittest.TestCase):
    """Each test: its own cases folder (models, library and learned types live in its _ai) and the demo case."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.saved = (store.ROOT, ai.SETTINGS)
        store.ROOT = os.path.join(self.tmp.name, "cases")
        ai.SETTINGS = os.path.join(self.tmp.name, "lens_ai.json")
        self.r = server.run_analysis(demo.build(os.path.join(self.tmp.name, "logs")), "Demo case")
        self.cid = self.r["id"]

    def tearDown(self):
        store.ROOT, ai.SETTINGS = self.saved
        self.tmp.cleanup()

    def item(self, cid):
        return next(x for x in self.r["items"] if x["id"] == cid)


class TestVoices(Case):
    def test_rule_causes(self):
        want = {"T2": "user", "T3": "software", "T5": "drive", "T7": "drive", "T9": "power", "T11": "unknown",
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
        self.assertEqual(len(rows), 16)                                  # the shutdowns, not the sleeps
        self.assertEqual(rows["T5"]["model"]["cause"], "drive")
        self.assertEqual(rows["T5"]["decision"]["status"], "partial")    # no AI reviewer yet
        self.assertGreaterEqual(view["model"]["current"]["agree_rules"], 0.9)
        self.assertTrue(rows["T5"]["model"]["why"])

    def test_confirmations_retrain_check_and_roll_back(self):
        decision.ensure_model()
        for cyc in ("T2", "T3", "T5", "T9"):
            decision.confirm(self.cid, self.r, cyc, decision.rule_cause(self.item(cyc)), by="Ana")
        decision.confirm(self.cid, self.r, "T10", "unknown", note="the log just ends", by="Ana")   # a correction
        self.assertEqual(decision.pending(), 5)
        out = decision.retrain("test")
        self.assertTrue(out["promoted"])
        self.assertEqual(out["entry"]["check"]["n"], 5)
        self.assertEqual(out["entry"]["gold"], 5)
        self.assertEqual(decision.pending(), 0)
        self.assertEqual(ml.versions(decision.models_dir())["current"], 2)
        rows = {x["id"]: x for x in decision.case_view(self.cid, self.r)["items"]}
        self.assertEqual((rows["T10"]["decision"]["status"], rows["T10"]["decision"]["cause"]), ("confirmed", "unknown"))
        ml.use(decision.models_dir(), 1)                                 # an engineer rolls back
        self.assertEqual(decision.model_card()["current"]["v"], 1)
        with self.assertRaises(ValueError):
            ml.use(decision.models_dir(), 9)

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
             "category": "storage", "severity": "error", "drive_related": True, "status": "active"},
            {"provider": "Contoso-Agent", "eid": 42, "log": "a", "title": "Agent crashed", "meaning": "m",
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
        refs = {(r[1], r[2]): r[3] for r in cfg["references"]}
        self.assertEqual(refs[("Contoso-Agent", 43)], "Agent heartbeat")
        self.assertNotIn(("disk", 7), refs)                              # never over LENS's own meaning
        self.assertIn(["contoso-agent", 43], cfg["learned_refs"])        # marked as learned in the References tab
        self.assertFalse(any(r[0] == "Contoso-Old" for r in cfg["software_events"]))
        self.assertEqual(catalog.load_config(learned=False)["software_events"], catalog.DEFAULTS["software_events"])

    def test_the_engine_counts_them_at_most_as_warnings(self):
        self.write([{"provider": "Contoso-Filter", "eid": 500, "log": "s", "title": "Filter I/O timeout",
                     "meaning": "m", "category": "storage", "severity": "error", "drive_related": True, "status": "active"}])
        xml = ('<Events><Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System>'
               '<Provider Name="Contoso-Filter"/><EventID>500</EventID><Level>{lvl}</Level>'
               '<TimeCreated SystemTime="2026-09-03T10:00:0{s}.000Z"/><EventRecordID>{s}</EventRecordID>'
               '<Channel>System</Channel><Computer>X</Computer></System></Event></Events>')
        evs = parser.parse_xml_text(xml.format(lvl=2, s=1), "t.xml") + parser.parse_xml_text(xml.format(lvl=4, s=2), "t.xml")
        r = engine.analyze(evs, catalog.load_config(), [])
        states = [e["state"] for e in r["storage_events"]]
        self.assertEqual(states, ["warning"])                            # the error, capped; the information one not at all


class TestFlow(Case):
    """Through the server, with the stand-in proxy: test, review, decide, chat, learn, confirm, retrain, export."""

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
        self.assertEqual(mine["learned"]["status"], "active")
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
        self.assertEqual(data["view"]["reviewed"], 16)
        st, data = self.call("POST", "/api/ai/summarize", {"case": self.cid, "job": "b3"})   # the whole case: kept
        self.assertEqual(data["view"]["summary"], data["summary"])
        self.assertEqual(decision.case_ai(self.cid)["summary"]["technical"], data["summary"]["technical"])

        for cyc in ("T2", "T3", "T9", "T12"):
            st, data = self.call("POST", "/api/ai/confirm", {"case": self.cid, "cycle": cyc, "by": "Ana",
                                                             "cause": decision.rule_cause(self.item(cyc))})
            self.assertIsNone(data["trained"])
        st, data = self.call("POST", "/api/ai/confirm", {"case": self.cid, "cycle": "T10", "cause": "unknown", "by": "Ana"})
        self.assertTrue(data["trained"]["promoted"])                    # the fifth answer retrains the model
        self.assertEqual(data["row"]["decision"]["status"], "confirmed")
        st, data = self.call("POST", "/api/ai/confirm", {"case": self.cid, "cycle": "T10", "cause": None})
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
        self.assertIn("AI summary of 2 power cycles - technical", page)
        self.assertIn("no drive trouble first T9.", page)                # [T9] -> T9 on paper
        self.assertNotIn("<td class='cid'>T5</td>", page)                 # only the power cycles chosen
        import io, re, zipfile
        st, x = self.call("POST", f"/api/cases/{self.cid}/export", {**dl, "format": "xlsx"})
        wb = zipfile.ZipFile(io.BytesIO(x)).read("xl/workbook.xml").decode()
        self.assertEqual(re.findall(r'name="([^"]+)"', wb), ["AI summary", "AI decisions"])

        st, data = self.call("POST", f"/api/cases/{self.cid}/reanalyze", {})
        self.assertEqual(data["id"], self.cid)                            # same case: its reviews stay
        self.assertEqual(decision.case_view(self.cid, engine.upgrade(store.load_result(self.cid)))["reviewed"], 16)


if __name__ == "__main__":
    unittest.main()
