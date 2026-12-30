"""Local web server for the LENS UI (standard library only).

serve() binds to 127.0.0.1 only - nothing is reachable from the network and no data
leaves the machine. A LENS that serves a team is lens/teamserver.py: the same routes, with what several people need.
"""
from __future__ import annotations

import json
import mimetypes
import os
import re
import subprocess
import sys
import threading
import time
import traceback
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from . import (__version__, ai, ai_tasks, auth, brief, build, catalog, compare, data, decision, demo, engine, issues, known, learning, messages, ml, pdf, people, reference,
               report, seal, store)
from .work import Cancelled, Job, run_analysis

WEB = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "web")
_lock = threading.Lock()
LEARN_ALL_MAX = 20          # event types one "Learn all" asks about: those logged as errors or warnings first
MAX_BODY = 8 << 20          # bytes in one request: a chat or an export's choices take a fraction of it
# what a page of LENS may do: run its own scripts and talk to its own server, nothing else, and in no other site's frame.
# (Styles are inline in places: bar widths, colours.)
GUARD = {
    "Content-Security-Policy": "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; object-src 'none'; "
                               "base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY", "Referrer-Policy": "no-referrer"}


# not left to mimetypes, which on Windows asks the registry: with another type there the browser would not run LENS's scripts
TYPES = {".html": "text/html", ".js": "text/javascript", ".css": "text/css", ".svg": "image/svg+xml", ".png": "image/png", ".ico": "image/x-icon"}

_jobs: dict = {}                 # job id (made by the page) -> Job, while its analysis runs
_JOB_ID = re.compile(r"[A-Za-z0-9_-]{1,64}")
_ai_steps: dict = {}             # job id -> the AI connection test's steps so far, for the panel's checklist
_batches: dict = {}              # job id -> how far a run over many power cycles or event types has got
_batch_stop: set = set()         # batch job ids stopped from the page


# ------------------------------------------------------------------ the Overview's AI summary of a case
_summ: dict = {}                 # case id -> the summary being written {"job", "since", "for"}, or why it failed {"error", "for"}
_summ_lock = threading.Lock()
SUMMARY_WAIT_S = 600             # how long it waits for the AI to finish another question first


def summary_state(cid: str, again: bool = False) -> dict:
    """The case's AI summary for the Overview. Written once, in the background, as soon as the case is analysed - or
    when it is first opened, if the AI was not connected then - and kept with the case: opening it again asks nothing.
    Written again only for a new analysis of the case, or when asked (again). older: what the team answered or named since then
    changed what LENS says of its power cycles."""
    r = known.load(cid)
    if not r:
        raise ValueError("Case not found")
    stamp, sm = r.get("generated") or "", decision.case_ai(cid)["summary"]
    with _summ_lock:
        st = _summ.get(cid)
        if st and st.get("for") != stamp:      # about an earlier analysis of the case
            st = None
        if st and "job" in st:
            return {"state": "writing", "seconds": round(time.time() - st["since"]), "job": st["job"], "summary": sm,
                    "place": ai.line.place(st["job"])}
        if sm and sm.get("for", stamp) == stamp and not again:   # one made before summaries were stamped counts as this one's
            return {"state": "done", "summary": sm, "older": sm.get("claims", known.claims(r)) != known.claims(r),
                    **({"error": st["error"]} if st else {})}   # and why a new one was not
        if st and not again:
            return {"state": "error", "error": st["error"], "summary": sm}
        ok, why = ai.ready()
        if not ok:
            return {"state": "off", "why": why, "summary": sm}
        st = _summ[cid] = {"job": f"overview-{time.time_ns()}", "since": time.time(), "for": stamp}
    threading.Thread(target=_write_summary, args=(cid, st), daemon=True).start()
    return {"state": "writing", "seconds": 0, "job": st["job"], "summary": sm}


def _write_summary(cid: str, st: dict) -> None:
    """One question: the case's summary, kept with the case. Waits its turn when the AI is answering something else."""
    def end(err=None):
        with _summ_lock:
            if _summ.get(cid) is st:
                if err:
                    _summ[cid] = {"error": err, "for": st["for"]}
                else:
                    del _summ[cid]
    try:
        r = known.load(cid) or {}
        decs = {x["id"]: x["decision"] for x in decision.case_view(cid, r)["items"]}
        q = ai_tasks.summary(r, ai.settings()["mask"], decs, beside=_beside(cid, r))
        until = time.time() + SUMMARY_WAIT_S
        while True:
            try:
                with learning.people_first():
                    res = ai.ask(q["prompt"], task="summary", job=st["job"], meta={"case": cid, "overview": True})
                break
            except ai.Busy:
                if time.time() > until:
                    raise ValueError("The AI was busy with other questions the whole time")
                time.sleep(2)
        if not res["ok"]:
            raise ValueError(res["error"] or "The AI gave no answer")
        c = ai_tasks.check("summary", res["answer"], q) or {}
        decision.save_summary(cid, {**{k: c.get(k) for k in ("technical", "simple", "problems", "json")},
                                    "time": decision._now(), "model": res.get("model"), "seconds": res.get("seconds"),
                                    "masked": q.get("masked") or [], "for": st["for"], "claims": known.claims(r)})
        end()
        learning.wake(cid)         # the AI is there: it goes on with what is new in this case
    except ai.Cancelled:
        end("Stopped")
    except Exception as exc:   # shown on the Overview, with Try again
        end(str(exc) or exc.__class__.__name__)


def _summary_saved(cid: str) -> None:
    """A summary of the case was written from the AI panel: an earlier failed try is no longer news."""
    with _summ_lock:
        if "error" in (_summ.get(cid) or {}):
            del _summ[cid]


def _auto_summary(cid: str) -> None:
    try:
        summary_state(cid)
    except Exception:   # the Overview asks again when it opens
        pass


_bases: dict = {}                # case id -> (its analysis, what was logged before each power cycle): the cases compared last


def compare_view(cid: str, r: dict, fail: str = None, ok: str = None) -> dict:
    """A failed power cycle beside one that passed (lens/compare.py), and which others there are to choose from.
    Without IDs: the most telling failure, and for a failure the closest one that passed."""
    kept = _bases.get(cid)
    if not kept or kept[0] != r.get("generated"):
        kept = (r.get("generated"), compare.choices(r),
                compare.baseline(r, lambda a, b: store.types_between(cid, a, b), compare.window(r)))
        with _lock:
            _bases.pop(cid, None)
            while len(_bases) >= store.OPEN:
                _bases.pop(next(iter(_bases)))
            _bases[cid] = kept
    pick = kept[1]
    if fail and fail not in pick["failed"]:
        raise ValueError(f"{fail} is not a failed power cycle of this case")
    fail = fail or (pick["pair"] or [None])[0]
    ok = ok or pick["match"].get(fail)
    if not fail or not ok:      # nothing failed, or nothing passed: the page says which
        return {**pick, "view": None}
    return {**pick, "view": compare.compare(r, fail, ok, lambda a, b: store.rows_between(cid, a, b), kept[2])}


def _beside(cid: str, r: dict, cycle: str = None, ok: str = None) -> list:
    """The comparison as the AI reads it: of the power cycle asked about when it failed, else the case's most telling one.
    ok: the power cycle that passed the engineer has beside it on the Compare tab, else the closest."""
    pick = compare_view(cid, r)
    if cycle in pick["match"]:
        pick = compare_view(cid, r, cycle, ok if ok in pick["passed"] else None)
    return compare.lines(pick["view"]) if pick["view"] else []


def _others(cid: str, it: dict) -> dict:
    """What Windows wrote of the warnings and errors before a power cycle that LENS has no rule for: {event idx: its row}."""
    want = [x["idx"] for x in issues.loose(it or {}) if x.get("idx") is not None]
    return {r["idx"]: r for r in store.event_rows_at(cid, want)} if want else {}


def _start_job(body) -> tuple:
    """The Job for the id the page sent with its request, or (None, None) when it sent none."""
    jid = body.get("job")
    if not isinstance(jid, str) or not _JOB_ID.fullmatch(jid):
        return None, None
    job = _jobs[jid] = Job()
    return jid, job


def _warm(case_id: str):
    try:
        store.warm(case_id)
    except Exception:   # the request that needs it reports the error
        pass


def _pick(kind: str):
    """Native file/folder picker (tkinter) in a child process; returns list of paths."""
    code = (
        "import tkinter as tk, json\n"
        "from tkinter import filedialog\n"
        "r=tk.Tk(); r.withdraw(); r.attributes('-topmost', True)\n"
        f"kind={kind!r}\n"
        "if kind=='folder':\n"
        "    p=filedialog.askdirectory(title='Select folder with event logs'); out=[p] if p else []\n"
        "else:\n"
        "    out=list(filedialog.askopenfilenames(title='Select event log files',"
        " filetypes=[('Event logs','*.evtx *.xml'),('All files','*.*')]))\n"
        "print(json.dumps(out))\n")
    proc = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=600)
    if proc.returncode != 0:
        raise RuntimeError("File picker not available (tkinter missing) - paste the path instead")
    return json.loads(proc.stdout.strip() or "[]")


class Handler(BaseHTTPRequestHandler):
    server_version, sys_version = f"LENS/{__version__}", ""

    def log_message(self, fmt, *args):  # quieter console: API calls only, not the progress views' polls
        line = str(args[0]) if args else ""
        if "/api/" in line and not re.search(r"/progress/|/messages ", line):
            sys.stderr.write("  " + re.sub(r"[\x00-\x1f\x7f]", "?", fmt % args) + "\n")

    def _refused(self) -> bool:
        """Every /api route answers LENS's own page only: anything else gets a 403, and True comes back."""
        if self._trusted():
            return False
        self._err("Refused: LENS answers its own page only", 403)
        return True

    def _trusted(self) -> bool:
        """A request from LENS's own page: sent to this server by its own name (not one another site points here), from
        no other origin, and a POST carries JSON - which a page elsewhere cannot send here without asking first."""
        port = self.server.server_address[1]
        hosts = {f"127.0.0.1:{port}", f"localhost:{port}"}
        if (self.headers.get("Host") or "").lower() not in hosts:
            return False
        origin = (self.headers.get("Origin") or "").lower()
        if origin and origin not in {f"http://{h}" for h in hosts}:
            return False
        ctype = (self.headers.get("Content-Type") or "").split(";")[0].strip().lower()
        return self.command != "POST" or ctype == "application/json"

    # ------------------------------------------------------------ sign-in (lens/auth.py)
    def _person(self):
        return auth.who(auth.token_of(self.headers.get("Cookie")))

    def _needs_sign_in(self, parts) -> bool:
        """Every /api request but health and the sign-in routes needs a session: without one it is answered 401 (the
        page shows the sign-in page) and True comes back."""
        if not auth.ENABLED or parts[:1] != ["api"] or parts[1:2] in (["health"], ["auth"]) or self._person():
            return False
        self._json({"error": "Sign in first", "signin": True}, 401)
        return True

    def _knock(self, wrong=False):
        """Before a password is checked, and after a wrong one: raises auth.Refused when this PC has to wait (a team's LENS)."""

    def _welcome(self, person):
        """Jira said yes: raises auth.Refused when this person is not on the team's list (a team's LENS)."""

    _secure = False      # the page came over https: the session cookie goes nowhere else

    def _signed(self, body) -> tuple:
        """(name, username) of who gives this answer: the person signed in, whatever the page says."""
        p = self._person() or {}
        return (p.get("name") or p.get("user") or str(body.get("by") or "")), p.get("user") or ""

    def _also(self, parts, q=None) -> bool:
        """What a team's LENS answers besides, or instead (lens/teamserver.py). True: it did."""
        return False

    def _login(self, body):
        """The SECDS username and password, checked by Samsung Jira; a yes starts a session. Neither is kept. They come
        sealed by the sign-in page (lens/seal.py), never as plain text: a request without the seal is refused."""
        try:
            username, password = seal.unseal(body.get("sealed"))
        except seal.Stale as exc:
            return self._json({"error": str(exc), "stale": True}, 400)
        try:
            self._knock()
            person = auth.check(username, password)
            self._welcome(person)
        except auth.Unreachable as exc:   # no Jira, no way in
            return self._json({"error": str(exc), "unreachable": True}, 503)
        except auth.Refused as exc:   # wrong: the page marks the password field
            if str(exc) == auth.WRONG:
                self._knock(wrong=True)
            return self._json({"error": str(exc), "wrong": str(exc) == auth.WRONG}, 401)
        sid = auth.start(person)   # LENS's own session code; the password goes no further
        return self._send(200, json.dumps({"user": auth.who(sid)}).encode("utf-8"),
                          headers={"Set-Cookie": auth.cookie(sid, body.get("keep") is not False, self._secure)})

    # ------------------------------------------------------------ helpers
    def _send(self, code, body: bytes, ctype="application/json; charset=utf-8", headers=None):
        try:
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            for k, v in {**GUARD, **(headers or {})}.items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)
        except ConnectionError:   # the page was closed or moved on before the answer arrived: no one to tell
            pass

    def _json(self, obj, code=200):
        self._send(code, json.dumps(obj, ensure_ascii=False).encode("utf-8"))

    def _err(self, msg, code=400):
        self._json({"error": msg}, code)

    def _body(self) -> dict:
        n = int(self.headers.get("Content-Length") or 0)
        if not 0 <= n <= MAX_BODY:
            raise ValueError("The request is too large")
        body = json.loads(self.rfile.read(n) or b"{}") if n else {}
        if not isinstance(body, dict):
            raise ValueError("A JSON object is expected")
        return body

    # ------------------------------------------------------------ routes
    def do_GET(self):
        u = urlparse(self.path)
        q = {k: v[0] for k, v in parse_qs(u.query).items()}
        parts = [p for p in u.path.split("/") if p]
        try:
            if not parts or parts[0] != "api":
                return self._static(u.path)
            if self._refused() or self._needs_sign_in(parts) or self._also(parts, q):
                return None
            if parts[1:] == ["health"]:
                return self._json({"ok": True, "version": __version__})
            if parts[1:] == ["auth", "key"]:  # the key the sign-in page seals the username and password with
                return self._json(seal.offer())
            if parts[1:] == ["auth", "me"]:   # who is signed in, if anyone: the page shows the sign-in page otherwise
                return self._json({"user": self._person() if auth.ENABLED else {"user": "local", "name": "Local user", "email": ""},
                                   "jira": auth.host()})
            if parts[1:2] == ["ai"]:
                if parts[2:] == []:
                    return self._json({**ai.status(), "model": decision.model_card(), "kept": self._kept()})
                if len(parts) == 4 and parts[2] == "progress":   # the connection test's checklist, or a batch, so far
                    return self._json({"steps": _ai_steps.get(parts[3], []), "batch": _batches.get(parts[3]),
                                       "place": ai.line.place(parts[3])})      # and how many questions go before it
                if parts[2:] == ["model"]:
                    return self._json(decision.model_card())
                if parts[2:] == ["library"]:   # engineers' answers: the training data and the reviewer's past cases
                    return self._json([decision.public(e) for e in reversed(decision.library())])
                if parts[2:] == ["learned"]:
                    return self._json([decision.public_type(r) for r in reversed(decision.learned())])
                if parts[2:] == ["issues"]:    # the issues the team has named, and how many PCs had each
                    return self._json(self._named())
                return self._err("not found", 404)
            if len(parts) == 4 and parts[1] == "cases" and parts[3] == "ai":   # the decision layer for a case
                r = known.load(parts[2])
                if not r:
                    return self._err("case not found", 404)
                return self._json(decision.case_view(parts[2], r))
            if parts[1:2] == ["cases"] and parts[3:] == ["ai", "summary"]:   # the Overview's AI summary: kept, or written once
                return self._json(summary_state(parts[2]))
            if len(parts) == 3 and parts[1] == "progress":   # what a running analysis is doing
                job = _jobs.get(parts[2])
                return self._json(job.state) if job else self._err("no analysis running with this id", 404)
            if parts[1:] == ["about"]:       # which LENS this is: the menu under the person's initials
                return self._json(build.about())
            if parts[1:] == ["config"]:
                return self._json(catalog.load_config())
            if parts[1:] == ["reference"]:
                return self._reference()
            if parts[1:] == ["cases"]:
                return self._json(store.list_cases())
            if len(parts) == 3 and parts[1] == "cases":
                body = store.result_bytes(parts[2])
                if body is None:
                    return self._err("case not found", 404)
                # open its events in the background: the timeline line and the References tab need them next
                threading.Thread(target=_warm, args=(parts[2],), daemon=True).start()
                return self._send(200, body)
            if len(parts) == 4 and parts[1] == "cases" and parts[3] == "events":
                return self._events(parts[2], q)
            if len(parts) == 4 and parts[1] == "cases" and parts[3] == "index":
                return self._send(200, store.index_bytes(parts[2]))
            if len(parts) == 4 and parts[1] == "cases" and parts[3] == "ids":
                return self._ids(parts[2])
            if len(parts) == 4 and parts[1] == "cases" and parts[3] == "messages":   # Windows' words: how far they are
                return self._json(messages.start(parts[2]))
            if len(parts) == 4 and parts[1] == "cases" and parts[3] in ("brief", "compare"):
                r = known.load(parts[2])
                if not r:
                    return self._err("case not found", 404)
                return self._json(brief.case(r) if parts[3] == "brief" else compare_view(parts[2], r, q.get("fail"), q.get("pass")))
            if len(parts) == 4 and parts[1] == "cases" and parts[3] == "rows":
                if "ids" in q:   # a range: the events it lists, wherever they are
                    return self._json(store.event_rows_at(parts[2], [int(i) for i in q["ids"].split(",") if i][:4096]))
                i0 = int(q.get("from", 0))
                return self._json(store.event_rows(parts[2], i0, min(int(q.get("to", i0 + 256)), i0 + 4096)))
            if len(parts) == 4 and parts[1] == "cases" and parts[3].startswith("export."):
                return self._export(parts[2], parts[3].split(".", 1)[1], int(q.get("tz", 0) or 0), q.get("names") == "1")
            return self._err("not found", 404)
        except ValueError as exc:      # an ID or a number that makes no sense
            return self._err(str(exc), 400)
        except Exception as exc:
            traceback.print_exc()
            return self._err(str(exc), 500)

    def do_POST(self):
        parts = [p for p in urlparse(self.path).path.split("/") if p]
        jid = None
        try:
            if self._refused() or self._needs_sign_in(parts) or self._also(parts):
                return None
            body = self._body()
            if parts == ["api", "auth", "login"]:
                return self._login(body)
            if parts == ["api", "auth", "logout"]:
                token = auth.token_of(self.headers.get("Cookie"))
                auth.end(token)
                return self._send(200, b'{"ok": true}', headers={"Set-Cookie": auth.gone_cookie(self._secure)})
            if parts in (["api", "analyze"], ["api", "demo"]):
                # the page sends an id of its own, polls /api/progress/<id> meanwhile and can stop it with .../cancel
                jid, job = _start_job(body)
                if parts[1] == "demo":
                    folder = os.path.join(store.ROOT, "_demo_logs")   # its files one by one: Partition is read too
                    r = run_analysis(demo.build(folder), "Demo case", body.get("settings"), job)
                    with _lock:   # run again, it replaces the earlier demo case: Recent cases keeps one
                        store.drop_demos(r["id"])
                else:
                    paths = [p for p in body.get("paths") or [] if isinstance(p, str) and p.strip()]
                    if not paths:
                        return self._err("Give at least one file or folder path")
                    r = run_analysis(paths, body.get("name"), body.get("settings"), job)
                messages.start(r["id"])
                _auto_summary(r["id"])   # the AI writes the Overview's summary while the page opens the case
                learning.wake(r["id"])   # and LENS learns from the case (lens/learning.py)
                return self._json(known.load(r["id"]) or r)      # with what the team and the other PCs know
            if len(parts) == 4 and parts[:2] == ["api", "cases"] and parts[3] == "export":
                # the export dialog: a format, the power cycles chosen (ids, null = all) and the parts to include
                ids, inc = body.get("ids"), body.get("include")
                if ids is not None and not (isinstance(ids, list) and all(isinstance(i, str) for i in ids)):
                    return self._err("ids: a list of power cycle IDs, or null for all")
                if inc is not None and not isinstance(inc, dict):
                    return self._err("include: which parts to export")
                return self._export(parts[2], str(body.get("format") or ""), int(body.get("tz") or 0),
                                    bool(body.get("names")), ids, inc, body.get("ai_summary"), body.get("ai_label"))
            if len(parts) == 4 and parts[:2] == ["api", "cases"] and parts[3] == "rename":      # name "": its PC's
                if not isinstance(body.get("name"), str):
                    return self._err("name: what the case is called")
                return self._json({"id": parts[2], "name": store.rename(parts[2], body["name"])})
            if len(parts) == 4 and parts[:2] == ["api", "cases"] and parts[3] == "reanalyze":
                # the same logs again, into the same case: the rules now hold what LENS has learned since
                jid, job = _start_job(body)
                old = store.load_result(parts[2])
                if not old:
                    return self._err("case not found", 404)
                paths = store.logs(parts[2], old.get("input_paths") or [])
                gone = [p for p in paths if not os.path.exists(p)]
                if not paths or gone:
                    return self._err("The logs this case was made from are no longer there"
                                     + (f": {', '.join(gone[:3])}" if gone else ""))
                r = run_analysis(paths, old.get("case_name"), body.get("settings"), job, case_id=parts[2])
                messages.start(r["id"])
                _auto_summary(r["id"])   # a new analysis: a new summary
                learning.wake(r["id"])
                return self._json(known.load(r["id"]) or r)
            if len(parts) == 4 and parts[:2] == ["api", "progress"] and parts[3] == "cancel":
                job = _jobs.get(parts[2])
                if job:   # it stops at its next check: in moments, or once Windows has exported the .evtx being read
                    job.cancel()
                return self._json({"ok": bool(job)})
            if parts == ["api", "pick"]:
                return self._json({"paths": _pick(body.get("kind", "folder"))})
            if parts[:2] == ["api", "ai"]:
                return self._ai(parts[2:], body)
            return self._err("not found", 404)
        except Cancelled:
            return self._json({"error": "Analysis stopped", "cancelled": True}, 409)
        except ai.Cancelled:
            return self._json({"error": "Stopped", "cancelled": True}, 409)
        except ai.Busy as exc:
            return self._json({"error": str(exc), "busy": True}, 409)
        except decision.Answered as exc:      # a colleague was quicker: the page shows their answer and asks
            return self._json({"error": str(exc), "answered": exc.entry}, 409)
        except known.Named as exc:
            return self._json({"error": str(exc), "named": self._public_issue(exc.entry)}, 409)
        except (ValueError, FileNotFoundError) as exc:
            return self._err(str(exc), 400)
        except Exception as exc:
            traceback.print_exc()
            return self._err(str(exc), 500)
        finally:
            if jid:
                _jobs.pop(jid, None)

    def do_DELETE(self):
        parts = [p for p in urlparse(self.path).path.split("/") if p]
        if self._refused() or self._needs_sign_in(parts) or self._also(parts):
            return None
        if len(parts) == 3 and parts[:2] == ["api", "cases"]:
            try:
                messages.stop(parts[2])
                store.delete(parts[2])
            except (ValueError, OSError) as exc:      # not a case's name, or a file of it is open elsewhere
                return self._err(str(exc), 400)
            return self._json({"ok": True})
        return self._err("not found", 404)

    # ------------------------------------------------------------ AI (OpenCode on this PC: lens/ai.py, lens/ai_tasks.py)
    def _ai(self, rest, body):
        if rest[:1] and rest[0] in ("test", "ask", "chat", "summarize", "learn-all", "proxy"):
            with learning.people_first():      # LENS's own learning in the background makes way
                return self._ai_now(rest, body)
        return self._ai_now(rest, body)

    def _ai_now(self, rest, body):
        jid = body.get("job") if isinstance(body.get("job"), str) and _JOB_ID.fullmatch(body["job"]) else None
        if rest == ["settings"]:
            ai.save_settings(body)
            return self._json(ai.status())
        if len(rest) == 2 and rest[0] == "cancel":
            _batch_stop.add(rest[1])
            return self._json({"ok": ai.cancel(rest[1])})
        if rest == ["test"]:
            try:
                out = ai.check(jid, (lambda steps: _ai_steps.__setitem__(jid, steps)) if jid else None)
            finally:
                _ai_steps.pop(jid, None)
            if ai.ready()[0]:                  # connected: catch up on the newest case
                for c in store.list_cases()[:1]:
                    learning.wake(c["id"])
            return self._json({**out, "status": ai.status()})
        if rest == ["ask"]:
            return self._json(self._ai_ask(body, jid))
        if rest == ["chat"]:
            return self._json(self._ai_chat(body, jid))
        if rest in (["summarize"], ["learn-all"]):
            try:
                return self._json((self._summarize if rest[0] == "summarize" else self._learn_all)(body, jid))
            finally:
                _batches.pop(jid, None)
                _batch_stop.discard(jid)
        if rest == ["confirm"]:
            return self._json(self._confirm(body))
        if rest == ["issues"]:    # an issue gets the name the team uses for it, or loses it (name null)
            return self._json(self._name_issue(body))
        if rest == ["summary", "again"]:   # the Overview's Write again (or Try again)
            return self._json(summary_state(self._case(body)[0], again=True))
        if rest == ["learning"]:  # the learning in the background: paused, or on again
            out = learning.pause(bool(body.get("paused")))
            if not out["paused"] and body.get("case"):
                learning.wake(self._case(body)[0])
            return self._json(out)
        if rest == ["learned"]:   # an engineer settles a learned event type (it counts, it does not), or leaves it to the logs
            try:
                eid = int(body.get("eid"))
            except (TypeError, ValueError):
                raise ValueError("eid: an event ID")
            learning.decide(str(body.get("provider") or ""), eid, str(body.get("status") or ""), self._signed(body)[0])
            return self._json({"learned": [decision.public_type(r) for r in reversed(decision.learned())], "model": decision.model_card()})
        if rest == ["model", "train"]:
            out = decision.learn(str(body.get("reason") or "retrained from the AI panel")[:120])
            return self._json({**(out or {"training": True}), "model": decision.model_card()})
        if rest == ["model", "use"]:
            try:
                v = int(body.get("v"))
            except (TypeError, ValueError):
                raise ValueError("v: a model version")
            ml.use(decision.models_dir(), v)
            return self._json({"model": decision.model_card()})
        if rest == ["proxy", "start"]:
            return self._json({**ai.start_proxy(), "status": ai.status()})
        if rest == ["proxy", "stop"]:
            return self._json({**ai.stop_proxy(), "status": ai.status()})
        return self._err("not found", 404)

    @staticmethod
    def _case(body):
        cid = str(body.get("case") or "")
        r = known.load(cid) if cid else None
        if not r:
            raise ValueError("Case not found")
        return cid, r

    @staticmethod
    def _gate():
        ok, why = ai.ready()
        if not ok:
            raise ValueError(f"{why}. LENS sends case data only after the connection test shows the AI's tools are locked.")

    def _ai_ask(self, body, jid):
        """One question: the user's own words, or one of the flow diagram's AI tasks on a case. Case data goes only once
        the connection test has shown the AI's tools are locked. A review is kept with the case and comes back with
        the power cycle's decision; a summary is kept; an event type the rules lack is learned."""
        task = body.get("task")
        cid = r = None
        if task == "ask":
            text = str(body.get("text") or "").strip()
            if not text:
                raise ValueError("Type a question first")
            q, meta = {"prompt": text[:20000], "masked": []}, {}
        elif task in ("review", "explain", "summary"):
            self._gate()
            cid, r = self._case(body)
            mask, meta = ai.settings()["mask"], {"case": cid}
            if task == "review":
                q = self._review_q(cid, r, str(body.get("cycle") or ""), mask)
                meta["cycle"] = q["cycle"]
            elif task == "explain":
                prov, log = str(body.get("provider") or ""), body.get("log")
                try:
                    eid = int(body.get("eid"))
                except (TypeError, ValueError):
                    raise ValueError("Choose an event ID")
                row = next((x for x in store.event_ids(cid) if x["p"] == prov and x["e"] == eid
                            and (not log or x["k"] == log)), None)
                if not row:
                    raise ValueError("That event ID is not in this case")
                q = learning.question(cid, r, row, mask)
                meta["event"] = f"{prov} {eid}"
            else:
                q = ai_tasks.summary(r, mask, {x["id"]: x["decision"] for x in decision.case_view(cid, r)["items"]}, beside=_beside(cid, r))
        else:
            raise ValueError("Unknown AI task")
        out = ai.ask(q["prompt"], task=task, job=jid, meta=meta)
        keep = ("ok", "answer", "error", "seconds", "tokens", "model", "version", "backend", "tools_ran", "agent_missing")
        checked = ai_tasks.check(task, out["answer"], q) if out["ok"] else None
        resp = {**{k: out.get(k) for k in keep}, "task": task, "prompt": q["prompt"], "masked": q.get("masked") or [],
                "checked": checked}
        if task == "review" and out["ok"]:
            decision.save_review(cid, q["cycle"], self._review_record(checked, q, out))
            resp["row"] = decision.row(cid, r, q["cycle"])
        elif task == "summary" and out["ok"] and checked:
            rec = {k: checked.get(k) for k in ("technical", "simple", "problems", "json")}
            decision.save_summary(cid, {**rec, "time": decision._now(), "model": out.get("model"), "seconds": out.get("seconds"),
                                        "masked": q.get("masked") or [], "for": r.get("generated") or ""})
            _summary_saved(cid)
            resp["summary"] = decision.case_ai(cid)["summary"]
        elif task == "explain" and checked:
            got = learning.take(q, out)
            resp["learned"] = decision.public_type(got) if got else None
            learning.wake(cid)     # the second answer, in the background
        return resp

    @staticmethod
    def _review_q(cid, r, cycle, mask):
        it = next((x for x in r.get("items") or [] if x.get("id") == cycle), None)
        past = decision.similar(ml.features(it), exclude=(cid, cycle)) if it and it.get("type") != "sleep" else []
        return ai_tasks.review(r, cycle, mask, past, _others(cid, it))

    @staticmethod
    def _review_record(checked, q, out) -> dict:
        """What the reviewer said, kept with the case: its verdict, cause and reasons, each cited event with its line and
        its place in the case (so the panel can point at it), and the past cases it was shown."""
        c = checked or {}
        return {"time": decision._now(), "model": out.get("model"), "backend": out.get("backend"), "seconds": out.get("seconds"),
                **{k: c.get(k) for k in ("json", "strict", "verdict", "cause", "issue", "confidence", "cited", "found", "problems",
                                         "technical", "simple", "refs")},
                "reasons": [{"text": rs["text"], "events": [{**e, "idx": q["idx"].get(e["tag"])} for e in rs["events"]]}
                            for rs in c.get("reasons") or []],
                "past": [{k: p.get(k) for k in ("case", "case_name", "cycle", "cause", "similarity", "desc")} for p in q.get("past") or []],
                "masked": q.get("masked") or [], "answer": (out.get("answer") or "")[:8000]}

    def _ai_chat(self, body, jid):
        """Ask LENS: a conversation, about a case (or one power cycle of it) or about nothing in particular. The case goes
        with the first question; the proxy keeps nothing, so every call sends the conversation so far."""
        turns = [t for t in body.get("turns") or [] if isinstance(t, dict) and t.get("role") in ("user", "assistant")
                 and isinstance(t.get("content"), str)]
        if not turns or turns[-1]["role"] != "user" or not turns[-1]["content"].strip():
            raise ValueError("Type a question first")
        turns = [{"role": t["role"], "content": t["content"][:20000]} for t in turns]
        if len(turns) > 13:   # the first question (it carries the case) and the last six exchanges
            turns = turns[:1] + turns[-12:]
        ctx, meta = ai_tasks.chat_context(None), {"chat": True}
        if body.get("case"):
            self._gate()
            cid, r = self._case(body)
            decs = {x["id"]: x["decision"] for x in decision.case_view(cid, r)["items"]}
            asked = " ".join(t["content"] for t in turns if t["role"] == "user")   # every question so far: its topics stay
            cyc = str(body.get("cycle") or "") or None
            ctx = ai_tasks.chat_context(r, cyc, ai.settings()["mask"], decs, question=asked, types=store.event_ids(cid),
                                        beside=_beside(cid, r, cyc, str(body.get("beside") or "")),
                                        others=_others(cid, next((x for x in r["items"] if x["id"] == cyc), None)))
            meta.update(case=cid, cycle=body.get("cycle"))
        first = (ctx["text"] + "\n\nQUESTION\n" + turns[0]["content"]) if ctx["text"] else turns[0]["content"]
        msgs = [{"role": "user", "content": first}] + turns[1:]
        out = ai.ask(msgs[-1]["content"], task="chat", job=jid, meta=meta, history=msgs[:-1],
                     system=ai_tasks.chat_system(str(body.get("audience") or "technical")))
        return {**{k: out.get(k) for k in ("ok", "answer", "error", "seconds", "model", "backend")},
                "answer": ai_tasks.untag(out.get("answer") or "", ctx.get("issues")), "refs": ai_tasks.check_refs(out["answer"], ctx) if out["ok"] else {}, "masked": ctx["masked"],
                "sent": sum(len(m["content"]) for m in msgs)}

    def _summarize(self, body, jid):
        """The AI panel's Summary: the whole case, or the power cycles chosen. Those the AI reviewer has not read yet are
        reviewed first, one after another (the rules' unsure ones first); then one summary of them all - for a single
        power cycle its review is the summary. The case's summary is kept; one of power cycles is not."""
        self._gate()
        cid, r = self._case(body)
        ids, mask = body.get("cycles"), ai.settings()["mask"]
        if ids is not None:
            if not isinstance(ids, list) or not all(isinstance(i, str) for i in ids):
                raise ValueError("cycles: the power cycles to summarize")
            want = set(ids)
            ids = [x["id"] for x in r["items"] if x.get("type") != "sleep" and x["id"] in want]
            if not ids:
                raise ValueError("Choose at least one shutdown of this case: sleeps are not judged")
        done = decision.case_ai(cid)["reviews"]
        todo = sorted((x for x in r["items"] if x["id"] in set(ids or []) and x["id"] not in done),
                      key=lambda x: (not x.get("needs_review"), x.get("type") not in ("hard", "unknown")))
        many = ids is None or len(ids) > 1
        prog = {"done": 0, "total": len(todo) + (1 if many else 0), "current": None, "failed": 0}
        if jid:
            _batches[jid] = prog
        stopped, error = self._review_cycles(cid, r, [x["id"] for x in todo], jid, prog, mask)
        view = decision.case_view(cid, r)
        out = {"ids": ids, "view": view, "summary": None, "done": prog["done"], "failed": prog["failed"],
               "stopped": stopped, "error": error}
        if stopped or not many or (todo and prog["failed"] == len(todo)):
            return out
        prog["current"] = "the summary"
        decs = {x["id"]: {**x["decision"], "said": self._said(x.get("reviewer")).get("technical")} for x in view["items"]}
        q = ai_tasks.summary(r, mask, decs, ids, _beside(cid, r))
        try:
            res = ai.ask(q["prompt"], task="summary", job=jid, meta={"case": cid, "cycles": ids})
        except ai.Cancelled:
            out["stopped"] = True
            return out
        if not res["ok"]:
            out["error"] = res["error"]
            return out
        c = ai_tasks.check("summary", res["answer"], q) or {}
        rec = {**{k: c.get(k) for k in ("technical", "simple", "problems", "json")}, "time": decision._now(),
               "model": res.get("model"), "seconds": res.get("seconds"), "masked": q.get("masked") or [],
               "for": r.get("generated") or ""}
        if ids is None:
            decision.save_summary(cid, rec)
            _summary_saved(cid)
            view["summary"] = rec
        prog["done"] += 1
        out.update(summary=rec, done=prog["done"])
        return out

    def _review_cycles(self, cid, r, todo, jid, prog, mask):
        """The AI reviewer on these power cycles, one after another, each review kept with the case. -> (stopped, the last
        error). Stops at a cancel, or when the AI cannot be reached."""
        error = ""
        for cyc in todo:
            if jid in _batch_stop:
                return True, error
            prog["current"] = cyc
            q = self._review_q(cid, r, cyc, mask)
            try:
                out = ai.ask(q["prompt"], task="review", job=jid, meta={"case": cid, "cycle": cyc, "batch": True})
            except ai.Cancelled:
                return True, error
            if out["ok"]:
                decision.save_review(cid, cyc, self._review_record(ai_tasks.check("review", out["answer"], q), q, out))
            else:
                prog["failed"] += 1
                error = out["error"]
                if "not running" in error or "refused" in error.lower():
                    break
            prog["done"] += 1
        return False, error

    def _learn_all(self, body, jid):
        """The event learner on the case's event types the rules lack and the AI has not explained yet: those Windows
        logged as errors or warnings, LEARN_ALL_MAX at most."""
        self._gate()
        cid, r = self._case(body)
        todo = [x for x in decision.new_event_types(cid) if not x["learned"] and x["er"] + x["wa"] > 0][:LEARN_ALL_MAX]
        prog = _batches[jid] = {"done": 0, "total": len(todo), "current": None, "failed": 0} if jid else {"done": 0, "total": len(todo), "failed": 0}
        mask, stopped, ids = ai.settings()["mask"], False, store.event_ids(cid)
        for t in todo:
            if jid in _batch_stop:
                stopped = True
                break
            prog["current"] = f"{t['provider']} {t['eid']}"
            row = next((x for x in ids if x["p"] == t["provider"] and x["e"] == t["eid"] and x["k"] == t["log"]), None)
            if not row:
                continue
            q = learning.question(cid, r, row, mask)
            try:
                out = ai.ask(q["prompt"], task="explain", job=jid, meta={"case": cid, "event": prog["current"], "batch": True})
            except ai.Cancelled:
                stopped = True
                break
            if out["ok"] and learning.take(q, out):
                prog["done"] += 1
            else:
                prog["failed"] += 1
                if not out["ok"] and ("not running" in out["error"] or "refused" in out["error"].lower()):
                    break
        learning.wake(cid)         # each one's second answer, in the background
        return {"done": prog["done"], "total": prog["total"], "failed": prog["failed"], "stopped": stopped,
                "view": decision.case_view(cid, r)}

    def _confirm(self, body):
        """An engineer confirms or corrects a shutdown's cause (cause null: takes it back). An answer that corrects the
        model retrains it at once; those that agree with it, once there are enough. seen: when the answer was given that the
        page showed: a colleague's newer one is not overwritten unseen."""
        cid, r = self._case(body)
        cycle, cause = str(body.get("cycle") or ""), body.get("cause")
        (by, user), seen = self._signed(body), body.get("seen") if isinstance(body.get("seen"), str) else None
        if not cause:
            decision.unconfirm(cid, cycle, user=user, seen=seen)
            return {"row": decision.row(cid, known.load(cid), cycle), "model": decision.model_card(), "trained": None}
        before = decision.row(cid, r, cycle) or {}
        d = before.get("decision") or {}
        voices = {"decided": d.get("cause") if d.get("status") in ("agree", "partial") else None,
                  "model": (before.get("model") or {}).get("cause"), "reviewer": (before.get("reviewer") or {}).get("cause")}
        issue = str(body.get("issue") or "")
        decision.confirm(cid, r, cycle, str(cause), str(body.get("note") or ""), by, voices, user=user, seen=seen, issue=issue)
        named, whose = None, ""
        if issue and str(body.get("called") or "").strip():      # ... and the name the team uses for it, from now on in every case
            try:
                whose = self._put_name({**body, "key": issue, "name": body["called"], "seen": body.get("called_seen")})
            except known.Named as exc:      # the answer is kept; the name a colleague gave it meanwhile stays
                named = self._public_issue(exc.entry)
        r = known.load(cid)                                      # with this answer in it
        why = (f"{cycle} was corrected" if decision.corrects(cid, cycle) else whose or
               f"{decision.RETRAIN_AFTER} new confirmations" if decision.pending() >= decision.RETRAIN_AFTER else "")
        trained = decision.learn(why) if why else None
        return {"row": decision.row(cid, r, cycle), "model": decision.model_card(), "trained": trained, "training": bool(why) and not trained,
                "named": named}

    @staticmethod
    def _public_issue(e):
        return {k: v for k, v in e.items() if k not in ("user", "before")}

    def _named(self):
        pcs = known.elsewhere("")
        return [{**self._public_issue(e), "seen": pcs.get(e["key"])} for e in reversed(known.book())]

    def _put_name(self, body) -> str:
        """The team's name for an issue, or (name null) none any more. seen: when it was named, as the page shows it: a colleague's
        newer name is not overwritten unseen. -> why the model has something to learn: whose problem it is was said, or changed."""
        key, (by, user) = str(body.get("key") or ""), self._signed(body)
        seen = body.get("seen") if isinstance(body.get("seen"), str) else None
        cid, before = str(body.get("case") or ""), known.causes().get(key.strip().lower())
        if body.get("name") is None:
            known.forget(key, user=user, seen=seen)
        else:
            r = known.load(cid) if cid else None
            it = next((x for x in (r or {}).get("items") or [] if x.get("id") == body.get("cycle")), {})
            what = next((x for x in (it.get("issues") or []) + (it.get("others") or []) if x["key"] == key), None)
            old = next((e for e in known.book() if e["key"] == key), None)
            if not what and not old:
                raise ValueError("Choose the issue first")
            known.name(key, people.cleaner(r)(what["name"]) if what else old["issue"], str(body.get("name") or ""), str(body.get("ticket") or ""), str(body.get("cause") or ""),
                       by, user=user, seen=seen,
                       source={"case": cid, "case_name": r.get("case_name"), "cycle": it.get("id")} if what else (old or {}).get("from"))
        return "an issue was named" if (known.causes().get(key.strip().lower()) or "") != (before or "") else ""

    def _name_issue(self, body):
        why = self._put_name(body)
        if why:
            decision.learn(why)
        cid = str(body.get("case") or "")
        r = known.load(cid) if cid else None
        return {"issues": self._named(), "row": decision.row(cid, r, str(body.get("cycle") or "")) if r else None}

    # ------------------------------------------------------------ handlers
    def _static(self, path):
        rel = "index.html" if path in ("", "/") else path.lstrip("/")
        full = os.path.normpath(os.path.join(WEB, rel))
        if not full.startswith(os.path.normpath(WEB) + os.sep) or not os.path.isfile(full):
            return self._err("not found", 404)
        ctype = TYPES.get(os.path.splitext(full)[1].lower()) or mimetypes.guess_type(full)[0] or "application/octet-stream"
        if ctype.startswith("text/") or ctype.endswith("javascript"):
            ctype += "; charset=utf-8"
        with open(full, "rb") as fh:
            self._send(200, fh.read(), ctype)

    def _events(self, cid, q):
        if "around" in q:
            evs = store.events_around(cid, int(q["around"]), int(q.get("n", 25)))
            if len(evs) == 1:       # one event, opened: with its words, even if the background has not got to it yet
                evs = [{**evs[0], "msg": messages.one(cid, evs[0]) or ""}]
            return self._json(evs)
        # tag=software|storage: only events with that tag, without their data; last=1: the last `limit` of them; limit=0: all
        tag = q.get("tag") if q.get("tag") in ("software", "storage") else None
        return self._json(store.find_events(cid, q.get("from"), q.get("to"), tag, q.get("q") or "",
                                            int(q.get("limit", 500)), bool(q.get("last"))))

    def _reference(self):
        """What each event ID means, with what LENS uses it for."""
        cfg = catalog.load_config()
        known = reference.uses(cfg)
        learned = {(p, int(e)) for p, e in cfg.get("learned_refs") or []}   # meanings the AI learned
        rows = []
        for k, provs, eid, title, text in reference.table(cfg):
            first = int(str(eid).split("-")[0])
            rows.append([k, provs, eid, title, text, reference.use_of(provs.split("|")[0], first, cfg, known),
                         (provs.lower(), first) in learned])
        self._json(rows)

    def _ids(self, cid):
        """The event IDs in a case, each with what LENS uses it for."""
        cfg = catalog.load_config()
        known = reference.uses(cfg)
        self._json([{**s, "u": reference.use_of(s["p"], s["e"], cfg, known, s)} for s in store.event_ids(cid)])

    def _kept(self) -> str:
        """The folder the answers and the model are in, for whoever looks after them; "" when it is the program's own."""
        return "" if data.same(data.now(), data.HERE) else data.now()

    @staticmethod
    def _said(rv) -> dict:
        """What the AI said of a power cycle, with the events' names in place of their tags: on paper there is nothing to click."""
        return {k: ai_tasks.in_words((rv or {}).get(k) or "", (rv or {}).get("refs")) for k in ("technical", "simple")}

    @staticmethod
    def _ai_for_report(cid, r) -> dict:
        """The decision layer as a report shows it (report.py): each shutdown's voices, decision and engineer's answer."""
        v = decision.case_view(cid, r)
        items = {}
        for x in v["items"]:
            m, rv, c = x.get("model"), x.get("reviewer"), x.get("confirmed")
            items[x["id"]] = {"decision": x["decision"], "rules": x["rules"]["cause"],
                              "model": [m["cause"], m["p"]] if m else None,
                              "reviewer": (rv.get("cause") if decision.reviewer_valid(rv) else "unchecked") if rv else None,
                              "said": Handler._said(rv)
                              if decision.reviewer_valid(rv) else None,
                              "confirmed": {k: c.get(k) for k in ("cause", "by", "when", "note", "issue")} if c else None}
        for x in v["sleeps"]:
            rv = x["reviewer"]
            if rv and rv.get("reasons") and rv.get("found") == rv.get("cited"):
                items[x["id"]] = {"sleep": True, "said": Handler._said(rv)}
        return {"items": items, "summary": v["summary"], "model_v": (v["model"]["current"] or {}).get("v"),
                "counts": v["counts"]}

    @staticmethod
    def _full_lists(cid, r, ids=None):
        """The app, update and service lists of these power cycles (None: all) with every event, not only the nearest the
        analysis keeps: an export holds what the panel shows once its lists are loaded."""
        want = None if ids is None else set(ids)
        for it in r.get("items") or []:
            sw = it.get("software") or {}
            if want is not None and it.get("id") not in want:
                continue
            for side in ("before", "after"):
                w = sw.get(side)
                if not w or (w.get("total") or 0) <= len(w.get("events") or []):
                    continue
                a = engine.parse_time(w["anchor"]).timestamp() if w.get("anchor") else None
                evs = store.find_events(cid, w["from"], w["to"], "software", "", 0)
                for x in evs:
                    if a is not None:
                        x["offset_s"] = round(engine.parse_time(x["time"]).timestamp() - a, 1)
                sw[side] = {**w, "events": evs}

    def _export(self, cid, fmt, tz, names=False, ids=None, include=None, ai_summary=None, ai_label=None):
        """ids: the power cycles to export (None = all); include: the parts (report.include_of). ai_label: a download from
        the AI panel's Summary, with its summary of the power cycles chosen (ai_summary: technical, simple) - the page holds
        it, LENS does not keep it - in place of the case's."""
        r = known.load(cid)
        if not r:
            return self._err("case not found", 404)
        r["brief"] = brief.case(r)   # of the whole case, also when only some power cycles are exported
        inc = report.include_of(include, every=fmt in ("xlsx", "json"))
        if inc["details"] or fmt == "json":   # each power cycle in full: every app event of its lists, as its panel loads them
            self._full_lists(cid, r, ids)
        hide = (lambda x: x) if names else people.cleaner(r)
        if not names:   # a report leaves the PC: people's account names stay behind unless asked for
            r = report.redact(r)
        if inc["ai"]:
            r["ai"] = self._ai_for_report(cid, r)
            if ai_label:
                sm = ai_summary if isinstance(ai_summary, dict) else {}
                r["ai"]["summary"] = {"technical": str(sm.get("technical") or "")[:8000], "simple": str(sm.get("simple") or "")[:8000],
                                      "scope": str(ai_label)[:120]} if sm else None
            r["ai"] = hide(r["ai"])
        r = report.select(r, ids)
        sel = r.get("selection")
        name = f"LENS_{store.label(cid, r.get('case_name'))}" + ("" if not sel else f"_{sel['ids'][0]}" if len(sel["ids"]) == 1
                                else f"_{len(sel['ids'])}-of-{sel['of']}") + ("_AI-summary" if ai_label else "")
        try:
            if fmt == "pdf":
                body, ct = pdf.html_to_pdf(report.to_html(r, tz, include)), "application/pdf"
            elif fmt == "html":
                body, ct = report.to_html(r, tz, include), "text/html; charset=utf-8"
            elif fmt == "xlsx":
                body, ct = report.to_xlsx(r, tz, include), "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
            elif fmt == "csv":
                body, ct = report.to_csv(r, tz), "text/csv; charset=utf-8"
            elif fmt == "json":
                body, ct = report.to_json(r), "application/json; charset=utf-8"
            else:
                return self._err("unknown format")
        except pdf.Unavailable as exc:   # the page prints the HTML report instead (Save as PDF)
            return self._json({"error": str(exc), "print": True}, 501)
        self._send(200, body, ct, {"Content-Disposition": f'attachment; filename="{name}.{fmt}"'})


def serve(port: int = 8765, open_browser: bool = True):
    from . import host
    os.makedirs(store.ROOT, exist_ok=True)
    if host.running():
        raise SystemExit(f"\n  LENS serves the team from this folder: open {host.links(host.config())[0]}\n")
    alone = host.lock("one")
    if not alone.take():                     # two would write to the same cases, answers and model
        there = next((f"http://127.0.0.1:{p}/" for p in range(port, port + 20) if host._plain_lens(p)), "")
        if there and open_browser:
            webbrowser.open(there)
        raise SystemExit(f"\n  LENS runs already{': ' + there if there else ', in another window'}. Close that one first to start it anew (Ctrl+C in its window)\n")
    httpd = None
    for p in range(port, port + 20):
        try:
            httpd = ThreadingHTTPServer(("127.0.0.1", p), Handler)
            port = p
            break
        except OSError:
            continue
    if httpd is None:
        raise SystemExit("No free port found")
    url = f"http://127.0.0.1:{port}/"
    seal.warm()   # the sign-in page's key, made now so the first sign-in does not wait
    print(f"\n  LENS {build.name()} running at {url}\n  (local only - press Ctrl+C to stop)\n{data.lines()}")
    threading.Thread(target=host.daily_for_one, daemon=True, name="lens-daily").start()
    if open_browser:
        threading.Timer(0.6, lambda: webbrowser.open(url)).start()
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\n  stopped")
    finally:
        httpd.server_close()
        alone.drop()
