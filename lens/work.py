"""The heavy work: analysing a case, training the model.

run_analysis does one analysis from start to end in the process that calls it: LENS for one person, the command line, the tests.
A LENS that serves a team (lens/teamserver.py) gives each analysis a process of its own (Analyses): AT_ONCE run at the same time,
the others wait their turn, and the page stays quick for everybody. That process writes the case to a folder under cases/_new;
only when it is complete does the server put it among the cases. One that is stopped or breaks leaves nothing behind and
takes nobody with it. The model is trained the same way (Trainer): one model for everybody, one training at a time, and the
new version takes the old one's place between two requests.

The process is this program again (run_lens.py _work): one JSON object on its input says what to do, one JSON object a line on its
output says how far it is.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import threading
import time
import traceback
from typing import Callable, Dict, List, Optional

from . import ai, catalog, decision, demo, engine, messages, ml, parser, store, turns

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
AT_ONCE = 2                 # analyses at the same time
EACH = 5                    # analyses one person may have running and waiting
STUCK_S = 900               # no sign of progress for so long: the analysis is stopped, and so is a training that takes this long
TELL_S = 600                # how long after its end an analysis's outcome can be asked for


class Cancelled(BaseException):
    """The analysis was stopped from the UI. A BaseException, like KeyboardInterrupt, so that no reader's
    "this file failed, try the next" handler takes it for a broken log."""


class Job:
    """What one analysis is doing, for the UI's progress view: the step and its counts, kept for GET /api/progress.
    Called by the parser, the engine and the store as they go; after cancel() its next call stops the analysis."""

    def __init__(self):
        self.state = {"step": "start"}
        self.cancelled = False

    def cancel(self):
        self.cancelled = True

    def __call__(self, step, **info):
        if self.cancelled and step != "save":   # a case being written is finished rather than left half-saved
            raise Cancelled()
        self.state = {"step": step, **info}


def run_analysis(paths, name=None, settings=None, progress=None, case_id=None, owner=None, at=None, into=None):
    """progress: a Job (or any callable taking a step name and counts) told what the analysis is doing.
    case_id: analyse again into this case (its AI reviews and engineers' answers stay with it).
    owner: {"user", "name"} of who asked for it. into: write the case to this folder, for store.put; at: the time its ID begins with."""
    step = progress or (lambda *a, **k: None)
    cfg = catalog.load_config()
    for k, v in (settings if isinstance(settings, dict) else {}).items():
        if k in cfg["settings"] and isinstance(v, (int, float)) and not isinstance(v, bool) and 0 < v < 1e9:
            cfg["settings"][k] = v
    words = messages.known(case_id) if case_id else {}     # what Windows says of each event, from the analysis before
    t0 = time.time()
    events, sources, skipped = parser.load(paths, step)
    read_s = time.time() - t0
    if not events:
        errs = "; ".join(f"{s['file']}: {s['error']}" for s in sources if s.get("error"))
        if not sources and skipped:
            raise ValueError(f"No System, Application or Storport log in the folder ({len(skipped)} other logs skipped).")
        raise ValueError("No events could be read." + (f" {errs}" if errs else
                         " Check the path contains .evtx or .xml files."))
    if words:
        for e in events:
            e.msg = e.msg or words.get(messages.key(e), "")
    result = engine.analyze(events, cfg, sources, step)
    result["case_name"] = name or result.get("computer") or "case"
    result["input_paths"] = list(paths)
    result["skipped_files"] = len(skipped)
    result["analysis_seconds"], result["read_seconds"] = round(time.time() - t0, 2), round(read_s, 2)
    cid = case_id or store.new_id(result["case_name"], at)
    result["id"] = cid
    if owner:
        result["owner"] = owner
    if into:      # its logs move with it
        there = store._dir(cid)
        result["input_paths"] = [_moved(p, into, there) for p in result["input_paths"]]
        for s in result.get("sources") or []:
            s["path"] = _moved(s.get("path"), into, there)
    elif case_id:   # the model's examples of this case are made again from the new result
        try:
            os.remove(os.path.join(store._dir(cid), "features.json"))
        except OSError:
            pass
    found = {"events": len(events), "power_cycles": result["counts"]["power_cycles"], "sleeps": len(result["items"])
             - result["counts"]["power_cycles"]}
    step("review", **found)   # the last chance to stop: nothing is saved yet
    step("save", frac=0.0, **found)
    if case_id and not into:
        messages.stop(case_id)
    with _saving:
        store.save(cid, result, events, lambda f: step("save", frac=f, **found), into, again=bool(case_id))
        messages.plan(cid, result, bool(words), into)
    return result


_saving = threading.Lock()


def _moved(path, old: str, new: str):
    """This path once the folder `old` has become `new`."""
    p = str(path or "")
    return os.path.join(new, os.path.relpath(p, old)) if p and os.path.normcase(os.path.abspath(p)).startswith(os.path.normcase(os.path.abspath(old)) + os.sep) else path


# ------------------------------------------------------------------ the process that does the work
def child() -> int:
    """run_lens.py _work: one job, from standard input."""
    out = sys.stdout.buffer
    sys.stdout = sys.stderr          # whatever a library prints: not among the answers
    last = [0.0, None]

    def say(**line):
        out.write(json.dumps(line, ensure_ascii=False).encode("utf-8") + b"\n")
        out.flush()

    def step(name, **info):
        now = time.monotonic()
        if name != last[1] or now - last[0] >= 0.2:
            last[:] = [now, name]
            say(step=name, **info)

    try:
        job = json.loads(sys.stdin.buffer.read().decode("utf-8"))
        if os.name != "nt":
            os.nice(5)               # the pages come first (on Windows: the way it is started)
        store.ROOT, catalog.FOLDER = job["root"], job.get("folder") or catalog.FOLDER
        if job["do"] == "train":
            made = decision.prepare(job["reason"])
            say(step="done", model=made["model"].to_json(), **{k: made[k] for k in ("meta", "promote", "at", "against")})
            return 0
        paths = job["paths"]
        if job.get("demo"):
            paths = demo.build(os.path.join(job["into"], "_demo_logs"))
        r = run_analysis(paths, job.get("name"), job.get("settings"), step, job.get("case"), job.get("owner"), job.get("at"), job["into"])
        say(step="done", case=r["id"])
        return 0
    except ValueError as exc:        # said to the person as it is
        say(step="error", error=str(exc))
    except MemoryError:
        say(step="error", error="This PC ran out of memory while reading these logs. Try them in smaller parts.")
    except Exception as exc:
        traceback.print_exc()
        say(step="error", error=f"The analysis failed: {exc.__class__.__name__}: {exc}")
    return 1


def _python() -> str:
    """In the background LENS runs in pythonw, which has no standard output: its processes, which answer by theirs, get python."""
    exe = re.sub(r"(?i)pythonw(\.exe)$", r"python\1", sys.executable)
    return exe if os.path.isfile(exe) else sys.executable


def _start(job: dict) -> subprocess.Popen:
    opts = {"start_new_session": True} if os.name != "nt" else {
        "creationflags": getattr(subprocess, "CREATE_NO_WINDOW", 0) | getattr(subprocess, "BELOW_NORMAL_PRIORITY_CLASS", 0)}
    p = subprocess.Popen([_python(), os.path.join(HERE, "run_lens.py"), "_work"], cwd=HERE, stdin=subprocess.PIPE,
                         stdout=subprocess.PIPE, stderr=subprocess.PIPE, **opts)
    p.said = b""

    def errors():                    # read as it comes, so that the process never waits for it; the end of it goes to the log
        with p.stderr:
            for line in p.stderr:
                p.said = (p.said + line)[-4000:]
    threading.Thread(target=errors, daemon=True).start()
    try:
        p.stdin.write(json.dumps({**job, "root": store.ROOT, "folder": catalog.FOLDER}, ensure_ascii=False).encode("utf-8"))
        p.stdin.close()
    except OSError:                  # it ended at once: its output says why
        pass
    return p


def _lines(p: subprocess.Popen):
    with p.stdout:
        for raw in p.stdout:
            try:
                line = json.loads(raw.decode("utf-8"))
            except ValueError:
                continue
            if isinstance(line, dict):
                yield line


# ------------------------------------------------------------------ analyses, each in its process
def new_dir() -> str:
    """Where cases are made and logs uploaded, before they are among the cases."""
    return os.path.join(store.ROOT, "_new")


class _Task:
    def __init__(self, jid: str, who: dict, name: str, job: dict):
        self.id, self.who, self.name, self.job = jid, who, name, job
        self.state, self.changed = {"step": "queued"}, time.monotonic()
        self.proc: Optional[subprocess.Popen] = None
        self.stop, self.stuck, self.ended = False, False, 0.0


class Analyses:
    """The team's analyses. done(case ID, demo) is called once a case is in place."""

    def __init__(self, at_once: int = AT_ONCE, done: Callable = None, log: Callable = None):
        self.line = turns.Line(at_once)
        self._done, self._log = done or (lambda cid, demo: None), log or (lambda text: None)
        self._tasks: Dict[str, _Task] = {}
        self._lock = threading.Lock()
        self._closed = False
        threading.Thread(target=self._watch, daemon=True, name="lens-analyses").start()

    def add(self, jid: str, who: dict, name: str, into: str, **job) -> None:
        """Put an analysis in the line; state(jid) says how far it is. into: its folder under cases/_new."""
        with self._lock:
            if sum(1 for t in self._tasks.values() if t.who["user"] == who["user"] and not t.ended) >= EACH:
                raise ValueError(f"You have {EACH} analyses under way: wait for one to end")
            if jid in self._tasks:
                raise ValueError("This analysis has been started already")
            t = self._tasks[jid] = _Task(jid, who, name, {**job, "do": "analyze", "name": name, "into": into, "at": store.stamp()})
        threading.Thread(target=self._run, args=(t,), daemon=True).start()

    def state(self, jid: str, user: str) -> Optional[dict]:
        t = self._tasks.get(jid)
        if not t or t.who["user"] != user:
            return None
        if t.state["step"] == "queued":
            return {"step": "queued", "place": self.line.place(jid) or 1}
        return t.state

    def mine(self, user: str) -> List[dict]:
        """This person's analyses under way, for the list beside Recent cases."""
        return [{"job": t.id, "name": t.name, "step": t.state["step"]} for t in list(self._tasks.values())
                if t.who["user"] == user and not t.ended]

    def cancel(self, jid: str, user: str) -> bool:
        t = self._tasks.get(jid)
        if not t or t.who["user"] != user or t.ended:
            return False
        t.stop = True
        if t.proc:
            ai._kill(t.proc)
        return True

    def close(self) -> None:
        self._closed = True
        for t in list(self._tasks.values()):
            t.stop = True
            if t.proc:
                ai._kill(t.proc)

    def _run(self, t: _Task) -> None:
        into, end = t.job["into"], None
        try:
            with self.line.turn(t.who["user"], job=t.id, wait=24 * 3600, stopped=lambda: t.stop):
                end = self._work(t)
            if end["step"] == "done":
                again, cid = bool(t.job.get("case")), end["case"]
                if again:
                    messages.stop(cid)
                store.put(cid, into, again)
        except turns.Left:
            end = {"step": "stopped"}
        except turns.TooLong:
            end = {"step": "error", "error": "The analyses before this one took too long: try again"}
        except Exception as exc:     # the disk is full, a file is held open ...
            traceback.print_exc()
            end = {"step": "error", "error": f"The case could not be saved: {exc}"}
        if end["step"] != "done":
            shutil.rmtree(into, ignore_errors=True)
        t.ended, t.state = time.monotonic(), end
        self._log(f"analysis {t.name or '(no name)'} by {t.who['user']}: {end.get('case') or end.get('error') or end['step']}")
        if end["step"] == "done":
            try:
                self._done(end["case"], bool(t.job.get("demo")), t.who["user"])
            except Exception:        # the case is there; the AI's part of it is tried again when it is opened
                traceback.print_exc()

    def _work(self, t: _Task) -> dict:
        if self._closed or t.stop:
            return {"step": "stopped"}
        end = None
        t.state, t.changed = {"step": "start"}, time.monotonic()
        t.proc = _start(t.job)
        if t.stop:                   # stopped while it started
            ai._kill(t.proc)
        for line in _lines(t.proc):
            if line != t.state:
                t.changed = time.monotonic()
            if line.get("step") in ("done", "error"):
                end = line
            else:
                t.state = line
        t.proc.wait()
        if t.stop:
            return {"step": "stopped"}
        if t.stuck:
            return {"step": "error", "error": f"The analysis made no progress for {STUCK_S // 60} minutes and was stopped. One of the logs may be damaged."}
        if not end:                  # it ended without a word: killed, or Python could not start
            self._log(f"analysis process ended with code {t.proc.returncode}: {t.proc.said.decode('utf-8', 'replace')[-1500:]}")
            return {"step": "error", "error": "The analysis ended unexpectedly. The log on the PC that hosts LENS says more."}
        if end["step"] == "error" and t.proc.said:
            self._log(t.proc.said.decode("utf-8", "replace")[-1500:])
        return end

    def _watch(self) -> None:
        while not self._closed:
            time.sleep(2)
            now = time.monotonic()
            for t in list(self._tasks.values()):
                if t.proc and not t.ended and not t.stop and now - t.changed > STUCK_S:
                    t.stuck = True
                    ai._kill(t.proc)
                if t.ended and now - t.ended > TELL_S:
                    with self._lock:
                        self._tasks.pop(t.id, None)


# ------------------------------------------------------------------ one model for everybody
class Trainer:
    """Trains the model in a process of its own, one training at a time. Woken by every engineer's answer that calls for it and
    after every analysis; answers given while it trains are in the next round. Until a new version has passed its checks,
    everybody goes on with the one in use."""
    GATHER_S = 3                # so that several answers in a row make one training
    LATE_S = 600                # an answer waits no longer than this to be learned from, however few there are

    def __init__(self, log: Callable = None):
        self._cv = threading.Condition()
        self._why: List[str] = []
        self._log, self._closed, self._proc, self.training = log or (lambda text: None), False, None, False
        self.last: Optional[dict] = None
        threading.Thread(target=self._loop, daemon=True, name="lens-trainer").start()

    def wake(self, reason: str) -> None:
        with self._cv:
            if reason not in self._why:
                self._why.append(reason)
            self._cv.notify_all()

    def busy(self) -> bool:
        """It trains now, or is about to."""
        return self.training or bool(self._why)

    def close(self) -> None:
        with self._cv:
            self._closed = True
            self._cv.notify_all()
        if self._proc:
            ai._kill(self._proc)

    def _loop(self) -> None:
        while True:
            with self._cv:
                if not self._why:
                    self._cv.wait(60)
                if self._closed:
                    return
            try:
                if not self._why and decision.waits() > self.LATE_S:
                    self.wake("engineers' answers")
                if self._why:
                    time.sleep(self.GATHER_S)
                    with self._cv:
                        why, self._why, self.training = self._why, [], True
                    self.train("; ".join(why[:3]) + (f" and {len(why) - 3} more" if len(why) > 3 else ""))
            except Exception:        # the model in use stays in use; the next answer tries again
                traceback.print_exc()

    def train(self, why: str) -> Optional[dict]:
        """One training. None: the model in use changed meanwhile (an admin put another version in use), so it is done again."""
        self.training = True
        try:
            self._proc = p = _start({"do": "train", "reason": why})
            late = threading.Timer(STUCK_S, ai._kill, (p,))      # one that hangs must not keep the model from ever learning again
            late.daemon, end = True, None
            late.start()
            try:
                for line in _lines(p):
                    end = line
                p.wait()
            finally:
                late.cancel()
            if not end or end.get("step") != "done":
                self._log(f"training: {(end or {}).get('error') or p.said.decode('utf-8', 'replace')[-800:] or 'ended without a word'}")
                return None
            got = decision.keep({**end, "model": ml.Model.from_json(end["model"])})
            if got is None:
                self.wake(why)
            else:
                self.last = got
                self._log(f"model v{got['entry']['v']} ({why}): {'in use' if got['promoted'] else 'kept aside, the one before did better'}")
            return got
        finally:
            self._proc, self.training = None, False
