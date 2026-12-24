"""Windows' own words for the events of a case - what Event Viewer shows on its General tab - added once the case is open.

Windows looks up and words every single event, which takes many times longer than reading them, and no verdict reads the
words. So a case is analysed and shown without them, and they are added here, in the background: the .evtx files are read
again one after another, then the words go into the case's events. messages.json in the case's folder says what is still
to do, so a pass that LENS was closed in starts again when the case is next opened. An event opened before its words are
there gets them right away (one).
"""
from __future__ import annotations

import os
import threading
import time
from typing import Dict, List, Optional

from . import parser, store
from .disk import write_json
from .models import iso

FILE = "messages.json"
_lock = threading.Lock()
_turn = threading.Lock()             # one case at a time
_run: Dict[str, dict] = {}           # case id -> {"files", "n" (files read), "read" (events), "stop"} while it is worked on


class _Stopped(BaseException):
    """The case was deleted or is being analysed again. A BaseException, so that no reader takes it for a broken log."""


def known(case_id: str) -> Dict[tuple, str]:
    """The words an earlier analysis of this case has already got, when it got them all."""
    return store.messages(case_id) if store.note(case_id, FILE).get("state") == "done" else {}


def plan(case_id: str, result: dict, had: bool = False, into: str = None) -> None:
    """Note which of a new case's logs were read without their words: only wevtutil leaves them out. had: they are known.
    into: the folder the case is being made in (store.save)."""
    files = [s["path"] for s in result.get("sources") or [] if s.get("reader") == "wevtutil" and s.get("events")]
    note = {"state": "none" if not files else "done" if had else "todo", "files": files}
    if into:
        write_json(os.path.join(into, FILE), note)
    elif files or store.note(case_id, FILE):
        store.note(case_id, FILE, note)


def start(case_id: str) -> dict:
    """Add the words now, in the background, if that is still to do. -> state()"""
    if store.note(case_id, FILE).get("state") == "todo":
        with _lock:
            if case_id not in _run:
                run = _run[case_id] = {"files": 0, "n": 0, "read": 0, "stop": False}
                threading.Thread(target=_work, args=(case_id, run), daemon=True).start()
    return state(case_id)


def state(case_id: str) -> dict:
    """{"state": "none" (they came with the logs) | "todo" | "reading" | "done" | "failed", ...} for the page."""
    note = store.note(case_id, FILE)
    with _lock:
        run = _run.get(case_id)
        if run:
            return {"state": "reading", "files": run["files"], "n": run["n"], "read": run["read"]}
    return {k: v for k, v in note.items() if k != "files"} if note.get("state") else {"state": "none"}


def stop(case_id: str, wait_s: float = 15) -> None:
    """The case is about to be deleted or analysed again: end its pass, and wait until it has let go of the files."""
    until = time.time() + wait_s
    while time.time() < until:
        with _lock:
            run = _run.get(case_id)
            if not run:
                return
            run["stop"] = True
        time.sleep(0.05)


def key(e) -> tuple:
    return e.rid, e.provider, e.eid, iso(e.time)


def _work(case_id: str, run: dict) -> None:
    note = store.note(case_id, FILE)

    def tick(n=None, _=None):
        if n is not None:
            run["read"] = n
        if run["stop"]:
            raise _Stopped()

    mine = False
    try:
        while not mine:
            mine = _turn.acquire(timeout=0.2)
            tick()
        note.update(_add(case_id, note, run, tick))
        store.note(case_id, FILE, note)
    except _Stopped:
        pass
    except Exception as exc:                     # the case works without them: said in Data quality
        try:
            store.note(case_id, FILE, {**note, "state": "failed", "why": str(exc) or exc.__class__.__name__})
        except OSError:                          # deleted meanwhile
            pass
    finally:
        if mine:
            _turn.release()
        with _lock:
            if _run.get(case_id) is run:
                del _run[case_id]


def _add(case_id: str, note: dict, run: dict, tick) -> dict:
    """Read every log's words, then write them into the case. -> what messages.json says of it"""
    t0 = time.time()
    words, same, errors = {}, {}, []             # the same sentence is logged thousands of times: kept once
    files = [p for p in store.logs(case_id, note.get("files") or []) if os.path.isfile(p)]
    run["files"] = len(files)
    for path in files:
        try:
            for e in parser.read_messages(path, tick):
                if e.msg and e.rid is not None:
                    words[key(e)] = same.setdefault(e.msg, e.msg)
        except Exception as exc:                 # the other logs still get theirs
            errors.append(f"{os.path.basename(path)}: {exc}")
        run["n"] += 1
        run["read"] = 0
    tick()
    added = store.add_messages(case_id, words, tick) if words else 0
    out = {"added": added, "seconds": round(time.time() - t0, 1)}
    if errors or not files:
        return {"state": "failed", "why": "; ".join(errors) or "the logs are no longer there", **out}
    return {"state": "done", **out}


def one(case_id: str, e: dict) -> Optional[str]:
    """The words of one event (as stored), when the background has not got to it yet; None when there are none to be had."""
    if e.get("msg") or e.get("rid") is None or store.note(case_id, FILE).get("state") not in ("todo", "failed"):
        return e.get("msg")
    for path in _files(case_id):
        if os.path.basename(path) == e.get("source") and os.path.isfile(path):
            try:
                got = next((x for x in parser.read_messages(path, only=e["rid"])
                            if (x.provider, x.eid, x.channel) == (e["provider"], e["eid"], e["channel"])), None)
            except Exception:                    # no words then, as for a provider this PC does not have
                got = None
            if got and got.msg:
                return got.msg
    return None


def _files(case_id: str) -> List[str]:
    return store.logs(case_id, store.note(case_id, FILE).get("files") or [])
