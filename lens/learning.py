"""How LENS learns the event types its rules do not have. The AI proposes, the logs decide, an engineer has the last word.

  1. identify   After each analysis the AI is asked what the unknown warnings and errors mean, the most telling first. Each
                is asked twice, on its own, and the two answers must agree (a third one settles it if they do not). The AI
                is never told how often an event came before a failure: its answer and the count stay two separate witnesses.
  2. check      LENS counts, over every saved case: was the event logged right before the hard shutdowns, and was it
                logged when the PC ran normally (right before a normal stop, and in the middle of a session that ended
                well)? Two sequential tests (Wald) read the counts: one for "it goes with failures", one for "it is routine".
  3. use        Only a type both agree on counts in the verdicts (catalog.py: at most as a warning). The others give a
                name and a meaning, nothing else.
  4. again      Every new case adds to the counts, so a type can earn its place later, or lose it. An engineer's
                "Count it" or "Reject" settles it for good, whatever the counts say.

The test. For one PC the counts make a 2x2 table; with its margins fixed, which windows hold the event is a draw without
replacement (hypergeometric) when the event has nothing to do with failures. The likelihood ratio against "k times the
odds before a failure" is an e-value: PCs multiply, and it may be looked at after every new case without spending any
error. Many types are tested at once, so the e-values go through Benjamini-Hochberg's rule for e-values (e-BH), which keeps
the expected share of wrong ones among those that count below FALSE_SHARE. Comparing windows of the same PC only means
a PC that logs something all the time tells nothing. Assumed: the windows of one PC are alike but for the failure. A bad
week breaks that, so a type also needs failures on MIN_PCS different PCs.

Kept in cases/_ai/: evidence/<case>.json (counts, event IDs and times; the PC's name only as a hash; stays when the case is
deleted, like the engineers' answers), learned.json (what the AI said and where each type stands), learning.json (paused?).
The demo case is made up: nothing is learned from it.
"""
from __future__ import annotations

import hashlib
import math
import os
import threading
import time
from collections import Counter
from contextlib import contextmanager
from datetime import datetime
from functools import lru_cache
from typing import Dict, List, Optional, Tuple

from . import ai, catalog, compare, messages, reference, store
from .disk import read_json, write_json

EVIDENCE_V = 1
FALSE_SHARE = 0.05      # of the types that count, the share that may be there by chance
ROUTINE_E = 40          # this much evidence that a type is routine (two tests, together 1 in 20 to be wrong) and it stops being watched
ODDS = (4, 10, 30, 90)  # "goes with failures": the odds before a failure are this many times those of normal running ...
CHANCE = 2              # ... against no more than this many: a small difference has other reasons (apps closed before a stop)
WORTH = 5               # less than this many times is not worth a warning: "routine" is tested against it
MIN_PCS = 2             # failures with it on this many PCs before the logs alone make it count
AUTO_TYPES = 10         # new types the AI is asked about after one analysis, on its own
TRIES = 3               # questions about one type that gave no usable answer before LENS stops asking
ANSWERS = 3             # answers of the AI kept for one type
MINUTE = 60             # Windows notes every minute that it still runs
SLACK_S = 5             # an orderly stop still writes for a moment after the time it is known by
SEVERITIES = ("info", "warning", "error", "critical")      # mildest first
WARNED = SEVERITIES[1:]
GROUP = {"storage": "drive", "app": "software", "update": "software", "service": "software", "driver": "software"}

_lock = threading.RLock()


# ------------------------------------------------------------------ files
def now() -> str:
    return datetime.now().astimezone().isoformat(timespec="microseconds")


def _dir() -> str:
    return os.path.join(store.ROOT, "_ai")


def _evidence_dir() -> str:
    return os.path.join(_dir(), "evidence")


def rows() -> List[dict]:
    """The event types the AI has explained, oldest first."""
    got = read_json(catalog.learned_path(), [], sure=True)
    return [r for r in got if isinstance(r, dict) and r.get("provider") and str(r.get("eid", "")).isdigit()] if isinstance(got, list) else []


def key_of(provider: str, eid) -> str:
    return f"{str(provider).lower()}|{int(eid)}"


def _find(got: List[dict], key: str) -> Optional[dict]:
    return next((r for r in got if key_of(r["provider"], r["eid"]) == key), None)


# ------------------------------------------------------------------ 1. what one case shows
def _pc(result: dict, cid: str) -> str:
    return hashlib.sha256(("LENS " + (str(result.get("computer") or "").strip().lower() or cid)).encode("utf-8")).hexdigest()[:16]


def _windows(result: dict, near: float, far: float) -> List[dict]:
    """The moments to look at: before every hard shutdown ("F"), before every normal stop ("S"), and in the middle of
    every session that ended well ("M"). {"id", "kind", "from", "to", "since"}."""
    out = []
    for it in result.get("items") or []:
        off = compare.times(it)[0]
        if it.get("type") == "sleep" or off is None:
            continue
        since, alive = compare._edges(it)[0], it.get("heartbeat_ts")
        if it["type"] == "hard":
            # When a PC dies the time it went off is often only known as its last event - an event picked for being the last,
            # not for being a warning: count it, and whatever a PC logs most seems to announce failures. Windows' own
            # heartbeat (6008) does not depend on any event: it died within the minute after it. Without one, the last event
            # is left out
            by_beat = alive is not None and off <= alive + MINUTE
            out.append({"id": f"{off:.0f}", "kind": "F", "to": alive + MINUTE if by_beat else off - 1, "since": since})
        elif compare.is_passed(it):
            out.append({"id": f"{off:.0f}", "kind": "S", "to": off + SLACK_S, "since": since})
            if since is not None and off - since >= 4 * near:
                mid = since + (off - since) / 2
                out.append({"id": f"{mid:.0f}m", "kind": "M", "to": mid, "since": since,
                            "far": off - since >= 4 * far})      # the long window would run into the stop's own
    return out


def observe(cid: str, result: dict = None) -> Optional[dict]:
    """Count, once per analysis of a case, which unknown warnings and errors were logged at which moments. Kept."""
    p = os.path.join(_evidence_dir(), f"{cid}.json")
    result = result or store.load_result(cid)
    if not result or store._is_demo(result.get("input_paths")):
        return None
    stamp = result.get("generated") or ""
    hit = read_json(p, None)
    if isinstance(hit, dict) and hit.get("v") == EVIDENCE_V and hit.get("for") == stamp:
        return hit
    st = result.get("settings") or {}
    # every window ends within a minute after the PC went off or before (see _windows), and all are equally long
    near, far = float(st.get("drive_window_s") or 60) + MINUTE, float(st.get("software_window_s") or 900) + MINUTE
    base = catalog.load_config(learned=False)
    known = reference.uses(base)
    types: Dict[str, dict] = {}
    for s in store.event_ids(cid):
        if s["er"] + s["wa"] > 0 and not reference.use_of(s["p"], s["e"], base, known, s):
            t = types.setdefault(key_of(s["p"], s["e"]), {"provider": s["p"], "eid": int(s["e"]), "n": 0, "near": [], "far": []})
            t["n"] += s["er"] + s["wa"]
    units = []
    if types:
        for w in _windows(result, near, far):
            seen = store.warned_between(cid, max(w["to"] - far, w["since"] or 0), w["to"])      # {key: the latest time}
            i = len(units)
            units.append([w["id"], w["kind"], int(w.get("far", True))])
            for k, last in seen.items():
                if k in types:
                    if last >= w["to"] - near:
                        types[k]["near"].append(i)
                    if w.get("far", True):
                        types[k]["far"].append(i)
    ev = {"v": EVIDENCE_V, "for": stamp, "pc": _pc(result, cid), "units": units, "types": types}
    write_json(p, ev)
    return ev


_kept: Dict[str, tuple] = {}         # a case's evidence file -> (when it was written, what it holds)
_pooled: tuple = (None, {})          # which files the pool was made of, the pool


def pool() -> Dict[str, dict]:
    """Every case's evidence put together: PC -> {"units": {moment: [kind, far]}, "types": {key: {"near", "far": moments}}}. The
    same power cycle in two cases (the same logs analysed twice) is one. Types LENS's own rules have since got are left out."""
    global _pooled
    folder, files = _evidence_dir(), {}
    try:
        for f in os.scandir(folder):
            if f.name.endswith(".json"):
                files[f.path] = f.stat().st_mtime_ns
    except OSError:
        return {}
    made_of = tuple(sorted(files.items()))
    if _pooled[0] == made_of:
        return _pooled[1]
    for p, t in files.items():
        if _kept.get(p, (None,))[0] != t:
            _kept[p] = (t, read_json(p, {}))
    for p in [p for p in _kept if p not in files]:
        _kept.pop(p, None)
    base = catalog.load_config(learned=False)
    known, out = reference.uses(base), {}
    for p in sorted(files):
        ev = _kept[p][1]
        if not isinstance(ev, dict) or ev.get("v") != EVIDENCE_V:
            continue
        pc = out.setdefault(ev["pc"], {"units": {}, "types": {}})
        for uid, kind, far in ev["units"]:
            pc["units"][uid] = [kind, far]
        for k, t in ev["types"].items():
            if reference.use_of(t["provider"], t["eid"], base, known):
                continue
            mine = pc["types"].setdefault(k, {"provider": t["provider"], "eid": t["eid"], "near": set(), "far": set()})
            for w in ("near", "far"):
                mine[w].update(ev["units"][i][0] for i in t[w])
    for pc in out.values():       # how many moments of each kind there are to look at
        for w in ("near", "far"):
            pc[w] = Counter(kind for kind, far in pc["units"].values() if far or w == "near")
    _pooled = (made_of, out)
    return out


# ------------------------------------------------------------------ 2. the test
def _log_choose(n: int, k: int) -> float:
    return math.lgamma(n + 1) - math.lgamma(k + 1) - math.lgamma(n - k + 1)


@lru_cache(maxsize=1 << 18)       # PCs with the same few counts come up again and again
def log_lr(a: int, n1: int, b: int, n0: int, odds: float) -> float:
    """How much better "the odds are `odds` times higher before a failure" explains one PC's table than "no difference" does,
    as a logarithm. a of n1 windows before failures hold the event, b of n0 normal ones."""
    k, th = a + b, math.log(odds)
    lo, hi = max(0, k - n0), min(n1, k)
    if lo == hi:            # the event is everywhere, nowhere, or there is nothing to compare with
        return 0.0
    ways = [_log_choose(n1, u) + _log_choose(n0, k - u) for u in range(lo, hi + 1)]
    tilted = [w + th * u for w, u in zip(ways, range(lo, hi + 1))]

    def total(xs: List[float]) -> float:
        m = max(xs)
        return m + math.log(sum(math.exp(x - m) for x in xs))
    return th * a - total(tilted) + total(ways)


def e_values(tables: List[Tuple[int, int, int, int]]) -> Tuple[float, float]:
    """(evidence that the event goes with failures, evidence that it is routine) over the PCs. Each is at most 1 on average when
    the opposite is true, so 20 or more happens at most once in 20 by chance, however often it is looked at."""
    chance = sum(log_lr(*t, CHANCE) for t in tables)
    logs = [sum(log_lr(*t, odds) for t in tables) - chance for odds in ODDS]
    top = max(logs)
    goes = math.exp(min(700.0, top)) * sum(math.exp(x - top) for x in logs) / len(ODDS)
    return goes, math.exp(max(-700.0, min(700.0, -sum(log_lr(*t, WORTH) for t in tables))))


def count(pooled: Dict[str, dict], key: str, window: str) -> dict:
    """A type's counts over the PCs that log it at all, and what the tests make of them. Failures are set against normal stops
    and against normal running, each on its own: a type has to stand out from both, and is routine if it is no rarer in one."""
    tables, n = {"S": [], "M": []}, Counter()
    for pc in pooled.values():
        t = pc["types"].get(key)
        if not t:
            continue
        have, hit = pc[window], Counter(pc["units"][uid][0] for uid in t[window])
        n.update(failed=have["F"], normal=have["S"] + have["M"], before=hit["F"], at_normal=hit["S"] + hit["M"], pcs=1, pcs_failed=1 if hit["F"] else 0)
        for kind, ts in tables.items():
            if have[kind]:
                ts.append((hit["F"], have["F"], hit[kind], have[kind]))
    got = [e_values(ts) for ts in tables.values() if ts]
    goes, routine = (min(e for e, _ in got), max(e for _, e in got)) if got else (1.0, 1.0)
    return {**{k: n[k] for k in ("failed", "normal", "before", "at_normal", "pcs", "pcs_failed")}, "e": goes, "e_routine": routine}


def enough(es: Dict[str, float], tested: int) -> set:
    """e-BH: the types whose evidence stands although `tested` of them were looked at together."""
    order = sorted(es.items(), key=lambda kv: -kv[1])
    top = 0
    for i, (_, e) in enumerate(order, 1):
        if e >= tested / (FALSE_SHARE * i):
            top = i
    return {k for k, _ in order[:top]}


# ------------------------------------------------------------------ what the AI's answers come to
def _stand(v: dict) -> tuple:
    """What an answer commits to: a problem or not - and whose."""
    if v.get("severity") not in WARNED:
        return ("harmless",)
    return ("problem", "drive" if v.get("drive_related") or v.get("category") == "storage" else GROUP.get(v.get("category"), "other"))


def merge(votes: List[dict]) -> dict:
    """Two answers that agree settle a type, its severity the milder of the two. Until then (or if three all differ) it
    is not settled: the surest answer gives the name, and nothing counts."""
    votes = votes[-ANSWERS:]
    stands = Counter(_stand(v) for v in votes)
    top, n = stands.most_common(1)[0]
    same = [v for v in votes if _stand(v) == top] if n > 1 else votes
    best = max(same, key=lambda v: v.get("confidence") or 0)
    mild = min(same, key=lambda v: SEVERITIES.index(v["severity"]) if v.get("severity") in SEVERITIES else 0)
    return {**{k: best.get(k) for k in ("title", "meaning", "category", "use", "confidence", "model")}, "severity": mild.get("severity"),
            "drive_related": n > 1 and top == ("problem", "drive"), "agree": n > 1, "group": top[1] if n > 1 and len(top) > 1 else "",
            "asked": len(votes)}


_DRIVE_WORDS = ("disk", "drive", "volume", "storage", "nvme", "ssd", "scsi", "sata", "raid", "ntfs", "refs", "partition", "file system",
                "filesystem", "i/o", "harddisk", "디스크", "드라이브", "볼륨", "저장", "laufwerk", "datenträger")


def names_a_drive(text: str) -> bool:
    """Whether Windows' own words for an event (its provider, message and fields) speak of a drive at all."""
    t = str(text or "").lower()
    return any(w in t for w in _DRIVE_WORDS)


def add_answer(event: dict, checked: dict, model: str = "", words: str = "") -> dict:
    """One answer of the AI about an unknown type, kept; the type is then judged with all it has. words: Windows' own for it."""
    title = str(checked.get("title") or "").strip()[:60]
    meaning = str(checked.get("meaning") or "").strip()[:600]
    vote = {"title": title or " ".join(meaning.split()[:6]) or f"Event {event['eid']}", "meaning": meaning,
            "category": checked.get("category") or "other", "severity": checked.get("severity") or "info",
            "drive_related": bool(checked.get("drive_related")), "use": str(checked.get("use") or "")[:300],
            "confidence": checked.get("confidence"), "model": model, "time": now()}
    key = key_of(event["provider"], event["eid"])
    with _lock:
        got = rows()
        r = _find(got, key)
        if r is None:
            r = {"log": event.get("log") or "s", "provider": str(event["provider"]), "eid": int(event["eid"]), "status": "trial", "time": now()}
            got.append(r)
        if not r.get("votes") and r.get("title"):      # explained by an earlier LENS, which asked once
            r["votes"] = [{k: r.get(k) for k in ("title", "meaning", "category", "severity", "drive_related", "use", "confidence", "model", "time")}]
        r["votes"] = ((r.get("votes") or []) + [vote])[-ANSWERS:]
        r["names_drive"] = bool(r.get("names_drive")) or names_a_drive(words or event["provider"])
        r.update(merge(r["votes"]), answered=now())
        write_json(catalog.learned_path(), got, sure=True)
    settle()
    return next(x for x in rows() if key_of(x["provider"], x["eid"]) == key)


# ------------------------------------------------------------------ 3. where each type stands
def _said(n: dict) -> str:
    return (f"Before {n['before']:,} of {n['failed']:,} hard shutdowns, and {n['at_normal']:,} of {n['normal']:,} times the PC ran normally"
            + (f" ({n['pcs']:,} PCs)" if n["pcs"] > 1 else ""))


def judge(r: dict, n: dict, stands: bool) -> Tuple[str, str]:
    """(status, why) of one type: active (it counts), trial (watched), routine, noted (harmless: a name only), unsure."""
    said = _said(n)
    if not r.get("agree"):
        if r.get("asked", 0) >= ANSWERS:
            return "unsure", "The AI gave three different answers: an engineer decides"
        return "trial", "Asked once: a second answer has to agree"
    if r.get("severity") not in WARNED:
        if stands and n["pcs_failed"] >= MIN_PCS:
            return "noted", f"The AI calls it harmless, the logs do not. {said}: an engineer decides"
        return "noted", "Harmless, says the AI, twice"
    if r.get("group") == "other":
        return "noted", "Not about the drive, an app, an update or a service: nothing in LENS's verdicts uses it"
    if not n["pcs"]:
        return "noted", "Windows logs it as information: a name and a meaning. Each case counts for itself how it goes with the failures"
    if not n["before"] and not n["at_normal"]:
        return "trial", "Not logged right before any power cycle yet"
    if stands and r.get("group") == "drive" and not r.get("names_drive"):
        return "trial", f"The AI says it is about the drive, but its own text names none. {said}: an engineer decides"
    if stands and n["pcs_failed"] >= MIN_PCS:
        return "active", said
    # as common while all is well (the test alone can't say so of an event that is there every single time)
    if n["e_routine"] >= ROUTINE_E or (n["at_normal"] >= 20 and n["at_normal"] * n["failed"] >= n["before"] * n["normal"]):
        return "routine", said
    if stands or (n["e"] >= 1 / FALSE_SHARE and n["pcs_failed"] < MIN_PCS):
        return "trial", f"{said}. Seen before a failure on one PC only: a second PC has to show it, or an engineer decides"
    return "trial", f"{said}: too little to tell yet"


def judged(got: List[dict], pooled: Dict[str, dict]) -> Dict[str, tuple]:
    """Every explained type against all the evidence there is: key -> (status, why, its counts)."""
    keys = {key_of(r["provider"], r["eid"]): r for r in got}
    n = {k: count(pooled, k, "near" if r.get("group") == "drive" else "far") for k, r in keys.items()}
    # tested together: every type that could count. Those the AI called harmless are out - it does not know the counts, so
    # leaving them out picks nothing by its result; those not asked about yet are in
    harmless = {k for k, r in keys.items() if r.get("agree") and r.get("severity") not in WARNED}
    every = {k for pc in pooled.values() for k in pc["types"]} | set(keys)
    stands = enough({k: v["e"] for k, v in n.items() if k not in harmless}, max(1, len(every - harmless))) \
        | enough({k: v["e"] for k, v in n.items() if k in harmless}, len(every))
    return {k: (*judge(r, n[k], k in stands), n[k]) for k, r in keys.items()}


def settle() -> List[dict]:
    """Judge every explained type again. Returns those whose standing changed."""
    with _lock:
        got = rows()
        if not got:
            return []
        now_, changed = judged(got, pool()), []
        for r in got:
            status, why, n = now_[key_of(r["provider"], r["eid"])]
            was = (r.get("status"), r.get("backed"))
            r["seen"] = {x: round(v, 2) if isinstance(v, float) else v for x, v in n.items()}
            if r.get("backed") == "engineer" or (r.get("status") == "rejected") or (r.get("reviewed") and not r.get("backed") and r.get("status") == "active"):
                r["backed"] = "engineer"
                who = r.get("reviewed_by") or "an engineer"
                r["why"] = f"{'Rejected' if r['status'] == 'rejected' else 'Counted'} by {who}"
                continue
            r["status"], r["why"] = status, why
            r["backed"] = "logs" if r["status"] == "active" else ""
            if (r["status"], r["backed"]) != was:
                r["since"] = now()
                changed.append(r)
        write_json(catalog.learned_path(), got, sure=True)
        return changed


def decide(provider: str, eid: int, status: str, by: str = "") -> dict:
    """An engineer settles a type - active: it counts, rejected: it leaves the rules - or hands it back to the logs (auto)."""
    if status not in ("active", "rejected", "auto"):
        raise ValueError("status: active, rejected or auto")
    with _lock:
        got = rows()
        hit = _find(got, key_of(provider, eid))
        if not hit:
            raise ValueError(f"LENS has not learned {provider} {eid}")
        if status == "active" and hit.get("severity") not in WARNED:
            hit["severity"] = "warning"        # the AI called it harmless; the engineer says it is not
        if status == "auto":
            for k in ("reviewed", "reviewed_by", "backed"):
                hit.pop(k, None)
            hit["status"] = "trial"
        else:
            hit.update(status=status, backed="engineer", reviewed_by=str(by or "")[:120], reviewed=now(), since=now())
        write_json(catalog.learned_path(), got, sure=True)
    settle()
    return _find(rows(), key_of(provider, eid))


# ------------------------------------------------------------------ 1. identify: what to ask next
def _state() -> dict:
    d = read_json(os.path.join(_dir(), "learning.json"), {})
    return d if isinstance(d, dict) else {}


def _keep(**changes) -> None:
    with _lock:
        write_json(os.path.join(_dir(), "learning.json"), {**_state(), **changes})


def _goes(result: dict) -> set:
    """The event types LENS has no rule for that go with this case's failures (lens/patterns.py), information too."""
    return {x["key"].split("|", 1)[1] for it in result.get("items") or [] for x in it.get("issues") or [] if x.get("pattern") and x["kind"] == "event"}


def _open_types(cid: str, goes: set = frozenset()) -> List[tuple]:
    """This case's unknown warnings and errors, and the other events that go with its failures (goes), that the AI still has to answer
    for, the most telling first: [(the row of store.event_ids, its key, answers so far)]."""
    base = catalog.load_config(learned=False)
    known, pooled, tries = reference.uses(base), pool(), _state().get("tries") or {}
    got = {key_of(r["provider"], r["eid"]): r for r in rows()}
    out, seen = [], set()
    for s in store.event_ids(cid):
        k = key_of(s["p"], s["e"])
        if s["er"] + s["wa"] == 0 and k not in goes or k in seen or tries.get(k, 0) >= TRIES or reference.use_of(s["p"], s["e"], base, known, s):
            continue
        r = got.get(k) or {}
        votes = len(r.get("votes") or []) or (1 if r.get("title") else 0)
        if r.get("agree") or votes >= ANSWERS or r.get("backed") == "engineer" or r.get("status") == "rejected":
            continue
        seen.add(k)
        e = max(count(pooled, k, w)["e"] for w in ("near", "far"))
        out.append((votes == 0, k not in goes, -e, -(s["er"] + s["wa"]), k, s, votes))      # one half answered is finished first
    out.sort(key=lambda x: x[:5])
    return [(s, k, votes) for *_, k, s, votes in out]


def question(cid: str, result: dict, row: dict, mask: bool) -> dict:
    """The question about an event type, with its first event and Windows' words for it."""
    from . import ai_tasks   # reads decision.py, which reads this module
    e = next(iter(store.events_around(cid, row["f"], 0)), None)
    if e and not row.get("m"):
        e = {**e, "msg": messages.one(cid, e) or ""}
    r = _find(rows(), key_of(row["p"], row["e"])) or {}
    words = " ".join([row["p"], row.get("m") or (e or {}).get("msg") or "", *(f"{k} {v}" for k, v in ((e or {}).get("data") or {}).items())])
    return {**ai_tasks.explain(result, row, e, mask, again=bool(r.get("votes") or r.get("title"))), "row": row, "words": words}


def take(q: dict, out: dict) -> Optional[dict]:
    """The AI's answer to question(), checked and learned. None: nothing usable in it."""
    from . import ai_tasks
    checked = ai_tasks.check("explain", out["answer"], q) if out.get("ok") else None
    row, base = q["row"], catalog.load_config(learned=False)
    if not checked or not checked.get("json") or checked.get("problems") or reference.use_of(row["p"], row["e"], base, row=row):
        if out.get("ok"):
            with _lock:
                tries = _state().get("tries") or {}
                k = key_of(row["p"], row["e"])
                _keep(tries={**tries, k: tries.get(k, 0) + 1})
        return None
    return add_answer({"log": row.get("k"), "provider": row["p"], "eid": row["e"]}, checked, out.get("model") or "", q.get("words") or "")


# ------------------------------------------------------------------ 4. the loop, on its own in the background
AUTO = True                      # off in tests that count what the AI is asked
_cv = threading.Condition()
_queue: List[tuple] = []         # (cases folder, case id) still to learn from
_busy: dict = {}                 # what the loop is doing: {"case", "event", "done", "total", "job"}
_people = 0                      # questions people are waiting for: they go first
_thread: Optional[threading.Thread] = None


def wake(cid: str) -> None:
    """Learn from this case in the background: count it, judge again, retrain when due, ask the AI about what is new."""
    global _thread
    if not AUTO:
        return
    with _cv:
        if (store.ROOT, cid) not in _queue:
            _queue.append((store.ROOT, cid))
        if _thread is None or not _thread.is_alive():
            _thread = threading.Thread(target=_loop, daemon=True, name="lens-learning")
            _thread.start()
        _cv.notify_all()


def pause(on: bool) -> dict:
    _keep(paused=bool(on))
    with _cv:
        if on and _busy.get("job"):
            ai.cancel(_busy["job"])
        _cv.notify_all()
    return state()


def state() -> dict:
    with _cv:
        now_ = {k: v for k, v in _busy.items() if k != "job"}
    return {"paused": bool(_state().get("paused")), "now": now_ or None}


@contextmanager
def people_first():
    """Around a question somebody waits for: the loop's own question is stopped (it is asked again later) and none starts."""
    global _people
    with _cv:
        _people += 1
        until = time.monotonic() + 8
        while _busy.get("job") and time.monotonic() < until:
            ai.cancel(_busy["job"])
            _cv.wait(0.2)
    try:
        yield
    finally:
        with _cv:
            _people -= 1
            _cv.notify_all()


def _loop() -> None:
    global _thread
    while True:
        with _cv:
            if not _queue:
                _thread = None
                return
            root, cid = _queue.pop(0)
        try:
            if root == store.ROOT:
                learn_from(cid, root)
        except Exception as exc:   # a case deleted meanwhile, a full disk: the next case is learned from all the same
            ai.log({"task": "learning", "case": cid, "ok": False, "error": f"{exc.__class__.__name__}: {exc}"})
        finally:
            with _cv:
                _busy.clear()
                _cv.notify_all()


def _my_turn(root: str) -> bool:
    """Waits while people's questions are answered. False: stop (paused, the AI not ready, another cases folder)."""
    with _cv:
        while _people:
            _cv.wait(5)
    return root == store.ROOT and not _state().get("paused") and ai.ready()[0]


def learn_from(cid: str, root: str = None) -> int:
    """One round of the loop over a case. Returns how many answers of the AI it learned from."""
    from . import decision   # imports this module
    root = root or store.ROOT
    result = store.load_result(cid)
    if not result:
        return 0
    for c in store.list_cases():           # cases saved before LENS counted: once each
        if root != store.ROOT:
            return 0
        if not c.get("demo") and not os.path.isfile(os.path.join(_evidence_dir(), f"{c['id']}.json")):
            observe(c["id"])
    observe(cid, result)
    settle()
    decision.retrain_if_due()
    if store._is_demo(result.get("input_paths")):
        return 0
    done, asked, total, goes = 0, set(), None, _goes(result)
    while _my_turn(root):
        todo = [x for x in _open_types(cid, goes) if x[1] in asked or len(asked) < AUTO_TYPES]
        if not todo:
            break
        total = total or min(AUTO_TYPES, len({k for _, k, _ in todo}))
        row, key, _ = todo[0]
        job = f"learn-{time.time_ns()}"
        with _cv:
            if _people:
                continue
            _busy.update(case=cid, event=f"{row['p']} {row['e']}", done=max(0, len(asked) - (key in asked)), total=max(total, len(asked)), job=job)
        try:
            q = question(cid, result, row, ai.settings()["mask"])
            out = ai.ask(q["prompt"], task="explain", job=job, meta={"case": cid, "event": _busy.get("event"), "auto": True}, wait=0)
        except (ai.Cancelled, ai.Busy):
            _idle(1.0)
            continue
        finally:
            with _cv:
                _busy.pop("job", None)
                _cv.notify_all()
        asked.add(key)
        if not out["ok"]:
            break                          # the proxy went away, or too slow: at the next analysis
        done += take(q, out) is not None
    return done


def _idle(s: float) -> None:
    with _cv:
        _cv.wait(s)
