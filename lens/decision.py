"""LENS's decision layer, the AI box of the flow diagram, around the rules. For each shutdown (sleeps are not judged):

  rules      the rule engine's verdict, as a cause (rule_cause);
  model      the ML model's most likely cause and its probability (lens/ml.py);
  reviewer   the LLM's verdict and cause, its citations checked (lens/ai_tasks.py), kept per case in cases/<id>/ai.json;
  decision   all three agree -> the verdict, with the model's probability; any of them disagrees -> each one's answer is shown;
             an engineer's confirmation or correction settles it.

The causes: drive, software (an app, update, installer, service or system process), user (a person asked for it), power
(power lost or held down with no sign of the drive or software), unknown (the logs cannot tell).

Engineers' answers go to cases/_ai/library.json: the model's training data (self-training) and the past cases the AI
reviewer reads. Event types the AI learned go to cases/_ai/learned.json; catalog.py adds them to the rules.
"""
from __future__ import annotations

import json
import os
import threading
from collections import Counter
from datetime import datetime
from typing import Dict, List, Optional, Tuple

from . import catalog, engine, ml, reference, store

CAUSES = ml.CAUSES
LABELS = {"drive": "The drive", "software": "Software", "user": "A person", "power": "Power", "unknown": "Can't tell"}
TYPE_WORDS = {"shutdown": "Normal shutdown", "restart": "Restart", "hard": "Hard shutdown", "unknown": "Undetermined"}
GOLD_W = 10.0           # an engineer's answer counts ten times a rule verdict ...
SILVER_CAP = 10.0       # ... and a pattern the rules saw a thousand times counts at most as one engineer's answer
RETRAIN_AFTER = 5       # this many new confirmations and the model retrains itself
NEW_TYPES_MAX = 40      # event IDs with no rule, shown per case (errors and warnings first)

_lock = threading.RLock()
_train = threading.Lock()
_first = threading.Lock()


def _now() -> str:
    return datetime.now().astimezone().isoformat(timespec="microseconds")


def _ai_dir() -> str:
    return os.path.join(store.ROOT, "_ai")


def models_dir() -> str:
    return os.path.join(_ai_dir(), "models")


def _read(path: str, default):
    try:
        with open(path, "r", encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return default


def _write(path: str, obj) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = f"{path}.{threading.get_ident()}.tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(obj, fh, ensure_ascii=False)
    os.replace(tmp, path)


# ------------------------------------------------------------------ the three voices and the decision
def rule_cause(it: dict) -> Optional[str]:
    """The rules' verdict as a cause, in the words the model and the reviewer use. None for a sleep. For a hard
    shutdown the drive comes first (as in the Power cycles tab's "Likely cause"), then software."""
    t, d, s = it.get("type"), it.get("drive") or {}, it.get("software") or {}
    if t == "sleep":
        return None
    if t == "unknown":
        return "unknown"
    if t == "hard" and d.get("cause") in ("likely", "possible"):
        return "drive"
    if s.get("strength") in ("confirmed", "likely", "possible"):
        return "user" if s.get("trigger") == "user" else "software"
    if t == "hard":
        return "unknown" if it.get("bugcheck") else "power"
    return "unknown"


def reviewer_valid(rv: Optional[dict]) -> bool:
    """A review counts only if LENS could check it: the JSON asked for, reasons, and every cited event really sent."""
    return bool(rv and rv.get("json") and rv.get("reasons") and rv.get("found") == rv.get("cited") and rv.get("cause"))


def decide(rules: Optional[str], model: Optional[Tuple[str, float]], reviewer: Optional[dict],
           confirmed: Optional[dict]) -> dict:
    """{"status": confirmed | agree | partial (rules and model agree, the reviewer not asked) | review, "cause",
    "probability" (the model's, for the cause decided), "why"}."""
    if confirmed:
        was = confirmed.get("decided")
        verb = "Decided" if not was else "Confirmed" if was == confirmed.get("cause") else "Corrected"
        return {"status": "confirmed", "cause": confirmed["cause"], "probability": None,
                "why": f"{verb} by {confirmed.get('by') or 'an engineer'}"}
    voices = [("the rules", rules), ("the model", model[0] if model else None)]
    if reviewer is not None:
        if not reviewer_valid(reviewer):
            return {"status": "review", "cause": None, "probability": None,
                    "why": "The AI reviewer's answer could not be checked: " + "; ".join(reviewer.get("problems") or ["no reasons"])}
        voices.append(("the AI reviewer", reviewer.get("cause")))
    said = [(who, c) for who, c in voices if c]
    causes = {c for _, c in said}
    if causes == {"unknown"} and len(said) >= 2:   # agreeing that the logs cannot tell is not a verdict
        return {"status": "review", "cause": None, "probability": None,
                "why": "They agree the logs cannot tell what caused it: an engineer decides"}
    if len(causes) == 1 and len(said) >= 2:
        c = causes.pop()
        p = model[1] if model and model[0] == c else None
        if reviewer is None:
            return {"status": "partial", "cause": c, "probability": p, "why": "The rules and the model agree; the AI reviewer has not been asked"}
        return {"status": "agree", "cause": c, "probability": p, "why": "The rules, the model and the AI reviewer agree"}
    return {"status": "review", "cause": None, "probability": None,
            "why": "They differ: " + ", ".join(f"{who} say{'s' if who != 'the rules' else ''} {LABELS.get(c, c).lower()}" for who, c in said)}


# ------------------------------------------------------------------ what the AI said about a case
def case_ai(cid: str) -> dict:
    d = _read(os.path.join(store._dir(cid), "ai.json"), {})
    d = d if isinstance(d, dict) else {}
    d.setdefault("reviews", {})
    d.setdefault("summary", None)
    return d


def save_review(cid: str, cycle: str, rec: dict) -> None:
    with _lock:
        d = case_ai(cid)
        d["reviews"][cycle] = rec
        _write(os.path.join(store._dir(cid), "ai.json"), d)


def save_summary(cid: str, rec: dict) -> None:
    with _lock:
        d = case_ai(cid)
        d["summary"] = rec
        _write(os.path.join(store._dir(cid), "ai.json"), d)


# ------------------------------------------------------------------ engineers' answers: the library of past cases
def describe(it: dict) -> str:
    """One power cycle in a line, for the past cases the reviewer reads and the library's list."""
    d, s = it.get("drive") or {}, it.get("software") or {}
    b = d.get("before") or {}
    parts = [f"{TYPE_WORDS.get(it.get('type'), it.get('type'))} - {it.get('subtype') or '?'}"]
    counts = b.get("counts") or {}
    parts.append("drive before: " + (b.get("state") or "no log")
                 + (" (" + ", ".join(f"{k} x{v}" for k, v in list(counts.items())[:4]) + ")" if counts else ""))
    init = s.get("initiator") or {}
    if init:
        parts.append(f"asked by: {init.get('process') or '?'} ({init.get('label') or ''})")
    elif s.get("strength") in ("confirmed", "likely", "possible"):
        parts.append(f"software: {s.get('label')} ({s.get('strength_label')})")
    return "; ".join(parts)


def library() -> List[dict]:
    lib = _read(os.path.join(_ai_dir(), "library.json"), [])
    return lib if isinstance(lib, list) else []


def confirmed_for(cid: str) -> Dict[str, dict]:
    return {e["cycle"]: e for e in library() if e.get("case") == cid}


def confirm(cid: str, result: dict, cycle: str, cause: str, note: str = "", by: str = "", voices: dict = None) -> dict:
    """An engineer confirms or corrects a power cycle's cause. Kept with what the model reads of it, so it stays
    training data (and a past case for the reviewer) even after the case is deleted."""
    it = next((x for x in result.get("items") or [] if x.get("id") == cycle), None)
    if not it or it.get("type") == "sleep":
        raise ValueError(f"There is no shutdown {cycle} in this case")
    if cause not in CAUSES:
        raise ValueError("The cause is one of: " + ", ".join(CAUSES))
    v = voices or {}
    entry = {"case": cid, "case_name": result.get("case_name") or cid, "cycle": cycle, "cycle_time": it.get("time"),
             "type": it.get("type"), "subtype": it.get("subtype"), "cause": cause, "decided": v.get("decided"),
             "rules": rule_cause(it), "model": v.get("model"), "reviewer": v.get("reviewer"),
             "note": str(note or "").strip()[:500], "by": str(by or "").strip()[:120], "when": _now(),
             "features": ml.features(it), "fv": ml.FEATURES_V, "desc": describe(it)}
    with _lock:
        lib = [e for e in library() if not (e.get("case") == cid and e.get("cycle") == cycle)] + [entry]
        _write(os.path.join(_ai_dir(), "library.json"), lib)
    return entry


def unconfirm(cid: str, cycle: str) -> bool:
    with _lock:
        lib = library()
        keep = [e for e in lib if not (e.get("case") == cid and e.get("cycle") == cycle)]
        _write(os.path.join(_ai_dir(), "library.json"), keep)
    return len(keep) < len(lib)


def similar(f: Dict[str, float], n: int = 3, exclude: Tuple[str, str] = None) -> List[dict]:
    """The confirmed power cycles most like this one (what the model reads of both, overlap over union)."""
    keys = {k for k in f if k != "bias"}
    out = []
    for e in library():
        if exclude and (e.get("case"), e.get("cycle")) == tuple(exclude):
            continue
        ek = {k for k in e.get("features") or {} if k != "bias"}
        if keys and ek:
            sim = len(keys & ek) / len(keys | ek)
            if sim >= 0.35:
                out.append((sim, e))
    out.sort(key=lambda x: -x[0])
    return [{**{k: e.get(k) for k in ("case", "case_name", "cycle", "cause", "note", "by", "desc")}, "similarity": round(s, 2)}
            for s, e in out[:n]]


def public(e: dict) -> dict:
    """A library entry without what only the model reads."""
    return {k: v for k, v in e.items() if k not in ("features", "fv")}


# ------------------------------------------------------------------ event types the AI learned
def learned() -> List[dict]:
    rows = _read(catalog.learned_path(), [])
    return rows if isinstance(rows, list) else []


def learn(event: dict, checked: dict, model: str = "") -> dict:
    """The event learner's answer for an event ID the rules do not have, kept and - unless an engineer rejects it -
    added to the rules (catalog.py) on the next analysis."""
    meaning = str(checked.get("meaning") or "").strip()
    entry = {"log": event.get("log") or "s", "provider": str(event["provider"]), "eid": int(event["eid"]),
             "title": str(checked.get("title") or "").strip()[:60] or " ".join(meaning.split()[:6]) or f"Event {event['eid']}",
             "meaning": meaning[:600], "category": checked.get("category") or "other",
             "severity": checked.get("severity") or "info", "drive_related": bool(checked.get("drive_related")),
             "use": str(checked.get("use") or "")[:300], "confidence": checked.get("confidence"),
             "status": "active", "time": _now(), "model": model}
    with _lock:
        rows = [r for r in learned() if not _same(r, entry["provider"], entry["eid"])] + [entry]
        _write(catalog.learned_path(), rows)
    return entry


def _same(r: dict, provider: str, eid: int) -> bool:
    return str(r.get("provider", "")).lower() == provider.lower() and int(r.get("eid", -1)) == int(eid)


def set_learned(provider: str, eid: int, status: str, by: str = "") -> dict:
    """An engineer rejects a learned event type (it leaves the rules) or puts it back."""
    if status not in ("active", "rejected"):
        raise ValueError("status: active or rejected")
    with _lock:
        rows = learned()
        hit = next((r for r in rows if _same(r, provider, eid)), None)
        if not hit:
            raise ValueError(f"LENS has not learned {provider} {eid}")
        hit.update(status=status, reviewed_by=str(by or "")[:120], reviewed=_now())
        _write(catalog.learned_path(), rows)
    return hit


def new_event_types(cid: str) -> List[dict]:
    """The event IDs in a case that LENS's own rules do not use, with what the AI learned of each: errors and warnings
    first, then the most logged."""
    base = catalog.load_config(learned=False)
    known, titled = reference.uses(base), reference.titles(base)
    got = {(str(r.get("provider", "")).lower(), int(r.get("eid", -1))): r for r in learned()}
    out = []
    for s in store.event_ids(cid):
        k = (s["p"].lower(), int(s["e"]))
        if reference.use_of(s["p"], s["e"], base, known):
            continue
        r = got.get(k)
        out.append({"log": s["k"], "provider": s["p"], "eid": s["e"], "n": s["n"], "er": s["er"], "wa": s["wa"],
                    "ft": s.get("ft"), "msg": (s.get("m") or "").split("\n")[0][:200], "known_title": titled.get(k, ""),
                    "learned": {x: r.get(x) for x in ("title", "meaning", "category", "severity", "drive_related", "use",
                                                      "confidence", "status", "time", "model")} if r else None})
    out.sort(key=lambda x: (-(x["er"] + x["wa"] > 0), -(x["er"] + x["wa"]), -x["n"]))
    return out[:NEW_TYPES_MAX]


# ------------------------------------------------------------------ the model: examples, training, checking
def case_examples(cid: str, result: dict = None) -> List[dict]:
    """The rules' verdicts on a case's power cycles as silver examples [{"cycle", "f", "cause", "w"}], kept in
    cases/<id>/features.json beside the result they were made from."""
    d = store._dir(cid)
    try:
        size = os.path.getsize(os.path.join(d, "result.json"))
    except OSError:
        return []
    p = os.path.join(d, "features.json")
    hit = _read(p, None)
    if isinstance(hit, dict) and hit.get("v") == ml.FEATURES_V and hit.get("size") == size:
        return hit.get("items") or []
    result = result or store.load_result(cid)
    if not result:
        return []
    result = engine.upgrade(result)
    items = [{"cycle": it["id"], "f": ml.features(it), "cause": rule_cause(it),
              "w": round(0.3 + 0.7 * float(it.get("confidence") or 0), 3)}
             for it in result.get("items") or [] if it.get("type") != "sleep"]
    try:
        _write(p, {"v": ml.FEATURES_V, "size": size, "items": items})
    except OSError:
        pass
    return items


def dataset():
    """(silver: every rule verdict, silver merged: identical ones together with their weight capped, gold: engineers'
    answers as (features, cause, weight, (case, cycle), when)). A gold answer replaces the rules' verdict on it."""
    gold = [(e["features"], e["cause"], GOLD_W, (e.get("case"), e.get("cycle")), e.get("when") or "")
            for e in library() if isinstance(e.get("features"), dict) and e.get("cause") in CAUSES]
    taken = {g[3] for g in gold}
    silver = []
    for c in store.list_cases():
        for x in case_examples(c["id"]):
            if x.get("cause") and (c["id"], x["cycle"]) not in taken:
                silver.append((x["f"], x["cause"], float(x["w"])))
    merged: Dict[tuple, list] = {}
    for f, y, w in silver:
        key = (tuple(sorted(f.items())), y)
        if key in merged:
            merged[key][2] += w
        else:
            merged[key] = [f, y, w]
    return silver, [(f, y, min(SILVER_CAP, w)) for f, y, w in merged.values()], gold


def _agree(model, silver) -> float:
    return ml.right(model, silver) / len(silver) if silver else 0.0


def retrain(reason: str = "") -> dict:
    """Train a new model on everything, check it, then promote it or keep the one in use (roll back).
    The check: on the power cycles engineers confirmed since the model in use was made - a candidate trained without
    them must get at least as many right as the model in use (neither saw them). With none new, it must agree with the
    rules about as well."""
    with _train:
        silver, merged, gold = dataset()
        if not silver and not gold:
            raise ValueError("Nothing to learn from yet: analyse a case first")
        folder = models_dir()
        ix, cur = ml.versions(folder), ml.current(folder)
        cur_entry = next((e for e in ix["versions"] if e["v"] == ix.get("current")), None) if cur else None
        fresh = [g for g in gold if g[4] > (cur_entry or {}).get("time", "")] if cur else []
        gold_ex = [(f, y, w) for f, y, w, _, _ in gold]
        model = ml.train(merged + gold_ex)
        check, promote = None, True
        if cur and fresh:
            keys = {g[3] for g in fresh}
            fresh_ex = [(f, y, w) for f, y, w, _, _ in fresh]
            cand = ml.train(merged + [(f, y, w) for f, y, w, k, _ in gold if k not in keys])
            new, old = ml.right(cand, fresh_ex), ml.right(cur, fresh_ex)
            promote = new >= old
            check = {"on": f"the {len(fresh)} power cycle{'s' if len(fresh) > 1 else ''} engineers confirmed since v{cur_entry['v']}",
                     "n": len(fresh), "new": new, "old": old, "old_v": cur_entry["v"]}
        elif cur:
            new, old = _agree(model, silver), _agree(cur, silver)
            promote = new >= old - 0.02
            check = {"on": "the rules' verdicts (nothing newly confirmed)", "n": len(silver), "new": round(new, 3),
                     "old": round(old, 3), "old_v": cur_entry["v"], "share": True}
        meta = {"silver": len(silver), "gold": len(gold), "features": len(model.w), "agree_rules": round(_agree(model, silver), 3),
                "gold_right": ml.right(model, gold_ex), "check": check, "reason": reason}
        entry = ml.save(folder, model, meta, promote)
        return {"promoted": promote, "entry": entry}


def ensure_model() -> Optional[ml.Model]:
    """The model in use; the first one is trained the first time it is needed."""
    m = ml.current(models_dir())
    if m is None:
        with _first:   # one first model, however many requests ask for it at once
            m = ml.current(models_dir())
            if m is None:
                try:
                    retrain("first model")
                except ValueError:
                    return None
                m = ml.current(models_dir())
    return m


def pending() -> int:
    """Confirmations made since the last training (promoted or not: a candidate kept aside was checked on them too)."""
    vs = ml.versions(models_dir())["versions"]
    since = vs[-1]["time"] if vs else ""
    return sum(1 for e in library() if e.get("when", "") > since)


def model_card() -> dict:
    ix = ml.versions(models_dir())
    cur = next((e for e in ix["versions"] if e["v"] == ix.get("current")), None)
    return {"current": cur, "versions": list(reversed(ix["versions"]))[:15], "gold": len(library()),
            "pending": pending(), "retrain_after": RETRAIN_AFTER,
            "learned": sum(1 for r in learned() if r.get("status") == "active")}


# ------------------------------------------------------------------ a case, all of it
def _rows(cid: str, result: dict, only: str = None) -> List[dict]:
    model = ensure_model()
    state, conf = case_ai(cid), confirmed_for(cid)
    rows = []
    for it in result.get("items") or []:
        if it.get("type") == "sleep" or (only and it.get("id") != only):
            continue
        f, rc = ml.features(it), rule_cause(it)
        mv = None
        if model:
            probs = model.predict(f)
            mc = max(probs, key=probs.get)
            mv = {"cause": mc, "p": round(probs[mc], 3), "probs": {c: round(v, 3) for c, v in probs.items()},
                  "why": model.why(f, mc), "v": (model.meta or {}).get("v")}
        rv = state["reviews"].get(it["id"])
        c = conf.get(it["id"])
        dec = decide(rc, (mv["cause"], mv["p"]) if mv else None, rv, c)
        rows.append({"id": it["id"], "time": it.get("time"), "type": it.get("type"), "subtype": it.get("subtype"),
                     "rules": {"cause": rc, "confidence": it.get("confidence"), "needs_review": bool(it.get("needs_review"))},
                     "model": mv, "reviewer": rv, "decision": dec, "confirmed": public(c) if c else None})
    return rows


def row(cid: str, result: dict, cycle: str) -> Optional[dict]:
    """One shutdown's voices and decision (after a review or a confirmation)."""
    rows = _rows(cid, result, cycle)
    return rows[0] if rows else None


def case_view(cid: str, result: dict) -> dict:
    """Every shutdown's three voices and decision, the case's AI summary, the event types the rules do not have, and the
    model in use."""
    rows = _rows(cid, result)
    counts = Counter(r["decision"]["status"] for r in rows)
    try:
        analysed = os.path.getmtime(os.path.join(store._dir(cid), "result.json"))
    except OSError:
        analysed = 0
    # learned since the case was analysed, and rated a warning or worse: those change its rules (catalog.py)
    newer = sum(1 for r in learned() if r.get("status") == "active" and r.get("severity") in ("warning", "error", "critical")
                and _ts(r.get("time")) > analysed)
    return {"items": rows, "counts": {k: counts.get(k, 0) for k in ("agree", "partial", "review", "confirmed")},
            "reviewed": sum(1 for r in rows if r["reviewer"]), "summary": case_ai(cid).get("summary"),
            "new_events": new_event_types(cid), "learned_since": newer, "model": model_card()}


def _ts(iso) -> float:
    try:
        return datetime.fromisoformat(str(iso)).timestamp()
    except ValueError:
        return 0.0
