"""LENS's decision layer, the AI box of the flow diagram, around the rules. For each shutdown (sleeps are not judged):

  rules      the rule engine's verdict, as a cause (rule_cause);
  model      the ML model's most likely cause and its probability (lens/ml.py);
  reviewer   the LLM's verdict and cause, its citations checked (lens/ai_tasks.py), kept per case in cases/<id>/ai.json;
  decision   all three agree -> the verdict, with the model's probability; any of them disagrees -> each one's answer is shown;
             an engineer's confirmation or correction settles it.

The causes: drive, software (an app, update, installer, service or system process), user (a person asked for it), power
(power lost or held down with no sign of the drive or software), unknown (the logs cannot tell).

Engineers' answers go to cases/_ai/library.json: the model's training data (self-training) and the past cases the AI
reviewer reads. The event types the AI identifies, and when they count, are lens/learning.py's.
"""
from __future__ import annotations

import os
import threading
from collections import Counter
from datetime import datetime
from typing import Dict, List, Optional, Tuple

from . import catalog, engine, learning, ml, reference, store
from .learning import now as _now, read_json as _read, write_json as _write

CAUSES = ml.CAUSES
LABELS = {"drive": "The drive", "software": "Software", "user": "A person", "power": "Power", "unknown": "Can't tell"}
TYPE_WORDS = {"shutdown": "Normal shutdown", "restart": "Restart", "hard": "Hard shutdown", "unknown": "Undetermined"}
GOLD_W = 10.0           # an engineer's answer counts ten times a rule verdict ...
SILVER_CAP = 10.0       # ... and a pattern the rules saw a thousand times counts at most as one engineer's answer
RETRAIN_AFTER = 5       # this many new confirmations and the model retrains itself; an answer that corrects it: at once
GROWN = 1.25            # ... and in the background when the saved cases hold this many times the power cycles it learned from
TRUST = {"rules": 0.85, "reviewer": 0.7}   # assumed until engineers' answers show it: how often a voice names the right cause
TRUST_W = 10            # ... an assumption worth this many answers
ALIKE = 0.7             # power cycles this much alike share an engineer's answer, the more alike the more
SURE = 0.9              # the rules are sure of a verdict from here on: a new model must not disagree with those more often
FOLDS = 5
NEW_TYPES_MAX = 40      # event IDs with no rule, shown per case (errors and warnings first)

_lock = threading.RLock()
_train = threading.Lock()
_first = threading.Lock()


def _ai_dir() -> str:
    return os.path.join(store.ROOT, "_ai")


def models_dir() -> str:
    return os.path.join(_ai_dir(), "models")


# ------------------------------------------------------------------ the three voices and the decision
def rule_cause(it: dict) -> Optional[str]:
    """The rules' verdict as a cause, in the words the model and the reviewer use. None for a sleep. For a hard
    shutdown the drive comes first (as in the Power cycles tab), then software."""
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
        return "unknown" if engine.crash_text(it) else "power"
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
             "rules": rule_cause(it), "sure": float(it.get("confidence") or 0), "model": v.get("model"), "reviewer": v.get("reviewer"),
             "note": str(note or "").strip()[:500], "by": str(by or "").strip()[:120], "when": _now(),
             "features": ml.features(it), "fv": ml.FEATURES_V, "desc": describe(it), "demo": store._is_demo(result.get("input_paths"))}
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
    """The confirmed power cycles most like this one (what the model reads of both; the rare inputs tell the most)."""
    lib = [e for e in library() if e.get("features") and not (exclude and (e.get("case"), e.get("cycle")) == tuple(exclude))]
    tells = ml.rarity([e["features"] for e in lib] + [f])
    out = [(a, e) for e in lib for a in [ml.alike(f, e["features"], tells)] if a >= 0.35]
    out.sort(key=lambda x: -x[0])
    return [{**{k: e.get(k) for k in ("case", "case_name", "cycle", "cause", "note", "by", "desc")}, "similarity": round(s, 2)}
            for s, e in out[:n]]


def public(e: dict) -> dict:
    """A library entry without what only the model reads."""
    return {k: v for k, v in e.items() if k not in ("features", "fv")}


# ------------------------------------------------------------------ event types the AI learned
learned = learning.rows


def new_event_types(cid: str) -> List[dict]:
    """The event IDs in a case that LENS's own rules do not use, with what the AI said of each and where it stands: those
    that count and those an engineer should look at first, then errors and warnings, then the most logged."""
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
                    "learned": public_type(r) if r else None})

    def first(x: dict) -> int:
        r = x["learned"] or {}
        return 0 if r.get("status") == "active" else 1 if r.get("ask") else 2
    out.sort(key=lambda x: (first(x), -(x["er"] + x["wa"] > 0), -(x["er"] + x["wa"]), -x["n"]))
    return out[:NEW_TYPES_MAX]


def public_type(r: dict) -> dict:
    """A learned type as the page shows it. ask: the logs and the AI leave it to an engineer."""
    return {**{x: r.get(x) for x in ("provider", "eid", "log", "title", "meaning", "category", "severity", "drive_related", "use", "confidence",
                                     "status", "why", "backed", "agree", "asked", "seen", "since", "time", "model")},
            "ask": str(r.get("why") or "").endswith("an engineer decides") and r.get("backed") != "engineer"}


# ------------------------------------------------------------------ the model: examples, training, checking
def _weight(confidence) -> float:
    return round(0.3 + 0.7 * float(confidence or 0), 3)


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
    items = [{"cycle": it["id"], "f": ml.features(it), "cause": rule_cause(it), "sure": float(it.get("confidence") or 0),
              "w": _weight(it.get("confidence"))}
             for it in result.get("items") or [] if it.get("type") != "sleep"]
    try:
        _write(p, {"v": ml.FEATURES_V, "size": size, "items": items})
    except OSError:
        pass
    return items


def _real(cases: List[dict], gold: List[dict]) -> Tuple[List[dict], List[dict]]:
    """The demo case is made up: it teaches only while there is nothing else to learn from."""
    demo = {c["id"] for c in cases if c.get("demo")}
    real = [c for c in cases if c["id"] not in demo]
    mine = [e for e in gold if not e.get("demo") and e.get("case") not in demo]
    return (real, mine) if real or mine else (cases, gold)


def dataset() -> Tuple[List[dict], List[dict]]:
    """(silver: every power cycle of the saved cases with what the rules and the AI reviewer said of it, gold: the engineers'
    answers). A power cycle an engineer answered for is gold only."""
    cases, gold = _real(store.list_cases(), [e for e in library() if isinstance(e.get("features"), dict) and e.get("cause") in CAUSES])
    taken, silver = {(e.get("case"), e.get("cycle")) for e in gold}, []
    for c in cases:
        said = case_ai(c["id"])["reviews"]
        for x in case_examples(c["id"]):
            if x.get("cause") and (c["id"], x["cycle"]) not in taken:
                rv = said.get(x["cycle"])
                silver.append({"f": x["f"], "w": float(x["w"]), "sure": float(x.get("sure") or 0), "rules": x["cause"],
                               "reviewer": rv.get("cause") if reviewer_valid(rv) else None})
    return silver, gold


def trust(gold: List[dict]) -> Dict[str, Dict[str, Dict[str, float]]]:
    """How far each voice can be trusted: voice -> the cause it names -> how often each cause really was it. From the
    engineers' answers, starting from TRUST (Dawid and Skene's model of annotators, with the engineers as the truth)."""
    out = {}
    for voice, right in TRUST.items():
        n = {t: {s: TRUST_W * (right if s == t else (1 - right) / (len(CAUSES) - 1)) for s in CAUSES} for t in CAUSES}
        for e in gold:
            if e.get(voice) in CAUSES:
                n[e["cause"]][e[voice]] += 1
        out[voice] = {s: {t: n[t][s] / sum(n[t].values()) for t in CAUSES} for s in CAUSES}
    return out


def examples(silver: List[dict], gold: List[dict]) -> List[tuple]:
    """What the model is trained on, (features, how likely each cause is, weight). A power cycle nobody confirmed gets what
    the rules and the AI reviewer said, each as far as it can be trusted; then the engineers' answers on power cycles much
    like it pull on it, so one correction reaches every one of its kind at once instead of being outvoted by them."""
    voices, tells = trust(gold), ml.rarity([x["f"] for x in silver] + [e["features"] for e in gold])
    merged: Dict[tuple, list] = {}
    for x in silver:
        row = merged.setdefault((tuple(sorted(x["f"].items())), x["rules"], x["reviewer"]), [x["f"], 0.0])
        row[1] += x["w"]
    out = []
    for (_, rules, reviewer), (f, w) in merged.items():
        q = {t: voices["rules"][rules][t] * (voices["reviewer"][reviewer][t] if reviewer else 1.0) for t in CAUSES}
        z = sum(q.values())
        q = {t: v / z for t, v in q.items()}
        for e in gold:
            a = ml.alike(f, e["features"], tells)
            if a >= ALIKE:
                q[e["cause"]] += a ** 4
        z = sum(q.values())
        out.append((f, {t: v / z for t, v in q.items()}, min(SILVER_CAP, w)))
    return out + [(e["features"], e["cause"], GOLD_W) for e in gold]


def _agree(model, silver: List[dict]) -> float:
    return ml.right(model, [(x["f"], x["rules"], 1) for x in silver]) / len(silver) if silver else 0.0


def _uncontested(silver: List[dict], gold: List[dict]) -> List[dict]:
    """Without the power cycles much like one where an engineer corrected the rules: there the model is meant to differ."""
    wrong = [e for e in gold if e.get("rules") and e["rules"] != e["cause"]]
    if not wrong:
        return silver
    tells, seen = ml.rarity([x["f"] for x in silver] + [e["features"] for e in gold]), {}

    def contested(f: dict) -> bool:
        k = tuple(sorted(f))
        if k not in seen:
            seen[k] = any(ml.alike(f, e["features"], tells) >= ALIKE for e in wrong)
        return seen[k]
    return [x for x in silver if not contested(x["f"])]


def _unanswered(gold: List[dict]) -> List[dict]:
    """These power cycles as they were before an engineer answered: with what the rules and the AI reviewer said of them."""
    return [{"f": e["features"], "w": _weight(e.get("sure", 1.0)), "sure": float(e.get("sure", 1.0)), "rules": e["rules"],
             "reviewer": e["reviewer"] if e.get("reviewer") in CAUSES else None} for e in gold if e.get("rules") in CAUSES]


def _gold(entries: List[dict]) -> List[tuple]:
    return [(e["features"], e["cause"], GOLD_W) for e in entries]


def retrain(reason: str = "") -> dict:
    """Train a new model on everything, check it, then promote it or keep the one in use. It has to pass every check:
      * the power cycles engineers answered for since the model in use was made: trained without those answers, at least as
        many right as the one in use (neither saw them; both saw what the rules said of these power cycles);
      * their older answers: none fewer right than before;
      * the verdicts the rules are sure of, where no engineer has corrected them on one like it: about as much agreement."""
    with _train:
        silver, gold = dataset()
        if not silver and not gold:
            raise ValueError("Nothing to learn from yet: analyse a case first")
        folder = models_dir()
        ix, cur = ml.versions(folder), ml.current(folder)
        cur_entry = next((e for e in ix["versions"] if e["v"] == ix.get("current")), None) if cur else None
        model = ml.train(examples(silver, gold))
        check, promote = None, True
        if cur:
            fresh = [e for e in gold if (e.get("when") or "") > cur_entry.get("time", "")]
            older = [e for e in gold if e not in fresh]
            sure = _uncontested([x for x in silver if x["sure"] >= SURE], gold)
            new_a, old_a = _agree(model, sure), _agree(cur, sure)
            new_o, old_o = ml.right(model, _gold(older)), ml.right(cur, _gold(older))
            promote = new_a >= old_a - 0.02 and new_o >= old_o
            if fresh:
                cand = ml.train(examples(silver + _unanswered(fresh), older))
                new, old = ml.right(cand, _gold(fresh)), ml.right(cur, _gold(fresh))
                check = {"on": f"the {len(fresh)} power cycle{'s' if len(fresh) > 1 else ''} engineers confirmed since v{cur_entry['v']}",
                         "n": len(fresh), "new": new, "old": old, "old_v": cur_entry["v"]}
                if promote and new < old:
                    promote = False
                elif not promote:
                    check["lost"] = "older answers of engineers" if new_o < old_o else "verdicts the rules are sure of"
            else:
                check = {"on": "the verdicts the rules are sure of (nothing newly confirmed)", "n": len(sure), "new": round(new_a, 3),
                         "old": round(old_a, 3), "old_v": cur_entry["v"], "share": True}
        meta = {"silver": len(silver), "gold": len(gold), "features": len(model.w), "agree_rules": round(_agree(model, silver), 3),
                "gold_right": ml.right(model, _gold(gold)), "check": check, "reason": reason, "unseen": unseen(silver, gold)}
        entry = ml.save(folder, model, meta, promote)
        return {"promoted": promote, "entry": entry}


def unseen(silver: List[dict], gold: List[dict]) -> Optional[dict]:
    """How good the model really is: every case an engineer answered for is judged by a model that never saw that case's
    answers. {"n", "model": right, "rules": right}; None with answers from fewer than two cases."""
    cases = sorted({str(e.get("case")) for e in gold})
    if len(cases) < 2:
        return None
    right = 0
    for k in range(min(FOLDS, len(cases))):
        out = set(cases[k::FOLDS])
        held = [e for e in gold if str(e.get("case")) in out]
        right += ml.right(ml.train(examples(silver, [e for e in gold if str(e.get("case")) not in out])), _gold(held))
    return {"n": len(gold), "model": right, "rules": sum(1 for e in gold if e.get("rules") == e["cause"])}


def corrects(cid: str, cycle: str) -> bool:
    """Whether the engineer's answer differs from what the model in use says of that power cycle."""
    e, m = confirmed_for(cid).get(cycle), ml.current(models_dir())
    return bool(e and m and m.top(e["features"])[0] != e["cause"])


def retrain_if_due() -> Optional[dict]:
    """In the background after an analysis: the saved cases have grown well past what the model learned from, or enough
    answers wait for it."""
    ix = ml.versions(models_dir())
    if not ix["versions"]:
        return None                        # the first one is trained when it is first needed
    last = ix["versions"][-1]
    silver, gold = dataset()
    if pending() >= RETRAIN_AFTER or len(silver) + len(gold) >= GROWN * max(1, last.get("silver", 0) + last.get("gold", 0)):
        return retrain("the saved cases have grown")
    return None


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
    # types of this case that began to count, or stopped, after it was analysed: its verdicts do not know it yet
    here = {learning.key_of(s["p"], s["e"]) for s in store.event_ids(cid) if s["er"] + s["wa"]}
    newer = sum(1 for r in learned() if learning.key_of(r["provider"], r["eid"]) in here and _ts(r.get("since")) > analysed
                and (r.get("status") == "active" or r.get("status") == "rejected"))
    return {"items": rows, "counts": {k: counts.get(k, 0) for k in ("agree", "partial", "review", "confirmed")},
            "reviewed": sum(1 for r in rows if r["reviewer"]), "summary": case_ai(cid).get("summary"),
            "new_events": new_event_types(cid), "learned_since": newer, "learning": learning.state(), "model": model_card()}


def _ts(iso) -> float:
    try:
        return datetime.fromisoformat(str(iso)).timestamp()
    except ValueError:
        return 0.0
