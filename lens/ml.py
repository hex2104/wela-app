"""LENS's ML model, the flow diagram's "ML model" box: for each shutdown, the most likely cause and its probability.

A small softmax (multinomial logistic) regression in plain Python, so nothing has to be installed. It reads what the logs
show of one power cycle: its power signals, how it ended (event 41's fields, the crash code), the drive's events before it
and their levels, the apps' and updates' events, who asked for it and the logs' gaps. It never reads the rules' verdicts:
it is a second opinion that learns, not an echo of the rules.

It learns from two kinds of example (lens/decision.py gathers them):
  * silver - the rules' verdict on every power cycle of every saved case, weighted by the rules' confidence: what the
    rules know;
  * gold - the causes engineers confirmed or corrected, weighted ten times more: where the rules are wrong.
Every event ID before a power cycle is an input too, so an event type the AI has just learned becomes a new input whose
weight is learned the same way.

Every version is kept in cases/_ai/models/ (v1.json, v2.json ... and index.json, which says which one is in use): a
retrained model is promoted only when it does at least as well on the power cycles engineers confirmed since the one in
use was made, and an engineer can roll back to any version.
"""
from __future__ import annotations

import json
import math
import os
import threading
from datetime import datetime
from typing import Dict, List, Optional, Tuple

from .catalog import DEFAULTS

CAUSES = ("drive", "software", "user", "power", "unknown")
FEATURES_V = 1          # bump when features() changes: cached features are then made again
SOFTWARE_S = 900        # the minutes before power-off the rules read for software (catalog: software_window_s)
NEAR_S = 10             # a drive problem this close to power-off
STORAGE_BUGCHECKS = {"0x7A": "strong", "0x77": "strong", "0x7B": "strong", "0xED": "strong", "0xF4": "strong",
                     "0x24": "possible", "0x9F": "possible", "0xEF": "possible", "0x133": "possible", "0x154": "possible"}
HOW = (("long-press", "longpress"), ("during sleep", "asleep"), ("crash", "crash"), ("fast startup", "faststartup"),
       ("no stop events", "silent"), ("hung", "hung"), ("power loss", "powerloss"))
FLAG_WORDS = (("missing record", "gap"), ("log starts", "logstart"), ("clock", "clock"), ("cleared", "cleared"),
              ("storport log does not cover", "nostorport"), ("inferred from", "inferred"))
NAMES = {"sig": "Power signal", "how": "How it ended", "bug": "Crash code", "flag": "Log note", "gap": "Off for",
         "boot": "Boot type", "drv": "Drive before", "aft": "Drive after", "ev": "Event", "lbl": "Drive event",
         "init": "Asked by", "sw": "Software", "swk": "App / update event"}


def _short(provider: str) -> str:
    return (provider or "").replace("Microsoft-Windows-", "").lower()


def features(it: dict, bugchecks: dict = None) -> Dict[str, float]:
    """What the model reads of one power cycle (not a sleep): names -> values, nearly all 1.0 (present)."""
    f: Dict[str, float] = {"bias": 1.0}
    for e in it.get("evidence_found") or []:
        f[f"sig:{e.get('signal')}"] = 1.0
    sub = (it.get("subtype") or "").lower()
    for word, name in HOW:
        if word in sub:
            f[f"how:{name}"] = 1.0
    code = it.get("bugcheck")
    if code:
        try:
            f[f"bug:{(bugchecks or STORAGE_BUGCHECKS).get(f'0x{int(code):X}', 'other')}"] = 1.0
        except (TypeError, ValueError):
            f["bug:other"] = 1.0
    for fl in it.get("flags") or []:
        t = str(fl.get("text") or "").lower()
        for word, name in FLAG_WORDS:
            if word in t:
                f[f"flag:{name}"] = 1.0
    gap = it.get("gap_s")
    if isinstance(gap, (int, float)):
        f["gap:short" if gap < 300 else "gap:long" if gap > 3600 else "gap:mid"] = 1.0
    bt = (it.get("boot_type") or "").lower()
    if bt:
        f["boot:" + ("hybrid" if "hybrid" in bt else "resume" if "resume" in bt else "cold")] = 1.0
    d = it.get("drive") or {}
    b = d.get("before") or {}
    if b:
        f[f"drv:{b.get('state') or 'none'}"] = 1.0
        probs = [e for e in b.get("events") or [] if e.get("state") not in (None, "info", "healthy")]
        if probs:
            f["drv:problems"] = min(1.0, len(probs) / 5)
            last = b.get("last_issue_s")
            if isinstance(last, (int, float)) and last >= -NEAR_S:
                f["drv:near"] = 1.0
            if all("whea" in _short(e.get("provider")) for e in probs):
                f["drv:platform_only"] = 1.0
        for e in probs:
            f[f"ev:{_short(e.get('provider'))}:{e.get('eid')}"] = 1.0
            f[f"lbl:{str(e.get('label') or '').lower()[:40]}"] = 1.0
        if not b.get("storport_covered", True):
            f["drv:nostorport"] = 1.0
    a = d.get("after") or {}
    if a:
        f[f"aft:{a.get('state') or 'none'}"] = 1.0
    sw = it.get("software") or {}
    init = sw.get("initiator")
    if init:
        f[f"init:{init.get('category') or 'other'}"] = 1.0
        f["init:restart" if "restart" in str(init.get("type") or "").lower() else "init:poweroff"] = 1.0
    if sw.get("pending"):
        f["sw:pending"] = 1.0
    if sw.get("running"):
        f["sw:running"] = 1.0
    for e in (sw.get("before") or {}).get("events") or []:
        off = e.get("offset_s")
        if isinstance(off, (int, float)) and off < -SOFTWARE_S:
            continue
        f[f"swk:{e.get('group')}:{e.get('kind')}"] = 1.0
        if e.get("state") not in (None, "info"):
            f[f"ev:{_short(e.get('provider'))}:{e.get('eid')}"] = 1.0
    return f


def describe(name: str) -> str:
    """A feature's name in words: "ev:stornvme:129" -> "Event: stornvme 129", "sig:KP_UNEXPECTED" -> the signal's label."""
    head, _, rest = name.partition(":")
    if head == "bias":
        return "Baseline"
    if head == "sig":
        return DEFAULTS["signal_labels"].get(rest, rest)
    return f"{NAMES.get(head, head)}: {rest.replace(':', ' ').replace('_', ' ')}"


# ------------------------------------------------------------------ the model
class Model:
    """weights: feature name -> one weight per cause (CAUSES order)."""

    def __init__(self, weights: Dict[str, List[float]], meta: dict = None):
        self.w, self.meta = weights, dict(meta or {})

    def predict(self, f: Dict[str, float]) -> Dict[str, float]:
        s = [0.0] * len(CAUSES)
        for j, x in f.items():
            wj = self.w.get(j)
            if wj:
                for k in range(len(CAUSES)):
                    s[k] += wj[k] * x
        mx = max(s)
        e = [math.exp(z - mx) for z in s]
        z = sum(e)
        return {c: e[k] / z for k, c in enumerate(CAUSES)}

    def top(self, f: Dict[str, float]) -> Tuple[str, float]:
        p = self.predict(f)
        c = max(p, key=p.get)
        return c, p[c]

    def why(self, f: Dict[str, float], cause: str, n: int = 4) -> List[list]:
        """The inputs that pushed the model most toward `cause`: [feature in words, weight], strongest first."""
        k = CAUSES.index(cause)
        out = []
        for j, x in f.items():
            wj = self.w.get(j)
            if wj and j != "bias":
                push = (wj[k] - sum(wj) / len(wj)) * x
                if push > 0.05:
                    out.append([describe(j), round(push, 2)])
        return sorted(out, key=lambda r: -r[1])[:n]

    def to_json(self) -> dict:
        return {"classes": list(CAUSES), "meta": self.meta,
                "weights": {j: [round(v, 5) for v in w] for j, w in self.w.items()}}

    @classmethod
    def from_json(cls, d: dict) -> "Model":
        if list(d.get("classes") or []) != list(CAUSES):
            raise ValueError("a model for other causes")
        return cls({j: [float(v) for v in w] for j, w in (d.get("weights") or {}).items()}, d.get("meta"))


def train(examples: List[Tuple[Dict[str, float], str, float]], epochs: int = 120, lr: float = 0.08,
          l2: float = 0.002) -> Model:
    """examples: (features, cause, weight). Full-batch gradient descent with Adam on the weighted cross-entropy, with an
    L2 penalty so an input seen only once stays small. Identical examples are merged first."""
    merged: Dict[tuple, float] = {}
    for f, y, w in examples:
        key = (tuple(sorted(f.items())), y)
        merged[key] = merged.get(key, 0.0) + w
    names = sorted({j for (fs, _) in merged for j, _ in fs})
    col = {j: i for i, j in enumerate(names)}
    K, ci = len(CAUSES), {c: k for k, c in enumerate(CAUSES)}
    data = [([(col[j], x) for j, x in fs], ci[y], w) for (fs, y), w in merged.items() if y in ci]
    total = sum(w for *_, w in data) or 1.0
    W = [[0.0] * K for _ in names]
    m = [[0.0] * K for _ in names]
    v = [[0.0] * K for _ in names]
    b1, b2 = 0.9, 0.999
    for t in range(1, epochs + 1):
        G = [[0.0] * K for _ in names]
        for xs, y, w in data:
            s = [0.0] * K
            for i, x in xs:
                Wi = W[i]
                for k in range(K):
                    s[k] += Wi[k] * x
            mx = max(s)
            e = [math.exp(z - mx) for z in s]
            z = sum(e)
            p = [q / z for q in e]
            p[y] -= 1.0
            c = w / total
            for i, x in xs:
                Gi = G[i]
                for k in range(K):
                    Gi[k] += c * x * p[k]
        c1, c2 = 1 - b1 ** t, 1 - b2 ** t
        for i in range(len(names)):
            Wi, Gi, mi, vi = W[i], G[i], m[i], v[i]
            for k in range(K):
                g = Gi[k] + l2 * Wi[k]
                mi[k] = b1 * mi[k] + (1 - b1) * g
                vi[k] = b2 * vi[k] + (1 - b2) * g * g
                Wi[k] -= lr * (mi[k] / c1) / (math.sqrt(vi[k] / c2) + 1e-8)
    return Model({j: W[col[j]] for j in names})


def right(model: Optional[Model], examples) -> int:
    """How many examples' causes the model picks."""
    return sum(1 for f, y, _ in examples if model and model.top(f)[0] == y) if model else 0


# ------------------------------------------------------------------ versions on disk
_lock = threading.Lock()
_cache: Dict[str, tuple] = {}


def _index(folder: str) -> dict:
    try:
        with open(os.path.join(folder, "index.json"), "r", encoding="utf-8") as fh:
            d = json.load(fh)
        if isinstance(d, dict) and isinstance(d.get("versions"), list):
            return d
    except (OSError, ValueError):
        pass
    return {"current": None, "versions": []}


def _write(path: str, obj) -> None:
    tmp = f"{path}.{threading.get_ident()}.tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(obj, fh, ensure_ascii=False)
    os.replace(tmp, path)


def versions(folder: str) -> dict:
    return _index(folder)


def current(folder: str) -> Optional[Model]:
    """The model in use, kept in memory until another version is put in use."""
    ix = _index(folder)
    v = ix.get("current")
    if not v:
        return None
    p = os.path.join(folder, f"v{v}.json")
    try:
        mt = os.path.getmtime(p)
    except OSError:
        return None
    hit = _cache.get(folder)
    if hit and hit[0] == (v, mt):
        return hit[1]
    try:
        with open(p, "r", encoding="utf-8") as fh:
            model = Model.from_json(json.load(fh))
    except (OSError, ValueError):
        return None
    _cache[folder] = ((v, mt), model)
    return model


def save(folder: str, model: Model, meta: dict, promote: bool) -> dict:
    """Keep a new version; promote: put it in use. Returns its entry in the index."""
    with _lock:
        os.makedirs(folder, exist_ok=True)
        ix = _index(folder)
        v = 1 + max([e["v"] for e in ix["versions"]] or [0])
        entry = {"v": v, "time": datetime.now().astimezone().isoformat(timespec="microseconds"),
                 "status": "in use" if promote else "kept aside", **meta}
        model.meta = entry
        _write(os.path.join(folder, f"v{v}.json"), model.to_json())
        if promote:
            for e in ix["versions"]:
                if e.get("status") == "in use":
                    e["status"] = "replaced"
            ix["current"] = v
        ix["versions"].append(entry)
        _write(os.path.join(folder, "index.json"), ix)
        return entry


def use(folder: str, v: int) -> dict:
    """Roll back (or forward) to version v."""
    with _lock:
        ix = _index(folder)
        hit = next((e for e in ix["versions"] if e["v"] == v), None)
        if not hit or not os.path.isfile(os.path.join(folder, f"v{v}.json")):
            raise ValueError(f"There is no model v{v}")
        for e in ix["versions"]:
            if e.get("status") == "in use":
                e["status"] = "replaced"
        hit["status"], ix["current"] = "in use", v
        hit["used_again"] = datetime.now().astimezone().isoformat(timespec="microseconds")
        _write(os.path.join(folder, "index.json"), ix)
        return hit
