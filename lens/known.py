"""What the team knows of an issue: the name an engineer gave it, and how many other PCs had it.

An engineer names an issue once - "RADAR pre-leak", its ticket, whose problem it was. From then on LENS shows that name wherever the
same issue was logged (the same key: lens/issues.py), in the cases there are and in those to come, for everybody, and the decision
for the claim goes by it. A leak in another app is not the same issue: it is shown as the same kind.

cases/_ai/issues.json: [{"key", "issue" (LENS's words for it), "name", "ticket", "cause", "by", "user", "when", "from", "before"}]

load() is a case as the pages, the reports and the AI read it: in today's words, with what the team knows and what its engineers
answered (cases/_ai/library.json: decision.confirm).
"""
from __future__ import annotations

import hashlib
import json
import os
import threading
from collections import defaultdict
from typing import Dict, List, Optional

from . import engine, issues, ml, store
from .disk import read_json, write_json
from .learning import now

SHOWN = ("name", "ticket", "cause", "by", "when")
CASES = 3             # other PCs' cases named with an issue; the rest are counted
_lock = threading.RLock()


class Named(Exception):
    """A colleague named it meanwhile: .entry is what they wrote. Nothing was changed."""

    def __init__(self, entry: dict):
        super().__init__(f"{entry.get('by') or 'A colleague'} has named this one meanwhile: {entry.get('name')}")
        self.entry = entry


def path() -> str:
    return os.path.join(store.ROOT, "_ai", "issues.json")


def book() -> List[dict]:
    """The issues the team has named, the latest last."""
    got = read_json(path(), [], sure=True)
    return got if isinstance(got, list) else []


def library() -> List[dict]:
    """The engineers' answers, of every case."""
    got = read_json(os.path.join(store.ROOT, "_ai", "library.json"), [], sure=True)
    return got if isinstance(got, list) else []


def causes() -> Dict[str, str]:
    """Whose problem the team says each issue it named is: {issue: cause, or ""}."""
    return {e["key"]: e.get("cause") or "" for e in book() if e.get("key")}


def _free(old: Optional[dict], seen: Optional[str], user: str) -> None:
    """seen: when it was named, as the page shows it ("": not named). Raises Named when somebody else has named it since."""
    if seen is not None and old and old.get("when") != seen and old.get("user", "") != user:
        raise Named(old)


def name(key: str, issue: str, called: str, ticket: str = "", cause: str = "", by: str = "", *, user: str = "", seen: str = None,
         source: dict = None) -> dict:
    """The team's name for an issue, or another one. source: the case and the power cycle it was named in."""
    key, called = str(key or "").strip().lower()[:180], " ".join(str(called or "").split())[:120]
    if key.split("|", 1)[0] not in issues.KINDS:
        raise ValueError("Choose the issue first")
    if not called:
        raise ValueError("Give it the name the team uses")
    if cause and cause not in ml.CAUSES:
        raise ValueError("The cause is one of: " + ", ".join(ml.CAUSES))
    entry = {"key": key, "issue": str(issue or "")[:160], "name": called, "ticket": " ".join(str(ticket or "").split())[:60], "cause": cause or "",
             "by": str(by or "").strip()[:120], "user": user, "when": now(), "from": source or {}}
    with _lock:
        all_ = book()
        old = next((e for e in all_ if e.get("key") == key), None)
        _free(old, seen, user)
        if old:
            entry["before"] = ((old.get("before") or []) + [{k: old.get(k) for k in SHOWN}])[-10:]
        write_json(path(), [e for e in all_ if e is not old] + [entry], sure=True)
    return entry


def forget(key: str, *, user: str = "", seen: str = None) -> bool:
    with _lock:
        all_ = book()
        old = next((e for e in all_ if e.get("key") == key), None)
        _free(old, seen, user)
        if old:
            write_json(path(), [e for e in all_ if e is not old], sure=True)
    return bool(old)


# ------------------------------------------------------------------ the other PCs
def elsewhere(cid: str, computer: str = "") -> Dict[str, dict]:
    """{issue: {"pcs": how many other PCs had it before a hard shutdown, "cases": the newest of them}}, and "goes" where one of them has
    enough failures to show that this event, which LENS has no rule for, goes with them (lens/patterns.py). A PC counts once however
    many cases it has, and only where the issue comes more with its hard shutdowns than with its normal stops. The demo is no PC."""
    me = (computer or "").strip().lower()
    pcs, cases, sure = defaultdict(set), defaultdict(list), set()
    for line, tally in store.tallies():
        pc = (line.get("computer") or "").strip().lower() or line["id"]
        if line.get("demo") or line["id"] == cid or pc == me:
            continue
        for key, _, _, _, tells, *goes in tally:
            if any(goes):
                sure.add(key)
            if tells and pc not in pcs[key]:
                pcs[key].add(pc)
                cases[key].append({"id": line["id"], "name": line["name"]})
    return {k: {"pcs": len(v), "cases": cases[k][:CASES], **({"goes": True} if k in sure else {})} for k, v in pcs.items()}


# ------------------------------------------------------------------ a case with what the team knows
def put(result: dict, cid: str = "", pcs: bool = True) -> dict:
    """The team's names in the case's issues, how many other PCs had each (pcs), and the decision for the claim with them."""
    if "issues" not in result:            # analysed before LENS named issues: "Analyze again" does
        return result
    named = {e["key"]: e for e in book()}
    kinds = {issues.family(k): e for k, e in named.items() if issues.family(k)}      # of several leaks, the last one named
    far = {} if not pcs or store._is_demo(result.get("input_paths")) else elsewhere(cid, result.get("computer"))

    def tell(x: dict) -> dict:
        e, like = named.get(x["key"]), kinds.get(issues.family(x["key"]))
        if e:
            x["team"] = {k: e.get(k) or "" for k in SHOWN}
        elif like:
            x["like"] = {k: like.get(k) or "" for k in ("name", "ticket", "issue")}
        if x["key"] in far:
            x["seen"] = far[x["key"]]
        return x

    for x in result["issues"]:
        tell(x)
    def sure(x: dict) -> bool:
        """Too few failures here to say that this event goes with them, but another PC has enough."""
        return x["tells"] and bool((far.get(x["key"]) or {}).get("goes")) and (x.get("ok") or (0, 0))[1] >= issues.ENOUGH

    rows = {x["key"]: x for x in result["issues"]}
    for it in result.get("items") or []:
        xs, rest, more = it.get("issues") or [], it.get("others") or [], it.pop("more", None) or []
        if not xs and not rest and not more:
            continue
        had = {x["key"] for x in xs}
        found = [x for x in rest + more if x["key"] in named or sure(x)]
        for x in found:
            if x["key"] not in named:
                x.update(pattern=True, elsewhere=True)
        rest = [x for x in rest if x not in found]
        xs = [tell(x) for x in xs + found]
        first = xs[:1] if xs and xs[0]["kind"] in ("drive", "bugcheck") else []      # the drive's own errors and a crash stay on top
        it["issues"] = first + sorted(xs[len(first):], key=lambda x: "team" not in x)
        it["others"] = [tell(x) for x in rest]
        for x in found:                   # and in the case's own list of its issues
            r = rows.get(x["key"])
            if r is None:
                r = rows[x["key"]] = {**{k: x[k] for k in ("key", "kind", "name", "to", "cause", "hard", "ok", "tells")}, "at": [],
                                      **{k: x[k] for k in ("team", "like", "seen") if k in x}}
                result["issues"].append(r)
            if x["key"] not in had and it["id"] not in r["at"]:
                r["at"].append(it["id"])
        it["claim"] = issues.decide(it, result.get("highlight_vendor") or "Samsung")
    return result


def claims(result: dict) -> str:
    """What the case's power cycles mean for the claim, as one mark: another one once an answer or a name has changed any of it."""
    said = [[it["id"], it["claim"]["to"], it["claim"]["issue"], it["claim"].get("said") or "",
             next((issues.called(x) for x in it.get("issues") or [] if x["key"] == it["claim"]["issue"]), "")]
            for it in result.get("items") or [] if it.get("claim")]
    return hashlib.sha1(json.dumps(said).encode("utf-8")).hexdigest()[:16]


def load(cid: str) -> Optional[dict]:
    """A case as it is read by everybody. None: there is no such case."""
    r = store.load_result(cid)
    if not r:
        return None
    r, said = put(engine.upgrade(r), cid), {e.get("cycle"): e for e in library() if e.get("case") == cid}
    for it in r.get("items") or []:
        if it.get("claim") and it["id"] in said:
            it["claim"] = issues.settle(it, said[it["id"]])
    return r
