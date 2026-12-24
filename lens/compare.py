"""A power cycle that failed beside one that passed: where they part, and what the rest of the log says about it.

Both are read the same way, from their own events: the last minutes before the power went off (compare_window_s) and the
first ones after the next start. What only the failed one has is then looked up in every other power cycle of the case:
an event that comes before the failures and never before a normal stop tells a lot, one that comes before both tells
nothing. All of it is counted, none of it guessed; with nothing to tell them apart it says so.
"""
from __future__ import annotations

from bisect import bisect_left
from collections import Counter
from typing import Callable, Dict, List, Optional, Tuple

from .engine import NOT_A_CRASH, SW_FOUND, _fmt_dur, _span, crash_text, parse_time, whose

TROUBLE = {"missing": 5, "reset": 4, "error": 3, "slow": 2, "warning": 1}     # an event's state -> how bad
LISTED = 400            # events listed on one side of a power cycle: the nearest, and every warning or error
NEAR = 50               # how many stops back the one to compare with is looked for
SLACK_S = 5             # an orderly stop still writes for a moment after the time it is known by
QUIET = (None, "healthy", "no data")

# the steps of a stop and of a sleep: what was logged -> its name. In the order Windows normally writes them
STOP_STEPS = [("SHUTDOWN_REQUEST", "Shutdown asked for (1074)"), ("USER_LOGOFF", "User signed out (7002)"),
              ("LOG_STOP", "Event log closed (6006)"), ("KP_SHUTDOWN_INIT", "Windows powers off (109)"),
              ("OS_STOP", "Windows stopped (13)"), ("FAST_STOP", "Saved for Fast Startup (42)")]
SLEEP_STEPS = [(("SLEEP_ENTER", "MS_ENTER"), "Went to sleep"), (("SLEEP_RESUME", "MS_EXIT", "SLEEP_REPORT"), "Woke up")]


# ------------------------------------------------------------------ which ones can be compared
def times(it: dict) -> Tuple[Optional[float], Optional[float]]:
    """(when it went off or to sleep, when it came back)"""
    if it["type"] == "sleep":
        return it.get("start_ts"), it.get("end_ts")
    return it.get("off_ts", it.get("last_alive_ts")), it.get("boot_ts")      # last_alive_ts: a case from before off_ts


def is_failed(it: dict) -> bool:
    return it["type"] in ("hard", "unknown") and times(it)[0] is not None


def is_passed(it: dict) -> bool:
    if it["type"] == "sleep":
        return not it.get("open") and None not in times(it)
    return it["type"] in ("shutdown", "restart") and times(it)[0] is not None


def _asleep(it: dict) -> bool:
    """A failure that began in sleep: the sleep that worked is what to compare it with."""
    s = (it.get("subtype") or "").lower()
    return it["type"] == "hard" and any(x in s for x in ("sleep", "hibernate"))


def _telling(it: dict) -> int:
    d = it.get("drive") or {}
    return ({"likely": 4, "possible": 2}.get(d.get("cause"), 0) + (d.get("highlight") in ("yes", "probably") and d.get("cause") in ("likely", "possible"))
            - 9 * (it["type"] != "hard"))


def default_failed(result: dict) -> Optional[dict]:
    """The hard shutdown with the most to say about the drive; of equals, the latest."""
    xs = [x for x in result.get("items") or [] if is_failed(x) and x["type"] == "hard"]
    return max(xs, key=lambda x: (_telling(x), x["time_ts"] or 0), default=None)


class Passed:
    """The power cycles of a case that passed, ready to find the one to set beside a failure."""

    def __init__(self, result: dict):
        self.items = result.get("items") or []
        ok = sorted((x for x in self.items if is_passed(x)), key=lambda x: times(x)[0])
        self.stops = [x for x in ok if x["type"] != "sleep"]
        self.restarts = [x for x in ok if x["type"] == "restart"]
        self.sleeps = [x for x in ok if x["type"] == "sleep"]
        self.open = sorted((x for x in self.items if x["type"] == "sleep" and x.get("open") and x.get("start_ts") is not None),
                           key=lambda x: x["start_ts"])

    def sleep_before(self, it: dict) -> Optional[dict]:
        """The sleep that a hard shutdown ended."""
        off, on = times(it)
        i = bisect_left([x["start_ts"] for x in self.open], on) if on is not None else 0
        s = self.open[i - 1] if i else None
        return s if s and (off is None or abs(s["start_ts"] - off) < 1 or s["start_ts"] >= (_edges(it)[0] or 0)) else None

    def beside(self, failed: dict) -> Optional[dict]:
        """Of the same sort (a sleep that woke for a failed sleep, a restart for a restart that hung), the last one before
        it that has everything Windows logs; else the last one before it, else the first one after it."""
        if _asleep(failed) and self.sleeps:
            kind = (self.sleep_before(failed) or {}).get("kind")
            pool = [x for x in self.sleeps if x.get("kind") == kind] or self.sleeps
        else:
            asked = (((failed.get("software") or {}).get("initiator") or {}).get("type") or "").lower()
            hung = "restart" in asked or "restart" in (failed.get("subtype") or "").lower()
            pool = (self.restarts if hung else []) or self.stops or self.sleeps
        if not pool:
            return None
        i = bisect_left([times(x)[0] for x in pool], times(failed)[0])
        near = pool[max(0, i - NEAR):i][::-1]      # the nearest first
        return next((x for x in near if (x.get("confidence") or 0) >= 1), None) or (near or pool)[0]


def default_pair(result: dict) -> Optional[Tuple[str, str]]:
    f = default_failed(result)
    p = Passed(result).beside(f) if f else None
    return (f["id"], p["id"]) if f and p else None


# ------------------------------------------------------------------ one side
def _edges(it: dict) -> Tuple[Optional[float], Optional[float], Optional[str]]:
    """(when the stretch before it began, when the one after it ended, the power cycle it began with)"""
    sw = it.get("software") or {}
    b, a = sw.get("before") or {}, sw.get("after") or {}
    return (parse_time(b["from"]).timestamp() if b.get("from") else None,
            parse_time(a["to"]).timestamp() if a.get("to") else None, b.get("since"))


def _key(e: dict) -> tuple:
    """What counts as the same event: provider, ID and - for a drive's - whether it is on the highlighted vendor's drive."""
    return e["provider"], e["eid"], "ours" if e["hl"] in ("yes", "probably") else "other" if e["hl"] == "no" else ""


# what the apps' trigger of a hard shutdown says (engine.TRIGGER_LABELS), as a sentence, and the kind of event it rests on
APPS = {"hang": ("Apps or services hung", "hang"), "crash": ("An app crashed", "crash"), "critical": ("A system process crashed", "critical"),
        "driver": ("The display driver stopped responding", "driver"), "service": ("A failed service asked for a restart", "reboot"),
        "memory": ("The PC ran low on memory", "memory"), "leak": ("Windows reported a memory leak", "leak"),
        "kernel": ("Windows reported a problem in its kernel", "kernel"),
        "battery": ("The battery ran empty", "battery"), "heat": ("The PC got too hot", "heat"),
        "update_running": ("An update was installing", ""), "install_running": ("An install was running", "")}


def _same_apps(it: dict, trigger: str) -> bool:
    """Whether this power cycle had the same trouble with its apps before it, looked for in the same time."""
    sw = it.get("software") or {}
    near = {e.get("kind") for e in (sw.get("before") or {}).get("events") or [] if -(e.get("offset_s") or 0) <= (sw.get("window_s") or 900)}
    if trigger in ("update_running", "install_running"):      # of a sleep LENS does not work out what was still running
        return bool(sw.get("running")) or (it["type"] == "sleep" and "start" in near)
    return APPS[trigger][1] in near


def _bad(e: dict) -> int:
    return TROUBLE.get(e["state"], 0)


def _logged(it: dict, ok: Passed) -> List[dict]:
    """What was logged of its stop, start or sleep: a sleep that ended in a hard shutdown brings its own."""
    s = ok.sleep_before(it) if it["type"] == "hard" else None
    evs = {e["idx"]: e for e in ((s or {}).get("evidence_found") or []) + (it.get("evidence_found") or [])}
    return sorted(evs.values(), key=lambda e: (e["time"], e["idx"]))


def _rows(evs: List[dict], anchor: float, before: bool) -> Tuple[List[dict], int]:
    """The nearest LISTED events and every warning or error -> (rows, how many were left out)."""
    near = evs[-LISTED:] if before else evs[:LISTED]
    keep = {e["idx"] for e in near} | {e["idx"] for e in [x for x in evs if _bad(x)][:LISTED]}
    rows = [{**{k: e[k] for k in ("idx", "provider", "eid", "label", "text", "state", "hl", "kind")},
             "off": round(e["ts"] - anchor, 1)} for e in evs if e["idx"] in keep]
    return rows, len(evs) - len(rows)


def _side(it: dict, ok: Passed, read: Callable, w: float) -> dict:
    off, on = times(it)
    since, until, prev = _edges(it)
    t0 = max(off - w, since) if since is not None else off - w
    before = read(t0, off + SLACK_S) if off is not None else []
    after = read(on, min(on + w, until) if until is not None and until > on else on + w) if on is not None else []
    if off is not None and on is not None and on <= off + SLACK_S:      # back within seconds: each event on one side only
        before = [e for e in before if e["ts"] < on]
    return {"it": it, "off": off, "on": on, "before": before, "after": after, "log": _logged(it, ok),
            "covers": round(off - t0) if off is not None else 0,
            "up": round(off - since) if since is not None and off is not None else None, "since": prev}


# ------------------------------------------------------------------ what the rest of the case says
def baseline(result: dict, types: Callable, w: float) -> Dict[str, Dict[tuple, int]]:
    """For every power cycle and sleep: which events were logged in the w seconds before it. types(t0, t1) -> {key: how many}"""
    out = {}
    for it in result.get("items") or []:
        off = times(it)[0]
        if off is None:
            continue
        since = _edges(it)[0]
        out[it["id"]] = types(max(off - w, since) if since is not None else off - w, off + SLACK_S)
    return out


def _share(key: tuple, ids: List[str], base: Dict[str, dict]) -> int:
    return sum(1 for i in ids if key in (base.get(i) or {}))


# ------------------------------------------------------------------ the words
def _n(n: int, one: str, many: str = "") -> str:
    return f"{n:,} {one if n == 1 else many or one + 's'}"


def _and(xs: List[str]) -> str:
    return xs[0] if len(xs) == 1 else f"{', '.join(xs[:-1])} and {xs[-1]}" if xs else ""


def _low(s: str) -> str:
    return s[:1].lower() + s[1:] if s[1:2].islower() else s


def _ago(off: float) -> str:
    return "at that moment" if abs(off) < 1 else f"{_fmt_dur(abs(off))} {'before' if off < 0 else 'after'}"


def _fixed(w: float) -> str:
    """That time span for a heading, never broken over two lines."""
    return _secs(w).replace(" ", "\u00a0")


def _secs(w: float) -> str:
    """A window's length: 60 s, 90 s, 2 min, 5 min"""
    return f"{w:g} s" if w < 120 else _span(w)


def _counts(d: dict, n: int = 3) -> str:
    top = sorted((d or {}).items(), key=lambda kv: (-kv[1], kv[0]))
    return ", ".join(f"{_low(k)} ×{v:,}" for k, v in top[:n]) + (", …" if len(top) > n else "")


def _drive_name(it: dict, hv: str) -> str:
    return {"yes": f"the {hv} drive", "probably": f"the {hv} drive", "no": f"a drive that is not the {hv} one"}.get(
        (it.get("drive") or {}).get("highlight"), "a drive the log does not name")


def _trouble(it: dict) -> bool:
    """Warnings or errors of a drive itself in the drive window before it."""
    return ((it.get("drive") or {}).get("before") or {}).get("drive_state") not in QUIET


def _report(side: dict) -> Tuple[str, Optional[int], bool]:
    """What the next start says about how it went off -> (words, the event, whether it reports something wrong)"""
    it, by = side["it"], {}
    for e in side["log"]:
        by.setdefault(e["signal"], e)
    bad = [x for x in ("KP_UNEXPECTED", "UNEXPECTED_PREV", "BUGCHECK") if x in by]
    st = by.get("BOOT_STATUS")
    ids = {"KP_UNEXPECTED": "41", "UNEXPECTED_PREV": "6008", "BUGCHECK": "1001"}
    if bad and it.get("subtype") == NOT_A_CRASH:
        return f"Only that its Fast Startup failed ({', '.join(ids[x] for x in bad)})", by[bad[0]]["idx"], False
    if bad:
        crash = f"Windows crashed, {crash_text(it)}" if crash_text(it) else "Not shut down cleanly"
        return f"{crash} ({', '.join(ids[x] for x in bad)})", by[bad[0]]["idx"], True
    if st and "LastShutdownGood=False" in (st.get("note") or "").replace("false", "False"):
        return "Last shutdown did not complete (Kernel-Boot 20)", st["idx"], True
    if side["on"] is None:
        return "No start logged", None, False
    if it["type"] == "sleep":
        return "It woke: no new start", None, False
    if it["type"] in ("hard", "unknown"):
        return "Nothing: no 41, no 6008", None, True
    return "Nothing wrong" + (" (Kernel-Boot 20 confirms it)" if st else ""), st["idx"] if st else None, False


def _steps_logged(side: dict) -> Dict[str, dict]:
    out: Dict[str, dict] = {}
    for e in side["log"]:
        out.setdefault(e["signal"], e)
    return out


def _cell(side: dict, e: Optional[dict], extra: str = "") -> dict:
    """One step on one side: how long before the power went (or the start, for what comes after), or not logged."""
    if not e:
        return {"text": "not logged", "none": True}
    ts = parse_time(e["time"]).timestamp()
    gap = ts - side["off"] if side["off"] is not None else 0
    text = "logged" if abs(gap) < 1 else f"{_fmt_dur(gap)} later" if gap > SLACK_S else _ago(gap)
    return {"text": text + (f" · {extra}" if extra else ""), "idx": e["idx"]}


def _table(f: dict, p: dict, span: float) -> List[dict]:
    """Step by step, each side beside the other: {"label", "fail", "pass", "differ"}. span: the seconds both are read for."""
    rows = []

    def row(label: str, a: dict, b: dict, differ: bool = False, info: bool = False) -> None:
        rows.append({"label": label, "fail": a, "pass": b, "differ": bool(differ), "info": info})

    def up(s: dict) -> dict:
        if s["up"] is None:
            return {"text": "—"}
        return {"text": f"{_fmt_dur(s['up'])}" + (f", since {s['since']}" if s["since"] else " at least: the log starts there")}

    row("Running for", up(f), up(p), info=True)

    def drive(s: dict, which: str) -> Tuple[dict, bool]:
        x = (s["it"].get("drive") or {}).get(which)
        if not x or x.get("state") == "no data":
            return {"text": "no log covers it", "none": True}, False
        n = sum((x.get("counts") or {}).values())
        if not n:
            return {"text": "quiet", "ok": True}, False
        evs = [e for e in x.get("events") or [] if e.get("state") != "info"]
        return {"text": f"{_n(n, 'problem')}: {_counts(x['counts'], 2)}", "bad": True, "idx": evs[0]["idx"] if evs else None}, True

    w = ((f["it"].get("drive") or {}).get("window_s") or 60)
    (a, da), (b, db) = drive(f, "before"), drive(p, "before")
    row(f"Drive, last {_secs(w)}", a, b, da != db)

    def apps(s: dict) -> Tuple[dict, bool]:
        c = Counter(e["label"] for e in s["before"] if e["kind"] == "app" and _bad(e))
        first = next((e for e in s["before"] if e["kind"] == "app" and _bad(e)), None)
        return ({"text": _counts(c, 2), "bad": True, "idx": first["idx"]}, True) if c else ({"text": "quiet", "ok": True}, False)

    (a, da), (b, db) = apps(f), apps(p)
    row(f"Apps and updates, last {_secs(span)}", a, b, da != db)

    fl, pl = _steps_logged(f), _steps_logged(p)
    asleep = any(x in pl or x in fl for names, _ in SLEEP_STEPS for x in names)
    stops = [(x, label) for x, label in STOP_STEPS if x in fl or x in pl]
    stops.sort(key=lambda s: (pl[s[0]]["time"], pl[s[0]]["idx"]) if s[0] in pl else ("9", 0))
    who = lambda s, x: (((s["it"].get("software") or {}).get("initiator") or {}).get("process") or "") if x == "SHUTDOWN_REQUEST" else ""   # noqa: E731
    for x, label in stops:
        row(label, _cell(f, fl.get(x), who(f, x)), _cell(p, pl.get(x), who(p, x)), (x in fl) != (x in pl))
    if asleep:
        for names, label in SLEEP_STEPS:
            a, b = (next((m[x] for x in names if x in m), None) for m in (fl, pl))
            ca, cb = _cell(f, a), _cell(p, b)
            if label == "Woke up":
                src = p["it"].get("wake_source")
                ca = {**ca, "text": "never" if not a else ca["text"]}
                cb = {**cb, "text": cb["text"] + (f" · {src}" if b and src else "")}
            row(label, ca, cb, bool(a) != bool(b))

    def gap(s: dict) -> dict:
        t = s["it"].get("gap") or s["it"].get("duration")
        return {"text": t if t and t != "?" else "—"}

    row("Off for", gap(f), gap(p), info=True)
    (ta, ia, wa), (tb, ib, wb) = _report(f), _report(p)
    row("The next start reports", {"text": ta, "idx": ia, "bad": wa}, {"text": tb, "idx": ib, "bad": wb, "ok": not wb and not tb.startswith("Only")}, wa != wb)
    (a, da), (b, db) = drive(f, "after"), drive(p, "after")
    row(f"Drive, first {_secs(w)} after", a, b, da != db)
    return rows


# ------------------------------------------------------------------ four questions anyone can read
def _questions(f: dict, p: dict, hv: str, span: float) -> List[dict]:
    """The same questions of both, asked so that "Yes" is always the good answer: {"q", "fail", "pass"}, each side with
    {"ok": True, False or None when the log does not say, "text", "idx": the event that shows it}."""
    w = (f["it"].get("drive") or {}).get("window_s") or 60

    def stopped(s: dict, other: dict) -> dict:
        if s is f:
            return {"ok": None if s["it"]["type"] == "unknown" else False, "text": _how_failed(f, p)}
        return {"ok": True, "text": _how_passed(p)}

    def drive(s: dict, other: dict) -> dict:
        x = (s["it"].get("drive") or {}).get("before") or {}
        if x.get("state") in (None, "no data"):
            return {"ok": None, "text": "No log covers it."}
        if not x.get("counts"):
            return {"ok": True, "text": "No drive warning or error" + ("." if x.get("storport_covered", True) else
                                                                      " in the System log; no Storport log covers it.")}
        bad = [e for e in x.get("events") or [] if e.get("state") != "info"]
        return {"ok": False, "text": _drive_said(s["it"], hv), "idx": bad[-1]["idx"] if bad else None}

    def apps(s: dict, other: dict) -> dict:
        bad = [e for e in s["before"] if e["kind"] == "app" and _bad(e)]
        if not bad:
            return {"ok": True, "text": "No app or update problem."}
        by: Dict[str, List[str]] = {}
        for e in bad:
            who = by.setdefault(e["label"], [])
            name = (e.get("text") or "").split(" · ")[0]
            if name and len(name) <= 40 and name not in who:
                who.append(name)
        return {"ok": False, "idx": bad[-1]["idx"], "text": "; ".join(
            f"{label}{': ' + _and(who[:3]) if who else ''}" for label, who in list(by.items())[:3]) + "."}

    def after(s: dict, other: dict) -> dict:
        text, idx, wrong = _report(s)
        unsure = s["on"] is None or text.startswith("Nothing:")
        return {"ok": None if unsure else not wrong, "text": text.rstrip(".") + ".", "idx": idx}

    slept = p["it"]["type"] == "sleep"
    rows = [("Did it wake up?" if slept else "Did Windows shut down properly?", stopped), (f"Was the drive fine in the last {_fixed(w)}?", drive),
            (f"Were apps and updates fine in the last {_fixed(span)}?", apps), ("Was the next start clean?", after)]
    return [{"q": q, "fail": ask(f, p), "pass": ask(p, f)} for q, ask in rows]


# ------------------------------------------------------------------ the answer
def _only(a: dict, b: dict, base: Dict[str, dict], failed: List[str], passed: List[str]) -> List[dict]:
    """The warnings and errors one side logged before the power went and the other did not, the most telling first."""
    have, groups = {_key(e) for e in b["before"]}, {}
    for e in a["before"]:
        if _bad(e) and _key(e) not in have:
            groups.setdefault(_key(e), []).append(e)
    out = []
    for k, evs in groups.items():
        worst = max(evs, key=_bad)
        nf, np = _share(k, failed, base), _share(k, passed, base)
        out.append({"label": worst["label"] or worst["provider"].replace("Microsoft-Windows-", ""), "provider": worst["provider"],
                    "eid": worst["eid"], "state": worst["state"], "hl": worst["hl"], "kind": worst["kind"], "n": len(evs),
                    "first": round(evs[0]["ts"] - a["off"], 1), "last": round(evs[-1]["ts"] - a["off"], 1), "idx": evs[0]["idx"],
                    "failed": nf, "passed": np,
                    "_rank": (nf / max(1, len(failed)) - np / max(1, len(passed)), _bad(worst), len(evs))})
    out.sort(key=lambda x: x["_rank"], reverse=True)
    for x in out:
        del x["_rank"]
    return out


def _how_failed(f: dict, p: dict) -> str:
    it, sub, logged = f["it"], (f["it"].get("subtype") or "").lower(), _steps_logged(f)
    steps = [label for x, label in STOP_STEPS if x in logged and x != "USER_LOGOFF"]
    last = f["before"][-1] if f["before"] else None
    tail = (f" The last thing logged was {_low(last['label'] or last['provider'])} ({last['eid']}), {_ago(last['ts'] - f['off'])}"
            + (" it went off." if last["ts"] - f["off"] <= -1 else ".")) if last else ""
    if it["type"] == "unknown":
        why = (it.get("confidence_why") or [{}])[0].get("text") or it.get("subtype") or ""
        return f"How it ended can't be decided. {why}".strip()
    if crash_text(it) and "button" not in sub:
        return f"Windows crashed ({crash_text(it)}) while it was running: nothing had asked for a shutdown." if not steps \
            else f"Windows crashed ({crash_text(it)}) while it was shutting down."
    if "sleep" in sub or "hibernate" in sub:
        return "It went to sleep and never woke: the next thing logged is a fresh start." + (" The power button was held to turn it off." if "button" in sub else "")
    if steps:
        order = sorted((e for x, e in logged.items() if x in dict(STOP_STEPS)), key=lambda e: (e["time"], e["idx"]))
        got = dict(STOP_STEPS)[order[-1]["signal"]]
        more = [label for x, label in STOP_STEPS if x in _steps_logged(p) and x not in logged]
        return (f"It was shutting down and got as far as “{got}”, then stopped logging." + (f" {p['it']['id']} went on to “{more[-1]}”." if more else "")
                + (" The power button was held to turn it off." if "button" in sub else ""))
    if "button" in sub:
        return "The power button was held to turn it off: nothing had asked Windows to shut down." + tail
    return "It went off without shutting down: no request, no stop event." + tail


def _drive_said(it: dict, hv: str) -> str:
    """The drive's warnings and errors in its seconds before power-off, in a sentence."""
    d = it.get("drive") or {}
    x, w = d["before"], d.get("window_s") or 60
    first, n = x.get("first_issue_s"), sum(x["counts"].values())
    when = f", the first {_ago(first)}" if n > 1 and first is not None and -0.9 * w < first <= -1 else ""
    if x.get("drive_state") in QUIET:      # the platform's errors only: no drive wrote them
        return f"Windows logged {_n(n, 'hardware error')} in the last {_secs(w)}{when} ({_counts(x['counts'])})."
    return (f"{_n(n, 'drive warning or error', 'drive warnings and errors')} in the last {_secs(w)}{whose(x, hv)}{when}: "
            f"{_counts(x['counts'], 4)}").rstrip(".") + "."


def _how_passed(p: dict) -> str:
    pi, pl = p["it"], _steps_logged(p)
    if pi["type"] == "sleep":
        return f"It slept for {pi.get('duration') or '?'} and woke" + (f" ({pi['wake_source']})" if pi.get("wake_source") else "") + "."
    init = (pi.get("software") or {}).get("initiator") or {}
    kind = "restart" if pi["type"] == "restart" else "shutdown"
    req, stops = pl.get("SHUTDOWN_REQUEST"), [pl[x] for x in ("OS_STOP", "LOG_STOP", "FAST_STOP") if x in pl]
    took = parse_time(max(e["time"] for e in stops)).timestamp() - parse_time(req["time"]).timestamp() if req and stops else None
    return ((f"The {kind} was asked for by {init['process']} ({(init.get('label') or '').lower()})" if init.get("process") else f"It was a normal {kind}")
            + (f", and Windows finished it in {_fmt_dur(took)}." if took is not None and took >= 0 else ", and Windows went through with it."))


def _answer(f: dict, p: dict, only: List[dict], hv: str) -> str:
    """The difference in one or two sentences, the strongest one the two sets of events show."""
    fi, pi, F, P = f["it"], p["it"], f["it"]["id"], p["it"]["id"]
    ft, pt = _trouble(fi), _trouble(pi)
    sub = (fi.get("subtype") or "").lower()
    said = []
    if fi["type"] == "unknown":
        return f"**The log does not say how {F} ended**, so there is no failure to set beside {P}."
    if ft and not pt:
        said.append(f"**{_drive_name(fi, hv)[:1].upper()}{_drive_name(fi, hv)[1:]} was in trouble before {F} and quiet before {P}.**")
    elif ft and pt:
        said.append(f"**Both had drive problems**, so those alone don't explain {F}.")
    if crash_text(fi) and "button" not in sub:
        said.append(f"{'**' * (not said)}{F} was a Windows crash{'**' * (not said)}, {crash_text(fi)}.")
    elif "sleep" in sub or "hibernate" in sub:
        said.append(f"**{F} never woke from sleep**; {P} did." if pi["type"] == "sleep" else f"**{F} never woke from sleep**; {P} was shut down normally.")
    sw, hw = fi.get("software") or {}, next((x for x in only if x["kind"] == "drive"), None)
    if len(said) < 2 and not ft and hw:       # the platform's errors, or a drive's a little earlier than the drive window
        said.append(f"{'**' * (not said)}Only {F} had {_low(hw['label'])}{'**' * (not said)} ({hw['eid']}) before it.")
    if len(said) < 2 and sw.get("strength") in SW_FOUND and sw.get("trigger") in APPS and not sw.get("initiator") \
            and not _same_apps(pi, sw["trigger"]):
        said.append(f"{'**' * (not said)}{APPS[sw['trigger']][0]} right before {F}{'**' * (not said)}, not before {P}.")
    if not said and _steps_logged(f).keys() & {"SHUTDOWN_REQUEST", "KP_SHUTDOWN_INIT", "OS_STOP", "LOG_STOP", "FAST_STOP"}:
        said.append(f"**{F} hung on the way down**; {P} went through every step.")
    if not said and only:
        x = only[0]
        said.append(f"**Only {F} logged {_low(x['label'])}** ({x['eid']}) before it went off.")
    if not said and "button" in sub:
        return (f"**{F} was turned off by holding the power button**, and nothing logged before it sets it apart from {P}. The log does "
                "not show why.")
    if not said:
        return (f"**Nothing was logged before {F} that sets it apart from {P}.** It went off with no warning in the log, as after a power "
                "cut or a sudden freeze.")
    return " ".join(said)


def _pattern(only: List[dict], failed: List[str], passed: List[str], w: float, sleeps: bool) -> str:
    """The most telling difference, looked up in the rest of the log."""
    if not only or len(failed) + len(passed) < 3:
        return ""
    x = only[0]
    what = "sleeps that woke" if sleeps else "normal stops"
    text = (f"In the whole log, {_low(x['label'])} ({x['eid']}) came in the last {_secs(w)} before **{x['failed']:,} of {len(failed):,}** hard "
            f"shutdowns and **{x['passed']:,} of {len(passed):,}** {what}")
    a, b = x["failed"] / max(1, len(failed)), x["passed"] / max(1, len(passed))
    return text + (", so it goes with the failures." if x["failed"] > 1 and a >= 2 * b and a - b >= 0.2 else
                   ", so it does not tell them apart by itself." if b and a < 2 * b else ".")


def compare(result: dict, fail_id: str, pass_id: str, read: Callable, base: Dict[str, dict]) -> dict:
    """read(t0, t1) -> the events between two times, short (store.rows_between); base: baseline() of the case."""
    items = result.get("items") or []
    by = {x["id"]: x for x in items}
    fi, pi = by.get(fail_id), by.get(pass_id)
    if not fi or not is_failed(fi):
        raise ValueError(f"{fail_id or 'No power cycle'} is not a failed power cycle of this case")
    if not pi or not is_passed(pi):
        raise ValueError(f"{pass_id or 'No power cycle'} is not a power cycle of this case that passed")
    w, hv = window(result), result.get("highlight_vendor") or "Samsung"
    ok = Passed(result)
    f, p = _side(fi, ok, read, w), _side(pi, ok, read, w)
    failed = [x["id"] for x in items if x["type"] == "hard" and x["id"] in base]
    sleeps = pi["type"] == "sleep"
    passed = [x["id"] for x in items if is_passed(x) and (x["type"] == "sleep") is sleeps and x["id"] in base]
    only = _only(f, p, base, failed, passed)

    def out(s: dict) -> dict:
        b, cut_b = _rows(s["before"], s["off"], True)
        a, cut_a = _rows(s["after"], s["on"], False) if s["on"] is not None else ([], 0)
        return {"id": s["it"]["id"], "before": b, "after": a, "cut": [cut_b, cut_a], "covers": s["covers"]}

    return {"answer": _answer(f, p, only, hv), "questions": _questions(f, p, hv, w), "pattern": _pattern(only, failed, passed, w, sleeps),
            "window_s": w, "fail": out(f), "pass": out(p), "steps": _table(f, p, w), "only": only,
            "of": {"failed": len(failed), "passed": len(passed)}, "kind": "sleeps that woke" if sleeps else "normal stops"}


def lines(view: dict) -> List[str]:
    """The comparison as plain text, for the AI's questions."""
    f, p, of = view["fail"]["id"], view["pass"]["id"], view["of"]
    out = [f"{f} (failed) beside {p} (passed): {view['answer']}"] + ([view["pattern"]] if view["pattern"] else [])
    if view["only"]:
        out.append(f"Only before {f}, in the last {_secs(view['window_s'])}: " + "; ".join(
            f"{x['label']} ({x['provider']} {x['eid']}) ×{x['n']:,}, seen before {x['failed']:,} of {of['failed']:,} hard shutdowns and "
            f"{x['passed']:,} of {of['passed']:,} {view['kind']}" for x in view["only"][:8]))
    differ = [f"{x['label']}: {x['fail']['text']} / {x['pass']['text']}" for x in view["steps"] if x["differ"]]
    return out + ([f"Where they part, {f} / {p}: " + "; ".join(differ)] if differ else [])


def window(result: dict) -> float:
    return float((result.get("settings") or {}).get("compare_window_s") or 300)


def choices(result: dict) -> dict:
    """The power cycles each side can show, and the pair to open with."""
    ok, first = Passed(result), default_failed(result)
    failed = [x for x in ok.items if is_failed(x)]
    match = {x["id"]: m["id"] for x in failed for m in [ok.beside(x)] if m}
    return {"failed": [x["id"] for x in failed], "passed": [x["id"] for x in ok.items if is_passed(x)],
            "pair": [first["id"], match[first["id"]]] if first and first["id"] in match else None, "match": match}
