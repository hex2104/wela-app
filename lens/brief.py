"""The case in a few bullets: what failed, what was logged right before it, the drive.

Worked out from the analysis alone - no AI, no guess: every bullet is counted from the case's own power cycles and names
them ([T5]), so it can be checked with a click, and the same case always reads the same. The Overview shows it, the
reports and the AI's questions carry it. It holds no times (the page and the reports have their own time zone).
"""
from __future__ import annotations

from collections import Counter
from typing import List, Optional

from . import compare, issues
from .catalog import crash_code
from .engine import NOT_A_CRASH, RENAMED, SW_FOUND, TRIGGER_LABELS

SHOW = 4          # power cycles named in one bullet; the rest are counted
ROWS = 5          # kinds of failure listed; the rest are counted
QUIET = (None, "healthy", "no data")


# ------------------------------------------------------------------ small helpers
def n_of(n: int, one: str, many: str = "") -> str:
    return f"{n:,} {one if n == 1 else many or one + 's'}"


def ids_text(items: List[dict]) -> str:
    """[T5, T8] - or, of many, the first few and how many more."""
    ids = [x["id"] for x in items]
    return f"[{', '.join(ids[:SHOW])}]" + (f" and {len(ids) - SHOW:,} more" if len(ids) > SHOW else "")


def and_(xs: List[str]) -> str:
    return xs[0] if len(xs) == 1 else f"{', '.join(xs[:-1])} and {xs[-1]}" if xs else ""


def lower_first(s: str) -> str:
    """For the middle of a sentence; a name like I/O or PCIe keeps its capitals."""
    return s[:1].lower() + s[1:] if s[1:2].islower() else s


def top_counts(counts: dict, n: int = 3) -> str:
    """'reset to device ×5, I/O retried ×8'"""
    top = sorted((counts or {}).items(), key=lambda kv: (-kv[1], kv[0]))
    return ", ".join(f"{lower_first(k)} ×{v:,}" for k, v in top[:n]) + (", …" if len(top) > n else "")


def _span(result: dict) -> str:
    c = result.get("coverage") or {}
    if c.get("start_ts") is None or c.get("end_ts") is None:
        return ""
    s = c["end_ts"] - c["start_ts"]
    return n_of(round(s / 86400), "day") if s >= 1.5 * 86400 else n_of(max(1, round(s / 3600)), "hour")


def _trouble(it: dict) -> bool:
    """Warnings or errors of a drive itself (not the platform's) right before the power went."""
    return ((it.get("drive") or {}).get("before") or {}).get("drive_state") not in QUIET


def _unjudged(cycles: List[dict]) -> List[dict]:
    """How these went off can't be told - not counting the first start, whose stop is simply before the log begins."""
    return [x for x in cycles if x["type"] == "unknown" and compare.times(x)[0] is not None]


def normal(result: dict) -> bool:
    """Nothing in this case failed: no hard shutdown, no stop that can't be judged, none that nobody asked for, and every sleep woke. Not
    said of a log with no stop in it, nor of an export of errors and warnings only."""
    items = [x for x in result.get("items") or [] if x.get("drive")]
    if (result.get("integrity") or {}).get("filtered") or not any(x["type"] in ("shutdown", "restart") for x in items):
        return False
    return not (any(x["type"] == "hard" or x.get("claim") or x["type"] == "sleep" and x.get("open") for x in items)
                                or _unjudged([x for x in items if x["type"] != "sleep"]))


def _ours(it: dict) -> bool:
    return (it.get("drive") or {}).get("highlight") in ("yes", "probably")


# ------------------------------------------------------------------ the rows
def _headline(result: dict, cycles: List[dict], hard: List[dict]) -> str:
    if not cycles:
        return "These logs hold no start or shutdown."
    span = _span(result)
    within = f" in {span}" if span else ""
    if not hard:
        stops, left = [x for x in cycles if x["type"] in ("shutdown", "restart")], len(_unjudged(cycles))
        if not stops and not left:
            return "The log holds one start only. How a stop went is read from the start after it, so there is none to judge."
        return (f"No hard shutdown{within}: " + (f"every one of the {n_of(len(stops), 'stop')} was orderly" if not left and len(stops) > 1
                else f"{n_of(len(stops), 'orderly stop')}") + (f", {left:,} can't be judged." if left else "."))
    return (f"{len(hard):,} of {n_of(len(cycles), 'power cycle')}{within} " + ("were hard shutdowns." if len(hard) > 1 else "was a hard shutdown."))


def _failures(hard: List[dict], sleeps: List[dict], cycles: List[dict]) -> List[str]:
    kinds: dict = {}
    for x in hard:
        kinds.setdefault(RENAMED.get(x.get("subtype"), x.get("subtype")) or "Hard shutdown", []).append(x)
    order = sorted(kinds.items(), key=lambda kv: (-len(kv[1]), kv[1][0]["time_ts"] or 0))
    def name(k: str, xs: List[dict]) -> str:
        return f"Crash {crash_code(xs[0]['bugcheck'])}" if k.startswith("Crash (bugcheck 0x") and xs[0].get("bugcheck") else k

    out = [f"**{len(xs):,} ×** {name(k, xs)} {ids_text(xs)}" for k, xs in order[:ROWS]]
    rest = order[ROWS:]
    if rest:
        out.append(f"**{sum(len(xs) for _, xs in rest):,}** more, of {n_of(len(rest), 'other kind')}")
    stuck = [x for x in sleeps if x.get("open")]
    if stuck and not any("sleep" in k.lower() or "hibernate" in k.lower() for k in kinds):
        out.append(f"**{len(stuck):,} ×** sleep that never woke {ids_text(stuck)}")
    out = out or ["None: no hard shutdown, and every sleep in the log woke again." if sleeps else "None: no hard shutdown in the log."]
    false = [x for x in cycles if x.get("subtype") == NOT_A_CRASH]
    if false:
        out.append(f"**Not a crash** {ids_text(false)}: 41 or 6008 was logged, but the PC had been shut down normally. Only the next Fast "
                   "Startup failed.")
    return out


def _before_ok(cycles: List[dict]) -> tuple:
    """(orderly stops with drive warnings or errors right before them, orderly stops a log covers)"""
    ok = [x for x in cycles if x["type"] in ("shutdown", "restart")
          and ((x["drive"].get("before") or {}).get("drive_state") not in (None, "no data"))]
    return sum(1 for x in ok if _trouble(x)), len(ok)


def _logged_before(cycles: List[dict], hard: List[dict], hv: str, compared: dict = None) -> List[str]:
    """What the log holds right before each hard shutdown: the drive's events, a crash code, then software, then nothing.
    What was logged and how often, never whose fault it was: that is for the engineer."""
    out, left = [], list(hard)

    def take(test) -> List[dict]:
        got = [x for x in left if test(x)]
        for x in got:
            left.remove(x)
        return got

    had, of = _before_ok(cycles)
    for ours in (True, False):
        xs = take(lambda x: _trouble(x) and _ours(x) is ours)
        if not xs:
            continue
        w = xs[0]["drive"].get("window_s") or 60
        other = all(x["drive"].get("highlight") == "no" for x in xs)
        seen, rest = Counter(), 0        # only those on the vendor's drive are counted as its own
        for x in xs:
            for g in x["drive"]["before"].get("by_drive") or []:
                if ours and not g.get("highlight"):
                    rest += g.get("total") or 0
                else:
                    seen.update(g.get("counts") or {})
        who = f"{hv} drive" if ours else "Another drive's" if other else "Drive"
        text = f"**{who} warnings or errors** {ids_text(xs)}: {top_counts(seen)} in the last {w:g} s" \
            + (f", and {rest:,} more that name another drive or none." if rest else ".")
        if of:
            text += (f" None of the {of:,} normal stops had any." if not had and of > 1 else
                     " The one normal stop had none." if not had else f" {had:,} of the {of:,} normal stops had some too.")
        out.append(text)
    for named in (True, False):     # the platform's errors: only those that name the vendor's PCI device are tied to its drive
        xs = take(lambda x: (x["drive"].get("before") or {}).get("platform_counts")
                  and any(g.get("highlight") for g in x["drive"]["before"].get("by_drive") or []) is named)
        if xs:
            out.append(f"**Hardware errors (WHEA)** {ids_text(xs)}: they name " + (f"the {hv} device." if named else f"no {hv} device."))
    for ours in (True, False):      # the fatal ones that Windows could only log after the restart
        xs = take(lambda x: issues.kept(x) and (issues.kept(x)[0]["cause"] == "drive") is ours)
        if xs:
            out.append(f"**Fatal hardware error (WHEA)** {ids_text(xs)}: Windows logged it after the restart. It names " + (f"the {hv} device." if ours else f"no {hv} device."))
    for kind in ("slowio", "inpage"):       # what the Application log has of the drive
        xs = take(lambda x: (x["drive"].get("cause") == "possible") and _issue(x, kind))
        if xs:
            said = list(dict.fromkeys(_issue(x, kind)["facts"] for x in xs))
            name = "Slow disk" if kind == "slowio" else "A file could not be read"
            out.append(f"**{name}** {ids_text(xs)}: {said[0]}" + (f", and {n_of(len(said) - 1, 'other')}" if len(said) > 1 else "") + ".")
    storage = take(lambda x: x.get("bugcheck") and any(r.startswith("Crash code ") for r in x["drive"].get("reasons") or []))
    if storage:
        codes = sorted({x["bugcheck"] for x in storage})
        out.append(f"**Crash code {and_([f'0x{c:X}' for c in codes[:3]])}** {ids_text(storage)}, and no drive warning or error before it.")

    hung = take(lambda x: (x.get("software") or {}).get("initiator"))
    if hung:
        out.append(f"**Hung on the way down** {ids_text(hung)}: Windows was asked to shut down or restart and never finished.")
    soft: dict = {}
    for x in take(lambda x: (x.get("software") or {}).get("strength") in SW_FOUND):
        soft.setdefault((x["software"]["trigger"], x["software"]["strength"]), []).append(x)
    rank = {"confirmed": 0, "likely": 1, "possible": 2}
    for (trig, strength), xs in sorted(soft.items(), key=lambda kv: (rank[kv[0][1]], -len(kv[1]))):
        label = TRIGGER_LABELS.get(trig, trig)
        out.append(f"**{label}** {ids_text(xs)}: "
                   + SOFT.get(trig, "logged right before the power went") + _whom(xs, trig) + ".")
    odd: dict = {}
    for x in take(lambda x: any(i.get("pattern") or i.get("team") for i in x.get("issues") or [])):
        i = next(i for i in x["issues"] if i.get("pattern") or i.get("team"))
        odd.setdefault(i["key"], (i, []))[1].append(x)
    for i, xs in odd.values():
        n = (i.get("seen") or {}).get("pcs") or 0
        out.append(f"**{i['name']}** {ids_text(xs)}: logged {issues.counted(i)}"
                   + (f", and with the hard shutdowns of {n_of(n, 'other PC')}" if i.get("elsewhere") else "") + f".{issues.known_as(i)}")
    early: dict = {}
    for x in take(issues.earlier):
        i = issues.earlier(x)[0]
        early.setdefault(i["key"], (i, []))[1].append(x)
    for i, xs in early.values():
        out.append(f"**Earlier in the session: {issues.named(i)}** {ids_text(xs)}: "
                   + ", and ".join(([issues.when(i)] if len(xs) == 1 else []) + (["in no session with a normal stop"] if i["ok"][1] or len(xs) > 1 else [])) + ".")
    days = take(lambda x: x.get("days"))
    if days:
        kinds = list(dict.fromkeys(issues.named(i) for x in days for i in x["days"]))
        out.append(f"**Drive warnings or errors {issues.since(days[0]['days']) if len(days) == 1 else 'in the days before'}** {ids_text(days)}: "
                   + (issues.over_days(days[0]) if len(days) == 1 else f"{and_(kinds[:3])}.") + " No drive or software problem was logged right before.")
    reset = take(lambda x: any(i["kind"] == "watchdog" for i in x.get("issues") or []))
    if reset:
        out.append(f"**Reset by the hardware watchdog** {ids_text(reset)}: the PC had stopped responding. No drive or software problem was logged right before.")
    if left:
        out.append(f"**No drive or software problem logged right before** {ids_text(left)}. A PC or a drive that stops at once logs nothing.")
        if compared and compared["kinds"] and not compared["found"]:        # what LENS has no rule for (lens/patterns.py)
            out.append(f"**Nothing else goes with the failures:** LENS compared {compared['kinds']:,} kinds of event before the hard shutdowns and "
                       "the normal stops." if compared["enough"] else
                       "**Too few to compare:** these logs hold too few hard shutdowns or normal stops to tell which other events go with the failures.")
    return out


def _changed(hard: List[dict]) -> List[str]:
    """What was installed in the days before the first failure (lens/changes.py)."""
    return [f"**Installed or updated {issues.since(x['changes'])} the first failure** {ids_text([x])}: {issues.installed(x)}." for x in hard if x.get("changes")]


def _by_itself(cycles: List[dict]) -> List[str]:
    """The shutdowns and restarts nobody asked for (lens/issues.py: to_decide), and what was logged before them."""
    by: dict = {}
    for x in cycles:
        if x["type"] in ("shutdown", "restart") and x.get("claim"):
            i = next((i for i in x.get("issues") or [] if i["key"] == x["claim"]["issue"]), None)
            name = i["name"] if i else (x.get("software") or {}).get("label") or "Not known"
            by.setdefault((name, x["type"]), (i, []))[1].append(x)
    return [f"**{name}** {ids_text(xs)}: logged before {'a' if len(xs) == 1 else n_of(len(xs), kind)}{f' {kind}' if len(xs) == 1 else ''} nobody asked for."
            + (issues.known_as(i) if i else "") for (name, kind), (i, xs) in list(by.items())[:ROWS]]


def _team_names(cycles: List[dict], said: str) -> List[str]:
    """The issues that the team has a name for and no bullet has told yet, each with its power cycles."""
    by: dict = {}
    for x in cycles:
        for i in x.get("issues") or []:
            if issues.called(i) and issues.called(i) not in said:
                by.setdefault(i["key"], (i, []))[1].append(x)
    return [f"**{issues.called(i)}** {ids_text(xs)}: the team's name for {issues.low(i['name'])}." for i, xs in list(by.values())[:ROWS]]


def _issue(it: dict, kind: str) -> Optional[dict]:
    """The issue of this kind before a power cycle (lens/issues.py)."""
    return next((i for i in it.get("issues") or [] if i["kind"] == kind and i["tells"] and not i.get("pattern")), None)


# a trigger -> the kind of issue that names whom it is about
NAMED = {"memory": "memory", "leak": "leak", "hang": "hang", "crash": "crash", "critical": "critical", "driver": "driver", "kernel": "kernel",
         "service": "reboot", "update_running": "running", "install_running": "running"}


def _whom(xs: List[dict], trig: str) -> str:
    """Which apps, services or updates these were: ": demo-editor.exe ×2, explorer.exe", and what else is known of them."""
    kind, who, first = NAMED.get(trig), Counter(), None
    for x in xs:
        got = [i for i in x.get("issues") or [] if i["kind"] == kind and not i.get("pattern")]
        first = first or (got[0] if got else None)
        who.update(list(dict.fromkeys(i["name"].split(": ", 1)[1] for i in got if ": " in i["name"])))
    top = who.most_common(3)
    text = ", ".join(k + (f" ×{n}" if n > 1 else "") for k, n in top) + (f" and {len(who) - 3:,} more" if len(who) > 3 else "")
    if trig == "memory" and text:
        leaked = all(any(i["kind"] == "leak" and i["who"].lower() == (first["who"] or "").lower() for i in x.get("issues") or []) for x in xs)
        text = f", most of it by {text}" + (", whose memory leak Windows had reported before" if leaked else "")
    elif text:
        text = f": {text}"
    return text + (f". The team knows it as {issues.called(first)}" if issues.called(first) else "")


# what a software trigger of a hard shutdown means, after its name
SOFT = {
    "memory": "memory and page file were nearly used up",
    "leak": "Windows' leak detection (RADAR) had reported an app that keeps taking memory",
    "kernel": "Windows had written a dump of a problem in its kernel, and gone on",
    "update_running": "an update was being installed when the PC went down",
    "install_running": "an installer was running when the PC went down",
    "hang": "apps or services had stopped responding",
    "crash": "an app had just crashed, which shows what was failing but does not take Windows down by itself",
    "critical": "a process Windows can't run without had died",
    "driver": "the display driver had stopped responding",
    "battery": "the battery had run empty",
    "heat": "the PC had become too hot",
    "service": "a failing service made Windows restart, and that did not finish",
}


def _capacity(v) -> str:
    try:
        b = int(str(v))
    except (TypeError, ValueError):
        return ""
    return f"{b / 1e12:.0f} TB" if b >= 1e13 else f"{b / 1e9:,.0f} GB" if b >= 1e9 else ""


def main_drives(result: dict) -> List[dict]:
    """The highlighted vendor's drives, else the first one seen."""
    disks = result.get("disks") or []
    return [d for d in disks if d.get("highlight")] or disks[:1]


def _firmware(d: dict) -> str:
    return str(d.get("Revision") or d.get("FirmwareRevision") or "").strip()


def _drive(result: dict, items: List[dict], hv: str) -> List[str]:
    """The drive, and what it logged in the whole log: named here only when no bullet above has named it yet."""
    out, disks = [], result.get("disks") or []
    told = any(x["type"] == "hard" and _trouble(x) and _ours(x) for x in items)
    ours = [d for d in disks if d.get("highlight")]
    for d in main_drives(result)[:2]:
        fw = _firmware(d)
        parts = [f"**{d.get('Model') or 'Unknown model'}**", f"firmware {fw}" if fw else "", _capacity(d.get("Capacity"))]
        out.append(" · ".join(p for p in parts if p))
    if len(ours) > 2:
        out[-1] += f" and {len(ours) - 2:,} more {hv} drives"
    if not disks:
        out.append("The logs name no drive: the Partition/Diagnostic log would.")
    n = (result.get("counts") or {}).get("hl_events")
    all_ = Counter(result.get("storage_counts") or {})
    total = sum(all_.values())
    if not total:
        out.append("No drive warning or error in the whole log.")
    elif ours and n is not None:
        mine = Counter(e.get("label") for e in result.get("storage_events") or []
                       if e.get("state") != "info" and e.get("hl") in ("yes", "probably"))
        what = "" if told else f" ({top_counts(mine)})"
        out.append((f"{n_of(n, 'warning or error', 'warnings and errors')} on it in the whole log{what}" if n
                    else f"No warning or error on the {hv} drive in the whole log")
                   + (f", {total - n:,} more on other drives or on none named." if total > n else "."))
    else:
        out.append(f"{n_of(total, 'warning or error', 'warnings and errors')} in the whole log ({top_counts(all_)}).")
    events = result.get("storage_events") or []
    open_ = sum(1 for e in events if e.get("state") != "info" and str(e.get("dev_basis")).startswith("not identified")
                and "WHEA" not in str(e.get("provider")))
    if open_ and not any(e.get("label") == "Disk inventory" for e in events):
        out.append(f"{n_of(open_, 'warning or error', 'warnings and errors')} can't be tied to a drive. The Partition log "
                   "(Microsoft-Windows-Partition/Diagnostic) says which drive each disk is: add it.")

    def after(effect: str) -> List[dict]:
        return [x for x in items if (x.get("drive") or {}).get("effect") == effect]

    for effect, text in (("missing", "Missing after the start or wake that followed {}."), ("errors", "Errors right after the start or wake that followed {}.")):
        if after(effect):
            out.append(text.format(ids_text(after(effect))))
            break
    else:
        if total and not after("warnings"):
            out.append("Quiet right after every start and wake.")
    return out


def _quality(result: dict, cycles: List[dict]) -> List[str]:
    """Only what limits the verdicts above; the Data quality tab has the rest."""
    g, out = result.get("integrity") or {}, []
    if g.get("filtered"):
        out.append("The System log looks like an export of errors and warnings only: ask for the whole log.")
    broken = [x["file"] for x in (g.get("cut_files") or []) + (g.get("unreadable_files") or [])]
    if broken:
        out.append(f"Could not be read in full: {and_(broken[:3])}{f' and {len(broken) - 3:,} more' if len(broken) > 3 else ''}.")
    lost = sum(x.get("missing") or 0 for x in g.get("record_gaps") or [])
    if lost:
        out.append(f"{n_of(lost, 'record')} missing from the logs.")
    if g.get("clears"):
        out.append(f"The log was cleared {n_of(len(g['clears']), 'time')}: what came before is gone.")
    if g.get("other_computers"):
        out.append("Logs of another PC were in the folder and left out.")
    unknown = _unjudged(cycles)
    if unknown:
        out.append(f"{ids_text(unknown)} can't be judged: the log does not say how the PC went off.")
    off = (g.get("boot_check") or {}).get("off") or []
    if off:
        out.append(f"Windows' own uptime counter disagrees with {n_of(len(off), 'start')}: see Data quality.")
    return out[:4]


def case(result: dict) -> dict:
    """{"headline", "rows": [{"key", "title", "points": [{"text"}]}]}: sentences in the AI's small Markdown -
    **bold**, and power cycles in brackets."""
    items = [x for x in result.get("items") or [] if x.get("drive")]
    cycles, sleeps = [x for x in items if x["type"] != "sleep"], [x for x in items if x["type"] == "sleep"]
    hard, hv = [x for x in cycles if x["type"] == "hard"], result.get("highlight_vendor") or "Samsung"
    rows = []

    def row(key: str, title: str, points: Optional[List[str]]) -> None:
        pts = [{"text": p} for p in points or []]
        if pts:
            rows.append({"key": key, "title": title, "points": pts})

    if items:
        row("failures", "Failures", _failures(hard, sleeps, cycles))
        before = (_logged_before(cycles, hard, hv, result.get("compared")) + _changed(hard) if hard else []) + _by_itself(cycles)
        row("before", "Logged before", before + _team_names(cycles, " ".join(before)))
        row("drive", "The drive", _drive(result, items, hv))
    row("quality", "Log quality", _quality(result, cycles))
    return {"headline": _headline(result, cycles, hard), "rows": rows, "for": result.get("generated")}


def lines(brief: dict) -> List[str]:
    """The same as plain text, one bullet per line, for the AI's questions and the exports."""
    return [brief["headline"]] + [f"{r['title']}: {p['text']}" for r in brief["rows"] for p in r["points"]]
