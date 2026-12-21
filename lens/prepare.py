"""Before any rule runs: the logs made into one PC's events, each once, at the time it happened.

  one PC    events from another PC (another Computer name logging at the same time) are set aside, so no power cycle is
            built from two machines' logs. One PC under two names one after the other (renamed, joined to a domain,
            set up under a temporary name) stays one PC. Names are compared without their domain (pc1.corp = PC1).
  once      the same event read twice - a log given twice, an archived log overlapping the live one, an .evtx and its
            XML export - counts once: same PC, log, record ID, time, provider and ID (the copy with a message is kept).
            An event without a record ID (never one Windows wrote) is always kept.
  clock     a PC whose clock was wrong when it started (a flat CMOS battery, a reset BIOS) logs that boot at the wrong
            time until Windows puts the clock right and logs Kernel-General 1 (old time -> new time). The events from
            that boot up to the correction are moved by it, found in record order in the System log; the other logs'
            events in the same wrong-time window move too, unless real events of the System log lie in that window as
            well (then which is which can't be told, and it is said). The time each event was logged with is kept in
            its data as TimeAsLogged.

The event list is changed in place: the case keeps exactly the events the verdicts were made from."""
from __future__ import annotations

from collections import Counter, defaultdict
from datetime import timedelta
from typing import Dict, List, Optional, Tuple

from .models import Event, iso, parse_time

OVERLAP_S = 3600          # two names logging together for longer than this are two PCs, not one PC renamed
NEAR_BOOT_S = 1800        # a big clock correction this soon after a boot puts that boot's clock right
WRONG_SPAN_S = 1800       # events this close before the boot (in its wrong time) belong to that boot
BOOT = ("BOOT_OS_START", "BOOT_LOG_START", "BOOT_OS_VERSION", "BOOT_TYPE")
STOP = ("SHUTDOWN_REQUEST", "OS_STOP", "LOG_STOP", "KP_SHUTDOWN_INIT")


def short_name(computer: str) -> str:
    """A PC's name without its domain, for comparing: PC1.corp.samsung.com -> pc1."""
    return (computer or "").strip().lower().split(".", 1)[0]


def _keys(cfg: dict, names) -> set:
    return {(p.lower(), int(i)) for n in names for p, i in cfg["signals"].get(n, [])}


# ------------------------------------------------------------------ one PC
def one_pc(events: List[Event]) -> Tuple[List[Event], dict]:
    """-> (this PC's events, {"computer", "renamed": [names], "other_computers": [{"computer", "events"}]})."""
    groups: Dict[str, List[Event]] = defaultdict(list)
    shown: Dict[str, Counter] = defaultdict(Counter)
    for e in events:
        k = short_name(e.computer)
        groups[k].append(e)
        if e.computer:
            shown[k][e.computer] += 1
    named = [k for k in groups if k]
    out = {"computer": "", "renamed": [], "other_computers": []}
    if len(named) <= 1:
        if named:
            out["computer"] = shown[named[0]].most_common(1)[0][0]
        return events, out

    def system_n(k):
        return sum(1 for e in groups[k] if e.channel.lower() == "system")

    main = max(named, key=lambda k: (system_n(k), len(groups[k])))
    span = {k: (min(e.ts for e in groups[k]), max(e.ts for e in groups[k])) for k in named}
    keep, others = {main, ""}, []
    # names in order of their first event: each one that does not log alongside what is kept is the same PC renamed
    for k in sorted((k for k in named if k != main), key=lambda k: span[k][0]):
        overlap = max(0.0, max(min(span[k][1], span[j][1]) - max(span[k][0], span[j][0]) for j in keep if j))
        if overlap <= OVERLAP_S:
            keep.add(k)
        else:
            others.append({"computer": shown[k].most_common(1)[0][0], "events": len(groups[k])})
    # the PC is called by its latest name; the names it had before are said
    kept = sorted((k for k in keep if k), key=lambda k: span[k][1])
    out["computer"] = shown[kept[-1]].most_common(1)[0][0]
    out["renamed"] = [shown[k].most_common(1)[0][0] for k in kept[:-1]]
    out["other_computers"] = sorted(others, key=lambda o: -o["events"])
    return [e for e in events if short_name(e.computer) in keep], out


# ------------------------------------------------------------------ once
def once(events: List[Event]) -> Tuple[List[Event], int]:
    """-> (each event once, how many copies were dropped)."""
    at: Dict[tuple, int] = {}
    out: List[Event] = []
    for e in events:
        if e.rid is None:   # every log Windows writes numbers its events: one without a number is never a copy
            out.append(e)
            continue
        key = (short_name(e.computer), e.channel, e.rid, e.ts, e.provider, e.eid)
        i = at.get(key)
        if i is None:
            at[key] = len(out)
            out.append(e)
        elif len(e.msg) > len(out[i].msg):   # an .evtx read with its messages beats a bare XML export of it
            out[i] = e
    return out, len(events) - len(out)


# ------------------------------------------------------------------ clock
def _time(v) -> Optional[float]:
    try:
        return parse_time(str(v)).timestamp() if v else None
    except ValueError:
        return None


def _move(e: Event, delta: float) -> None:
    e.data = dict(e.data)
    e.data.setdefault("TimeAsLogged", iso(e.time))
    e.time = e.time + timedelta(seconds=delta)
    e.ts = e.time.timestamp()


def fix_clock(events: List[Event], cfg: dict, flag_s: float) -> List[dict]:
    """Move the events of each boot whose clock was wrong, by Windows' own correction. -> one note per correction:
    {"time", "time_ts" (the boot, corrected), "delta_s", "events" (moved), "process", "other_logs" (False: only the
    System log could be moved)}."""
    boot, stop = _keys(cfg, BOOT), _keys(cfg, STOP)
    change = _keys(cfg, ("TIME_CHANGE",))
    by_file: Dict[tuple, List[Event]] = defaultdict(list)
    for e in events:
        if e.channel.lower() == "system" and e.rid is not None:
            by_file[(e.source, e.channel)].append(e)
    notes, moved = [], set()
    for evs in by_file.values():
        evs.sort(key=lambda e: e.rid)
        for i, kg in enumerate(evs):
            if (kg.provider.lower(), kg.eid) not in change:
                continue
            old, new = _time(kg.data.get("OldTime")), _time(kg.data.get("NewTime"))
            if old is None or new is None or abs(new - old) < flag_s:
                continue
            delta = new - old
            # the boot this correction puts right: the latest boot marker before it, soon before it (in the wrong time)
            b = next((j for j in range(i - 1, -1, -1) if (evs[j].provider.lower(), evs[j].eid) in boot), None)
            if b is None or not (0 <= old - evs[b].ts <= NEAR_BOOT_S):
                continue
            # back from that marker, the events of the same boot: close to it in the wrong time, and no stop event
            start = b
            for j in range(b - 1, -1, -1):
                e = evs[j]
                if (e.provider.lower(), e.eid) in stop or not (0 <= evs[b].ts - e.ts <= WRONG_SPAN_S):
                    break
                start = j
            # only a correction of a clock that was wrong since the boot, never someone setting a right clock wrong:
            # the boot must land after the session before it once corrected, and either its time was impossible as
            # logged (before that session's last event) or Windows' time service made the correction
            prev = evs[start - 1].ts if start > 0 else None
            if prev is not None and evs[b].ts + delta < prev - 60:
                continue
            by_service = (kg.data.get("ProcessName") or "").replace("/", "\\").rsplit("\\", 1)[-1].lower() == "svchost.exe"
            if not (by_service or (prev is not None and evs[b].ts < prev - 60)):
                continue
            seg = evs[start:i] + ([kg] if abs(kg.ts - old) < abs(kg.ts - new) else [])
            lo, hi = min(e.ts for e in seg), max(old, max(e.ts for e in seg))
            seg_ids = {id(e) for e in seg}
            # the other logs' events in the same wrong-time window move too - unless the System log has real events
            # there as well, when an event's own time can't say which clock it was logged with
            clash = any(lo <= e.ts <= hi for e in evs if id(e) not in seg_ids)
            others = [] if clash else [e for e in events if e.channel.lower() != "system" and lo <= e.ts <= hi
                                       and id(e) not in moved]
            n = 0
            for e in seg + others:
                if id(e) not in moved:
                    _move(e, delta)
                    moved.add(id(e))
                    n += 1
            notes.append({"time": iso(evs[b].time), "time_ts": evs[b].ts, "delta_s": round(delta), "events": n,
                          "process": kg.data.get("ProcessName", ""), "other_logs": not clash})
    return sorted(notes, key=lambda x: x["time_ts"])


def clean(events: List[Event], cfg: dict) -> dict:
    """One PC, each event once, the clock put right - in place. -> what was done, for the data-quality checks."""
    kept, pc = one_pc(events)
    kept, dropped = once(kept)
    fixes = fix_clock(kept, cfg, cfg["settings"].get("time_change_flag_s", 300))
    events[:] = kept
    return {**pc, "duplicates": dropped, "time_fixes": fixes}
