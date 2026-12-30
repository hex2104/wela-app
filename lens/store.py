"""Case storage on local disk: cases/<id>/result.json, events.jsonl.gz, index.json, events.idx.json and summary.json.

summary.json is the case's line in Recent cases (name, host, counts), so the list never reads a whole result.

events.jsonl.gz holds the events in time order, one per line, compressed as blocks of BLOCK lines - each block a gzip
member, so the file is still one ordinary gzip file to any reader. events.idx.json says where each block starts and
lists the event IDs in the case; index.json is every event's time and log for the timeline. An open case keeps only
the compressed file, those block starts and times, and the last blocks it read: a request decodes just the blocks
it needs, so memory stays a small fraction of the events' size however big the case. The cases read last stay open
(OPEN), each with its own gate: people on different cases do not wait for one another.

A case whose logs were uploaded (lens/work.py) has them in cases/<id>/logs, so the cases folder can move to another PC.
"""
from __future__ import annotations

import gzip
import json
import os
import re
import shutil
import threading
import time
import zlib
from array import array
from bisect import bisect_left, bisect_right
from collections import Counter, OrderedDict
from datetime import date, datetime
from typing import Dict, Iterable, List, Optional

from . import catalog, reference
from .disk import read_json, replace as _replace, write_json
from .engine import _fields, channel_kind
from .models import Event, no_gc, parse_time

ROOT = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "cases")      # a LENS that starts: LENS-data (lens/data.py)
BLOCK = 256        # events per compressed block
KEEP = 24          # decoded blocks kept per open case (6,144 events)
OPEN = 8           # cases kept open
FORMAT = 2         # events.idx.json layout


def _dir(case_id: str) -> str:
    if not re.fullmatch(r"[A-Za-z0-9_\-]+", case_id or ""):
        raise ValueError("bad case id")
    return os.path.join(ROOT, case_id)


_given = [0]


def stamp() -> str:
    """The time a case's ID begins with: never the same twice, however close together two people start an analysis."""
    with _lock:
        _given[0] = max(int(time.time()), _given[0] + 1)
        return datetime.fromtimestamp(_given[0]).strftime("%Y%m%d-%H%M%S")


def _slug(name: str) -> str:
    return re.sub(r"[^A-Za-z0-9]+", "-", name or "case").strip("-")[:40] or "case"


def new_id(name: str, at: str = None) -> str:
    return (at or stamp()) + "-" + _slug(name)


_change = [f"{time.time():.0f}", 0]


def changes() -> str:
    """A mark that is another one once a case was added, analysed again or deleted: the pages ask for the list again then."""
    return f"{_change[0]}-{_change[1]}"


def save(case_id: str, result: dict, events: List[Event], tick=None, into: str = None, again: bool = False) -> None:
    """tick(fraction of the events written), now and then, for a progress view. into: write the case there, for put(). again: the case
    was analysed again: it keeps its name, also one it was given meanwhile."""
    d = into or _dir(case_id)
    os.makedirs(d, exist_ok=True)
    p = os.path.join(d, "result.json")
    with _gate(case_id):
        if again:
            result["case_name"] = name_of(case_id) or result.get("case_name")
        with open(p + ".tmp", "w", encoding="utf-8") as fh:
            json.dump(result, fh, ensure_ascii=False)
        _replace(p + ".tmp", p)      # whole or not at all, should LENS be closed while it writes
        _write_summary(d, os.path.getsize(p), _summary_of(case_id, result), result.get("issue_tally") or [])
    with no_gc():
        case = _write(d, (e.to_dict() for e in events),   # one event at a time: never a second copy of them all
                      tick and (lambda n: tick(min(1.0, n / max(1, len(events))))))
    if into:
        return _commit(d)
    with _gate(case_id):
        _commit(d)
        _keep(case_id, case)      # the case opens next: no need to read it back
    _change[1] += 1


def put(case_id: str, made: str, again: bool = False) -> None:
    """Move a case made elsewhere (save's into) to its place, so that nobody ever sees half of it. again: the case was
    analysed again: its files take the place of the old ones, and what else is kept with it stays."""
    d = _dir(case_id)
    with _gate(case_id):
        if not again:
            if os.path.exists(d):
                raise ValueError(f"There is a case {case_id} already")
            _replace(made, d, tries=12)
        else:
            name = name_of(case_id)
            if name and name != ((read_json(os.path.join(made, "summary.json"), {}) or {}).get("case") or {}).get("name"):
                _set_name(made, case_id, name)      # it was given this name while it was analysed
            names = [n for n in os.listdir(made) if os.path.isfile(os.path.join(made, n))]
            for name in sorted(names, key=lambda n: n == "result.json"):      # the result last: a page asks for it first
                _replace(os.path.join(made, name), os.path.join(d, name), tries=12)
            shutil.rmtree(made, ignore_errors=True)
            if os.path.exists(os.path.join(d, "features.json")):      # the model's examples of this case are made again
                os.remove(os.path.join(d, "features.json"))
        with _lock:
            _cache.pop(case_id, None)
    _change[1] += 1


def name_of(case_id: str) -> Optional[str]:
    """What the case is called now: another name can have been given to it since (rename). None: no such case, or one without a name."""
    s = _case_summary(case_id) if case_id else None
    return s[1]["name"] if s and s[1].get("name") != case_id else None      # (without a name, its line shows its ID)


def rename(case_id: str, name: str) -> str:
    """Give the case another name; with none, its PC's. Its ID stays, and so does everything else that is kept with it."""
    name = " ".join("".join(ch if ch.isprintable() else " " for ch in name).split())[:120].strip()
    with _gate(case_id):
        if not os.path.isfile(os.path.join(_dir(case_id), "result.json")):
            raise FileNotFoundError("This case is not there any more")
        name = _set_name(_dir(case_id), case_id, name)
    _change[1] += 1
    return name


def _set_name(d: str, case_id: str, name: str) -> str:
    """Write the name into the case in the folder d. The result keeps the time it was made: it is still that analysis
    (decision.case_view counts what LENS learned since)."""
    p = os.path.join(d, "result.json")
    tmp, made = p + ".name.tmp", os.stat(p)
    with open(p, "r", encoding="utf-8") as fh:
        r = json.load(fh)
    r["case_name"] = name = name or r.get("computer") or "case"
    try:
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(r, fh, ensure_ascii=False)
        os.utime(tmp, ns=(made.st_atime_ns, made.st_mtime_ns + 1000))      # a hair later, so that whoever kept the file's line reads it again
        # the summary first: should LENS be closed in between, one of another size is out of date and made again
        _write_summary(d, os.path.getsize(tmp), _summary_of(case_id, r), r.get("issue_tally") or [])
        _replace(tmp, p)
    except BaseException:
        for x in (tmp, os.path.join(d, "summary.json")):      # as it was; the summary is made again
            try:
                os.remove(x)
            except OSError:
                pass
        raise
    return name


def label(case_id: str, name: str) -> str:
    """What a download of the case is called: its ID - the time it was made and the name it had then - with the name it has now."""
    at = re.match(r"\d{8}-\d{6}-", case_id)
    return at[0] + _slug(name) if at else case_id


def logs(case_id: str, paths) -> List[str]:
    """Where a case's logs are now: as given or, uploaded ones, in the case's own folder - wherever the cases folder is by now."""
    d, out = _dir(case_id), []
    for p in paths:
        if isinstance(p, str):
            name = re.split(r"[\\/]", p)[-1]
            out.append(next((k for k in (os.path.join(d, "logs", name), os.path.join(d, "_demo_logs", name)) if os.path.isfile(k)), p))
    return out


def result_bytes(case_id: str) -> Optional[bytes]:
    """The saved result as stored - already JSON, so the UI gets it without decoding and re-encoding it."""
    p = os.path.join(_dir(case_id), "result.json")
    if not os.path.isfile(p):
        return None
    with open(p, "rb") as fh:
        return fh.read()


def load_result(case_id: str) -> Optional[dict]:
    p = os.path.join(_dir(case_id), "result.json")
    if not os.path.isfile(p):
        return None
    with open(p, "r", encoding="utf-8") as fh:
        return json.load(fh)


# ------------------------------------------------------------------ the open cases
_lock = threading.RLock()          # over the two lists below, never while a file is read
_cache: "OrderedDict[str, _Case]" = OrderedDict()      # the open cases, the one read last at the end
_gates: Dict[str, threading.RLock] = {}                # one request at a time reads a case or changes its files
_names: tuple = ()                 # (labels, titles) for the rows' names
_KIND = {"system": "s", "application": "a", "storport": "p"}
_ENC = json.JSONEncoder(ensure_ascii=False, separators=(",", ":")).encode


class _Case:
    """An open case: its compressed events, where each block starts, every event's time (ms) and its event IDs."""
    __slots__ = ("blob", "off", "ms", "ids", "blocks")

    def __init__(self, blob: bytes, off: List[int], ms: array, ids: list):
        self.blob, self.off, self.ms, self.ids = blob, off, ms, ids
        self.blocks = OrderedDict()   # block number -> its events, the last KEEP read

    def __len__(self):
        return len(self.ms)

    def block(self, b: int) -> List[dict]:
        evs = self.blocks.get(b)
        if evs is None:
            raw = zlib.decompress(self.blob[self.off[b]:self.off[b + 1]], 31)
            evs = json.loads(b"[" + raw.rstrip(b"\n").replace(b"\n", b",") + b"]")   # one line per event
            self.blocks[b] = evs
            if len(self.blocks) > KEEP:
                self.blocks.popitem(last=False)
        else:
            self.blocks.move_to_end(b)
        return evs

    def slice(self, i0: int, i1: int) -> List[dict]:
        """Events i0 .. i1-1."""
        i0, i1 = max(0, i0), min(len(self), i1)
        out = []
        for b in range(i0 // BLOCK, (i1 - 1) // BLOCK + 1) if i1 > i0 else ():
            out += self.block(b)[max(0, i0 - b * BLOCK):i1 - b * BLOCK]
        return out


def _gate(case_id: str) -> threading.RLock:
    with _lock:
        return _gates.setdefault(case_id, threading.RLock())


def _keep(case_id: str, c: _Case) -> None:
    with _lock:
        _cache[case_id] = c
        _cache.move_to_end(case_id)
        while len(_cache) > OPEN:
            _cache.popitem(last=False)


def _case(case_id: str) -> _Case:
    """The case, open. Its gate is held by whoever goes on to read its events."""
    with _gate(case_id):
        with _lock:
            c = _cache.get(case_id)
        c = c or _read(_dir(case_id))
        _keep(case_id, c)
        return c


def _paths(d: str):
    return (os.path.join(d, "events.jsonl.gz"), os.path.join(d, "index.json"), os.path.join(d, "events.idx.json"))


def _read(d: str) -> _Case:
    ev, ix, meta = _paths(d)
    if not os.path.isfile(ev):
        return _Case(b"", [0], array("q"), [])
    try:
        with open(meta, "r", encoding="utf-8") as fh:
            m = json.load(fh)
        if m.get("v") != FORMAT or m.get("size") != os.path.getsize(ev):
            raise ValueError("index out of date")
        with open(ev, "rb") as fh:
            blob = fh.read()
        with open(ix, "r", encoding="utf-8") as fh:
            t = json.load(fh)
        return _Case(blob, m["off"], _times(t), m["ids"])
    except (OSError, ValueError, KeyError):
        pass
    # saved by an earlier version as one gzip stream: write it as blocks with its index, once
    with gzip.open(ev, "rt", encoding="utf-8") as fh, no_gc():
        case = _write(d, (json.loads(line) for line in fh if line.strip()))
    _commit(d)
    return case


def _times(ix: dict) -> array:
    ms, t = array("q"), ix["t0"]
    for step in ix["d"]:
        t += step
        ms.append(t)
    return ms


def _ms(t: str, days: dict) -> int:
    """'2026-09-03T11:42:12.123Z' -> milliseconds since 1970 (the format every saved event uses)."""
    if len(t) != 24:
        return round(parse_time(t).timestamp() * 1000)
    d = days.get(t[:10])
    if d is None:
        d = days[t[:10]] = date(int(t[:4]), int(t[5:7]), int(t[8:10])).toordinal() - 719163
    return (((d * 24 + int(t[11:13])) * 60 + int(t[14:16])) * 60 + int(t[17:19])) * 1000 + int(t[20:23])


def _write(d: str, rows: Iterable[dict], tick=None, tmp: str = ".tmp") -> _Case:
    """Write events (dicts, in time order) as compressed blocks, with the timeline index and the event IDs in the case,
    to files ending in tmp that _commit puts in place. tick(events written) every 16 blocks, when given."""
    ev, ix, meta = _paths(d)
    off, parts, lines, days, kinds = [0], [], [], {}, {}
    ms, steps, letters, ids = array("q"), [], [], {}

    def flush():
        z = zlib.compressobj(6, zlib.DEFLATED, 31)          # a gzip member
        part = z.compress(("\n".join(lines) + "\n").encode("utf-8")) + z.flush()
        fh.write(part)
        parts.append(part)
        off.append(off[-1] + len(part))
        lines.clear()
        if tick and len(parts) % 16 == 0:
            tick(len(ms))

    with open(ev + tmp, "wb") as fh:
        for r in rows:
            lines.append(_ENC(r))
            t = _ms(r["time"], days)
            steps.append(t - (ms[-1] if ms else t))
            ms.append(t)
            ch = r["channel"]
            k = kinds.get(ch)
            if k is None:
                k = kinds[ch] = _KIND.get(channel_kind(ch), "o")
            letters.append(k)
            _count(ids, k, r)
            if len(lines) == BLOCK:
                flush()
        if lines:
            flush()
    summary = [_summary(s) for s in ids.values()]
    with open(ix + tmp, "w", encoding="utf-8") as fh:
        json.dump({"t0": ms[0] if ms else 0, "d": steps, "k": "".join(letters)}, fh, separators=(",", ":"))
    with open(meta + tmp, "w", encoding="utf-8") as fh:
        json.dump({"v": FORMAT, "size": off[-1], "block": BLOCK, "off": off, "ids": summary}, fh,
                  ensure_ascii=False, separators=(",", ":"))
    return _Case(b"".join(parts), off, ms, summary)


def _commit(d: str, tmp: str = ".tmp") -> None:
    """Put the files _write made in place - the index last, so a half-done write is redone on the next open. The case's gate
    is held: no request reads them meanwhile."""
    for p in _paths(d):
        _replace(p + tmp, p)


# ------------------------------------------------------------------ Windows' words, added later (lens/messages.py)
def _logged(e: dict) -> str:
    """When an event was logged, by the clock as it then was (lens/prepare.py puts a wrong one right)."""
    return (e.get("data") or {}).get("TimeAsLogged") or e["time"]


def messages(case_id: str) -> dict:
    """The words a case already has: {(record ID, provider, event ID, time): message}."""
    case = _case(case_id)
    return {(e.get("rid"), e["provider"], e["eid"], _logged(e)): e["msg"] for e in _lines(case) if e.get("msg")}


def _lines(case: _Case) -> Iterable[dict]:
    """Every event of a case, one block at a time, past the blocks kept for the page."""
    for b in range(len(case.off) - 1):
        for line in zlib.decompress(case.blob[case.off[b]:case.off[b + 1]], 31).split(b"\n"):
            if line:
                yield json.loads(line)


def every(case_id: str) -> Iterable[dict]:
    """Every event of a case, one at a time."""
    with _gate(case_id):
        case = _case(case_id)
    return _lines(case)


def add_messages(case_id: str, words: dict, tick=None) -> int:
    """Write Windows' words (keyed as in messages) into a case's events. The page goes on reading the case meanwhile; the new
    files take the place of the old ones at the end, unless the case was analysed again or deleted. tick(events written) may
    raise to stop. -> how many it added"""
    d = _dir(case_id)
    ev, added = _paths(d)[0], 0
    with _gate(case_id):
        case, was = _case(case_id), os.stat(ev)

    def rows():
        nonlocal added
        for e in _lines(case):
            if not e.get("msg"):
                said = words.get((e.get("rid"), e["provider"], e["eid"], _logged(e)))
                if said:
                    e["msg"] = said
                    added += 1
            yield e

    with no_gc():
        new = _write(d, rows(), tick, ".words")
    with _gate(case_id):
        now = os.stat(ev) if os.path.isfile(ev) else None
        if now is None or (now.st_mtime_ns, now.st_size) != (was.st_mtime_ns, was.st_size):
            return 0
        _commit(d, ".words")
        with _lock:
            if case_id in _cache:
                _cache[case_id] = new
    return added


# ------------------------------------------------------------------ event IDs in the case
_RANK = {1: 0, 2: 0, 3: 1}   # error, warning; anything else (information, verbose, always) after them
_LEVEL_STATE = {1: "error", 2: "error", 3: "warning"}


def _count(ids: dict, k: str, r: dict) -> None:
    """One event into its event ID's tally: how many, the worst level, first and last, what it says."""
    key = (k, r["provider"], r["eid"])
    s = ids.get(key)
    if s is None:
        s = ids[key] = {"k": k, "p": r["provider"], "e": r["eid"], "n": 0, "er": 0, "wa": 0, "f": r["idx"],
                        "ft": r["time"], "m": "", "r": 3, "said": Counter()}
    s["n"] += 1
    rank = _RANK.get(r.get("level"), 2)
    if rank == 0:
        s["er"] += 1
    elif rank == 1:
        s["wa"] += 1
    s["l"], s["lt"] = r["idx"], r["time"]
    if (r.get("storage") or {}).get("port"):      # a storage driver known only by the port it logs about (engine.tag)
        s["port"] = 1
    msg = r.get("msg")
    if msg and rank < s["r"]:   # what the worst of them says
        s["m"], s["r"] = msg[:400], rank
    said = str((r.get("data") or {}).get("MiniportEventDescription") or "").strip()
    if said:   # Storport's miniport events: what the driver says happened
        s["said"][said[:120]] += 1


def _summary(s: dict) -> dict:
    said = s.pop("said")
    s.pop("r")
    if said:
        s["said"] = said.most_common(6)
        s["kinds"] = len(said)
    return s


def warm(case_id: str) -> None:
    """Open the case now - the timeline and the References tab need it next."""
    _case(case_id)


def event_ids(case_id: str) -> List[dict]:
    """Every event ID in the case, once per log and provider: how many (errors, warnings), first and last event, what
    the worst of them says (its message) and, for Storport's miniport events, what the driver said, by count."""
    return _case(case_id).ids


# ------------------------------------------------------------------ reading events
def event_index(case_id: str) -> dict:
    """Every event's time and log, in time order, for the timeline cursor: t0 (ms) plus the step to each next
    event (ms), and one letter per event - s System, a Application, p Storport, o any other log."""
    return json.loads(index_bytes(case_id))


def index_bytes(case_id: str) -> bytes:
    """The timeline index as stored - JSON already."""
    d = _dir(case_id)
    with _gate(case_id):
        _case(case_id)   # an earlier version's case gets its index here
        try:
            with open(_paths(d)[1], "rb") as fh:
                return fh.read()
        except OSError:
            return b'{"t0":0,"d":[],"k":""}'


def event_rows(case_id: str, i0: int, i1: int) -> List[dict]:
    """Events i0 .. i1-1 (an event's index is its place in time order), short: what each one is and says - the app or
    update it names, what the drive's driver said, else the first line of its message (Event Viewer's General text),
    else its key fields."""
    with _gate(case_id):
        return [_row(e) for e in _case(case_id).slice(i0, i1)]


def event_rows_at(case_id: str, ids: List[int]) -> List[dict]:
    """The same for the events with these indexes - a range's lists show events that can be far apart."""
    with _gate(case_id):
        c = _case(case_id)
        return [_row(c.block(i // BLOCK)[i % BLOCK]) for i in ids if 0 <= i < len(c)]


def events_around(case_id: str, i: int, n: int) -> List[dict]:
    """Event i with the n before and after it, in full."""
    with _gate(case_id):
        return _case(case_id).slice(i - n, i + n + 1)


def find_events(case_id: str, start: str = None, end: str = None, tag: str = None, text: str = "",
                limit: int = 500, last: bool = False) -> List[dict]:
    """Events from start to end (ISO times), only those with this tag (software / storage: then short, without their
    data), or whose text has these words; the first `limit` of them, or the last ones (limit 0: all of them)."""
    text = (text or "").lower()
    with _gate(case_id):
        c, days = _case(case_id), {}
        i0 = bisect_left(c.ms, _ms(start, days)) if start else 0
        i1 = bisect_right(c.ms, _ms(end, days)) if end else len(c)
        out = []
        for b in range(i0 // BLOCK, (i1 - 1) // BLOCK + 1) if i1 > i0 else ():
            for e in c.block(b)[max(0, i0 - b * BLOCK):i1 - b * BLOCK]:
                if tag and not e.get(tag):
                    continue
                if text and text not in f"{e['provider']} {e['eid']} {e['channel']} {e.get('msg', '')} {json.dumps(e.get('data', {}))}".lower():
                    continue
                out.append({**{k: e[k] for k in ("idx", "time", "provider", "eid", "channel")}, **e[tag]} if tag else e)
                if limit and not last and len(out) >= limit:
                    return out
        return out[max(0, len(out) - limit):] if limit else out


def rows_between(case_id: str, t0: float, t1: float) -> List[dict]:
    """The events from t0 to t1 (seconds since 1970), short, each with its time in seconds, what kind of event it is
    ("power", "drive", "app" or "") and whether it is on the highlighted vendor's drive: for comparing two power cycles."""
    with _gate(case_id):
        c = _case(case_id)
        i0, i1 = bisect_left(c.ms, round(t0 * 1000)), bisect_right(c.ms, round(t1 * 1000))
        out = []
        for i, e in enumerate(c.slice(i0, i1), i0):
            st, sw, r = e.get("storage"), e.get("software"), _row(e)
            r["state"] = r["state"] or _LEVEL_STATE.get(r["level"], "")
            r.update(ts=c.ms[i] / 1000, kind="drive" if st else "power" if e.get("signal") else "app" if sw else "",
                     hl=((st or {}).get("device") or {}).get("hl") or "")
            out.append(r)
        return out


def types_between(case_id: str, t0: float, t1: float) -> Counter:
    """How many of each event there are from t0 to t1, by provider, ID and whose drive (as compare.py tells them apart)."""
    with _gate(case_id):
        c = _case(case_id)
        out = Counter()
        for e in c.slice(bisect_left(c.ms, round(t0 * 1000)), bisect_right(c.ms, round(t1 * 1000))):
            hl = ((e.get("storage") or {}).get("device") or {}).get("hl") or ""
            out[(e["provider"], e["eid"], "ours" if hl in ("yes", "probably") else "other" if hl == "no" else "")] += 1
        return out


def warned_between(case_id: str, t0: float, t1: float) -> Dict[str, float]:
    """The event types logged as a warning or an error from t0 to t1: "provider|ID" -> the last time (seconds)."""
    with _gate(case_id):
        c = _case(case_id)
        i0, i1 = bisect_left(c.ms, round(t0 * 1000)), bisect_right(c.ms, round(t1 * 1000))
        return {f"{e['provider'].lower()}|{e['eid']}": c.ms[i] / 1000 for i, e in enumerate(c.slice(i0, i1), i0)
                if _RANK.get(e.get("level"), 2) < 2}


def _row(e: dict) -> dict:
    global _names
    if not _names:   # "Unclean shutdown reported (Kernel-Power 41)": the row shows the ID and provider already
        cfg = catalog.load_config()
        _names = {k: re.sub(r"\s*\([^()]*\)$", "", v) for k, v in cfg["signal_labels"].items()}, reference.titles(cfg)
    _labels, _titles = _names
    sw, st = e.get("software"), e.get("storage")
    tag, msg, data = sw or st or {}, e.get("msg") or "", e.get("data") or {}
    text = " · ".join(x for x in (tag.get("subject"), tag.get("detail")) if x) if sw else ""
    said = str(data.get("MiniportEventDescription") or "").strip()
    label = _labels.get(e.get("signal")) or tag.get("label") or ""
    if not label or label.endswith(f" {e['eid']}"):   # no name, or a generic one ("Storport event 527"): the reference's
        label = _titles.get((e["provider"].lower(), e["eid"])) or label
    row = {"idx": e["idx"], "time": e["time"], "eid": e["eid"], "level": e.get("level", 4),
           "provider": e["provider"], "channel": e["channel"], "label": label,
           "text": text or said or msg.split("\n", 1)[0][:300] or _fields(data, 6 if st else 4),
           "state": tag.get("state") or ""}
    if msg:   # the start of it for the row's tooltip; the whole message comes with the event's data
        row["msg"] = msg[:600]
    return row


# ------------------------------------------------------------------ Recent cases
def _summary_of(case_id: str, r: dict) -> dict:
    return {"id": case_id, "name": r.get("case_name") or case_id, "computer": r.get("computer"),
            "generated": r.get("generated"), "counts": r.get("counts"), "coverage": r.get("coverage"),
            "demo": _is_demo(r.get("input_paths")), **({"owner": r["owner"]} if r.get("owner") else {})}


def _is_demo(paths) -> bool:
    """Made by "Try demo data": every input is one of the demo logs LENS writes under _demo_logs in the cases folder, wherever
    that folder was then (it can have moved to another PC since)."""
    return bool(paths) and all("_demo_logs" in re.split(r"[\\/]", str(p))[:-1] for p in paths)


def note(case_id: str, name: str, obj=None):
    """A small JSON file kept with a case: read (obj None; {} when there is none), or written whole."""
    d = _dir(case_id)
    if obj is None:
        return read_json(os.path.join(d, name), {})
    if not os.path.isdir(d):
        raise FileNotFoundError(f"There is no case {case_id}")      # deleted meanwhile: it does not come back as a folder of notes
    write_json(os.path.join(d, name), obj)
    return obj


def _write_summary(d: str, size: int, s: dict, issues: list) -> None:
    """size: the result.json it was made from - a summary for another size is out of date. issues: lens/issues.py's tally."""
    try:
        write_json(os.path.join(d, "summary.json"), {"size": size, "case": s, "issues": issues})
    except OSError:   # a read-only folder: the list reads the result instead
        pass


_sums: Dict[str, tuple] = {}       # result.json -> (its size and time, the case's line, its issues): the list is asked for often


def _case_summary(case_id: str) -> Optional[tuple]:
    """(its size and time, the case's line in Recent cases, the issues that came before its hard shutdowns)"""
    d = os.path.join(ROOT, case_id)
    p = os.path.join(d, "result.json")
    try:
        st = os.stat(p)
    except OSError:
        _sums.pop(p, None)
        return None
    size, now = st.st_size, (st.st_size, st.st_mtime_ns)
    hit = _sums.get(p)
    if hit and hit[0] == now:
        return hit
    s = read_json(os.path.join(d, "summary.json"), {})
    if isinstance(s, dict) and s.get("size") == size and isinstance(s.get("case"), dict):
        hit = _sums[p] = (now, s["case"], s.get("issues") or [])
        return hit
    try:   # a case saved before summaries, or one whose result changed: read it once and keep its summary
        with open(p, "r", encoding="utf-8") as fh:
            r = json.load(fh)
    except Exception:
        return None
    s, issues = _summary_of(case_id, r), r.get("issue_tally") or []
    _write_summary(d, size, s, issues)
    hit = _sums[p] = (now, s, issues)
    return hit


def _all() -> List[tuple]:
    return [s for s in (_case_summary(cid) for cid in sorted(os.listdir(ROOT), reverse=True)) if s] if os.path.isdir(ROOT) else []


def list_cases() -> List[dict]:
    """Recent cases, newest first: one small summary.json per case, not its whole result."""
    return [s[1] for s in _all()]


def tallies() -> List[tuple]:
    """(the case's line, the issues that came before its hard shutdowns) of every case (lens/known.py)."""
    return [s[1:] for s in _all()]


def drop_demos(keep: str, owner: str = "") -> List[str]:
    """The demo cases other than `keep` are deleted: running the demo again replaces it, so Recent cases holds one (of each
    owner: a colleague's demo stays)."""
    gone = []
    for s in list_cases():
        if s.get("demo") and s["id"] != keep and (s.get("owner") or {}).get("user", "") == owner:
            try:
                delete(s["id"])
                gone.append(s["id"])
            except (OSError, ValueError):   # a file in use (Windows): it stays, and goes next time
                pass
    return gone


def delete(case_id: str) -> None:
    d = _dir(case_id)
    with _gate(case_id):
        with _lock:
            _cache.pop(case_id, None)
        if os.path.isdir(d):
            shutil.rmtree(d)
    _change[1] += 1
