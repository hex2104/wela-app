"""Any event that goes with the failures, whatever Windows calls it.

LENS has rules for the kinds of problem it knows (lens/issues.py). This finds the ones it has no rule for, so that nobody has to
tell it about a new one first. Windows logs much of what matters as Information only - RADAR's memory leak report is one - and often
long before the PC stops. So every event of every level counts here, from ten minutes after the PC was started until it went off, and
one question is asked of each kind of event: does it come before the hard shutdowns of this PC, and not before its normal stops?

What keeps the answer honest:
  chance    Fisher's exact test, corrected for every kind of event that was looked at: chance alone brings one up in fewer than one
            case in twenty (CHANCE)
  as long   a PC that ran for a week logs more kinds of event than one that ran for a day, whatever is wrong with it. So every
            session is looked at over the same time: as far back from its end as half the sessions with a normal stop go. What is
            said of an event counts the whole of every session, and has to stand the same test
  after it  what a PC logs because it had crashed comes before the next crash too, when it crashes again and again. An event that
            goes with the crash before it at least as well as with the one after it is no sign
  in view   a session counts for an event only where that event's log covers it, and a normal stop with records missing never counts
            as one without the event

It says that an event goes with the failures, never that it caused them, and no verdict goes by it: an engineer decides.
"""
from __future__ import annotations

from bisect import bisect_left
from collections import Counter, defaultdict
from math import comb
from typing import Dict, List, NamedTuple, Optional, Tuple

SETTLE = 600          # the first ten minutes tell of the start, and of the failure before it
TWICE = 2             # an event is a sign once it came before this many hard shutdowns ...
ENOUGH = 3            # ... with this many normal stops to compare with ...
CHANCE = 0.05         # ... and chance would not bring any of the case's events together like that in one case of twenty
FOUND = 3             # shown with one power cycle, one of each provider: a program that starts to fail logs many kinds at once
KEPT = 25             # kept with it, for the name that an engineer gives one later or what other PCs show


def chance(h: int, hs: int, o: int, os_: int) -> float:
    """Fisher's exact test: how often chance alone puts an event before h or more of hs hard shutdowns, when it came before h + o of
    all the hs + os_ stops."""
    n, k = hs + os_, h + o
    return sum(comb(hs, i) * comb(os_, k - i) for i in range(h, min(hs, k) + 1)) / comb(n, k)


class Span(NamedTuple):
    id: str           # the power cycle that ends it
    side: str         # hard, ok (a normal stop) or "" (not known)
    start: float      # the whole session ...
    lo: float         # ... and the part of it that is compared; from after hi: the session is too short for that
    hi: float
    after: bool       # it began after a hard shutdown


def warned(e) -> bool:
    """Logged as a warning or an error, or read as one: Storport's summaries are Information whatever they count (codes.summary_says)."""
    return e.level in (1, 2, 3) or bool(e.storage) and "summed" in e.storage


def last_moment(t: dict) -> float:
    """Up to when an event before this power cycle counts. When a PC dies, the time it went off is often only that of its last event:
    picked for being the last, not for being a sign. Count it, and whatever a PC logs most seems to come before failures. Windows' own
    heartbeat (6008) does not depend on any event: with one, all of them count."""
    beat, off = t.get("heartbeat_ts"), t["off_ts"]
    return off - 1 if t["type"] == "hard" and (beat is None or off > beat + 60) else off + 5


class Search:
    """eng: the Analyzer. key_of(event) -> the key and the name-giving dict of its kind (lens/issues.py), None: not looked at.
    told: the kinds that are told of with a single failure, and with fewer normal stops than it takes to compare."""

    def __init__(self, eng, key_of, told=()):
        self.eng, self.told = eng, told
        self.spans = self._spans()
        self.at: Dict[str, int] = {s.id: i for i, s in enumerate(self.spans)}
        self.kinds: Dict[str, dict] = {}                                  # key -> the issue
        self.seen: Dict[str, Dict[int, list]] = defaultdict(dict)         # key -> session -> [last time, its event, how many, warned]
        self.first: Dict[str, Tuple[float, Optional[int], float]] = {}    # channel -> (its first event, that one's record ID, its last)
        self.log: Dict[str, str] = {}                                     # key -> channel
        self._read(key_of)
        self._view: Dict[str, List[bool]] = {}
        self._holes: Dict[str, set] = {}
        self.fair = {k: self._count(k) for k in self.seen}                # over the time that is compared
        self.counts = {k: self._count(k, True) for k in self.seen}        # over the whole sessions: what is said
        self.tried = sum(1 for h, *_ in self.fair.values() if h >= TWICE)
        found = {k: p for k in self.counts for p in (self._stands(k),) if p is not None}
        warned = {k: any(x[3] for x in self.seen[k].values()) for k in found}
        self.found: List[str] = sorted(found, key=lambda k: (found[k], not warned[k], sum(x[2] for x in self.seen[k].values()), k))
        self._found = set(self.found)

    # ---- the sessions
    def _spans(self) -> List[Span]:
        eng, raw, before = self.eng, [], None
        for t in eng.transitions:
            k, off = t["boot_index"], t.get("off_ts")
            if off is not None:
                start = eng.boots[k - 1]["start_ts"] if k >= 1 else eng.events[0].ts
                side = "hard" if t["type"] == "hard" else "ok" if t["type"] in ("shutdown", "restart") else ""
                raw.append(Span(t["id"], side, start, start + SETTLE, last_moment(t), before == "hard"))
            before = t["type"]
        long_ = sorted(s.hi - s.lo for s in raw if s.side == "ok" and s.hi > s.lo)
        reach = long_[len(long_) // 2] if long_ else float("inf")
        return sorted((s._replace(lo=max(s.lo, s.hi - reach)) for s in raw if s.hi >= s.start), key=lambda s: s.start)

    def _read(self, key_of) -> None:
        i, spans = 0, self.spans
        for e in self.eng.events:
            c = self.first.get(e.channel)
            self.first[e.channel] = (c[0], c[1], e.ts) if c else (e.ts, e.rid, e.ts)
            while i < len(spans) and e.ts > spans[i].hi:
                i += 1
            if i == len(spans) or e.ts < spans[i].start or e.signal:
                continue
            x = key_of(e)
            if not x:
                continue
            key = x["key"]
            got = self.seen[key].get(i)
            if got:
                got[0], got[1], got[2], got[3] = e.ts, e, got[2] + 1, got[3] or warned(e)
            else:
                self.seen[key][i] = [e.ts, e, 1, warned(e)]
                self.kinds.setdefault(key, x)
                self.log.setdefault(key, e.channel)

    def _in_view(self, channel: str, whole: bool = False) -> List[bool]:
        """Which sessions this log covers over the time that is compared, or from start to end (whole). A log whose first record has the
        ID 1 goes back to the day Windows was installed, however late that record is."""
        got = self._view.get((channel, whole))
        if got is None:
            t0, rid, t1 = self.first[channel]
            got = self._view[channel, whole] = [(whole or s.lo < s.hi) and (rid == 1 or t0 <= (s.start if whole else s.lo)) and t1 >= s.hi - 5
                                                for s in self.spans]
        return got

    def _compared(self, key: str) -> set:
        """The sessions that hold this event in the time that is compared: its last one is late enough."""
        return {i for i, x in self.seen[key].items() if x[0] >= self.spans[i].lo}

    def _hole(self, channel: str) -> set:
        """The sessions with records missing from this log."""
        got = self._holes.get(channel)
        if got is None:
            got, los = set(), [s.start for s in self.spans]
            for g in self.eng.record_gaps:
                if g["channel"] == channel:
                    j = max(0, bisect_left(los, g["start_ts"]) - 1)
                    while j < len(self.spans) and self.spans[j].start <= g["end_ts"]:
                        if self.spans[j].hi >= g["start_ts"]:
                            got.add(j)
                        j += 1
            self._holes[channel] = got
        return got

    # ---- the count, and whether it stands
    def _count(self, key: str, whole: bool = False) -> Tuple[int, int, int, int]:
        """(hard shutdowns it came before, of how many whose log could show it, normal stops it came before, of how many). whole: at any
        time in the session, and with the sessions that hold the event although its log covers them only in part."""
        n, seen, channel = Counter(), self.seen[key] if whole else self._compared(key), self.log[key]
        view, hole = self._in_view(channel, whole), self._hole(channel)
        for i, s in enumerate(self.spans):
            if s.side and (view[i] or whole and i in seen) and (i in seen or s.side == "hard" or i not in hole):
                n[s.side, i in seen] += 1
        h, o = n["hard", True], n["ok", True]
        return h, h + n["hard", False], o, o + n["ok", False]

    def _stands(self, key: str) -> Optional[float]:
        """How often chance alone would do it, where this event goes with the hard shutdowns; None where it does not."""
        p = 0.0
        for h, hs, o, os_ in (self.counts[key], self.fair[key]):
            if h < TWICE or os_ < ENOUGH or 2 * h < hs:
                return None
            p = chance(h, hs, o, os_)
            if p * max(1, self.tried) > CHANCE:
                return None
        n, seen, view = Counter(), self._compared(key), self._in_view(self.log[key])
        for i, s in enumerate(self.spans):
            if view[i]:
                n[s.after, i in seen] += 1
        a, b = n[True, True], n[False, True]
        aftermath = a and chance(a, a + n[True, False], b, b + n[False, False]) <= p
        return None if aftermath else p

    # ---- for one power cycle
    def before(self, tid: str) -> List[Tuple[str, float, object, int]]:
        """[(key, when it was last logged, that event, how often)] of the events that go with the failures and were logged before
        this power cycle, the clearest first."""
        i, out, had = self.at.get(tid), [], set()
        for key in self.found if i is not None else ():
            got = self.seen[key].get(i)
            if got and got[1].provider not in had:
                had.add(got[1].provider)
                out.append((key, got[0], got[1], got[2]))
        return out[:FOUND]

    def only_here(self, tid: str) -> List[Tuple[str, float, object, int, bool]]:
        """The kinds of event before this power cycle that never came before a normal stop, though there are enough of those: too few
        failures to say that they go with them. And what is told of in any case (told), from anywhere in the session. The rarest first;
        the last field: whether Windows called it a warning or an error."""
        i = self.at.get(tid)
        if i is None:
            return []
        lo = self.spans[i].lo
        out = [(k, *seen[i]) for k, seen in self.seen.items() if i in seen and k not in self._found and not self.counts[k][2]
               and (self.kinds[k]["kind"] in self.told or seen[i][0] >= lo and self.counts[k][3] >= ENOUGH)]
        return sorted(out, key=lambda x: (not x[4], x[3], -x[1]))

    def summary(self) -> dict:
        """What was compared: {"hard", "ok": sessions, "kinds": of event, "found", "enough": whether these are enough for any event to
        stand out: one that came before every hard shutdown and before no normal stop}."""
        hs, os_ = (sum(1 for s in self.spans if s.side == side and s.lo < s.hi) for side in ("hard", "ok"))
        return {"hard": hs, "ok": os_, "kinds": len(self.kinds), "found": len(self.found),
                "enough": hs >= TWICE and os_ >= ENOUGH and chance(hs, hs, 0, os_) * max(1, self.tried) <= CHANCE}
