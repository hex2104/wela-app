"""Issues by name: what went wrong and with what, instead of "a warning before a hard shutdown".

A log calls most of what matters a warning, or only information: RADAR_PRE_LEAK_64, Windows' report that an app's memory keeps
growing, is an Information event like thousands of others. LENS goes by an event's signature - its provider, its ID and the
fields that name the issue - never by its level, nor by its text, which is in the language of that PC.

  spot     the issue one event names: its key (the same in every case), its kind and its name
  Finder   the issues before every hard or undetermined shutdown, each counted over the whole case: before how many hard
           shutdowns was it logged, and before how many normal stops? What comes before both tells nothing and goes last.
           Every other warning or error of those minutes is listed too, so that an engineer can name it: from then on LENS
           finds it in every case (lens/known.py). And any event at all, information too and from hours before, is an issue once
           it goes with the failures (lens/patterns.py)
  decide   what was logged before it, in a sentence, what this log cannot show, and the rules' verdict that goes with it

The log never says what stopped a PC that simply went off: an issue is what was logged before it, and is worded so.
"""
from __future__ import annotations

import re
from bisect import bisect_left, bisect_right
from collections import Counter, defaultdict
from typing import Dict, List, NamedTuple, Optional, Tuple

from . import changes, codes, patterns
from .catalog import crash_code
from .patterns import CHANCE, ENOUGH, chance, last_moment

SHOWN = 6             # issues kept with one power cycle
OTHERS = 8            # other warnings and errors listed with it
DAYS = 3              # kinds of trouble of the drive told of from the days before
NEW = 3               # of what was installed before the first failure: named in a sentence, the rest are counted
PATTERN = patterns.TWICE      # an event LENS has no name for can be a pattern once it came before this many hard shutdowns
QUIET = (None, "healthy", "no data")


class Kind(NamedTuple):
    rank: int         # of several, the lowest is named first: what stops a PC, then what makes it freeze, then the signs
    reach: str        # stop: the drive's window (60 s) - near: the software window (15 min) - session: until the next start
    cause: str        # drive, software, power or unknown (lens/decision.py)
    open: str         # what the log leaves open about it


KINDS: Dict[str, Kind] = {
    "bugcheck": Kind(0, "stop", "unknown", "Which driver crashed is only in the crash dump."),
    "drive": Kind(1, "stop", "drive", "Whether the drive failed or only answered late is in its SMART and error logs."),
    "critical": Kind(2, "near", "software", "Why that process died is not in the log."),
    "reboot": Kind(2, "near", "software", "Why the service failed is not in the log."),
    "battery": Kind(2, "near", "power", "Whether the battery is worn is not in the log: powercfg /batteryreport shows it."),
    "heat": Kind(2, "near", "power", "What heated it up is not in the log."),
    "slowio": Kind(3, "near", "drive", "Whether the drive, its driver or its link was slow is in the drive's SMART and error logs."),
    "inpage": Kind(3, "near", "drive", "Whether the drive or the file system failed is in the drive's SMART and error logs."),
    "hardware": Kind(3, "stop", "unknown", "Which part is at fault is not in the log: only what reported the error."),
    "watchdog": Kind(3, "stop", "unknown", "What the PC was waiting for is not in the log."),
    "memory": Kind(4, "session", "software", "Whether the full memory froze the PC is not in the log."),
    "running": Kind(5, "near", "software", "Whether the installation stopped the PC is not in the log."),
    "leak": Kind(6, "session", "software", "Whether the memory ran out is not in the log: event 2004 would say so."),
    "hang": Kind(7, "near", "software", "What it was waiting for is not in the log: an app also stops when its drive does not answer."),
    "driver": Kind(8, "near", "software", "Whether the driver or the graphics chip failed is not in the log."),
    "kernel": Kind(8, "near", "unknown", "Which driver it was is only in the live dump (C:\\Windows\\LiveKernelReports)."),
    "crash": Kind(9, "near", "software", "An app that crashes does not take Windows down by itself."),
    "report": Kind(10, "near", "unknown", "What the report holds is in C:\\ProgramData\\Microsoft\\Windows\\WER."),
    "event": Kind(11, "near", "unknown", "LENS has no rule for this event: name it if you know it."),
}
ALWAYS = ("bugcheck", "critical", "reboot", "battery", "heat", "watchdog")      # these say themselves that the PC went down: no need to compare
LASTS = ("memory", "leak")                                          # these go on after they were logged: they can be from earlier in the session
STOPS = ("critical", "reboot", "battery", "heat", "memory", "leak", "driver")      # what takes a PC down, or freezes it, without the drive
# a PC that stopped by itself without a hard shutdown: there is something to decide as well (the engine's triggers)
BY_ITSELF = ("critical", "service", "battery", "heat")
REPORTED = ("bugcheck", "kernel", "driver")                         # Windows files these reports after the next start, when it could not before
UNNAMED = ("event", "report")                                       # what LENS has no rule for
EARLY = ("drive", "slowio", "inpage", "hardware", "driver", "kernel")   # of the hardware and its drivers: told of even hours before
FAMILY = ("leak", "memory", "slowio", "inpage")                     # the same issue whichever app it hits
DRIVES = ("drive", "slowio", "inpage", "hardware")                  # what tells of the drive, where the cause is the drive's: counted over days
DAY = 86400

# several signs of one app, in a sentence: "game.exe: memory leak reported 9 min before, stopped responding 30 s before it went off"
SIGN = {"leak": "memory leak reported", "memory": "memory nearly full", "hang": "stopped responding", "crash": "crashed", "critical": "crashed",
        "inpage": "its file could not be read"}
# the codes of Windows' live dumps: something in the kernel went wrong, and Windows went on
# https://learn.microsoft.com/en-us/windows-hardware/drivers/debugger/kernel-live-dump-code-reference
LIVE_DUMPS = {
    0xAB: "SESSION_HAS_VALID_POOL_ON_EXIT", 0x117: "VIDEO_TDR_TIMEOUT_DETECTED", 0x124: "WHEA_UNCORRECTABLE_ERROR",
    0x141: "VIDEO_ENGINE_TIMEOUT_DETECTED", 0x142: "VIDEO_TDR_APPLICATION_BLOCKED", 0x144: "BUGCODE_USB3_DRIVER",
    0x156: "WINSOCK_DETECTED_HUNG_CLOSESOCKET_LIVEDUMP", 0x15C: "PDC_WATCHDOG_TIMEOUT_LIVEDUMP",
    0x15D: "SOC_SUBSYSTEM_FAILURE_LIVEDUMP", 0x15E: "BUGCODE_NDIS_DRIVER_LIVE_DUMP",
    0x15F: "CONNECTED_STANDBY_WATCHDOG_TIMEOUT_LIVEDUMP", 0x161: "LIVE_SYSTEM_DUMP", 0x164: "WIN32K_CRITICAL_FAILURE",
    0x175: "PREVIOUS_FATAL_ABNORMAL_RESET_ERROR", 0x17C: "PDC_LOCK_WATCHDOG_LIVEDUMP", 0x17D: "PDC_UNEXPECTED_REVOCATION_LIVEDUMP",
    0x187: "VIDEO_DWMINIT_TIMEOUT_FALLBACK_BDD", 0x190: "WIN32K_CRITICAL_FAILURE_LIVEDUMP", 0x193: "VIDEO_DXGKRNL_LIVEDUMP",
    0x195: "SMB_SERVER_LIVEDUMP", 0x198: "UFX_LIVEDUMP", 0x1A1: "WIN32K_CALLOUT_WATCHDOG_LIVEDUMP",
    0x1A3: "CALL_HAS_NOT_RETURNED_WATCHDOG_TIMEOUT_LIVEDUMP", 0x1A4: "DRIPS_SW_HW_DIVERGENCE_LIVEDUMP",
    0x1A5: "USB_DRIPS_BLOCKER_SURPRISE_REMOVAL_LIVEDUMP", 0x1A6: "BLUETOOTH_ERROR_RECOVERY_LIVEDUMP",
    0x1A7: "SMB_REDIRECTOR_LIVEDUMP", 0x1A8: "VIDEO_DXGKRNL_BLACK_SCREEN_LIVEDUMP", 0x1A9: "DIRECTED_FX_TRANSITION_LIVEDUMP",
    0x1B0: "VIDEO_MINIPORT_FAILED_LIVEDUMP", 0x1B8: "VIDEO_MINIPORT_BLACK_SCREEN_LIVEDUMP",
    0x1C4: "DRIVER_VERIFIER_DETECTED_VIOLATION_LIVEDUMP", 0x1C5: "IO_THREADPOOL_DEADLOCK_LIVEDUMP",
    0x1C9: "USER_MODE_HEALTH_MONITOR_LIVEDUMP", 0x1CC: "EXRESOURCE_TIMEOUT_LIVEDUMP", 0x1D1: "TELEMETRY_ASSERTS_LIVEDUMP",
    0x1D4: "UCMUCSI_LIVEDUMP", 0x1E1: "DEVICE_DIAGNOSTIC_LOG_LIVEDUMP", 0x1F5: "APPLICATION_HANG_KERNEL_LIVEDUMP",
    0x21C8: "MANUALLY_INITIATED_BLACKSCREEN_HOTKEY_LIVE_DUMP",
}
DISPLAY_TIMEOUTS = (0x117, 0x141)      # the display driver stopped answering, as Display 4101 says it
DISPLAY = {c for c, name in LIVE_DUMPS.items() if name.startswith("VIDEO_")}
# 0xC0000006: Windows had to read a piece of a program's file, and the read failed
# https://devblogs.microsoft.com/oldnewthing/20081204-00/?p=19963
READ_FAILED = 0xC0000006
# Windows' own processes: Microsoft's, whatever PC they run on
WINDOWS_OWN = {"audiodg.exe", "conhost.exe", "csrss.exe", "ctfmon.exe", "dllhost.exe", "dwm.exe", "explorer.exe", "fontdrvhost.exe",
               "logonui.exe", "lsass.exe", "mousocoreworker.exe", "msmpeng.exe", "runtimebroker.exe", "searchhost.exe", "searchindexer.exe",
               "services.exe", "shellexperiencehost.exe", "sihost.exe", "smss.exe", "spoolsv.exe", "startmenuexperiencehost.exe",
               "svchost.exe", "taskhostw.exe", "tiworker.exe", "trustedinstaller.exe", "wininit.exe", "winlogon.exe", "wmiprvse.exe"}


# ------------------------------------------------------------------ the fields that name an issue
def _num(v) -> Optional[int]:
    try:
        return int(str(v).strip())
    except (TypeError, ValueError):
        return None


def gb(n: Optional[int]) -> str:
    return "" if n is None else f"{n / 2 ** 30:.1f} GB" if n >= 2 ** 30 else f"{n / 2 ** 20:.0f} MB"


def live_dump(p1: str) -> Optional[int]:
    """The code of a live dump: Windows writes it in hexadecimal without 0x ("141", "1a8")."""
    s = str(p1 or "").strip().lower()
    return int(s, 16) if re.fullmatch(r"(0x)?[0-9a-f]{1,8}", s) else None


def live_name(code: int) -> str:
    return f"0x{code:X}" + (f" {LIVE_DUMPS[code]}" if code in LIVE_DUMPS else "")


def memory_use(d: dict) -> dict:
    """What event 2004 says: {"used", "limit", "top": [(name, bytes, pool tag)] - the processes and the two kernel pools, the biggest
    first}. A pool comes with the tag of the driver that holds most of it: a leak in a driver shows there and in no process."""
    top: Dict[tuple, int] = defaultdict(int)
    for i in range(1, 7):
        name, held = str(d.get(f"Process_{i}.Name") or "").strip(), _num(d.get(f"Process_{i}.CommitCharge"))
        if name and held:
            top[(name, "")] += held
    for key, pool, words in (("PagedPoolUsage", "PagedPoolInfo", "paged pool"), ("NonPagedPoolUsage", "NonPagedPoolInfo", "nonpaged pool")):
        held = _num(d.get(key))
        if held:
            top[(f"Windows' {words}", str(d.get(f"{pool}.Tag_1.Name") or "").strip())] += held
    return {"used": _num(d.get("SystemCommitCharge")), "limit": _num(d.get("SystemCommitLimit")),
            "top": sorted(((name, n, tag) for (name, tag), n in top.items()), key=lambda x: -x[1])}


def disk_wait(d: dict) -> Tuple[Optional[int], str, str]:
    """ESENT 507-510 and 533: (seconds the read or write took, the file, the process). Its fields are the process, its ID, the
    database, the file, the offset "4096 (0x1000)", the size the same way, and the seconds."""
    v = [str(d.get(f"param{i}") or "").strip() for i in range(1, 9)]
    path = next((x for x in v if re.match(r"(?:[A-Za-z]:|\\\\)", x)), "")
    secs = _num(v[6]) if "(0x" in v[4] and "(0x" in v[5] else None
    return secs, path, v[0]


def read_error(d: dict) -> Tuple[str, Optional[int], str]:
    """Application Error 1005: (the file, Windows' error for the read, the program), told apart by how each is written."""
    v = [str(x or "").strip() for x in d.values()]
    path = next((x for x in v if re.match(r"(?:[A-Za-z]:|\\\\)", x)), "")
    code = next((x for x in v if re.fullmatch(r"(?:0[xX])?[0-9A-Fa-f]{8}", x)), "")
    program = next((x for x in v if x and x not in (path, code) and not x.isdigit()), "")
    return path, int(code, 16) if code else None, program


def on_a_drive(path: str) -> bool:
    """A path on a drive of this PC, as far as the path tells: C:\\..., not \\\\server\\share."""
    return bool(re.match(r"[A-Za-z]:\\", path or ""))


def fatal(e) -> bool:
    """What a PC can only log once it runs again: the fatal hardware error that stopped it, which the hardware had kept, and the reset by
    its hardware watchdog."""
    return bool(e.storage) and e.storage["state"] == "error" and "whea" in e.provider.lower() or bool(e.software) and e.software["kind"] == "watchdog"


def makers(app: str) -> str:
    return "Microsoft" if app.lower() in WINDOWS_OWN else f"the makers of {app}"


# ------------------------------------------------------------------ one event -> the issue it names
def _issue(kind: str, name: str, *key, facts: str = "", to: str = "", cause: str = "", who: str = "") -> dict:
    """who: the app or the service it is about. to: who takes it up."""
    return {"key": "|".join([kind] + [str(k).strip().lower() for k in key if k])[:180], "kind": kind, "name": name[:160], "facts": facts[:240],
            "who": who[:80], "to": to, "cause": cause or KINDS[kind].cause}


def whose(e) -> str:
    """Of which drive an event tells: "ours" (the vendor's that the case is about), "other", or "" where it names none."""
    return {"yes": "ours", "probably": "ours", "no": "other"}.get((e.storage.get("device") or {}).get("hl"), "")


def spot(e) -> Optional[dict]:
    """The issue an event names, read from its tags (engine.tag) and its fields. None: it names none."""
    sw, st = e.software, e.storage
    if st and st["state"] != "info":
        dev, label = st.get("device") or {}, st["label"]
        name, ours = dev.get("name") or "", dev.get("hl") in ("yes", "probably")
        if "whea" in e.provider.lower():
            return _issue("hardware", label, label, "ours" if ours else "", facts=f"names {name}" if name else "names no drive",
                          to="the drive's maker" if ours else "the PC's maker", cause="drive" if ours else "")
        other = dev.get("hl") == "no" and name
        return _issue("drive", label + (f" on {name}" if other else ""), label, name if other else "", facts=st.get("says") or st.get("summed") or name,
                      to="the drive's maker")
    if not sw:
        return None
    kind, subject, detail = sw["kind"], sw["subject"], sw["detail"]
    if kind == "bluescreen":
        return _crash(int(sw["code"], 16), detail) if sw.get("code") else None
    if kind == "critical":
        return _issue("critical", f"System process crashed: {subject}", subject, sw.get("code"), facts=detail, to="Microsoft", who=subject,
                      cause="drive" if sw.get("code") == f"0x{READ_FAILED:x}" else "")
    if kind == "inpage":
        return _issue("inpage", f"Its file could not be read: {subject}", subject, facts=detail, to="the drive's maker", who=subject)
    if kind == "crash" and sw["group"] == "service":
        return _issue("crash", f"Service failed: {subject}", "service", subject, facts=detail, to="the makers of that service")
    if kind == "crash":
        return _issue("crash", f"App crashed: {subject}", subject, facts=detail, to=makers(subject), who=subject) if subject else None
    if kind == "hang":
        held = sw["group"] == "service"
        return _issue("hang", f"{'Service' if held else 'App'} stopped responding: {subject}", subject, facts=detail,
                      to="the makers of that service" if held else makers(subject), who=subject) if subject else None
    if kind == "leak":
        return _issue("leak", f"Memory leak reported: {subject}" if subject else "Memory leak reported", subject, facts=detail,
                      to=makers(subject) if subject else "", who=subject)
    if kind == "memory":
        who, tag, held = sw.get("holds") or "", sw.get("tag") or "", sw.get("held")
        full = who + (f" (tag {tag})" if tag else "")
        return _issue("memory", f"Low on memory: {full}" if who else sw["label"], full, who=who,
                      facts=", ".join(x for x in (detail, f"{gb(held)} of it by {who}" if held and who else "") if x),
                      to="" if not who else makers(who) if not who.startswith("Windows' ") else
                      "the maker of the driver with that pool tag" if tag else "the maker of the driver that holds it")
    if kind == "driver":
        return _issue("driver", f"Display driver stopped responding: {subject}" if subject else sw["label"], subject, to="the maker of the graphics driver")
    if kind == "kernel":
        return _issue("kernel", f"Kernel problem: {subject}" if subject else sw["label"], subject.split(" ")[0], facts=detail,
                      to="the maker of the driver that the live dump names")
    if kind == "slowio":
        return _issue("slowio", "Slow disk", facts=" · ".join(x for x in (detail, subject) if x), to="the drive's maker")
    if kind in ("battery", "heat"):
        return _issue(kind, "The battery was empty" if kind == "battery" else "The PC was too hot", to="the PC's owner" if kind == "battery" else "the PC's maker")
    if kind == "watchdog":
        return _issue("watchdog", sw["label"], facts="the PC had stopped responding", to="the PC's maker")
    if kind == "reboot" and sw["group"] == "service":
        return _issue("reboot", f"Service failed and restarts the PC: {subject}", subject, facts=detail, to="the makers of that service")
    if kind == "report" and sw.get("code"):
        return _issue("report", f"Error report {sw['code']}" + (f": {subject}" if subject else ""), sw["code"], subject, facts=detail)
    if kind == "learned":
        return _issue("event", sw["label"], e.provider, e.eid)
    return None


def _crash(code: int, facts: str = "", says: Optional[Tuple[bool, str]] = None, params: List[int] = ()) -> dict:
    """A crash by its code. says: what the page of this code has on the drive (codes.crash_says)."""
    part, to = codes.OTHER_PARTS.get(code, ("", ""))
    if says and says[0]:
        cause, facts, to = "drive", says[1], "the drive's maker"
    elif part:
        cause, facts = "user" if code == codes.BY_HAND else "software", part
    else:
        cause, to = "", "the maker of the driver that the crash dump names"
        facts = (says[1] if says else "") or (codes.WHEA.get(params[0], "") if code == 0x124 and params else "") or facts
    return _issue("bugcheck", f"Crash {crash_code(code)}", f"0x{code:x}", facts=facts, to=to, cause=cause)


def other(e, titles: dict) -> dict:
    """Any warning or error LENS has no rule for, by what the reference calls it, else by its provider and ID."""
    p = e.provider
    return _issue("event", titles.get((p.lower(), e.eid)) or f"{p.replace('Microsoft-Windows-', '')} {e.eid}", p, e.eid)


def family(key: str) -> str:
    """What two issues share when only the app differs; "" for a kind where another app makes it another issue."""
    k = key.split("|", 1)[0]
    return k if k in FAMILY else ""


# ------------------------------------------------------------------ counting over a case
class Finder:
    """eng: the Analyzer, once its power cycles are classified and its events tagged and tied to their drives."""

    def __init__(self, eng):
        self.eng, self.s = eng, eng.s
        self.at: List[float] = []
        self.spots: List[tuple] = []          # (time, key, event), in time order
        self.kinds: Dict[str, dict] = {}      # key -> the issue, as its first event gave it
        self.log: Dict[str, str] = {}         # key -> the log it is written to
        self.by_event: Dict[int, str] = {}
        self._counts: Dict[str, tuple] = {}
        rest: Dict[tuple, dict] = {}
        for e in eng.events:
            if e.software or e.storage:
                x = None if not e.software and e.storage["state"] == "info" or self._asleep_meanwhile(e) else spot(e)
            elif e.level in (1, 2, 3) and not e.signal:
                x = rest.get((e.provider, e.eid)) or rest.setdefault((e.provider, e.eid), other(e, eng.titles))
            else:
                x = None
            if x:
                key, c = x["key"], e.channel.lower()
                if key not in self.kinds:
                    self.kinds[key], self.log[key] = x, "application" if c == "application" else "storport" if "storport" in c else "system"
                self.by_event[e.idx] = key
                self.at.append(e.ts)
                self.spots.append((e.ts, key, e))
        self.hard: Dict[str, List[str]] = defaultdict(list)      # key -> the hard shutdowns it came before
        self.ok: Dict[str, List[str]] = defaultdict(list)        # ... and the normal stops
        self.of: Dict[Tuple[str, str], int] = Counter()          # (hard | ok, log) -> how many of them that log covers
        self.near: Dict[str, Dict[str, List[tuple]]] = {}        # power cycle -> key -> [(time, event)] in reach, in time order
        self.late: Dict[str, Dict[str, tuple]] = {}              # ... -> key -> the report Windows filed after the next start
        for t in eng.transitions:
            self._look(t)
        self.tried = sum(1 for k, v in self.hard.items() if len(v) >= PATTERN and self.kinds[k]["kind"] in UNNAMED)
        self.any = patterns.Search(eng, self._any(eng.titles), EARLY)
        self._days: Optional[Dict[str, tuple]] = None
        self._since: Dict[str, float] = {}

    def _any(self, titles: dict):
        """What the search over every event goes by: the issue an event names, else its provider and ID. Not what is read over the whole
        session anyway (LASTS), nor a crash report: it tells of the failure before it."""
        rest: Dict[tuple, dict] = {}

        def key_of(e) -> Optional[dict]:
            x = self.kinds.get(self.by_event.get(e.idx))
            if x:
                return None if x["kind"] == "bugcheck" or x["kind"] in LASTS else x
            if e.software and e.software["kind"] in ("bluescreen", *LASTS):
                return None
            return rest.get((e.provider, e.eid)) or rest.setdefault((e.provider, e.eid), other(e, titles))
        return key_of

    def _asleep_meanwhile(self, e) -> bool:
        """A read or write that was waiting while the PC slept: the time it took is the sleep's, not the drive's."""
        if not e.software or e.software["kind"] != "slowio":
            return False
        secs = disk_wait(e.data)[0] or 0
        return any(x.get("end_ts") is not None and e.ts - secs - 60 <= x["end_ts"] <= e.ts for x in self.eng.sleeps)

    def _look(self, t: dict) -> None:
        off, on, k = t.get("off_ts"), t.get("boot_ts"), t["boot_index"]
        side = "hard" if t["type"] == "hard" else "ok" if t["type"] in ("shutdown", "restart") else ""
        got, late = defaultdict(list), {}
        self.near[t["id"]], self.late[t["id"]] = got, late
        if off is None:
            return
        start = self.eng.boots[k - 1]["start_ts"] if k >= 1 else (self.eng.events[0].ts if self.eng.events else off)
        far = {"stop": self.s["drive_window_s"], "near": self.s["software_window_s"], "session": off - start + 1}
        for ts, key, e in self.spots[bisect_left(self.at, start):bisect_right(self.at, off + 5)]:
            if off - ts <= far[KINDS[self.kinds[key]["kind"]].reach]:
                got[key].append((ts, e))
        if on is not None:
            for ts, key, e in self.spots[bisect_left(self.at, on):bisect_right(self.at, on + self.s["software_after_s"])]:
                if key not in got and (ts - on <= self.s["drive_window_s"] if fatal(e) else
                                       self.kinds[key]["kind"] in REPORTED and e.software and e.software["group"] == "app"):
                    late.setdefault(key, (ts, e))
        if side:
            last = last_moment(t)
            for key in [*got, *late]:
                if key in got and self.kinds[key]["kind"] in UNNAMED and got[key][0][0] > last:
                    continue
                (self.hard if side == "hard" else self.ok)[key].append(t["id"])
            for log in ("system", "application", "storport"):
                self.of[(side, log)] += self.eng._covered(log, max(start, off - self.s["software_window_s"]), off)

    def counts(self, key: str) -> Tuple[int, int, int, int]:
        """(hard shutdowns it came before, of how many whose log could show it, normal stops it came before, of how many)"""
        got = self._counts.get(key)
        if got is None:
            h, o, log = len(self.hard.get(key, ())), len(self.ok.get(key, ())), self.log[key]
            got = self._counts[key] = (h, max(h, self.of[("hard", log)]), o, max(o, self.of[("ok", log)]))
        return got

    def tells(self, key: str) -> bool:
        """Whether it comes at least twice as often before a hard shutdown as before a normal stop. With too few normal stops to
        compare with, it is taken as telling."""
        h, hs, o, os_ = self.counts(key)
        return self.kinds[key]["kind"] in ALWAYS or os_ < ENOUGH or not hs or 2 * o * hs <= h * os_

    def kept(self, tid: str) -> List[str]:
        """The fatal hardware errors that Windows logged after the restart and that tell of this failure. Some PCs log an old record at
        every start: one that comes after a normal stop too has to stand the comparison, and with too few of those it tells nothing."""
        return [key for key in self.late.get(tid) or {} if self.kinds[key]["kind"] == "hardware" and self.tells(key)
                and (self.counts(key)[3] >= ENOUGH or not self.counts(key)[2])]

    def told(self, t: dict, key: str, ts: float) -> bool:
        """Whether a hardware error in the session that ended with t is the record of the failure before that session (kept): it was logged in
        the first minute after the restart, and is told of there."""
        last = self.eng.transitions[t["boot_index"] - 1] if t["boot_index"] >= 1 else None
        return bool(last) and to_decide(last) and key in self.kept(last["id"]) and ts <= last["boot_ts"] + self.s["drive_window_s"]

    def pattern(self, key: str) -> bool:
        """Whether an event LENS has no name for goes with the hard shutdowns of this case: chance alone (Fisher's exact test) would
        put it before that many of them, and before that few normal stops, less than once in twenty cases - counting that every
        unnamed event of the case got this chance."""
        h, hs, o, os_ = self.counts(key)
        if h < PATTERN or os_ < ENOUGH or 2 * h < hs:
            return False
        return chance(h, hs, o, os_) * max(1, self.tried) <= CHANCE

    def goes_with(self, key: str) -> bool:
        """tells, and the case has the normal stops to say so."""
        return self.counts(key)[3] >= ENOUGH and self.tells(key)

    def earlier(self, tid: str) -> Tuple[str, list]:
        """(memory | leak, its events) when one was reported in this session, before the minutes that are searched for a trigger, and
        goes with this case's hard shutdowns. ("", []) when none was."""
        for kind in LASTS:
            evs = sorted((x for key, evs in self.near[tid].items() if self.kinds[key]["kind"] == kind and self.goes_with(key) for x in evs),
                         key=lambda x: x[0])
            if evs:
                return kind, [e for _, e in evs]
        return "", []

    def _over_days(self) -> Dict[str, tuple]:
        """What days() goes by, of all that tells of the drive: {key: (its times, its events, how many of them no failure followed within
        days_before, when their log starts, how many seconds of that log no failure followed)}. The first minute after a failure is its own:
        self._since has, for each failure, when that of the one before it was over."""
        wide, spans, trouble, back = self.s["days_before"] * DAY, [], {}, float("-inf")
        for t in self.eng.transitions:
            if to_decide(t):
                self._since[t["id"]], off = back, t["off_ts"]
                back = max(back, (t["boot_ts"] if t.get("boot_ts") is not None else off) + self.s["drive_window_s"])
                if spans and off - wide <= spans[-1][1]:
                    spans[-1][1] = back
                else:
                    spans.append([off - wide, back])
        for ts, key, e in self.spots:
            if self.kinds[key]["cause"] == "drive" and self.kinds[key]["kind"] in DRIVES and not (e.storage and whose(e) == "other"):
                at, evs = trouble.setdefault(key, ([], []))
                at.append(ts)
                evs.append(e)
        logs = {c["channel"]: (c["start_ts"], c["end_ts"] - c["start_ts"] - sum(max(0, min(b, c["end_ts"]) - max(a, c["start_ts"])) for a, b in spans))
                for c in self.eng.channels}
        return {key: (at, evs, len(at) - sum(bisect_right(at, b) - bisect_left(at, a) for a, b in spans), *logs[evs[0].channel])
                for key, (at, evs) in trouble.items()}

    def days(self, t: dict) -> List[dict]:
        """What the drive logged in the days before this failure (days_before), up to its last minute: each kind with how often, and how
        often in the days of the log that no failure followed. What comes at least half as often there tells nothing. Not what came before
        the failure before it, which is told of there, nor another drive's, nor what is told of already as earlier in that session."""
        if self._days is None:
            self._days = self._over_days()
        off, out = t["off_ts"], []
        k, told = t["boot_index"], {x["idx"] for x in t["issues"] + t["others"]}
        start = self.eng.boots[k - 1]["start_ts"] if k >= 1 else self.eng.events[0].ts
        lo = max(off - self.s["days_before"] * DAY, self._since[t["id"]])
        for key, (at, evs, rest, first, calm) in self._days.items():
            i, j = bisect_left(at, lo), bisect_left(at, off - self.s["drive_window_s"])
            if i >= j or at[i] >= start and evs[j - 1].idx in told:
                continue
            span = off - max(lo, first)
            if calm >= DAY and (j - i) * calm < 2 * rest * span:
                continue
            e, x = evs[j - 1], self.kinds[key]
            out.append({**{f: x[f] for f in ("key", "kind", "name", "cause")}, "n": j - i, "here": at[i] >= start, "idx": e.idx, "provider": e.provider, "eid": e.eid,
                        "ago_s": round(off - e.ts, 1), "drive": whose(e) if e.storage else None, "span_s": round(span),
                        "rest": [rest, round(calm)] if calm >= DAY else None})
        out.sort(key=lambda x: (x["drive"] == "", -x["n"]))
        for x in out:
            x["when"], x["counted"] = when(x), counted(x)
        return out[:DAYS]

    def tells_event(self, e) -> bool:
        key = self.by_event.get(e.idx)
        return key is None or self.tells(key)

    def _entry(self, key: str, evs: List[tuple], off: float, on: float = None, any_: bool = False) -> dict:
        """on: the next start, for a report that Windows filed after it. any_: counted over the sessions, not the last minutes."""
        ts, e = evs[-1]
        h, hs, o, os_ = self.any.counts[key] if any_ else self.counts(key)
        last = spot(e) or (self.any.kinds if any_ else self.kinds)[key]
        each = Counter((x.provider, x.eid) for _, x in evs)      # one crash is written by the app log and by the error report: once
        return {**{k: last[k] for k in ("key", "kind", "name", "facts", "who", "to", "cause")}, "n": max(each.values()), "idx": e.idx,
                "provider": e.provider, "eid": e.eid, "ago_s": round(off - ts, 1) if on is None else None,
                **({"late_s": round(ts - on, 1)} if on is not None else {}), **({"drive": whose(e)} if e.storage else {}), "hard": [h, hs], "ok": [o, os_], "tells": any_ or self.tells(key)}

    def fill(self, t: dict) -> None:
        """t["issues"], the most telling first; t["others"]: what else was logged as a warning or an error in those minutes, or earlier
        in the session (what LENS has no rule for, and EARLY) and before no normal stop; t["more"]: what else came before no normal stop,
        information too - not shown, but an engineer may have named it, or other PCs know it (lens/known.py). t["days"]: what the drive
        logged in the days before. Not for a stop that somebody asked for: there is nothing to explain."""
        off, found, rest = t.get("off_ts"), [], []
        near = self.s["software_window_s"]
        t["issues"], t["others"], t["more"] = [], [], []
        if not to_decide(t):
            return
        goes = {key: {**self._entry(key, [(ts, e)], off, any_=True), "n": n, "pattern": True} for key, ts, e, n in self.any.before(t["id"])}
        for key, evs in (self.near.get(t["id"]) or {}).items():
            x = self._entry(key, evs, off)
            if x["kind"] in UNNAMED:
                pattern = self.pattern(key)
                if not pattern and key in goes:
                    continue
                (found if pattern else rest).append({**x, "pattern": True} if pattern else x)
            else:
                found.append(x)
        stated = self._stated(t)
        said = {x["key"] for x in stated}
        kept = self.kept(t["id"])
        found = stated + [x for x in found if x["key"] not in said] + [self._entry(key, [ev], off, t["boot_ts"])
                                                                       for key, ev in (self.late.get(t["id"]) or {}).items()
                                                                       if key not in said and (key in kept or self.kinds[key]["kind"] != "hardware")]
        have = {x["key"] for x in found + rest}
        found += [x for key, x in goes.items() if key not in have]
        for key, ts, e, n, warned in self.any.only_here(t["id"]):
            if key not in have and key not in goes and (warned or self.any.kinds[key]["kind"] in UNNAMED) and not self.told(t, key, ts):
                x = {**self._entry(key, [(ts, e)], off, any_=True), "n": n}
                (rest if x["kind"] in ("report", *EARLY) or warned and x["kind"] in UNNAMED else t["more"]).append(x)

        def order(x: dict) -> tuple:
            return (x["ago_s"] or 0) > near, not x["tells"], KINDS[x["kind"]].rank, x["ago_s"] or 0
        found.sort(key=order)
        if found and found[0]["who"]:       # one app's signs belong together: the leak it had an hour before, next to its hang
            who = found[0]["who"].lower()
            found.sort(key=lambda x: x["who"].lower() != who)
        t["issues"] = found[:SHOWN] + [x for x in found[SHOWN:] if x.get("pattern")]
        t["others"] = sorted(rest, key=lambda x: (not x["tells"], x["ago_s"] > near, -x["hard"][0], x["ago_s"]))[:OTHERS]
        t["more"] = t["more"][:patterns.KEPT]
        for x in t["issues"] + t["others"] + t["more"]:
            x["when"], x["counted"] = when(x), counted(x)
        days_ = self.days(t)
        if days_:
            t["days"] = days_

    def _stated(self, t: dict) -> List[dict]:
        """What the power cycle itself says: its crash code, and the update or installation it cut off."""
        out, bc = [], t.get("bugcheck")
        if bc:
            same = [x for x in self.eng.transitions if x.get("bugcheck") == bc and x["type"] == "hard"]
            out.append({**_crash(bc, says=self.eng._crash_says(t), params=t.get("bugcheck_params") or []),
                        "n": 1, "idx": None, "provider": "", "eid": None, "ago_s": None, "tells": True,
                        "hard": [len(same), sum(1 for x in self.eng.transitions if x["type"] == "hard")], "ok": [0, self.of[("ok", "system")]]})
        run = (t.get("software") or {}).get("running")
        if run and t["type"] == "hard":
            word = "Update" if run["group"] == "update" else "Installation"
            what = run["subject"] or run["label"]
            out.append({**_issue("running", f"{word} was running: {what}", what, to="Microsoft" if word == "Update" else f"the makers of {what}"),
                        "n": 1, "idx": run["idx"], "provider": run["provider"], "eid": run["eid"], "tells": True, "hard": None, "ok": None,
                        "ago_s": round(t["off_ts"] - self.eng.events[run["idx"]].ts, 1)})
        return out

    def table(self) -> List[dict]:
        """Every issue of the case that came before a hard or an undetermined shutdown: the Overview, the AI and the reports."""
        rows: Dict[str, dict] = {}
        for t in self.eng.transitions:
            for x in t.get("issues") or []:
                r = rows.setdefault(x["key"], {**{k: x[k] for k in ("key", "kind", "name", "to", "cause", "hard", "ok", "tells")}, "at": []})
                r["at"].append(t["id"])
        return sorted(rows.values(), key=lambda r: (not r["tells"], KINDS[r["kind"]].rank, -len(r["at"])))

    def tally(self) -> List[list]:
        """[key, name, hard shutdowns it came before, normal stops it came before, whether it tells, whether it goes with them although
        LENS has no rule for it] of every issue and every other warning or error that came before a hard shutdown, and of every event
        that goes with them: what the cases know together (lens/known.py)."""
        keys = sorted((k for k in self.hard if self.hard[k]), key=lambda k: (KINDS[self.kinds[k]["kind"]].rank, -len(self.hard[k])))
        crashes = Counter(t["bugcheck"] for t in self.eng.transitions if t.get("bugcheck") and t["type"] == "hard")
        goes = [k for k in self.any.found if k not in self.hard][:20]
        return ([[f"bugcheck|0x{c:x}", f"Crash {crash_code(c)}", n, 0, True, False] for c, n in crashes.most_common(10)]
                + [[k, self.kinds[k]["name"], len(self.hard[k]), len(self.ok.get(k, ())), self.tells(k),
                    k in self.any.found or self.kinds[k]["kind"] in UNNAMED and self.pattern(k)]
                   for k in keys[:60] if self.kinds[k]["kind"] != "bugcheck"]
                + [[k, self.any.kinds[k]["name"], *self.any.counts[k][::2], True, True] for k in goes])


# ------------------------------------------------------------------ in words
def counted(x: dict) -> str:
    """"before 2 of 3 hard shutdowns and none of the 12 normal stops", or "" when there is nothing to count. What takes a PC down by
    itself is not compared with the normal stops: the restart it causes is an orderly one. What the drive logged over days: "20 × in the
    7 days before it went off, none in the other 23 days of the log"."""
    if x.get("span_s"):
        n, s = x.get("rest") or (0, 0)
        return f"{x['n']:,} × in the {ago(x['span_s'])} before it went off" + (f", {f'{n:,} ×' if n else 'none'} in the other {ago(s)} of the log" if s else "")
    if not x.get("hard") or not x["hard"][0]:
        return ""
    (h, hs), (o, os_) = x["hard"], x.get("ok") or (0, 0)
    first = "before the one hard shutdown" if hs == 1 else f"before all {hs} hard shutdowns" if h == hs else f"before {h} of {hs} hard shutdowns"
    if x["kind"] in ALWAYS or not os_:
        return first
    return first + (f" and {'not before the one normal stop' if not o else 'the one normal stop'}" if os_ == 1 else
                    f" and {'none' if not o else 'all' if o == os_ else o} of the {os_:,} normal stops")


def _goes(x: dict) -> str:
    """How an event that LENS has no rule for goes with the failures, after its name."""
    n = (x.get("seen") or {}).get("pcs") or 0
    return f"was logged {counted(x)}" + (f", and goes with the hard shutdowns of {n} other PC{'s' if n > 1 else ''}" if x.get("elsewhere") else "")


def kept(it: dict) -> List[dict]:
    """The fatal hardware errors of this failure, which Windows could only log after the restart: those of the vendor's device first."""
    return sorted((x for x in it.get("issues") or [] if x["kind"] == "hardware" and x.get("late_s") is not None), key=lambda x: x["cause"] != "drive")


def when(x: dict) -> str:
    """When an issue was logged, in words: "4 min before it went off", "reported 40 s after the next start"."""
    s = x.get("ago_s")
    if x.get("late_s") is not None:
        return f"reported {ago(x['late_s'])} after the next start"
    return "" if s is None else "the last thing logged" if s < 0.5 else f"{ago(s)} before it went off"


def ago(s: float) -> str:
    """"40 s", "12 min", "3 h", "5 days"."""
    return (f"{s:.0f} s" if s < 120 else f"{s / 60:.0f} min" if s < 7200 else f"{s / 3600:.0f} h" if s < 172800 else f"{s / 86400:.0f} days")


def low(name: str) -> str:
    """For the middle of a sentence: "memory leak reported: x.exe", but "I/O retried" stays."""
    return name[:1].lower() + name[1:] if name[1:2].islower() else name


FROZEN = "Once a system drive stops answering, nothing more is saved to this log: its own logs (SMART, error log) show it."
FROZEN_OR_CUT = ("A power cut and a system drive that stops answering look the same in this log. The drive's own logs (SMART, error log) show "
                 "whether it failed.")
WATCHDOG = "The PC had stopped responding, and its hardware watchdog reset it (Kernel-Power 142)."
IT_WAS = {"drive": "the drive", "software": "software", "user": "a person", "power": "the power"}


def to_decide(it: dict) -> bool:
    """A hard or an undetermined shutdown, or a stop that nobody asked for; not what was before the log."""
    if it.get("off_ts") is None:
        return False
    return it.get("type") in ("hard", "unknown") or it.get("type") in ("shutdown", "restart") and (it.get("software") or {}).get("trigger") in BY_ITSELF


def story(x: dict, xs: List[dict]) -> str:
    """An issue in a sentence, with the other signs of the same app, the earliest first."""
    who = (x.get("who") or "").lower()
    same = sorted((y for y in xs if who and (y.get("who") or "").lower() == who and y["kind"] in SIGN and y.get("ago_s") is not None),
                  key=lambda y: -y["ago_s"])
    if len(same) < 2:
        return x["name"] + (f", {when(x)}" if when(x) else "") + (f" ({x['facts']})" if x["facts"] and x["kind"] != "leak" else "")
    said = [f"{SIGN[y['kind']]} {ago(y['ago_s'])} before" + (f" ({y['facts']})" if y["kind"] == "memory" and y["facts"] else "") for y in same]
    return f"{x['who']}: {', '.join(said[:-1])} and {said[-1]} it went off"


def left_open(x: dict, xs: List[dict]) -> str:
    """What the log leaves open about an issue. After a leak that is whether the memory ran out - unless event 2004 says it did."""
    if x["kind"] in UNNAMED:
        return ""
    return KINDS["memory" if x["kind"] == "leak" and any(y["kind"] == "memory" for y in xs) else x["kind"]].open


def loose(it: dict) -> List[dict]:
    """The events before a power cycle that no rule of LENS's goes by: those that go with the failures, and the other warnings and errors.
    And the last of each kind that the drive logged in the days before."""
    xs = [x for x in it.get("issues") or [] if x["kind"] in UNNAMED or x.get("pattern")] + list(it.get("others") or [])
    had = {x["idx"] for x in xs}
    return xs + [x for x in it.get("days") or [] if x["idx"] not in had]


def earlier(it: dict) -> List[dict]:
    """What the drive, the hardware or their drivers logged earlier in the session, and in none that ended with a normal stop. Another
    drive's only where there is nothing else."""
    xs = [x for x in it.get("others") or [] if x.get("tells") and x["kind"] in EARLY]
    return sorted((x for x in xs if x.get("drive") != "other"), key=lambda x: x.get("drive") == "") or xs


def named(x: dict) -> str:
    """An issue in a sentence. One of a drive says so when Windows did not log which."""
    return low(x["name"]) + (" (it names no drive)" if x.get("drive") == "" else "")


def since(xs: List[dict]) -> str:
    """"in the 7 days before", or "earlier in that session" for what was all logged in it."""
    return "earlier in that session" if all(x.get("here") for x in xs) else f"in the {ago(max(x['span_s'] for x in xs))} before"


def over_days(it: dict) -> str:
    """What the drive logged in the days before a failure: "I/O retried ×20, the last one 14 h before it went off." "" when that was
    nothing, or nothing that the rest of the log does not have as well."""
    xs = it.get("days") or []
    if not xs:
        return ""

    def often(x: dict) -> str:
        return named(x) if x["n"] == 1 else f"{low(x['name'])} ×{x['n']:,}" + (" (they name no drive)" if x.get("drive") == "" else "")

    return (", ".join(often(x) for x in xs) + (", the last one " if sum(x["n"] for x in xs) > 1 else ", ")
            + when(min(xs, key=lambda x: x["ago_s"])) + ".")


def installed(it: dict) -> str:
    """What was installed before the first failure (lens/changes.py), and when. "" for any other."""
    xs = it.get("changes") or []
    said = [f"{changes.short(x)} ({ago(x['ago_s'])} before)" for x in xs[:NEW]] + ([f"{len(xs) - NEW:,} more"] if len(xs) > NEW else [])
    return "" if not xs else said[0] if len(said) == 1 else f"{', '.join(said[:-1])} and {said[-1]}"


def called(x: Optional[dict]) -> str:
    """The team's own name for an issue, with its ticket; "" when it has none."""
    t = (x or {}).get("team")
    return f"{t['name']}{' (' + t['ticket'] + ')' if t.get('ticket') else ''}" if t else ""


def known_as(x: Optional[dict]) -> str:
    return f" The team knows it as {called(x)}." if called(x) else ""


def decide(it: dict, vendor: str = "Samsung") -> Optional[dict]:
    """What was logged before it, in a sentence: {"text", "open": what this log cannot show, "issue": the key of the issue it goes by, or
    "", "to": drive | away | open, "cause": the rules' verdict in one word (decision.rule_cause), from the same decision}. None for a stop
    that somebody asked for, and for a sleep: there is nothing to decide.
      drive   the log has something against the drive: its own errors, a crash whose page names storage, reads that took too long
      away    the drive logged nothing, and something else was logged that takes a PC down or freezes it without the drive
      open    neither: what was logged fits both, or nothing was
    What the team knows of an issue (lens/known.py) counts before what LENS makes of it. The text says what was logged; "open" says
    what this log cannot show, and what does."""
    if not to_decide(it):
        return None
    d, sw = it.get("drive") or {}, it.get("software") or {}
    b, a, span = d.get("before") or {}, d.get("after") or {}, d.get("window_s") or 60
    trouble, clear = b.get("drive_state") not in QUIET, b.get("drive_state") == "healthy"
    last = f"in the last {span:g} s"
    quiet = f"the drive logged nothing {last}" if clear else f"no log covers the drive {last}"
    Quiet = quiet[:1].upper() + quiet[1:]
    groups, xs = b.get("by_drive") or [], it.get("issues") or []
    reset = next((x for x in xs if x["kind"] == "watchdog"), None)
    cut = FROZEN if reset else FROZEN_OR_CUT      # a PC whose watchdog reset it had power

    def errors(w: dict) -> str:
        platform = w.get("platform_counts") or {}
        counts = sorted(((k, v) for k, v in (w.get("counts") or {}).items() if k not in platform), key=lambda kv: -kv[1])
        return ", ".join(f"{low(k)} ×{v}" for k, v in counts[:3])

    def say(to: str, text: str, open_: str, x: Optional[dict] = None, cause: str = "") -> dict:
        if to != "drive" and not trouble and a.get("drive_state") not in QUIET and d.get("highlight") != "no":
            text += f" After the next start the drive logged {errors(a)}."      # after it, so not what stopped the PC
        disk = next((y for y in [y for y in xs if y.get("pattern")] + earlier(it) if y["kind"] in ("drive", "slowio", "inpage") and y.get("drive") != "other"), None)
        if to != "drive" and disk and disk["name"].lower() not in text.lower():
            text += f" Earlier in that session: {named(disk)}, {when(disk)}."
        if it.get("days"):
            text += f" {since(it['days']).capitalize()}: {over_days(it)}"
        if it.get("changes"):
            text += f" Installed or updated {since(it['changes'])} this first failure: {installed(it)}."
        if reset:
            text += f" {WATCHDOG}{known_as(reset)}"
            x = x or reset
        return {"to": to, "text": text, "open": open_.strip(),
                "issue": x["key"] if x else "", "cause": cause or ("drive" if to == "drive" else team(x) or (x or {}).get("cause") or "unknown")}

    def team(x: Optional[dict]) -> str:
        """Whose problem the team says it is: drive, software, power, user, or "" when it has not said."""
        c = ((x or {}).get("team") or {}).get("cause") or ""
        return c if c != "unknown" else ""

    def to(x: Optional[dict]) -> str:
        return f" Take it up with {x['to']}." if x and x["to"] and x["to"] != "the drive's maker" else ""

    def goes_with(x: dict) -> bool:      # it was compared with enough normal stops, and does not come before them alike
        return x["tells"] and (x.get("ok") or (0, 0))[1] >= ENOUGH

    def stops(x: dict) -> bool:
        """It takes a PC down, or freezes it, without the drive. A leak does so once the memory is full: when Windows has not logged that
        (2004), the leak counts only where it goes with the failures."""
        return x["kind"] in STOPS and x["tells"] and (x["kind"] != "leak" or goes_with(x))

    # what only goes with the failures (lens/patterns.py) decides nothing until the team has named it
    near = [x for x in xs if x.get("team") or x["kind"] not in UNNAMED and not x.get("pattern")
            and ((x["ago_s"] or 0) <= (sw.get("window_s") or 900) or goes_with(x))]
    crash = next((x for x in near if x["kind"] == "bugcheck"), None)
    signs = [x for x in near if x["kind"] not in ("bugcheck", "drive", "hardware") or (x["ago_s"] or 0) > (sw.get("window_s") or 900)]
    goes = next((x for x in xs if x.get("pattern") and not x.get("team")), None)
    before = earlier(it)
    early = " Earlier in that session: " + "; ".join(f"{named(x)}, {when(x)}" for x in before[:2]) + "." if before else ""
    also_goes = (f" {goes['name']}, {when(goes)}, {_goes(goes)}." if goes else "") + early
    # what the team has settled comes first, then what takes a PC down without the drive, then the signs that fit both
    top = next((x for x in signs if team(x)), None) or next((x for x in signs if stops(x)), None) \
        or next((x for x in signs if x["cause"] == "software" or x["kind"] == "kernel" or x.get("team")), None) \
        or next((x for x in xs if x["kind"] in LASTS), None)

    # ---- against the drive
    if trouble and d.get("highlight") == "no":
        name = next((g["name"] for g in groups if g.get("name")), "")
        return say("away", f"Another drive{f' ({name})' if name else ''} had the trouble: {errors(b)} {last}. The {vendor} drive logged nothing.",
                   "What was wrong with that drive is in its own logs (SMART, error log).", next((x for x in near if x["kind"] == "drive"), None), "drive")
    if trouble:
        errs = [x for x in near if x["kind"] == "drive" and (x["ago_s"] or 0) <= (sw.get("window_s") or 900)]
        mine = next((x for x in errs if x.get("team")), None)
        also = f" Then {low(crash['name'])}: {crash['facts']}." if crash and crash["cause"] == "drive" else \
            f" Logged as well: {low(top['name'])}, {when(top)}.{known_as(top)}" if top else ""
        return say("drive", f"{'A' if d.get('highlight') == 'unknown' else 'The'} drive logged {errors(b)} {last}.{known_as(mine)}{also}",
                   ("The log does not say which drive: the Partition log does. " if d.get("highlight") == "unknown" else "") + KINDS["drive"].open,
                   mine or (errs or [None])[0])
    if crash and (team(crash) or crash["cause"]) == "drive":
        return say("drive", f"{crash['name']}{': ' + crash['facts'] if crash['facts'] else ''}.{known_as(crash)}",
                   "The crash dump names the device, and the drive's SMART log counts its errors.", crash)
    disk = next((x for x in near if x["cause"] == "drive" and x["kind"] in ("slowio", "inpage", "critical") and x["tells"] and team(x) in ("", "drive")), None)
    if disk:
        return say("drive", f"{story(disk, xs)}.{known_as(disk)}", KINDS["inpage" if disk["kind"] == "critical" else disk["kind"]].open, disk)
    if it["type"] == "unknown":
        return say("open", "The log does not show how this session ended." + (f" Logged before it: {low(top['name'])}, {when(top)}.{known_as(top)}" if top else also_goes),
                   "The System log up to that time would show it.", top, cause="unknown")
    if team(top) == "drive":
        return say("drive", f"{story(top, xs)}.{known_as(top)}", left_open(top, xs), top)

    # ---- something else that takes a PC down
    hw = ", ".join(f"{low(k)} ×{v}" for k, v in (b.get("platform_counts") or {}).items())
    if hw and any(g.get("highlight") for g in groups):
        return say("drive", f"A hardware error names the {vendor} device: {hw} {last}." + (f" Then {low(crash['name'])}." if crash else ""), KINDS["hardware"].open)
    after = kept(it)
    if after and after[0]["cause"] == "drive":
        return say("drive", f"A hardware error names the {vendor} device: {low(after[0]['name'])}, {when(after[0])}."
                   + (f" The PC had ended in {low(crash['name'])}." if crash else ""), KINDS["hardware"].open, after[0])
    hw = "; ".join(([hw] if hw else []) + [f"{low(x['name'])}, {when(x)}" for x in after])
    if crash and (team(crash) or crash["cause"]) in ("software", "user", "power"):
        return say("away" if clear else "open", f"{crash['name']}{': ' + crash['facts'] if crash['facts'] else ''}, and {quiet}.{known_as(crash)}{to(crash)}",
                   "Who it was is not in the log." if crash["cause"] == "user" else "The crash dump has the details.", crash)
    sub = (it.get("subtype") or "").lower()
    uncoded = "code was not saved" in sub      # Windows crashed: it only writes a dump then, and logged that it could not (volmgr 161)
    ended = f" It ended in {low(crash['name'])}." if crash else " It ended in a crash whose code was not saved." if uncoded else ""
    if after and not crash and not team(top):
        return say("open", f"A hardware error that names no {vendor} device was logged: {hw}. {Quiet}.{ended}"
                   + (f" Logged as well: {low(top['name'])}, {when(top)}." if top else ""), KINDS["hardware"].open, after[0])
    if top and (team(top) or stops(top)):
        return say("away" if clear else "open", f"{story(top, xs)}. {Quiet}.{ended}{known_as(top)}{to(top)}",
                   left_open(top, xs) + (" " + FROZEN if top["kind"] in ("memory", "leak", "driver") else ""),
                   top)

    # ---- what fits both, and nothing at all
    if crash:
        pcie = crash["facts"] == codes.WHEA[0x4]
        return say("open", f"{crash['name']}{': ' + crash['facts'] if crash['facts'] else ''}, and {quiet}."
                   + (f" A hardware error that names no {vendor} device was logged: {hw}." if hw else "") + known_as(crash),
                   "An NVMe drive is a PCI Express device too: the crash dump names the device." if pcie else
                   "The crash dump decides it: it names the driver. A storage driver, such as stornvme.sys, points to the drive.", crash)
    if uncoded:
        return say("open", f"Windows crashed and could not write its crash dump (volmgr 161), so the log has no crash code, and {quiet}."
                   + (f" A hardware error that names no {vendor} device was logged: {hw}." if hw else "")
                   + (f" Logged as well: {low(top['name'])}, {when(top)}.{known_as(top)}" if top else also_goes),
                   "Why it crashed is not in the log, nor why the dump could not be written. The dump goes to the system drive: the drive's own "
                   "logs (SMART, error log) show whether it answered.")
    if hw:
        return say("open", f"A hardware error that names no {vendor} device was logged: {hw} {last}.", KINDS["hardware"].open)
    if sw.get("initiator"):
        return say("open", f"The PC hung on the way down: {sw['initiator'].get('process') or 'Windows'} had asked for it, and {quiet}.",
                   "What held it up is not in the log. " + FROZEN)
    if top:
        return say("open", f"{story(top, xs)}. {Quiet}.{known_as(top)}", left_open(top, xs) + " " + FROZEN, top)
    if "long-press" in sub:
        return say("open", f"Somebody held the power button, and {quiet}.{also_goes}", "Why is not in the log: a PC that hangs is switched off this way. " + FROZEN)
    if "resume from hibernate" in sub:
        return say("open", f"Windows could not go on from its hibernation file, and {quiet} before it hibernated.{also_goes}",
                   "That file is read back from the system drive: the drive's own logs (SMART, error log) show whether that failed.")
    if "wake from sleep" in sub:
        return say("open", f"The PC went to sleep and did not wake up again, and {quiet} before that.{also_goes}",
                   "Whether the power ran out or the PC could not wake up is not in the log. The drive's own logs (SMART, error log) show whether it failed.")
    if goes:
        known_ = goes["kind"] not in UNNAMED
        return say("open", f"{goes['name']}, {when(goes)}, {_goes(goes)}. {Quiet}.{early}",
                   KINDS[goes["kind"]].open if known_ else "It goes with the failures; that it caused them is not in the log. LENS has no rule for it: name it if you know it.")
    if before:
        return say("open", f"{Quiet}.{early}", cut if before[0].get("drive") == "other" else KINDS[before[0]["kind"]].open)
    rest = [x["name"] for x in it.get("others") or [] if x.get("tells")]
    if rest:
        seen = ", ".join(rest[:3]) + (f" and {len(rest) - 3} more" if len(rest) > 3 else "")
        return say("open", f"{Quiet}, and LENS has no rule for what else was logged before it: {seen}.",
                   cut if clear else "The System and Storport logs of that time would show it.")
    if not clear:
        return say("open", f"{Quiet}, and no other warning or error was logged right before it that normal stops do not have too.",
                   "The System and Storport logs of that time would show it.")
    if it.get("others"):
        return say("open", f"{Quiet}. The other warnings and errors right before it come before the normal stops too.", cut)
    return say("open", "No warning or error was logged right before it, by the drive or by Windows.", cut)


def settle(it: dict, said: dict) -> dict:
    """The same once an engineer has answered: their word counts. Where it differs from what the log alone gives,
    that stays beside it. "cause" is always the rules' own: how often they are right is counted against the answers."""
    c, cause, key = it["claim"], said.get("cause"), (said.get("issue") or {}).get("key") or ""
    other = cause == c["cause"] == "drive" and c["to"] == "away"           # another drive, and they agree
    to = "away" if other else {"drive": "drive", "unknown": "open"}.get(cause, "away")
    if to == c["to"] and (to != "away" or cause == c["cause"]) and key in ("", c["issue"]):
        return c
    x = next((x for x in it.get("issues") or [] if x["key"] == (key or c["issue"])), None)
    if x and not key and x["cause"] != cause:
        x = None
    who = said.get("by") or "An engineer"
    text = f"{who} could not tell what it was." if cause not in IT_WAS else \
        f"{who} says it was {IT_WAS[cause]}{': ' + low(x['name']) + (', known as ' + called(x) if called(x) else '') if x else ''}."
    return {**c, "to": to, "text": text, "issue": x["key"] if x else "", "said": cause,
            "open": f"From the log alone: {c['text']}"}
