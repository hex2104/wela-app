"""LENS analysis engine.

Pipeline
  0. prepare  - one PC's events, each once, the clock put right where Windows corrected it (lens/prepare.py)
  1. tag      - mark every event with its power signal / storage meaning
  2. integrity- coverage per channel, record-ID gaps, cleared logs, clock jumps
  3. boots    - boot markers (12 / 6005 / 6009 / 27) that follow each other with nothing of a session between = one boot
  4. sessions - everything between two boots is one boot session
  5. classify - for every boot, decide how the *previous* session ended
                (normal shutdown / restart / hard shutdown / unknown) from
                redundant evidence + timing, with a confidence score
  6. sleeps   - sleep / hibernate / Modern Standby episodes inside sessions,
                rebuilt from 42 / 107 / Power-Troubleshooter 1 / 506 / 507
  identify    - tie every storage event to a physical drive (named in the event,
                via its disk number + the Partition inventory, or - marked as
                "probably" - the only drive in that boot) and flag the
                highlighted vendor's (Samsung's) drives
  7. drive    - all storage events (Storport included, every level) in a window
                before power-off / sleep and after boot / wake
  8. assess   - did the drive cause the transition, what was the effect on it,
                which drive had the problems, and what triggered it on the
                software side (1074 initiator, updates, installers, app crashes
                and hangs, memory, service failures). The app / update lists run
                from the power cycle before to the one after.
  issues      - each of those by name, counted over the case, and a sentence on
                what was logged (lens/issues.py)
"""
from __future__ import annotations

import bisect
import re
import struct
from collections import Counter, defaultdict
from datetime import datetime, timezone
from typing import Dict, List, Optional, Tuple

from . import __version__, changes, codes, issues, prepare, reference
from .catalog import DEFAULTS, crash_code
from .confidence import Score
from .models import Event, iso, no_gc, parse_time

STATE_RANK = {"missing": 5, "reset": 4, "error": 3, "slow": 2, "warning": 1, "info": 0, "healthy": 0}
# Kernel-Power 42 / 107 and Power-Troubleshooter 1 with target state 6 (shutdown) are a Fast Startup shutdown and the
# start after it, not a sleep: Windows signs the user out and saves its core to the hibernation file
FAST_TWIN = {"SLEEP_ENTER": "FAST_STOP", "SLEEP_RESUME": "FAST_RESUME", "SLEEP_REPORT": "FAST_REPORT"}
FAST_BOOT = {"FAST_RESUME", "FAST_REPORT"}
BOOT_SIGNALS = {"BOOT_OS_START", "BOOT_LOG_START", "BOOT_OS_VERSION", "BOOT_TYPE"} | FAST_BOOT
CLEAN_SIGNALS = ["SHUTDOWN_REQUEST", "OS_STOP", "LOG_STOP", "KP_SHUTDOWN_INIT", "USER_LOGOFF", "FAST_STOP"]
HARD_SIGNALS = ["KP_UNEXPECTED", "UNEXPECTED_PREV", "BUGCHECK"]
# a boot marker after one of these belongs to a new boot: the session in between was running
BREAK_SIGNALS = {"SHUTDOWN_REQUEST", "OS_STOP", "LOG_STOP", "KP_SHUTDOWN_INIT", "SLEEP_ENTER", "MS_ENTER", "FAST_STOP"}
# Kernel-Power 109's ShutdownActionType (Windows' POWER_ACTION): a number, the same in every language
ACTION_KIND = {4: "shutdown", 5: "restart", 6: "shutdown"}
ACTION_NAMES = {4: "shutdown", 5: "restart", 6: "power off"}
# 41's SleepInProgress: the power state Windows was in or on its way to (its SYSTEM_POWER_STATE; older Windows: true / false).
# 6 is no sleep: the PC was being shut down with Fast Startup
GOING_TO = {2: "sleep S1", 3: "sleep S2", 4: "sleep S3", 5: "hibernate", 6: "shutdown with Fast Startup"}
BOOT_TYPE_NAMES = {0: "Cold boot", 1: "Hybrid boot (Fast Startup)", 2: "Resume from hibernate"}
# a hard shutdown with nothing logged around it, named for what happened (until 2026-12-07 these read "Inferred ...")
SILENT_END = "Unexpected shutdown (no stop events)"
SILENT_SLEEP = "Did not wake from sleep/hibernate"       # a power cut, an empty battery and a failed wake look the same
# a normal shutdown that the next start calls unclean (41, 6008), because it could not go on from the saved state
NOT_A_CRASH = "Fast Startup shutdown, next start failed"
NO_CODE = "Crash, its code was not saved"              # volmgr 161: writing the crash dump failed
NOT_LOGGED = "How it ended is not logged"               # neither a stop nor an unclean end: no verdict
SILENT_END_FLAG = "Judged from what is missing: the session ends with no stop events, and the boot logged no 41/6008"
SILENT_SLEEP_FLAG = ("Judged from what is missing: the machine was asleep and the next event is a fresh boot, "
                     "with no stop events and no 41/6008")
RENAMED = {"Inferred: no stop events before boot": SILENT_END, "Power lost during sleep (inferred)": SILENT_SLEEP,
           "Power lost during sleep/hibernate": SILENT_SLEEP,
           "Inferred: log ends with no stop events and no 41/6008 on boot": SILENT_END_FLAG,
           "Inferred: machine was asleep and next event is a fresh boot, with no stop or 41/6008 events": SILENT_SLEEP_FLAG}
ENDS_UNLOGGED = "Shutdown started, end not logged"
STOP_WORDS = {"SHUTDOWN_REQUEST": "a shutdown was asked for", "KP_SHUTDOWN_INIT": "the shutdown had started", "FAST_STOP": "Windows was "
              "saved for Fast Startup", "USER_LOGOFF": "the user was signed out"}
FAST_CUT = "Fast Startup shutdown, end not logged"
EITHER = "Restart or shutdown (not logged which)"      # it stopped normally, and the time it was off fits both
# what the log has of the drive right before it: said as logged, not as a guess at the cause. "likely" (it vanished, was
# reset, reported errors, or the crash names it) and "possible" (it was slow or warned) are the names in the saved cases
BEFORE_LABELS = {"missing": "Drive went missing", "reset": "Drive reset", "error": "Drive errors", "slow": "I/O retried",
                 "warning": "Drive warnings"}
CAUSE_LABELS = {"likely": "Crash points at the drive", "possible": "Hardware errors", "no_evidence": "No drive problem logged",
                "unknown": "Not in the log", "n/a": "Stopped normally"}
EFFECT_LABELS = {"missing": "Drive missing after {on}", "errors": "Errors after {on}", "warnings": "Warnings after {on}",
                 "none": "Healthy after {on}", "unknown": "No data after {on}"}
# SCSI opcodes as seen in Storport events (NVMe I/O is translated to SCSI by stornvme)
SCSI_OPS = {0x00: "TEST UNIT READY", 0x03: "REQUEST SENSE", 0x12: "INQUIRY", 0x1A: "MODE SENSE(6)",
            0x1B: "START STOP UNIT", 0x25: "READ CAPACITY(10)", 0x28: "READ(10)", 0x2A: "WRITE(10)",
            0x35: "SYNCHRONIZE CACHE(10)", 0x42: "UNMAP", 0x4D: "LOG SENSE", 0x5A: "MODE SENSE(10)",
            0x88: "READ(16)", 0x8A: "WRITE(16)", 0x91: "SYNCHRONIZE CACHE(16)", 0x9E: "SERVICE ACTION IN(16)",
            0xA0: "REPORT LUNS"}
# event data keys shown first in the per-event field summary
FIELD_HINTS = ("description", "opcode", "status", "sense", "asc", "error", "reason", "latency", "duration", "timeout", "reset")

# ---- drive identity
HL_LABELS = {"yes": "{v} drive", "probably": "{v} drive (the only one)", "no": "Another drive",
             "unknown": "Drive not identified", "none": "No drive problems"}
GENERIC_VENDOR_IDS = {"NVME", "ATA", "SCSI", "STANDARD", "(STANDARD DISK DRIVES)", "GENERIC"}
_HARDDISK = re.compile(r"(?<![A-Za-z])Harddisk(\d+)(?![0-9A-Za-z])", re.I)   # \Device\Harddisk0\DR0, not HarddiskVolume3
_PORT = re.compile(r"\\Device\\RaidPort\d+", re.I)                             # the device a storage adapter's driver logs about
_PCI_VEN = re.compile(r"VEN_([0-9A-F]{4})", re.I)
_EUI64 = re.compile(r"([0-9A-F]{4}_){3}[0-9A-F]{4}\.?", re.I)                 # NVMe serial as some Windows builds report it

# ---- software: shutdown reason codes (winuser.h SHTDN_REASON_*) - the same in every Windows language
REASON_MAJOR = {0x0: "Other", 0x1: "Hardware", 0x2: "Operating System", 0x3: "Software", 0x4: "Application",
                0x5: "System", 0x6: "Power", 0x7: "Legacy API"}
REASON_MINOR = {0x0: "Other", 0xFF: "None", 0x1: "Maintenance", 0x2: "Installation", 0x3: "Upgrade", 0x4: "Reconfigure",
                0x5: "Hung", 0x6: "Unstable", 0x7: "Disk", 0x8: "Processor", 0x9: "Network card", 0xA: "Power supply",
                0xB: "Cord unplugged", 0xC: "Environment", 0xD: "Hardware driver", 0xE: "Other driver",
                0xF: "Blue screen", 0x10: "Service pack", 0x11: "Hotfix", 0x12: "Security fix", 0x13: "Security",
                0x14: "Network connectivity", 0x15: "WMI", 0x16: "Service pack uninstall", 0x17: "Hotfix uninstall",
                0x18: "Security fix uninstall", 0x19: "MMC", 0x1A: "System restore", 0x20: "Terminal Services",
                0x21: "DC promotion", 0x22: "DC demotion"}
TRIGGER_LABELS = {
    "update": "Windows Update", "installer": "Software installer", "vendor": "OEM / vendor tool",
    "management": "IT management tool", "service": "Service failure", "critical": "System process crash",
    "script": "Command or script", "user": "User request", "app": "Application request", "system": "Windows",
    "hardware": "Hardware reason given", "power": "Power reason given", "unstable": "System unstable",
    "update_running": "Update was installing", "install_running": "Install was running",
    "memory": "Low on memory", "leak": "Memory leak reported",
    "hang": "Apps / services hung", "crash": "App crashed", "driver": "Display driver timeout", "kernel": "Kernel problem reported",
    "battery": "Battery empty", "heat": "Too hot",
    "not_logged": "Request not logged", "none": "No trigger found", "unknown": "Undetermined", "n/a": "n/a",
}
STRENGTH_LABELS = {"confirmed": "Confirmed", "likely": "Logged by Windows", "possible": "Seen before it", "none": "No trigger found",
                   "unknown": "Undetermined", "n/a": "n/a"}
# the trigger labels of a case analysed before 16 Dec 2026 -> today's (upgrade(); the page does the same)
RELABEL = {"Likely": STRENGTH_LABELS["likely"], "Possibly": STRENGTH_LABELS["possible"], "Not logged": "Request not logged", "No software evidence": "No trigger found", "Can't tell": "Undetermined"}
# Windows Error Reporting 1001 event names -> (kind, label)
WER_KINDS = {"bluescreen": ("bluescreen", "Crash report: blue screen"),
             "livekernelevent": ("kernel", "Kernel problem reported"),
             "appcrash": ("crash", "Crash report"), "bex": ("crash", "Crash report"), "bex64": ("crash", "Crash report"),
             "moappcrash": ("crash", "Crash report"), "clr20r3": ("crash", "Crash report (.NET)"),
             "apphangb1": ("hang", "Hang report"), "apphangxprocb1": ("hang", "Hang report"),
             "moapphang": ("hang", "Hang report")}
# what Windows' inventory event says of a drive's adapter and its firmware slots: nothing a claim asks for, so no drive's card has it
NOT_ASKED = {"adapterserialnumber", "firmwareslotcount", "firmwaresupportsupgrade"}
SW_ERROR = {"crash", "critical", "bluescreen", "fail", "inpage", "watchdog"}
SW_WARN = {"hang", "kernel", "driver", "memory", "leak", "slowio", "reboot", "battery", "heat"}
SW_FOUND = ("confirmed", "likely", "possible")
ACCOUNT_LABELS = {"user": "user account", "system": "Windows itself", "service": "a Windows service",
                  "computer": "the computer's own account"}


# --------------------------------------------------------------------------- helpers
def account_kind(user: str, cfg: dict = None) -> str:
    """Whose account a shutdown request ran under (1074 "on behalf of"): system, service, computer or user; "" if none.
    Only Windows' own accounts are certain to be no person; the logs do not say whether a user account is an admin."""
    u = (user or "").strip().casefold()
    if not u:
        return ""
    name, acc = u.rsplit("\\", 1)[-1], (cfg or DEFAULTS).get("windows_accounts", {})

    def hit(words):
        return any(u == w or name == w or (w.endswith("\\") and u.startswith(w)) for w in words)

    if hit(acc.get("system", [])):
        return "system"
    if hit(acc.get("service", [])):
        return "service"
    return "computer" if name.endswith("$") else "user"
def channel_kind(ch: str) -> str:
    c = (ch or "").lower()
    if "storport" in c:
        return "storport"
    if c == "system":
        return "system"
    if c == "application":
        return "application"
    return "other"


def _int(v, default=None):
    try:
        s = str(v).strip()
        return int(s, 16) if s.lower().startswith("0x") else int(s)
    except (TypeError, ValueError):
        return default


def _bool(v) -> Optional[bool]:
    """An event field that says yes or no: true / false, 1 / 0, or any number (non-zero = yes); None if it doesn't say."""
    t = str(v if v is not None else "").strip().lower()
    if t in ("true", "yes"):
        return True
    if t in ("false", "no"):
        return False
    try:
        return int(t, 0) != 0
    except ValueError:
        return None


def _try_time(v) -> Optional[datetime]:
    try:
        return parse_time(v) if v else None
    except ValueError:
        return None


def _flag(sev: str, text: str) -> dict:
    return {"severity": sev, "text": text}


def _and(xs: List[str]) -> str:
    return ", ".join(xs[:-1]) + " and " + xs[-1] if len(xs) > 1 else "".join(xs)


def heartbeat(e: Event) -> Optional[float]:
    """When Windows was last known to be running before an unexpected shutdown: 6008's binary data starts with that moment
    twice, as Windows SYSTEMTIMEs - in local time, as its message says it, and in UTC. None when it isn't there, or the
    two are not a time zone apart."""
    try:
        raw = bytes.fromhex(str(e.data.get("Binary") or "").strip())
        local, utc = (datetime(y, mo, d, h, mi, s, ms * 1000, timezone.utc)
                      for y, mo, _, d, h, mi, s, ms in struct.iter_unpack("<8H", raw[:32]))
    except (ValueError, struct.error):
        return None
    apart = (local - utc).total_seconds()
    return utc.timestamp() if abs(apart) <= 15 * 3600 and apart % 900 == 0 else None


def pressed_at(data: dict) -> Optional[float]:
    """When the power button was last pressed while Windows ran: 41's PowerButtonTimestamp, a Windows FILETIME (UTC). None
    when it was not pressed, or the number is no time."""
    t = (_int(data.get("PowerButtonTimestamp"), 0) or 0) / 1e7 - 11644473600
    return t if 946684800 <= t < 4102444800 else None      # 2000 to 2100


def _status(data: dict) -> str:
    """The status of Kernel-Boot 29 and 16, as Windows' messages write it: 0xC00000D4."""
    n = _int(data.get("FailureStatus"))
    return f"0x{n:X}" if n else str(data.get("FailureStatus") or "")


def _saved_state(failed: Optional[Event], f41: dict) -> str:
    """Where Windows says that a start could not go on from the state it had saved: Kernel-Boot 29 or 16, or the same status
    in event 41 (BootAppStatus). "" when nothing says so."""
    if failed is not None:
        return f"Kernel-Boot {failed.eid}" + (f", status {_status(failed.data)}" if _status(failed.data) else "")
    status = _int(f41.get("BootAppStatus"), 0)
    return f"event 41, BootAppStatus 0x{status:X}" if status else ""


def _clamp(x: float) -> float:
    return round(max(0.0, min(1.0, x)), 2)


def _fmt_dur(sec: Optional[float]) -> str:
    if sec is None:
        return "?"
    sec = int(round(sec))
    if sec < 60:
        return f"{sec}s"
    if sec < 3600:
        return f"{sec // 60}m {sec % 60}s"
    if sec < 86400:
        return f"{sec // 3600}h {(sec % 3600) // 60}m"
    return f"{sec // 86400}d {(sec % 86400) // 3600}h"


def _fields(data: dict, limit: int = 8) -> str:
    """Short 'key=value' summary of an event's data, most diagnostic keys first."""
    items = [(k, str(v).strip()) for k, v in (data or {}).items() if str(v).strip()]
    items.sort(key=lambda kv: 0 if any(h in kv[0].lower() for h in FIELD_HINTS) else 1)
    out = []
    for k, v in items[:limit]:
        s = f"{k}={v[:60]}"
        op = _int(v) if "opcode" in k.lower() else None
        if op in SCSI_OPS:
            s += f" ({SCSI_OPS[op]})"
        out.append(s)
    return "  ".join(out)


def _span(sec: float) -> str:
    """Window length: '15 min' rather than '15m 0s'."""
    return f"{int(sec) // 60} min" if sec >= 60 and int(sec) == sec and int(sec) % 60 == 0 else _fmt_dur(sec)


def _counts_text(counts: dict) -> str:
    return ", ".join(f"{label} x{n}" for label, n in sorted(counts.items(), key=lambda kv: -kv[1]))


def _problems(evs) -> dict:
    """App / update / service events that are more than informational, counted by what they say."""
    return dict(Counter(e.software["label"] for e in evs if e.software["state"] != "info"))


def _dt(ts: float) -> Optional[str]:
    return iso(datetime.fromtimestamp(ts, timezone.utc))


def _norm(s) -> str:
    return re.sub(r"[^A-Z0-9]", "", str(s or "").upper())


def _serial(s) -> str:
    """Normalised serial number; '' for missing or placeholder (all-zero) serials."""
    n = _norm(s)
    return n if n.strip("0") else ""


def _same_drive(a: dict, b: dict) -> bool:
    sa, sb = _serial(a.get("serial")), _serial(b.get("serial"))
    ma, mb = _norm(a.get("model")), _norm(b.get("model"))
    models = bool(ma and mb and min(len(ma), len(mb)) >= 6 and (ma.startswith(mb) or mb.startswith(ma)))
    if sa and sb:
        if sa == sb:
            return True
        # one log may report an NVMe drive's EUI-64 ("0025_3881_...") instead of its serial
        return models and bool(_EUI64.fullmatch(str(a["serial"]).strip())) != bool(_EUI64.fullmatch(str(b["serial"]).strip()))
    return models


def _reason(code: Optional[int]) -> Tuple[Optional[str], str, bool]:
    """Decode a 1074 reason code -> (category or None, text, planned)."""
    if code is None:
        return None, "", False
    major, minor, planned = (code >> 16) & 0xFF, code & 0xFFFF, bool(code & 0x80000000)
    text = (f"{REASON_MAJOR.get(major, f'major 0x{major:X}')}: {REASON_MINOR.get(minor, f'minor 0x{minor:X}')} "
            f"({'planned' if planned else 'unplanned'})")
    if major == 0x2 and minor in (0x3, 0x10, 0x11, 0x12, 0x16, 0x17, 0x18):
        cat = "update"
    elif major in (0x3, 0x4) and minor in (0x1, 0x2, 0x3):
        cat = "installer"
    elif minor in (0x5, 0x6, 0xF):
        cat = "unstable"
    elif major == 0x1:
        cat = "hardware"
    elif major == 0x6:
        cat = "power"
    else:
        cat = None
    return cat, text, planned


def no_reason(code: Optional[int]) -> bool:
    """A 1074 reason code that gives no reason: major Other with minor Other or None (planned or not)."""
    return code is not None and (code >> 16) & 0xFF == 0x0 and code & 0xFFFF in (0x0, 0xFF)


def _asked(field: str) -> bool:
    """Whether a field of the inventory event belongs on the drive's card."""
    return re.sub(r"[^a-z]", "", field.lower()) not in NOT_ASKED


def _starts(items: List[dict], sessions: List[dict]) -> None:
    """start_time: when the PC had been started that then went off, or slept. None: before the log begins."""
    at = {s["id"]: None if s.get("partial_start") else s["start"] for s in sessions}
    for x in items:
        k = x.get("session") if x.get("type") == "sleep" else (x.get("boot_index") or 0) - 1
        x["start_time"] = at.get(k)


def _rx(pattern: str, flags: int = 0):
    try:
        return re.compile(pattern, flags)
    except re.error as exc:
        raise ValueError(f"Bad pattern {pattern!r} in the drive vendor rules: {exc}") from exc


class Analyzer:
    def __init__(self, events: List[Event], cfg: dict = None, sources: List[dict] = None):
        self.cfg = cfg or DEFAULTS
        self.s = self.cfg["settings"]
        self.labels = self.cfg["signal_labels"]
        self.sources = sources or []
        self.prep = prepare.clean(events, self.cfg)   # in place: the case keeps the events the verdicts are made from
        events.sort(key=lambda e: (e.ts, 0 if channel_kind(e.channel) == "system" else 1, e.rid or 0))
        for i, e in enumerate(events):
            e.idx = i
        self.events = events
        self.times = [e.ts for e in events]
        self.hl_vendor = self.cfg.get("highlight_vendor") or ""
        self.vendors = [(name, [_rx(x, re.I) for x in rule.get("names", [])], {str(p).upper() for p in rule.get("pci", [])},
                         [_rx(x) for x in rule.get("models", [])]) for name, rule in self.cfg.get("drive_vendors", [])]
        self.critical = {p.lower() for p in self.cfg.get("critical_processes", [])}
        self._requests: Dict[int, Event] = {}
        self.more_crashes = {_int(k): str(v[0] if isinstance(v, list) else v) for k, v in (self.cfg.get("storage_bugchecks") or {}).items()}

    # ------------------------------------------------------------------ 1. tagging
    def tag(self):
        sig = {}
        for name, pairs in self.cfg["signals"].items():
            for prov, eid in pairs:
                sig[(prov.lower(), int(eid))] = name
        exact, wild, normal = {}, {}, {}
        for prov, eid, label, state, *info in self.cfg["storage_events"]:
            if eid == "*":
                wild[prov.lower()] = (label, state)
            else:
                exact[(prov.lower(), int(eid))] = (label, state)
                if info:    # the same ID logged as Information: normal activity (Ntfs 98 "Volume C: is healthy")
                    normal[(prov.lower(), int(eid))] = (info[0], "info")
        hints = [h.lower() for h in self.cfg["storage_provider_hints"]]
        ports = {int(eid): (label, state) for eid, label, state in self.cfg.get("storage_driver_events", [])}
        others = {x.lower() for x in self.cfg.get("storage_driver_others", [])}
        sw = {(prov.lower(), int(eid)): (label, group, kind)
              for prov, eid, label, group, kind in self.cfg.get("software_events", [])}
        named = self.titles = reference.titles(self.cfg)   # a storage event with no rule of its own is named by what its ID means

        def at_port(e: Event, p: str) -> Optional[tuple]:
            """A warning or an error of a storage driver that no row names: the device it logs about is its port."""
            if e.level not in (1, 2, 3) or p in others or not _PORT.fullmatch(str(e.data.get("param1") or "").strip()):
                return None
            name, state = ports.get(e.eid) or ("", "auto")
            return (f"{name} ({e.provider})" if name else f"{e.provider} {e.eid}", state)

        for e in self.events:
            p = e.provider.lower()
            e.signal = sig.get((p, e.eid))
            if e.signal in FAST_TWIN and _int(e.data.get("TargetState")) == 6:
                e.signal = FAST_TWIN[e.signal]
            # an event type the AI learned counts only when Windows logged it as a warning or an error
            if (p, e.eid) in sw and (sw[(p, e.eid)][2] != "learned" or e.level in (1, 2, 3)):
                e.software = self._software_tag(e, *sw[(p, e.eid)])
            hit, port = (e.level in (0, 4) and normal.get((p, e.eid))) or exact.get((p, e.eid)), None
            if hit is None and p in wild:
                hit = (named.get((p, e.eid)) or f"{wild[p][0]} {e.eid}", wild[p][1])
            if hit is None and channel_kind(e.channel) == "storport":
                hit = (named.get((p, e.eid)) or f"Storport event {e.eid}", "auto")
            if hit is None and any(h in p for h in hints):
                hit = (named[(p, e.eid)], "auto") if (p, e.eid) in named else at_port(e, p) or (f"{e.provider} {e.eid}", "auto")
            elif e.level in (1, 2, 3) and (hit is None or hit[1] == "learned"):
                port = at_port(e, p)
                hit = port or hit
            if hit:
                label, state = hit
                summed = ""
                if state == "auto":
                    state = "error" if e.level in (1, 2) else "warning" if e.level == 3 else "info"
                    if e.eid in codes.SUMMARIES and p == "microsoft-windows-storport":      # Information, whatever it counts
                        summed = codes.summary_says(e.eid, e.data, self.s["stuck_io_s"])
                    if summed:
                        label, state = codes.SUMMARIES[e.eid], "warning" if state == "info" else state
                elif state == "learned":   # an event type the AI learned: a warning at most, and only when logged as one
                    state = "warning" if e.level in (1, 2, 3) else None
                if state:
                    e.storage = {"label": label, "state": state, **({"port": True} if port else {}), **({"summed": summed} if summed else {})}
                    says = codes.io_says(e.eid, e.data.get("Binary")) if p == "disk" else ""
                    if says:
                        e.storage["says"] = says
        self.storage = [e for e in self.events if e.storage]
        self.storage_times = [e.ts for e in self.storage]
        self.software = [e for e in self.events if e.software]
        self.software_times = [e.ts for e in self.software]

    def _software_tag(self, e: Event, label: str, group: str, kind: str) -> dict:
        """What an app / update / service event says, with the app, update or service it names."""
        d = e.data or {}

        def v(*keys):
            return next((str(d[k]).strip() for k in keys if str(d.get(k) or "").strip()), "")

        subject, detail, more = "", "", {}
        if group == "app" and kind == "report":            # Windows Error Reporting 1001: the event's name says what it is about
            name, p1 = v("EventName", "param3"), v("P1", "param6")
            subject = p1
            if name.lower() in WER_KINDS:
                kind, label = WER_KINDS[name.lower()]
            elif name.lower().startswith("radar_pre_leak"):      # Windows' leak detection, RADAR: logged as Information
                kind, label = "leak", "Memory leak reported"
                detail = name + (f", version {v('P2', 'param7')}" if v("P2", "param7") else "")
            elif name:
                label, more = f"Error report ({name[:40]})", {"code": name[:60]}
            if kind in ("bluescreen", "kernel"):
                code = issues.live_dump(p1)
                if code is not None:
                    more = {"code": f"0x{code:x}"}
                    subject = crash_code(code) if kind == "bluescreen" else issues.live_name(code)
                    if kind == "kernel" and code in issues.DISPLAY:
                        kind, label = "driver", "Display driver stopped responding" if code in issues.DISPLAY_TIMEOUTS else "Display problem reported"
                dump = re.search(r"([^\\/\s]+\.dmp)\b", v("AttachedFiles", "param16"), re.I)
                detail = f"dump {dump.group(1)}" if dump else ""      # its name has the day and the time
            elif kind == "crash" and _int("0x" + v("P7", "param12").lower().replace("0x", "")) == issues.READ_FAILED:
                kind, label = "inpage", "App closed: its file could not be read"
        elif group == "app" and e.provider.lower() == ".net runtime":
            txt = v("param1")
            m = re.search(r"Application:\s*(\S+)", txt)
            subject = m.group(1) if m else txt.split("\n", 1)[0]
            m = re.search(r"Exception Info:\s*([^\r\n]+)", txt)
            detail = m.group(1) if m else ""
        elif group == "app" and e.eid == 1005:              # Application Error 1005: the file, the program, the error, the disk's type
            path, status, subject = issues.read_error(d)
            why = codes.STATUS.get(status, ("",))[0]
            detail = ", ".join(x for x in (f"error 0x{status:x}" if status else "", why, path) if x)
            if path and not issues.on_a_drive(path):
                kind, label = "crash", "Application crashed"
        elif group == "app":                                # Application Error 1000 / Application Hang 1002
            subject = v("AppName", "param1")
            if kind == "crash":
                module, code = v("ModuleName", "param4"), v("ExceptionCode", "param7")
                detail = ", ".join(x for x in (f"module {module}" if module else "", f"exception {code}" if code else "") if x)
                if _int("0x" + code.lower().replace("0x", "")) == issues.READ_FAILED:
                    paths = [x for x in (v("ModulePath", "param12"), v("AppPath", "param11")) if x]
                    more = {"code": f"0x{issues.READ_FAILED:x}"}
                    if not paths or issues.on_a_drive(paths[0]):      # not a file on a server: its reads never touch the drive
                        kind, label = "inpage", "App closed: its file could not be read"
                    detail = ", ".join(x for x in (f"exception {code}", paths[0] if paths else module) if x)
        elif group == "update":
            subject = v("updateTitle", "PackageIdentifier", "param1")
            detail = f"error {v('errorCode')}" if kind == "fail" and v("errorCode") else ""
        elif group == "install":
            subject = v("param1")
            m = re.match(r"Product:\s*(.+?)\s+--", subject)
            subject = m.group(1) if m else subject
        elif group == "service" and e.eid == 7011:         # its first value is how long Windows waited, in milliseconds
            subject, waited = v("param2"), _int(v("param1"))
            detail = f"no answer within {round(waited / 1000):,} s" if waited else ""
        elif group == "service":
            subject = v("param1")
            if e.eid == 7031:
                action = v("param5")
                if v("param4") == "2" or re.search(r"restart the computer|reboot", action, re.I):
                    kind, label = "reboot", "Service crashed - Windows restarts the PC"
                detail = f"recovery action: {action}" if action else ""
        elif kind == "driver":
            subject = v("param1")
        elif kind == "memory":
            use = issues.memory_use(d)
            if use["top"]:
                subject = ", ".join(f"{name} ({issues.gb(n)}{', tag ' + tag if tag else ''})" for name, n, tag in use["top"][:3])
                more = dict(zip(("holds", "held", "tag"), use["top"][0]))
            elif label.startswith("Kernel memory"):       # Srv 2019 and 2020
                more = {"holds": "Windows' " + ("nonpaged pool" if e.eid == 2019 else "paged pool")}
            if use["used"] and use["limit"]:
                detail = f"{issues.gb(use['used'])} of {issues.gb(use['limit'])} in use"
        elif kind == "slowio":
            secs, path, who = issues.disk_wait(d)
            subject = ", ".join(x for x in (who, path) if x)
            what = {507: "a read", 508: "a write", 509: "reads", 510: "writes"}.get(e.eid, "a read or write")
            detail = "" if secs is None else f"{what} not finished after {secs:,} s" if e.eid == 533 else f"{what} took {secs:,} s"
        elif kind == "power":
            ac = v("AcOnline").lower()
            subject = "on battery" if ac in ("false", "0") else "on AC power" if ac in ("true", "1") else ""
            left, full = _int(v("RemainingCapacity")), _int(v("FullChargeCapacity"))
            if left is not None and full and 0 <= left <= full:
                detail = f"{round(100 * left / full)}% charged"
        if group == "app" and kind in ("crash", "inpage") and subject.lower() in self.critical:
            kind, label = "critical", "System process crashed"
        if kind == "learned":   # an event type the AI learned: its own level says how bad (never a trigger on its own)
            state = "error" if e.level in (1, 2) else "warning"
        else:
            state = ("error" if kind in SW_ERROR or (group == "service" and kind == "reboot")
                     else "warning" if kind in SW_WARN else "info")
        return {"label": label, "group": group, "kind": kind, "state": state,
                "subject": subject[:160], "detail": detail[:200], **more}

    # ------------------------------------------------------------------ 2. integrity
    def integrity(self):
        by_chan: Dict[str, List[Event]] = defaultdict(list)
        by_file_chan: Dict[Tuple[str, str], List[Event]] = defaultdict(list)
        for e in self.events:
            by_chan[e.channel].append(e)
            by_file_chan[(e.source, e.channel)].append(e)

        channels = []
        for ch, evs in by_chan.items():
            channels.append({
                "channel": ch, "kind": channel_kind(ch), "events": len(evs),
                "start": iso(evs[0].time), "end": iso(evs[-1].time),
                "start_ts": evs[0].ts, "end_ts": evs[-1].ts,
            })
        channels.sort(key=lambda c: ({"system": 0, "application": 1, "storport": 2}.get(c["kind"], 3), c["channel"]))
        self.channels = channels

        gaps, clock_back = [], []
        for (src, ch), evs in by_file_chan.items():
            withrid = sorted((e for e in evs if e.rid is not None), key=lambda e: e.rid)
            for a, b in zip(withrid, withrid[1:]):
                if b.rid - a.rid > 1:
                    gaps.append({"channel": ch, "source": src, "after_rid": a.rid, "before_rid": b.rid,
                                 "missing": b.rid - a.rid - 1, "start": iso(a.time), "end": iso(b.time),
                                 "start_ts": a.ts, "end_ts": b.ts})
                if b.ts < a.ts - 60:
                    clock_back.append({"channel": ch, "rid": b.rid, "time": iso(b.time),
                                       "back_by_s": round(a.ts - b.ts)})
        self.record_gaps = sorted(gaps, key=lambda g: g["start_ts"])
        # the System log's gaps by start, with the latest end so far: an overlap check reads only the gaps near it
        self.sys_gaps = [g for g in self.record_gaps if channel_kind(g["channel"]) == "system"]
        self.sys_gap_starts = [g["start_ts"] for g in self.sys_gaps]
        self.sys_gap_reach, far = [], float("-inf")
        for g in self.sys_gaps:
            far = max(far, g["end_ts"])
            self.sys_gap_reach.append(far)

        clears = [{"time": iso(e.time), "channel": e.channel, "idx": e.idx, "eid": e.eid,
                   "detail": e.data.get("Channel") or e.data.get("SubjectUserName") or ""}
                  for e in self.events if e.signal == "LOG_CLEARED"]

        kinds = {c["kind"] for c in channels}
        missing = [name for name, kind in self.cfg["expected_channels"].items() if kind not in kinds]
        # Windows logs far more information than errors: a System log with none is an export of the errors only
        system = [e for ch, evs in by_chan.items() if channel_kind(ch) == "system" for e in evs]
        filtered = bool(system) and not any(e.level in (0, 4, 5) for e in system)
        self.integrity_out = {
            "record_gaps": self.record_gaps, "clears": clears, "clock_backwards": clock_back,
            "missing_channels": missing, "filtered": filtered, "time_changes": [], "unexplained_gaps": [],
            "unreadable_files": [s for s in self.sources if s.get("error")],
            "cut_files": [s for s in self.sources if s.get("cut")],
            "duplicates": self.prep.get("duplicates", 0),
            "other_computers": self.prep.get("other_computers", []),
            "renamed": self.prep.get("renamed", []),
            "time_fixes": [{**x, "delta": ("+" if x["delta_s"] > 0 else "-") + _fmt_dur(abs(x["delta_s"]))}
                           for x in self.prep.get("time_fixes", [])],
        }

    def _covered(self, kind: str, t0: float, t1: float) -> bool:
        return any(c["kind"] == kind and c["start_ts"] <= t1 and c["end_ts"] >= t0 for c in self.channels)

    def _gap_overlaps(self, t0: float, t1: float) -> List[dict]:
        """System-log record gaps that overlap t0 .. t1, in time order."""
        out, i = [], bisect.bisect_right(self.sys_gap_starts, t1) - 1
        while i >= 0 and self.sys_gap_reach[i] >= t0:   # no gap before i reaches t0 once the latest end so far does not
            if self.sys_gaps[i]["end_ts"] >= t0:
                out.append(self.sys_gaps[i])
            i -= 1
        return out[::-1]

    # ------------------------------------------------------------------ 3. boots
    def find_boots(self):
        """Boot markers make one boot while they follow each other with nothing of a running session between them:
        each marker once, no stop, shutdown or sleep event in between, and no later than boot_cluster_max_s after the
        first. A slow boot, whose 6005 comes minutes after its 12, stays one boot.

        A start from Fast Startup is a boot too: the user shut the PC down and turned it on again, though Windows' core
        only woke from its hibernation file (Kernel-Boot 27 type 1, or 107 / Power-Troubleshooter 1 with target state 6).
        A resume from hibernate (27 type 2) is not: it ends a sleep."""
        cap = self.s.get("boot_cluster_max_s", self.s["boot_cluster_s"])
        clusters, last_break = [], -1
        awaited, came_on = set(), None      # after a Fast Startup shutdown: the resume and the report of the start after it
        self.hib_resumes = []
        for e in self.events:
            sig = e.signal
            if awaited and came_on is not None and e.ts - came_on > self.s["pt1_merge_s"]:
                awaited = set()
            if FAST_TWIN.get(sig) in awaited and _int(e.data.get("TargetState")) is None:
                sig = e.signal = FAST_TWIN[sig]   # a "resume" with no target state right after one is that start
            if sig in BREAK_SIGNALS:
                last_break = e.idx
                awaited, came_on = (set(FAST_BOOT) if sig == "FAST_STOP" else set()), None
                continue
            if awaited and sig in BOOT_SIGNALS:
                awaited.discard(sig)
                came_on = came_on or e.ts
            if sig not in BOOT_SIGNALS:
                continue
            if sig == "BOOT_TYPE" and _int(e.data.get("BootType")) == 2:
                self.hib_resumes.append({"start_ts": e.ts, "events": [e]})
                continue
            c = clusters[-1] if clusters else None
            # 12 is the first thing a full boot logs: one that comes well after other markers starts the next boot
            if c and sig not in c["signals"] and e.ts - c["start_ts"] <= cap and last_break < c["last_idx"] \
                    and not (sig == "BOOT_OS_START" and e.ts - c["last_ts"] > 60):
                c["events"].append(e)
                c["signals"].add(sig)
                c["last_idx"], c["last_ts"] = e.idx, e.ts
            else:
                clusters.append({"start_ts": e.ts, "events": [e], "signals": {sig}, "last_idx": e.idx, "last_ts": e.ts})
        self.uptimes = [(e, up) for e in self.events if e.signal == "UPTIME"
                        for up in (_int(e.data.get("param5")),) if up is not None and 0 <= up < 10 * 366 * 86400]
        boots, self.log_restarts = [], []
        for c in clusters:
            bt = next((_int(e.data.get("BootType")) for e in c["events"] if e.signal == "BOOT_TYPE"), None)
            c.update(boot_type=bt, orphan=False,
                     fast=bt == 1 or (bt is None and bool(c["signals"] & FAST_BOOT) and "BOOT_OS_START" not in c["signals"]))
            if not (c["fast"] or bt == 0 or c["signals"] & {"BOOT_OS_START", "BOOT_LOG_START"}):
                continue
            if boots and self._only_the_log_restarted(c, boots[-1]):
                continue
            if "BOOT_OS_START" not in c["signals"]:   # its first marker need not be its first event
                c["start_ts"] = self._by_uptime(c, self._after_silence(c["events"][0]))
            boots.append(c)
        boots += self._boots_from_reports(boots)
        boots = sorted(boots + self._boots_from_stops(boots), key=lambda c: c["start_ts"])
        for c in boots:
            c["start"] = datetime.fromtimestamp(c["start_ts"], timezone.utc)
        self.boots = boots
        self.boot_ts = [b["start_ts"] for b in boots]

    def _after_silence(self, marker: Event) -> float:
        """When the boot that logs this marker began: at the first event after the longest silence in the two minutes
        before it (the PC was off), or at the marker itself. Never before a stop event: that one ended the session."""
        i, longest, start = marker.idx, 5.0, marker.ts
        while i > 0:
            gap = self.times[i] - self.times[i - 1]
            if gap >= longest:
                longest, start = gap, self.times[i]
            i -= 1
            if marker.ts - self.times[i] > 120 or self.events[i].signal in BREAK_SIGNALS:
                break
        return start

    def _by_uptime(self, c: dict, start: float) -> float:
        """The event log can start minutes after Windows. When its own events (6005, 6009) are all there is of a start,
        Windows' uptime counter (6013), read with them, says when Windows started: the first event from then on is the
        start's first - unless a stop event lies in between. Without it, 41 does: an unclean end is reported by 41 and 6008
        both, so a 41 before them and a 6008 with no 41 after them are of one start."""
        if c["signals"] - {"BOOT_LOG_START", "BOOT_OS_VERSION"}:
            return start
        first, last = c["events"][0].idx, c["events"][-1].idx
        said = next((e.ts - up for e, up in self.uptimes if 0 <= e.ts - c["last_ts"] <= 120), None)
        if said is None:
            near = [e.signal for e in self.events[last:bisect.bisect_right(self.times, c["last_ts"] + self.s["boot_window_s"])]]
            i = next((i for i in range(first - 1, bisect.bisect_left(self.times, start - self.s["boot_window_s"]) - 1, -1)
                      if self.events[i].signal == "KP_UNEXPECTED"), None)
            if i is None or "UNEXPECTED_PREV" not in near or "KP_UNEXPECTED" in near:
                return start
            said = self._after_silence(self.events[i])
        if not 5 < start - said <= self.s["boot_cluster_max_s"]:
            return start
        i = bisect.bisect_left(self.times, said - 3)
        return start if any(e.signal in BREAK_SIGNALS for e in self.events[i:first]) else min(start, self.times[i])

    def _only_the_log_restarted(self, c: dict, before: dict) -> bool:
        """6005 with nothing else of a boot, while Windows' uptime counter (6013) says the PC has been up since the boot
        before it: the event log service was restarted, not the PC. Its 6006 is then no stop event either."""
        if c["signals"] - {"BOOT_LOG_START", "BOOT_OS_VERSION"}:
            return False
        tol = self.s["uptime_tolerance_s"]
        if not any(0 <= e.ts - c["start_ts"] <= 120 and abs(e.ts - up - before["start_ts"]) <= tol for e, up in self.uptimes):
            return False
        i = c["events"][0].idx - 1
        while i >= 0 and c["start_ts"] - self.times[i] <= 600:
            if self.events[i].signal == "LOG_STOP":
                self.events[i].signal = None
                break
            i -= 1
        self.log_restarts.append(iso(c["events"][0].time))
        return True

    def _boots_from_reports(self, boots: List[dict]) -> List[dict]:
        """Windows writes 41 and 6008 only right after a start. One with no boot found before it shows a start whose own
        events are not in these logs - lost, or left out of a filtered export: no unclean shutdown goes missing."""
        starts, used, out = [b["start_ts"] for b in boots], set(), []
        for e in self.events:
            if e.signal not in ("KP_UNEXPECTED", "UNEXPECTED_PREV"):
                continue
            j = bisect.bisect_right(starts, e.ts) - 1
            if j >= 0 and e.ts - starts[j] <= self.s["boot_window_s"] and (j, e.signal) not in used:
                used.add((j, e.signal))
                continue
            c = out[-1] if out else None
            if c and e.signal not in c["signals"] and e.ts - c["last_ts"] <= self.s["boot_window_s"]:
                c["events"].append(e)
                c["signals"].add(e.signal)
                c["last_ts"] = e.ts
            else:
                out.append({"events": [e], "signals": {e.signal}, "last_ts": e.ts, "boot_type": None, "fast": False})
        for c in out:
            c["start_ts"] = self._after_silence(c["events"][0])
            c["orphan"] = f"Windows logs {_and(sorted(str(e.eid) for e in c['events']))} right after one"
        return out

    def _boots_from_stops(self, boots: List[dict]) -> List[dict]:
        """Once Windows has stopped (13), or saved itself for Fast Startup (42), nothing runs: whatever is logged after that
        shows it was started again, even when that start left none of its own events."""
        boots = sorted(boots, key=lambda b: b["start_ts"])
        starts, out, inf = [b["start_ts"] for b in boots], [], float("inf")
        stops = [e for e in self.events if e.signal in ("OS_STOP", "FAST_STOP")]
        for e, following in zip(stops, stops[1:] + [None]):
            j, quiet = bisect.bisect_right(starts, e.ts), 15 if e.signal == "FAST_STOP" else 5
            nxt = boots[j] if j < len(boots) else None
            end = min(nxt["start_ts"] if nxt else inf, following.ts if following else inf)
            i = e.idx + 1
            while i < len(self.times) and self.times[i] < end and self.times[i] - self.times[i - 1] < quiet:
                i += 1
            if i == len(self.times) or self.times[i] >= end:
                continue
            start = self.times[i]
            # a Fast Startup never follows a full stop: with one between them, a start of its own is missing
            own = nxt and nxt["fast"] and e.signal == "OS_STOP"
            if nxt and end == nxt["start_ts"] and end - start <= self.s["boot_cluster_max_s"] and not own:
                if "BOOT_OS_START" not in nxt["signals"]:
                    nxt["start_ts"] = start          # the same start: its first markers are missing
                continue                             # a stray event or two before a start that did log its 12
            out.append({"start_ts": start, "events": [], "signals": set(), "boot_type": None, "fast": False,
                        "orphan": f"Windows had stopped ({e.eid}) and was logging again later"})
        return out

    def _session_of(self, ts: float) -> int:
        """-1 = before first boot in the log."""
        return bisect.bisect_right(self.boot_ts, ts) - 1

    # ------------------------------------------------------------------ 4/6. sessions + sleep
    def build_sessions(self):
        sessions: Dict[int, List[Event]] = defaultdict(list)
        for e in self.events:
            sessions[self._session_of(e.ts)].append(e)
        self.session_events = sessions
        self.sessions = []
        for k in sorted(sessions):
            evs = sessions[k]
            b = self.boots[k] if k >= 0 else None
            self.sessions.append({
                "id": k, "start": iso(b["start"] if b else evs[0].time), "end": iso(evs[-1].time),
                "start_ts": b["start_ts"] if b else evs[0].ts, "end_ts": evs[-1].ts,
                "partial_start": b is None,
                "boot_type": BOOT_TYPE_NAMES.get(b["boot_type"]) if b else None,
                "events": len(evs),
            })

    # ------------------------------------------------------------------ which drive?
    def _vendor(self, data: dict) -> Tuple[Optional[str], str]:
        """Vendor named anywhere in the event -> (vendor, how: name / VEN_xxxx / model)."""
        vals = [str(v) for v in (data or {}).values() if str(v).strip()]
        if not vals:
            return None, ""
        blob = "\n".join(vals)
        pci = {m.upper() for m in _PCI_VEN.findall(blob)}
        pci |= {f"{n:04X}" for k, v in data.items() if str(k).lower() == "vendorid" for n in (codes.number(v),) if n is not None}
        models = [str(v) for k, v in data.items() if any(h in str(k).lower() for h in ("model", "product", "friendly"))]
        for name, names, ids, mrx in self.vendors:
            if any(rx.search(blob) for rx in names):
                return name, "name"
            if pci & ids:
                return name, f"VEN_{sorted(pci & ids)[0]}"
            if any(rx.search(m) for rx in mrx for m in models):
                return name, "model"
        return None, ""

    def _identity(self, data: dict) -> Optional[dict]:
        """The drive an event names itself (Storport / Partition fields, PCI vendor ID), or None."""
        lk = {str(k).lower(): str(v).strip() for k, v in (data or {}).items() if str(v).strip()}

        def pick(*keys):
            return next((lk[k] for k in keys if k in lk), "")

        model, maker = pick("model", "modelnumber", "productid", "product", "friendlyname"), pick("vendorid", "manufacturer", "vendor")
        if maker.upper() in GENERIC_VENDOR_IDS or codes.number(maker) is not None:      # a number: the PCI vendor of a hardware error,
            maker = ""                                                                  # mostly Intel's or AMD's own port, and no drive's name
        if model and maker and maker.lower() not in model.lower():
            model = f"{maker} {model}"
        serial = pick("serialnumber", "serial")
        vendor, how = self._vendor(data)
        if not (model or maker or _serial(serial) or vendor):
            return None
        return {"vendor": vendor, "how": how, "model": model or maker, "serial": serial,
                "fw": pick("revision", "productrevision", "firmwarerevision", "firmware"),
                "disk": _int(pick("disknumber")), "bus": _int(pick("bustype"))}

    def _add_drive(self, ident: dict, ts: float, inventory: bool) -> dict:
        for d in self.drives:
            if _same_drive(d, ident):
                break
        else:
            d = {"vendor": None, "model": "", "serial": "", "fw": "", "bus": None, "disks": set(),
                 "first_ts": ts, "from_inventory": False}
            self.drives.append(d)
        d["vendor"] = d["vendor"] or ident["vendor"]
        if len(ident["model"]) > len(d["model"]):
            d["model"] = ident["model"]
        for k in ("serial", "fw", "bus"):
            d[k] = d[k] or ident[k]
        d["from_inventory"] |= inventory
        if inventory and ident["disk"] is not None:
            d["disks"].add(ident["disk"])
        return d

    def _disk_number(self, data: dict) -> Optional[int]:
        for k, v in (data or {}).items():
            if str(k).lower() == "disknumber" and _int(v) is not None:
                return _int(v)
        for v in (data or {}).values():
            m = _HARDDISK.search(str(v))
            if m:
                return int(m.group(1))
        return None

    def _index_inventory(self):
        """The inventory records by boot and by disk number, so each lookup reads only its own few."""
        self.inv_by = defaultdict(list)        # (disk number, boot session) -> records, in time order
        self.inv_disk = defaultdict(dict)      # disk number -> drives seen with it
        self.inv_session = defaultdict(list)   # boot session -> records
        for r in self.inv_recs:
            self.inv_by[(r["disk"], r["session"])].append(r)
            self.inv_disk[r["disk"]][id(r["drive"])] = r["drive"]
            self.inv_session[r["session"]].append(r)
        self._in_boot = {}

    def _disk_at(self, n: int, ts: float, k: int) -> Optional[dict]:
        """Drive that had disk number n at time ts: the inventory of that boot, else an unambiguous one."""
        same = self.inv_by.get((n, k))
        if same:
            i = bisect.bisect_right([r["ts"] for r in same], ts)
            return (same[i - 1] if i else same[0])["drive"]
        drives = self.inv_disk.get(n, {})
        return next(iter(drives.values())) if len(drives) == 1 else None

    def _drives_in(self, k: int) -> Tuple[List[dict], bool]:
        """Drives present in boot session k (from its boot-time inventory), else every drive in the logs."""
        if k not in self._in_boot:
            recs = self.inv_session.get(k, [])
            if k >= 0 and any(r["ts"] - self.boot_ts[k] <= self.s["boot_cluster_s"] for r in recs):
                self._in_boot[k] = (list({id(r["drive"]): r["drive"] for r in recs}.values()), True)
            else:
                self._in_boot[k] = (self.drives, False)
        return self._in_boot[k]

    def identify(self):
        """Tie every storage event to a drive and flag the highlighted vendor's drives.

        named    - the event itself names the drive (Storport VendorId / ProductId / SerialNumber,
                   Partition Model, PCI VEN_xxxx)                                         -> sure
        disk     - it names \\Device\\HarddiskN, and the Partition inventory of that boot
                   says which drive was disk N                                           -> sure
        only     - it names no drive, but only one drive is in that boot (or in the logs)
                   and the event does not point at another disk number                    -> probably
        WHEA (platform) events are never guessed: their PCIe device may be anything.
        """
        self.drives, self.inv_recs = [], []
        named = {}
        for e in self.storage:
            ident = self._identity(e.data)
            if not ident:
                continue
            named[e.idx] = ident
            if ident["model"] or _serial(ident["serial"]):
                inv = e.storage["label"] == "Disk inventory"
                ident["drive"] = self._add_drive(ident, e.ts, inv)
                if inv:
                    self.inv_recs.append({"ts": e.ts, "session": self._session_of(e.ts), "disk": ident["disk"],
                                          "drive": ident["drive"]})
        self._index_inventory()
        disks = {n for e in self.storage for n in (self._disk_number(e.data),) if n is not None and not e.data.get("SerialNumber")}
        models = Counter(d["model"] for d in self.drives)
        for e in self.storage:
            ident, n, sure, basis, dev = named.get(e.idx), None, True, "", None
            if ident:
                dev = ident.get("drive") or ident
                basis = f"PCI device {ident['how']} in the event" if ident["how"].startswith("VEN_") and "drive" not in ident \
                    else "named in the event"
            else:
                k = self._session_of(e.ts)
                n = self._disk_number(e.data)
                if n is not None:
                    dev = self._disk_at(n, e.ts, k)
                    basis = f"Disk {n} in the Partition inventory"
                if dev is None and not self._is_platform(e):
                    cands, this_boot = self._drives_in(k)
                    only = cands[0] if len(cands) == 1 else None
                    if only and not this_boot and disks - (only["disks"] or {0}):
                        only = None         # no inventory for this boot, and the logs name another disk: it is not the only one
                    if only and (n is None or (n in only["disks"] if only["disks"] else n == 0)):
                        dev, sure = only, False
                        basis = "only drive in this boot" if this_boot else "only drive in these logs"
            if dev is None:
                e.storage["device"] = {"hl": "", "name": f"Disk {n}" if n is not None else "", "vendor": None,
                                       "sure": False, "basis": "not identified" + (
                                           "" if n is None else f" - Disk {n} is not in the Partition inventory" if self.inv_recs else
                                           f" - only the Partition log says which drive Disk {n} is")}
                continue
            vendor = dev.get("vendor")
            hl = ("yes" if sure else "probably") if vendor and vendor == self.hl_vendor else "no"
            e.storage["device"] = {"hl": hl, "name": dev.get("model") or vendor or "", "vendor": vendor,
                                   "serial": dev.get("serial") or "", "sure": sure, "basis": basis,
                                   "twin": models[dev.get("model")] > 1}     # another drive has the same name

    def _ev(self, e: Event, note: str = "") -> dict:
        return {"signal": e.signal, "label": self.labels.get(e.signal, f"{e.provider} {e.eid}"),
                "eid": e.eid, "provider": e.provider, "time": iso(e.time), "idx": e.idx, "note": note}

    def find_sleeps(self):
        s = self.s
        out = []
        hib_by_session = defaultdict(list)
        for c in self.hib_resumes:
            hib_by_session[self._session_of(c["start_ts"])].append(c["events"][0])
        for k, evs in self.session_events.items():
            stream = [e for e in evs if e.signal in ("SLEEP_ENTER", "SLEEP_RESUME", "SLEEP_REPORT", "MS_ENTER", "MS_EXIT")]
            stream += hib_by_session.get(k, [])
            stream.sort(key=lambda e: e.idx)
            eps: List[dict] = []
            open_ep: Optional[dict] = None

            def new_ep(kind, start_e=None, start_ts=None):
                return {"kind": kind, "session": k, "start_ts": start_e.ts if start_e else start_ts,
                        "end_ts": None, "found": [], "flags": [], "wake_source": None, "target": None,
                        "_sig": set(), "_from": start_e}

            for e in stream:
                sig = e.signal
                if sig in ("SLEEP_ENTER", "MS_ENTER"):
                    kind = "modern_standby" if sig == "MS_ENTER" else "sleep"
                    tgt = _int(e.data.get("TargetState"))
                    if open_ep and e.ts - open_ep["start_ts"] <= 10:
                        open_ep["found"].append(self._ev(e))
                        open_ep["_sig"].add(sig)
                        if sig == "SLEEP_ENTER" and tgt == 5:
                            open_ep["kind"] = "hibernate"
                        continue
                    if open_ep and open_ep["kind"] == "modern_standby" and sig == "SLEEP_ENTER":
                        # still away: Windows moved the PC from Modern Standby into hibernate (or sleep) meanwhile
                        open_ep["kind"] = "hibernate" if tgt == 5 else "sleep"
                        open_ep["from_standby"] = True
                        open_ep["found"].append(self._ev(e, f"TargetState={e.data.get('TargetState', '?')}"))
                        open_ep["_sig"].add(sig)
                        open_ep["_from"] = e
                        continue
                    if open_ep:
                        open_ep["end_ts"] = self._woke_at(evs, open_ep, e.ts)
                        open_ep["cut"] = "next sleep" if open_ep["end_ts"] is None else None
                        eps.append(open_ep)
                    open_ep = new_ep(kind, e)
                    if tgt == 5:
                        open_ep["kind"] = "hibernate"
                    open_ep["target"] = tgt
                    open_ep["found"].append(self._ev(e, f"TargetState={e.data.get('TargetState', '?')}"
                                                     if sig == "SLEEP_ENTER" else ""))
                    open_ep["_sig"].add(sig)
                elif sig in ("SLEEP_RESUME", "MS_EXIT", "BOOT_TYPE"):
                    note = "Kernel-Boot 27 BootType=2 (resume from hibernate)" if sig == "BOOT_TYPE" else ""
                    last = eps[-1] if eps else None
                    if open_ep is None and last and last["end_ts"] and e.ts - last["end_ts"] <= 60 and sig not in last["_sig"]:
                        last["found"].append(self._ev(e, note))   # the same wake, logged by a second event
                        last["_sig"].add(sig)
                        if sig == "BOOT_TYPE":
                            last["kind"] = "hibernate"
                        continue
                    if open_ep is None:
                        kind = "modern_standby" if sig == "MS_EXIT" else "hibernate" if sig == "BOOT_TYPE" else "sleep"
                        open_ep = new_ep(kind, start_ts=None)
                    if sig == "BOOT_TYPE" or _int(e.data.get("TargetState")) == 5:
                        open_ep["kind"] = "hibernate"
                    open_ep["end_ts"] = e.ts
                    open_ep["found"].append(self._ev(e, note))
                    open_ep["_sig"].add(sig)
                    eps.append(open_ep)
                    open_ep = None
                elif sig == "SLEEP_REPORT":
                    st, wt = _try_time(e.data.get("SleepTime")), _try_time(e.data.get("WakeTime"))
                    src = e.data.get("WakeSourceText") or None
                    tgt = _int(e.data.get("TargetState"))
                    note = f"Sleep {iso(st) or '?'} -> wake {iso(wt) or '?'}" + (f", wake source: {src}" if src else "")
                    target = None
                    last = eps[-1] if eps else None
                    if open_ep is not None:
                        target = open_ep
                        target["end_ts"] = wt.timestamp() if wt else e.ts
                        eps.append(open_ep)
                        open_ep = None
                    elif last and last["end_ts"] and abs(e.ts - last["end_ts"]) <= s["pt1_merge_s"] \
                            and "SLEEP_REPORT" not in last["_sig"]:
                        target = last
                    else:
                        target = new_ep("sleep", start_ts=st.timestamp() if st else None)
                        target["end_ts"] = wt.timestamp() if wt else e.ts
                        eps.append(target)
                    if target["start_ts"] is None and st:
                        target["start_ts"] = st.timestamp()
                    if tgt == 5:
                        target["kind"] = "hibernate"
                    target["wake_source"] = src
                    target["found"].append(self._ev(e, note))
                    target["_sig"].add(sig)
            if open_ep:
                open_ep["end_ts"] = self._woke_at(evs, open_ep, float("inf"))
                if open_ep["end_ts"] is None:      # a PC that was shut down after that had woken: when, is not known
                    down = any(e.signal in CLEAN_SIGNALS and e.signal != "USER_LOGOFF" and e.ts > open_ep["start_ts"] + 10 for e in evs)
                    open_ep["cut" if down else "open"] = "shutdown that followed" if down else True
                eps.append(open_ep)
            out.extend(eps)

        sleeps = []
        for ep in out:
            sigs, start_ts, end_ts = ep.pop("_sig"), ep["start_ts"], ep["end_ts"]
            score = self._sleep_score(ep, sigs)
            expected = ["MS_ENTER", "MS_EXIT"] if ep["kind"] == "modern_standby" else ["SLEEP_ENTER", "SLEEP_RESUME"]
            if ep.get("from_standby"):
                expected = ["MS_ENTER", "SLEEP_ENTER", "SLEEP_RESUME"]
            missing = [self.labels[x] for x in expected if x not in sigs
                       and not (x == "SLEEP_RESUME" and sigs & {"BOOT_TYPE", "MS_EXIT"})]
            sub = {"sleep": "Sleep (S3)", "hibernate": "Hibernate (S4)", "modern_standby": "Modern Standby"}[ep["kind"]]
            if ep.get("from_standby"):
                sub = "Modern Standby, then " + sub[0].lower() + sub[1:]
            sleeps.append({
                "type": "sleep", "kind": ep["kind"], "subtype": sub, "session": ep["session"],
                "time": iso(datetime.fromtimestamp(start_ts, timezone.utc)) if start_ts else None,
                "end": iso(datetime.fromtimestamp(end_ts, timezone.utc)) if end_ts else None,
                "time_ts": start_ts if start_ts else end_ts, "start_ts": start_ts, "end_ts": end_ts,
                "duration_s": round(end_ts - start_ts) if start_ts and end_ts else None,
                "duration": _fmt_dur(end_ts - start_ts) if start_ts and end_ts else "?",
                "wake_source": ep["wake_source"], "open": bool(ep.get("open")),
                "evidence_found": ep["found"], "evidence_missing": missing, "flags": ep["flags"], **score,
            })
        self.sleeps = sorted(sleeps, key=lambda x: x["time_ts"] or 0)

    def _woke_at(self, evs: List[Event], ep: dict, until: float) -> Optional[float]:
        """The wake of a sleep that logged none: nothing runs in S3 or S4, so anything logged later in the session shows the
        PC was awake again - from the first event after the longest silence. None: nothing was logged after it went to
        sleep, or it was in Modern Standby, where Windows keeps logging."""
        start = ep.get("_from")
        if start is None or ep["kind"] == "modern_standby":
            return None
        times = self.times[start.idx:min(evs[-1].idx + 1, bisect.bisect_left(self.times, until))]
        if len(times) < 2 or times[-1] - start.ts <= 120:      # what is logged on the way down is no sign of a wake
            return None
        gap, i = max((b - a, i) for i, (a, b) in enumerate(zip(times, times[1:])))
        if gap < 30:
            return None
        ep["guessed_wake"] = True
        return times[i + 1]

    def _sleep_score(self, ep: dict, sigs: set) -> dict:
        """How sure a sleep is: its start and its wake, each logged or not (lens/confidence.py)."""
        sc = Score(self.cfg)
        start, end = ep["start_ts"], ep["end_ts"]
        entry, wake = sigs & {"SLEEP_ENTER", "MS_ENTER"}, sigs & {"SLEEP_RESUME", "MS_EXIT", "BOOT_TYPE"}
        report = "SLEEP_REPORT" in sigs
        if not entry:
            sc.off("sleep_entry_missing" if report and start else "sleep_start_unknown")
        if ep.get("open"):
            sc.off("never_woke")
        elif ep.get("cut"):
            sc.off("wake_before_next", next=ep["cut"])
        elif ep.get("guessed_wake"):
            sc.off("wake_guessed", gap=_fmt_dur(end - start))
        elif not wake:
            sc.off("wake_missing")
        if start and end and end < start:
            sc.off("clock_moved")
        ids = {"SLEEP_ENTER": "42", "MS_ENTER": "506", "SLEEP_RESUME": "107", "MS_EXIT": "507", "BOOT_TYPE": "Kernel-Boot 27",
               "SLEEP_REPORT": "Power-Troubleshooter 1"}
        named = lambda xs: ", ".join(ids[x] for x in ids if x in xs)   # noqa: E731
        seen = [f"{what} ({named(xs)})" for what, xs in (("its start", entry), ("its wake", wake),
                                                        ("the wake report", {"SLEEP_REPORT"} if report else set())) if xs]
        return sc.result("Windows logged " + (", ".join(seen[:-1]) + " and " + seen[-1] if len(seen) > 1 else seen[0]) + ".")

    # ------------------------------------------------------------------ 5. classify boundaries
    def _shutdown_kind_from_1074(self, e: Event) -> Optional[str]:
        """Restart or shutdown, from the words of 1074's shutdown type (param5) - and nowhere else: a process named
        shutdown.exe or a comment saying "restart" is not the type."""
        t5 = (e.data.get("param5") or "").strip().lower()
        if not t5:
            return None
        for w in self.cfg["restart_words"]:
            if w in t5:
                return "restart"
        for w in self.cfg["poweroff_words"]:
            if w in t5:
                return "shutdown"
        return None

    def _learn_actions(self) -> Tuple[Dict[int, tuple], set]:
        """What Kernel-Power 109's ShutdownActionType means on this PC, from the stops of this log whose request (1074) says
        restart or shutdown in words -> ({action: (kind, stops that agree, stops)}, actions that mean both here). An action
        counts as known once at least 3 stops have it and 9 of 10 of them agree."""
        seen, req = defaultdict(Counter), None
        for e in self.events:
            if e.signal in BOOT_SIGNALS:
                req = None
            elif e.signal == "SHUTDOWN_REQUEST":
                req = e
            elif e.signal == "KP_SHUTDOWN_INIT" and req is not None:
                action, kind = _int(e.data.get("ShutdownActionType")), self._shutdown_kind_from_1074(req)
                if action is not None and kind:
                    seen[action][kind] += 1
        known, mixed = {}, set()
        for action, c in seen.items():
            (kind, n), total = c.most_common(1)[0], sum(c.values())
            if n / total < 0.9:
                mixed.add(action)
            elif total >= 3:
                known[action] = (kind, n, total)
        return known, mixed

    def _kind(self, stop: dict, gap: Optional[float], sc: Score) -> str:
        """Restart or shutdown: the words of the request (1074); else the kernel's own action (109) - checked against this
        log's other stops, or an assumption; else counted by the time it was off, and said to be not logged."""
        req, k109 = stop.get("SHUTDOWN_REQUEST"), stop.get("KP_SHUTDOWN_INIT")
        said = self._shutdown_kind_from_1074(req) if req else None
        action = _int(k109.data.get("ShutdownActionType")) if k109 else None
        known = self.actions.get(action)
        if self.cfg.get("trust_109_action") and action in ACTION_KIND:
            known = (ACTION_KIND[action], 1, 1)
        if said:
            if known and known[0] != said:
                sc.off("kind_conflict", said=said, other=known[0])
            return said
        if known:
            if not self.cfg.get("trust_109_action"):
                sc.off("kind_109_learned", n=f"all {known[2]}" if known[1] == known[2] else f"{known[1]} of {known[2]}")
            return known[0]
        if action in ACTION_KIND and action not in self.actions_mixed:
            sc.off("kind_109_assumed", action=f"{action}, {ACTION_NAMES[action]}")
            return ACTION_KIND[action]
        kind = "restart" if gap is not None and gap <= self.s["restart_gap_s"] else "shutdown"
        clear = kind == "restart" or (gap is not None and gap >= self.s["shutdown_gap_s"])
        word = (req.data.get("param5") or "").strip() if req else ""
        sc.off("kind_gap_clear" if clear else "kind_gap", kind=f"a {kind}", gap=_fmt_dur(gap),
               word=f" (the request, 1074, says “{word[:40]}”, a word LENS does not know)" if word else "")
        return kind

    def _note(self, e: Event) -> str:
        """What a power event says, in short, for the evidence list."""
        d = e.data
        if e.signal == "SHUTDOWN_REQUEST":
            return ", ".join(f"{k}: {d[p]}" for k, p in (("type", "param5"), ("process", "param1"), ("reason", "param3"),
                                                        ("user", "param7")) if d.get(p))
        if e.signal == "KP_UNEXPECTED":
            bc, press = _int(d.get("BugcheckCode"), 0) or 0, pressed_at(d)
            going, status = GOING_TO.get(_int(d.get("SleepInProgress"))), _int(d.get("BootAppStatus"), 0)
            return (f"BugcheckCode=0x{bc:X}, PowerButtonTimestamp={d.get('PowerButtonTimestamp', '?')}"
                    + (f" (last pressed at {iso(datetime.fromtimestamp(press, timezone.utc))})" if press else "")
                    + f", SleepInProgress={d.get('SleepInProgress', '?')}" + (f" ({going})" if going else "")
                    + (f", BootAppStatus=0x{status:X}" if status else "")
                    + "".join(f", {x}={d[x]}" for x in ("LongPowerButtonPressDetected", "ConnectedStandbyInProgress",
                                                       "BugcheckInfoFromEFI", "Checkpoint", "CheckpointStatus")
                              if str(d.get(x) or "").strip()))
        if e.signal == "KP_SHUTDOWN_INIT":
            a = _int(d.get("ShutdownActionType"))
            return f"ShutdownActionType={a} ({ACTION_NAMES.get(a, 'other')})" if a is not None else ""
        if e.signal in ("FAST_STOP", "FAST_RESUME", "FAST_REPORT"):
            return f"TargetState={d.get('TargetState', '?')} (shutdown)"
        if e.signal in ("FAST_FAILED", "HIB_FAILED"):
            return f"status {_status(d)}" if _status(d) else ""
        if e.signal == "UNEXPECTED_PREV":
            t = heartbeat(e)
            return f"Windows was last known running at {iso(datetime.fromtimestamp(t, timezone.utc))}" if t else ""
        if e.signal == "BUGCHECK":
            return d.get("param1", "")
        if e.signal == "BOOT_STATUS":
            return f"LastShutdownGood={d.get('LastShutdownGood', '?')}, LastBootGood={d.get('LastBootGood', '?')}"
        if e.signal == "BOOT_TYPE":
            bt = _int(d.get("BootType"))
            return f"BootType={bt} ({BOOT_TYPE_NAMES.get(bt, '?')})"
        return ""

    def _crash_name(self, bc: Optional[int]) -> str:
        """A crash, named: Windows raises 0x1C8 when the power button is held, and 0xE2 when someone starts a crash on
        purpose - neither is a fault of its own."""
        if bc == 0x1C8:
            return "Power button long-press (crash 0x1C8)"
        if bc == 0xE2:
            return "Crash started by hand (0xE2)"
        return f"Crash (bugcheck 0x{bc:X})" if bc else "Crash (bugcheck)"

    def classify(self):
        """Every boot tells how the session before it ended."""
        self.actions, self.actions_mixed = self._learn_actions()
        asleep = {sl["session"]: sl for sl in self.sleeps if sl["open"]}
        self.transitions = [self._boundary(k, boot, asleep.get(k - 1)) for k, boot in enumerate(self.boots)]

    def _boundary(self, k: int, boot: dict, sleep_open: Optional[dict]) -> dict:
        """How session k-1 ended, and how sure that is: the stop events logged before this boot, and what Windows itself
        reports right after it. An orderly stop and a hard one each have events Windows always writes; the score says
        which of them are there (lens/confidence.py)."""
        s, sc = self.s, Score(self.cfg)
        prev, cur = self.session_events.get(k - 1, []), self.session_events.get(k, [])
        bstart, boot_type, fast = boot["start_ts"], boot["boot_type"], boot["fast"]
        last = prev[-1] if prev else None
        flags: List[dict] = []

        # ---- before it: the stop events, the latest of each
        stop: Dict[str, Event] = {}
        for e in prev:
            if e.signal in CLEAN_SIGNALS and e.ts >= last.ts - s["tail_window_s"]:
                stop[e.signal] = e
        req, late = stop.get("SHUTDOWN_REQUEST"), None
        if req and last.ts - req.ts > s["stale_request_s"] and not any(e.ts >= req.ts for x, e in stop.items() if x != "SHUTDOWN_REQUEST"):
            late = stop.pop("SHUTDOWN_REQUEST")     # asked for, and then nothing of a shutdown while the PC ran on
            flags.append(_flag("info", f"A {self._shutdown_kind_from_1074(late) or 'shutdown'} was asked for (1074) "
                                       f"{_fmt_dur(last.ts - late.ts)} before the end, but the PC kept running: it was cancelled or "
                                       f"blocked"))
        # a Fast Startup's own report (Power-Troubleshooter 1) says when that shutdown was. With records missing before it, that is
        # when the PC went off, and stop events from long before it are of an earlier stop whose start is among the missing records
        saved = next((_try_time(e.data.get("SleepTime")) for e in boot["events"] if e.signal == "FAST_REPORT"), None) if fast else None
        saved = saved.timestamp() if saved and last and last.ts + 60 < saved.timestamp() <= bstart and \
            self._gap_overlaps(last.ts + 0.001, bstart) else None
        for x in [x for x, e in stop.items() if saved and saved - e.ts > s["stale_request_s"]]:
            del stop[x]
        if "SHUTDOWN_REQUEST" in stop:
            self._requests[k] = stop["SHUTDOWN_REQUEST"]
        full_stop = "OS_STOP" in stop and "LOG_STOP" in stop
        stopped = "OS_STOP" in stop or "LOG_STOP" in stop
        started = stopped or any(x in stop for x in ("SHUTDOWN_REQUEST", "KP_SHUTDOWN_INIT", "FAST_STOP"))

        # ---- after it: what Windows reports at the next boot
        hard: Dict[str, Event] = {}
        status = failed = None
        # Windows had no crash dump set up (volmgr 46, 49): a crash would leave no code. Or it failed to write one (161): it had crashed
        no_dump, unsaved = next((e for e in reversed(prev) if e.eid in (46, 49) and e.provider.lower() == "volmgr"), None), False
        for e in cur:
            if e.ts > bstart + s["boot_window_s"]:
                break
            if e.signal in HARD_SIGNALS:
                hard.setdefault(e.signal, e)
            elif e.signal == "BOOT_STATUS":
                status = status or e
            elif e.eid == 161 and e.provider.lower() == "volmgr":
                unsaved = True
            elif e.signal in ("FAST_FAILED", "HIB_FAILED"):
                failed = failed or e
        good = _bool(status.data.get("LastShutdownGood")) if status else None     # Kernel-Boot 20: Windows' own verdict
        reported = "KP_UNEXPECTED" in hard or "UNEXPECTED_PREV" in hard
        # a crash report (1001) is written once the dump is saved, which can be long after the boot. It is about this stop
        # when the boot reports it unclean, or nothing shows an orderly one; after an orderly stop it is an older crash's
        if "BUGCHECK" in hard and not reported and (stopped or fast or "FAST_STOP" in stop):
            hard.pop("BUGCHECK")
            flags.append(_flag("info", "The crash report (1001) after this boot is about an earlier crash: this stop was orderly"))
        elif "BUGCHECK" not in hard and not fast and (reported or not started):
            e = next((e for e in cur if e.signal == "BUGCHECK"), None)
            if e is not None and self._gap_overlaps(bstart, e.ts):      # that crash's own start can be among the missing records
                flags.append(_flag("info", f"A crash report (1001) came {_fmt_dur(e.ts - bstart)} after the boot, with records missing in "
                                           "between: which crash it is about is not in the log"))
            elif e is not None:
                hard["BUGCHECK"] = e
                flags.append(_flag("info", f"Crash report (1001) written {_fmt_dur(e.ts - bstart)} after the boot"))

        # ---- records missing from the System log: where Windows would have written them (after the last event before the
        # boot, or in its first minutes), and anywhere near the end - which matters when a stop event is missing
        system = next((e for e in reversed(prev) if channel_kind(e.channel) == "system"), None)
        system_ends = bool(prev) and system is None
        lost = near = 0
        if system is not None:
            lost = sum(g["missing"] for g in self._gap_overlaps(system.ts + 0.001, bstart + 300))
            near = sum(g["missing"] for g in self._gap_overlaps(system.ts - s["tail_window_s"], bstart + 300))

        f41 = hard["KP_UNEXPECTED"].data if "KP_UNEXPECTED" in hard else {}
        bc = _int(f41.get("BugcheckCode"), 0) or 0
        if not bc and "BUGCHECK" in hard:      # 1001 param1 starts with the code, e.g. "0x0000009f (...)"
            m = re.search(r"0x[0-9a-fA-F]+", hard["BUGCHECK"].data.get("param1", ""))
            bc = int(m.group(0), 16) if m else 0
        crash = "BUGCHECK" in hard or bc != 0 or _bool(f41.get("BugcheckInfoFromEFI")) is True
        # 41 also says what Windows was doing (GOING_TO), and whether the next start tried to go on from a saved state
        fast_down, not_used = _int(f41.get("SleepInProgress")) == 6, _saved_state(failed, f41)
        standby = _bool(f41.get("ConnectedStandbyInProgress"))
        asleep = not fast_down and (_bool(f41.get("SleepInProgress")) is True or standby is True or (
            sleep_open is not None and not (sleep_open["kind"] == "modern_standby" and standby is False)))
        # and when the power button was last pressed. That was a hold that switched the PC off - unless Windows ran on after it, or
        # it only asked for the sleep or the Fast Startup shutdown that followed at once and the PC stayed off: a hold makes Windows
        # begin those too, but then somebody starts the PC again. LongPowerButtonPressDetected: Windows saw that it was held
        alive = heartbeat(hard["UNEXPECTED_PREV"]) if "UNEXPECTED_PREV" in hard else None
        seen = max(last.ts if last else 0, alive or 0)
        press, long_press = pressed_at(f41), _bool(f41.get("LongPowerButtonPressDetected"))
        ran_on = press is not None and seen > press + s["button_hold_s"]
        soon = press is not None and bstart - press < s["back_at_once_s"]
        began = min(e.ts for x, e in stop.items() if x != "USER_LOGOFF") if started else \
            sleep_open["start_ts"] if sleep_open and not fast_down else None      # 41 says shutting down: not an older sleep
        asked = press is not None and (started or asleep or fast_down) and (
            began is None or press <= began + (s["button_hold_s"] if fast_down and not_used else 5))
        pressed = _bool(f41.get("PowerButtonTimestamp")) is True and not ran_on
        held = not ran_on and (long_press is True or (pressed and not (asked and (fast_down or (asleep and not soon)))))

        # Windows closed its log and logged that it stopped, with no 41: a lone 6008 does not make that a hard shutdown
        lone_6008 = set(hard) == {"UNEXPECTED_PREV"} and full_stop and good is not False
        # shut down with Fast Startup, and the next start could not use the saved state: Windows started from scratch and
        # reports 41 / 6008 about the state it lost, not about how the user turned the PC off. Kernel-Boot 29 says so by
        # itself, and so does 41 when Windows was shutting down with Fast Startup: only that leaves a state to start from.
        # Not when the button was pressed right before that start: it may have hung then, and Windows' own word stands
        not_resumed = bool(reported and not crash and not held and not soon and not_used and (fast_down or "FAST_STOP" in stop or (
            failed is not None and failed.signal == "FAST_FAILED" and not stopped and sleep_open is None)))

        t = {"boot_index": k}
        gap = None
        stop_ts = max((e.ts for x, e in stop.items() if x != "USER_LOGOFF" or started), default=None)
        order = sorted((e.ts, e.idx, x) for x, e in stop.items())
        if hard and not lone_6008 and not not_resumed:
            ok = self._ended_hard(t, sc, stop, hard, good, crash, bc, held, asked, soon and _fmt_dur(max(0, bstart - press)), asleep,
                                  sleep_open, failed, fast, fast_down, flags, prev, unsaved and not crash)
            what = "sleep" if asleep else "shutdown"
            if held and not crash and long_press is not True and (asked or long_press is False):
                sc.off("press_or_hold", what=what) if asked and long_press is None else sc.off("press_not_long")
            if ran_on:
                flags.append(_flag("info", f"The power button was last pressed {_fmt_dur(seen - press)} before the end (41), and Windows ran "
                                           f"on after it: that press did not switch the PC off"))
            elif asked and not held and not crash and not (soon and fast_down):
                flags.append(_flag("info", f"The power button was last pressed just as the {what} began (41): that press asked for it, and "
                                           "no later one is recorded" if began else f"The power button was pressed (41). Whether that asked "
                                           f"for the {what} or was a hold that turned the PC off is not logged"))
            if lost:
                sc.off("log_gap_hard", n=lost)
            if no_dump is not None and not crash and not held and not unsaved:
                sc.off("no_dump", seen=f"volmgr {no_dump.eid}")
            expected = ["KP_UNEXPECTED", "UNEXPECTED_PREV"]
        elif fast or started or not_resumed:
            gap = bstart - stop_ts if stop_ts else None
            if good is False and not stopped and not fast and not not_resumed and failed is not None and failed.signal == "FAST_FAILED":
                ok, expected = self._undecided(t, sc, FAST_CUT, "fast_unfinished", seen="Kernel-Boot 29"), ["FAST_STOP", "KP_UNEXPECTED"]
            elif good is False and not stopped and not fast and not not_resumed and "FAST_STOP" not in stop:
                # it was asked to stop, no stop event followed, and the next boot says it never completed
                t.update(type="hard", subtype="Shutdown started but did not complete (hang)")
                sc.off("only_status")
                ok = "The next boot says the last shutdown did not complete (Kernel-Boot 20), and no stop event (13, 6006) was logged."
                expected = ["OS_STOP", "LOG_STOP", "KP_UNEXPECTED", "UNEXPECTED_PREV"]
            else:
                ok = self._ended_orderly(t, sc, stop, gap, boot, good, full_stop, lone_6008, not_resumed, not_used, fast_down, flags)
                if not_resumed and pressed and long_press is None:
                    sc.off("press_or_hold", what="shutdown")
                if not_resumed and seen and bstart - seen < s["back_at_once_s"]:
                    sc.off("back_at_once", gap=_fmt_dur(max(0, bstart - seen)))
                expected = ["FAST_STOP"] if fast or not_resumed or "FAST_STOP" in stop else ["SHUTDOWN_REQUEST", "OS_STOP", "LOG_STOP"]
            if system_ends:
                sc.off("system_ends_early")
            elif near and sc.why:
                sc.off("log_gap", n=near)
            if sleep_open:
                flags.append(_flag("info", "A sleep without a logged wake came before this shutdown"))
        else:
            ok, expected = self._ended_silent(t, sc, prev, stop, good, failed, lost, system_ends, sleep_open), \
                ["SHUTDOWN_REQUEST", "OS_STOP", "LOG_STOP", "KP_UNEXPECTED", "UNEXPECTED_PREV"]
        if t["type"] == "hard" and set(hard) == {"UNEXPECTED_PREV"} and lost:
            ok = self._undecided(t, sc, "Log gap at boundary", "only_6008_gap", n=lost)
        elif t["type"] == "hard" and held and long_press is not True and not crash and lost:
            ok = self._undecided(t, sc, "Log gap at boundary", "press_gap", n=lost)
        elif t["type"] == "hard" and full_stop and near and "UNEXPECTED_PREV" not in hard and not crash:
            ok = self._undecided(t, sc, "Log gap at boundary", "stopped_gap", n=near)
        elif t["type"] == "hard" and not set(hard) - {"UNEXPECTED_PREV"} and not stopped and (stop or (
                failed is not None and failed.signal == "FAST_FAILED")):
            seen = _and([f"{STOP_WORDS[x]} ({stop[x].eid})" for x in STOP_WORDS if x in stop] or ["the next start tried a Fast Startup (29)"])
            ok = self._undecided(t, sc, NOT_LOGGED if set(stop) == {"USER_LOGOFF"} else ENDS_UNLOGGED, "no_41_down", seen=seen[0].upper() + seen[1:])
        if t["type"] == "restart" and near and any(w["key"] == "restart_late" for w in sc.why):
            ok = self._undecided(t, sc, "Log gap at boundary", "restart_gap", n=near, gap=_fmt_dur(gap))
        if boot["orphan"] and t["type"] != "unknown":
            sc.off("boot_not_logged", seen=boot["orphan"])
        self._check_uptime(boot, k, sc)

        found = [self._ev(e, self._note(e)) for e in list(stop.values()) + list(hard.values()) + [
            x for x in (late, status, failed) if x is not None] + [e for e in boot["events"] if e.signal not in hard]]
        found.sort(key=lambda x: x["idx"])
        # when it went off: the last event - or later, when 6008 says Windows was still running then
        off_ts, basis = (last.ts, "last_event") if last else (None, "")
        if alive is not None and (off_ts is None or alive > off_ts) and alive <= bstart + 60 and t["type"] in ("hard", "unknown"):
            off_ts, basis = min(alive, bstart), "heartbeat"
        elif saved:
            off_ts, basis = saved, "fast_report"
        gap_s = bstart - off_ts if off_ts is not None else None
        t.update({
            "time": _dt(off_ts) if off_ts is not None else iso(boot["start"]),
            "time_ts": off_ts if off_ts is not None else bstart,
            "off_ts": off_ts, "off_basis": basis,
            "heartbeat_ts": alive if alive is not None and alive <= bstart + 60 else None,     # 6008: the last full minute Windows ran
            "last_alive": iso(last.time) if last else None, "last_alive_ts": last.ts if last else None,
            "stop_time": _dt(stop_ts) if stop_ts else None,
            "reached": order[-1][2] if order and started else None,
            "boot_time": iso(boot["start"]), "boot_ts": bstart, "boot_logged": not boot["orphan"],
            "boot_type": BOOT_TYPE_NAMES.get(boot_type) if boot_type is not None else BOOT_TYPE_NAMES[1] if fast else None,
            "gap_s": round(gap_s) if gap_s is not None else None,
            "gap": _fmt_dur(gap_s) if gap_s is not None else "?",
            "bugcheck": bc or None,
            **({"bugcheck_params": codes.bugcheck_params(f41, hard["BUGCHECK"].data.get("param1", "") if "BUGCHECK" in hard else "")}
               if bc else {}),
            "evidence_found": found, "flags": flags,
            "evidence_missing": [self.labels[x] for x in expected if x not in stop and x not in hard],
            **sc.result(ok),
        })
        return t

    @staticmethod
    def _undecided(t: dict, sc: Score, subtype: str, key: str, **v) -> str:
        """The log does not say how it ended: no verdict, and why."""
        t.update(type="unknown", subtype=subtype)
        sc.undecided(key, **v)
        return ""

    def _ended_hard(self, t, sc, stop, hard, good, crash, bc, held, by_press, soon, asleep, sleep_open, failed, fast, fast_down, flags,
                    prev, unsaved) -> str:
        """Windows reports an unclean end: name it, and take the points for what does not fit. -> what shows it."""
        started = any(x in stop for x in ("SHUTDOWN_REQUEST", "KP_SHUTDOWN_INIT", "OS_STOP", "LOG_STOP", "FAST_STOP"))
        req = stop.get("SHUTDOWN_REQUEST")
        asked = (self._shutdown_kind_from_1074(req) if req else None) or "shutdown"
        f41 = hard["KP_UNEXPECTED"].data if "KP_UNEXPECTED" in hard else {}
        not_used = _saved_state(failed, f41)
        hibernated = sleep_open is not None and sleep_open["kind"] == "hibernate" or (
            failed is not None and failed.signal == "HIB_FAILED") or bool(_int(f41.get("SleepInProgress")) == 5 and not_used)
        if unsaved and (held or hibernated or asleep):
            flags.append(_flag("warn", "Windows failed to write a crash dump (volmgr 161), and it only writes one when it crashes: it had crashed "
                                       "before it went off"))
        if crash:
            sub = self._crash_name(bc)
        elif held:   # a shutdown that hung, or a PC that did not wake, ended by holding the button: both are said. Not when
            # that shutdown or sleep only began because the button was pressed (by_press)
            sub = "Power button long-press" + ("" if by_press else f" after a hung {asked}" if started or fast_down else
                                               " - did not wake from sleep" if asleep else "")
        elif hibernated:
            sub = "Did not resume from hibernate"
            if not_used:
                flags.append(_flag("warn", f"Windows could not resume from the hibernation file ({not_used}), so it started "
                                           "from scratch. That file is read back from the system drive"))
        elif asleep:
            sub = SILENT_SLEEP
        elif unsaved:
            sub = NO_CODE
            sc.off("crash_no_code")
        elif "FAST_STOP" in stop or fast_down:
            sub = FAST_CUT
            seen = "42" if "FAST_STOP" in stop else "41, SleepInProgress 6"
            sc.undecided("fast_cut", seen=seen, gap=soon) if soon else sc.undecided("fast_unfinished", seen=seen)
        elif started:
            sub = "Shutdown started but did not complete (hang)"
        else:
            sub = "Power loss / hang / forced reset"
        t.update(type="unknown" if sub == FAST_CUT else "hard", subtype=sub)
        k41, k6008 = "KP_UNEXPECTED" in hard, "UNEXPECTED_PREV" in hard
        says = [x for x, there in (("41 (not shut down cleanly)", k41), ("6008 (unexpected shutdown)", k6008),
                                   ("1001 (crash report)", "BUGCHECK" in hard),
                                   ("Kernel-Boot 20 (last shutdown not completed)", good is False)) if there]
        if not k41:      # 41 says how: a crash and its code, the power button, asleep or not
            sc.off("only_1001" if says == ["1001 (crash report)"] else "no_41_crash" if crash else "no_41")
        elif len(says) == 1:
            sc.off("only_41")
        if "OS_STOP" in stop and "LOG_STOP" in stop:
            sc.off("stopped_first")
        if fast:
            sc.off("fast_conflict")
        elif good is True and not asleep:   # a sleep or hibernate that began in good order before the power went fits
            sc.off("status_good")
        text = f"The next boot reports it: {_and(says)}."
        if started:
            last = max(stop.values(), key=lambda e: (e.ts, e.idx))
            return text + f" The shutdown had got as far as: {self.labels[last.signal]}."
        return text + (" No stop event was logged before it." if prev else "")

    def _ended_orderly(self, t, sc, stop, gap, boot, good, full_stop, lone_6008, not_resumed, not_used, fast_down, flags) -> str:
        """Windows stopped in good order: restart or shutdown, and what is missing. -> what shows it."""
        req, fast, boot_type = stop.get("SHUTDOWN_REQUEST"), boot["fast"], boot["boot_type"]
        asked = self._shutdown_kind_from_1074(req) if req else None
        steps = [text for x, text in (("SHUTDOWN_REQUEST", f"asked for (1074{', ' + asked if asked else ''})"),
                                      ("KP_SHUTDOWN_INIT", "shutdown started by the kernel (109)"),
                                      ("LOG_STOP", "event log closed (6006)"), ("OS_STOP", "Windows stopped (13)"),
                                      ("FAST_STOP", "Windows' core saved for Fast Startup (42)")) if x in stop]
        if fast or not_resumed or "FAST_STOP" in stop:
            t.update(type="shutdown", subtype="Fast Startup (kernel hibernated)" if fast else NOT_A_CRASH if not_resumed
                     else "Fast Startup shutdown")
            if fast:
                if not steps:
                    sc.off("fast_not_logged")
                steps.append("the next start was a Fast Startup" + (" (Kernel-Boot 27)" if boot_type == 1 else ""))
            elif not_resumed or not boot["orphan"]:
                sc.off("fast_not_resumed", why=f" ({not_used})" if not_used else "")
                if not_resumed:
                    if "FAST_STOP" not in stop:
                        sc.off("no_42_fast", seen="Event 41 says that such a shutdown was under way (SleepInProgress 6)." if fast_down else
                               "The next start tried a Fast Startup (Kernel-Boot 29), which only follows such a shutdown.")
                        steps.append("Windows was shutting down with Fast Startup (41)" if fast_down else
                                     "the next start tried a Fast Startup (Kernel-Boot 29)")
                    flags.append(_flag("warn", f"Not a crash: the next start could not use the state Windows had saved ({not_used}), so it "
                                               "started from scratch and logged 41 / 6008 about that. The state is read back from the "
                                               "system drive"))
            if asked == "restart":
                sc.off("restart_then_fast")
            return f"Windows logged a Fast Startup shutdown: {_and(steps)}."
        kind = self._kind(stop, gap, sc)
        t.update(type=kind, subtype=EITHER if any(w["key"] == "kind_gap" for w in sc.why) else "Restart" if kind == "restart"
                 else "Full shutdown" if boot_type == 0 else "Shutdown")
        if not full_stop:
            if "OS_STOP" in stop or "LOG_STOP" in stop:
                sc.off("no_6006" if "OS_STOP" in stop else "no_13")
            else:
                seen = "the request (1074)" if req else "the kernel's event 109"
                if not good:
                    return self._undecided(t, sc, "Shutdown asked for, end not logged" if req else ENDS_UNLOGGED,
                                           "no_stop_events", seen=seen)
                sc.off("no_stop_events_ok")
        if good is False:
            sc.off("status_bad")
        if lone_6008:
            sc.off("only_6008")
        if kind == "restart" and gap is not None and gap > self.s["long_restart_gap_s"] and not boot["orphan"]:
            sc.off("restart_late", gap=_fmt_dur(gap))
        return (f"Windows logged the {'whole stop' if full_stop and req else 'stop'}: {_and(steps)}."
                + ("" if good is False or lone_6008 else " The next boot confirms that it completed (Kernel-Boot 20)." if good
                   else " The next boot reports nothing wrong."))

    def _ended_silent(self, t, sc, prev, stop, good, failed, lost, system_ends, sleep_open) -> str:
        """Nothing shows an orderly stop and the next boot reports none that was unclean: what is left is what is missing."""
        if not prev:
            t.update(type="unknown", subtype="Previous session not in log")
            sc.undecided("log_starts")
        elif good is False and failed is not None and failed.signal == "FAST_FAILED":
            self._undecided(t, sc, FAST_CUT, "fast_unfinished", seen="Kernel-Boot 29")
        elif good is False:
            t.update(type="hard", subtype="Power loss / hang / forced reset" if lost or system_ends else SILENT_END)
            sc.off("only_status")
            if lost:
                sc.off("log_gap_hard", n=lost)
            return "The next boot says the last shutdown did not complete (Kernel-Boot 20)."
        elif lost:
            t.update(type="unknown", subtype="Log gap at boundary")
            sc.undecided("gap_hides_it", n=lost)
        elif system_ends:
            t.update(type="unknown", subtype="Log gap at boundary")
            sc.undecided("system_missing")
        elif sleep_open:      # a sleep that began in good order: Kernel-Boot 20 can call that good
            self._undecided(t, sc, NOT_LOGGED, "slept_then_nothing")
        elif good:
            t.update(type="unknown", subtype="No stop events, but Windows says the shutdown completed")
            sc.undecided("status_says_good")
        elif stop:
            t.update(type="unknown", subtype="Only a logoff was logged")
            sc.undecided("only_logoff")
        else:
            self._undecided(t, sc, NOT_LOGGED, "nothing_logged")
        return ""

    def _check_uptime(self, boot: dict, k: int, sc: Score) -> None:
        """Windows' uptime counter, read soon after this boot (6013), against the boot itself: one that says the PC has been
        up since the boot before it takes points off this one."""
        if k == 0 or boot["fast"]:       # the counter runs on through a Fast Startup
            return
        for e, up in self.uptimes:
            if boot["start_ts"] <= e.ts <= boot["start_ts"] + 600:
                if up > e.ts - boot["start_ts"] + self.s["uptime_tolerance_s"] and any(
                        abs(e.ts - up - b) <= self.s["uptime_tolerance_s"] for b in self.boot_ts[:k]):
                    sc.off("uptime_differs", up=_fmt_dur(up - (e.ts - boot["start_ts"])))
                return

    # ------------------------------------------------------------------ 7. drive correlation
    def _storage_between(self, t0: float, t1: float, info: bool = False) -> List[Event]:
        i = bisect.bisect_left(self.storage_times, t0)
        j = bisect.bisect_right(self.storage_times, t1)
        return [e for e in self.storage[i:j] if info or e.storage["state"] != "info"]

    def _is_platform(self, e: Event) -> bool:
        p = e.provider.lower()
        return any(h in p for h in self.cfg.get("platform_provider_hints", []))

    def _window(self, t0: float, t1: float, anchor: float) -> dict:
        """Every storage event in [t0, t1]; informational ones are listed but do not change the state."""
        evs = self._storage_between(t0, t1, info=True)
        bad = [e for e in evs if e.storage["state"] != "info"]
        covered = self._covered("system", t0, t1) or self._covered("storport", t0, t1)

        def worst(xs):
            if xs:
                return max((e.storage["state"] for e in xs), key=lambda x: STATE_RANK.get(x, 0))
            return "healthy" if covered else "no data"

        by: Dict[tuple, dict] = {}
        for e in bad:
            dev = e.storage.get("device") or {}
            key = (dev.get("name") or "", dev.get("vendor") or "", dev.get("hl") in ("yes", "probably"), bool(dev.get("hl")))
            g = by.setdefault(key, {"name": key[0], "vendor": key[1], "highlight": key[2], "identified": key[3],
                                    "counts": Counter(), "total": 0, "probable": 0, "bases": Counter()})
            g["counts"][e.storage["label"]] += 1
            g["total"] += 1
            g["probable"] += 1 if dev.get("hl") and not dev.get("sure") else 0
            g["bases"][dev.get("basis") or "not identified"] += 1
        says = Counter(e.storage["says"] for e in bad if e.storage.get("says"))
        summed = list(dict.fromkeys(e.storage["summed"] for e in bad if e.storage.get("summed")))
        by_drive = [dict(g, counts=dict(g["counts"]), bases=dict(g["bases"]))
                    for g in sorted(by.values(), key=lambda g: (not g["highlight"], not g["identified"], -g["total"]))]

        return {"state": worst(bad), "drive_state": worst([e for e in bad if not self._is_platform(e)]),
                "by_drive": by_drive,
                "from": iso(datetime.fromtimestamp(t0, timezone.utc)),
                "to": iso(datetime.fromtimestamp(t1, timezone.utc)),
                "anchor": iso(datetime.fromtimestamp(anchor, timezone.utc)),
                "storport_covered": self._covered("storport", t0, t1),
                "counts": dict(Counter(e.storage["label"] for e in bad)), "says": dict(says), **({"summed": summed} if summed else {}),
                "platform_counts": dict(Counter(e.storage["label"] for e in bad if self._is_platform(e))),
                "first_issue_s": round(bad[0].ts - anchor, 1) if bad else None,
                "last_issue_s": round(bad[-1].ts - anchor, 1) if bad else None,
                "total": len(evs), "info_count": len(evs) - len(bad),
                "events": [{"idx": e.idx, "time": iso(e.time), "offset_s": round(e.ts - anchor, 1),
                            "provider": e.provider, "eid": e.eid, "channel": e.channel,
                            "label": e.storage["label"], "state": e.storage["state"], "level": e.level,
                            "fields": "  ".join(x for x in (e.storage.get("says") or e.storage.get("summed"),
                                                            _fields({k: v for k, v in e.data.items() if k != "Binary"})) if x),
                            **self._dev_fields(e)} for e in evs]}   # every one: no cap

    @staticmethod
    def _dev_fields(e: Event) -> dict:
        dev = e.storage.get("device") or {}
        return {"dev": dev.get("name") or "", "vendor": dev.get("vendor") or "", "hl": dev.get("hl") or "",
                "dev_basis": dev.get("basis") or "", **({"dev_sn": dev["serial"]} if dev.get("twin") and dev.get("serial") else {})}

    def correlate(self):
        w = self.s["drive_window_s"]

        def attach(item, t_before, t_after):
            pre = self._window(t_before - w, t_before + 5, t_before) if t_before else None
            post = self._window(t_after, t_after + w, t_after) if t_after else None
            states = [x["state"] for x in (pre, post) if x]
            real = [x for x in states if x != "no data"]
            state = max(real, key=lambda x: STATE_RANK.get(x, 0)) if real else "no data"
            item["drive"] = {"state": state, "window_s": w, "before": pre, "after": post,
                             "storport_covered": any(x["storport_covered"] for x in (pre, post) if x)}
            if not item["drive"]["storport_covered"] and self._covered("storport", 0, 1e12):
                item["flags"].append(_flag("info", "Storport log does not cover this time"))

        for t in self.transitions:
            attach(t, t["off_ts"], t["boot_ts"])
        for sl in self.sleeps:
            attach(sl, sl["start_ts"], sl["end_ts"])

    # ------------------------------------------------------------------ 8. did the drive cause it?
    def _crash_says(self, it: dict) -> Optional[Tuple[bool, str]]:
        """Whether this crash points at the drive, and why (lens/codes.py); None when Microsoft's page for it names no storage."""
        code = it.get("bugcheck")
        if code in self.more_crashes:
            return True, self.more_crashes[code]
        return codes.crash_says(code, it.get("bugcheck_params") or [])

    def assess(self):
        self.finder = issues.Finder(self)
        for t in self.transitions:
            self._assess(t, sleep=False)
        for sl in self.sleeps:
            self._assess(sl, sleep=True)
        spans = self._spans()
        for t in self.transitions:  # after the drive verdicts: software reasons refer to them
            self._assess_software(t, sleep=False, bounds=spans[t["id"]])
        for sl in self.sleeps:
            self._assess_software(sl, sleep=True, bounds=spans[sl["id"]])
        first, new = changes.before_first(self, self.s["days_before"])
        if new:
            first["changes"] = new
        for t in self.transitions:
            self.finder.fill(t)
            t["claim"] = issues.decide(t, self.hl_vendor)

    def _waits(self, t: dict) -> List[Tuple[float, Event]]:
        """What the Application log has of the drive in the minutes before: a read or write that took too long (ESENT), a program's
        file that could not be read (Application Error 1005, or 0xC0000006 in 1000). In time order."""
        got = self.finder.near[t["id"]]
        return sorted((x for key, evs in got.items() if self.finder.kinds[key]["kind"] in ("slowio", "inpage") and self.finder.tells(key)
                       for x in evs), key=lambda x: x[0])

    @staticmethod
    def _highlight(*wins) -> str:
        """Which drive the warning / error events in these windows were on."""
        gs = [g for w in wins if w for g in w.get("by_drive", [])]
        if any(g["highlight"] and g["probable"] < g["total"] for g in gs):
            return "yes"
        if any(g["highlight"] for g in gs):
            return "probably"
        if any(not g["identified"] for g in gs):
            return "unknown"
        return "no" if gs else "none"

    def _drive_lines(self, w: dict, when: str) -> List[str]:
        out, one = [], len(w.get("by_drive", [])) == 1
        for g in w.get("by_drive", []):
            name, what = f" ({g['name']})" if g["name"] else "", _counts_text(g["counts"])
            if one:       # all of them on one drive: whose() has said which, this says how that is known
                n, k = g["total"], g["probable"] if g["highlight"] else 0
                if k:
                    only = next((b for b in g["bases"] if b.startswith("only")), "only drive")
                    out.append((f"The one {when} names" if n == 1 else f"{k} of the {n} {when} name{'s' if k == 1 else ''}")
                               + f" no drive: the {self.hl_vendor} drive is the {only}")
                elif not g["identified"] and not self.inv_recs:
                    out.append("The Partition/Diagnostic log would tell the drives apart by disk number")
                continue
            if g["highlight"]:
                only = next((b for b in g["bases"] if b.startswith("only")), "only drive")
                prob = f" - {g['probable']} of these name no drive: it is the {only}" if g["probable"] else ""
                out.append(f"{self.hl_vendor} drive{name} {when}: {what}{prob}")
            elif g["identified"]:
                out.append(f"Other drive{name or (' (' + g['vendor'] + ')' if g['vendor'] else '')} {when}: {what}")
            else:
                hint = "" if self.inv_recs else " (add the Partition/Diagnostic log to identify drives by disk number)"
                out.append(f"Not tied to a specific drive {when}: {what}{hint}")
        return out

    def _assess(self, it: dict, sleep: bool):
        d, w = it["drive"], round(self.s["drive_window_s"])
        pre, post = d["before"], d["after"]
        off, on = ("sleep", "wake") if sleep else ("power-off", "boot")
        quiet = ("healthy", "no data")

        def coverage_note(win):
            note = "" if win["storport_covered"] else " (no Storport log for this time - only System-log disk events checked)"
            return note + (f"; {win['info_count']} informational event(s)" if win["info_count"] else "")

        before, after, notes = [], [], []
        if pre is None:
            before.append("Sleep start not logged - the drive before it can't be checked" if sleep
                          else "The log has nothing before this boot")
        elif pre["state"] == "no data":
            before.append(f"No log covers the {w} s before {off}")
        elif pre["state"] not in quiet:
            last = pre["last_issue_s"]
            if last >= -0.5:
                when = "the last one right at sleep entry" if sleep else "a drive event was the last thing logged"
            else:
                when = f"the last one {abs(last):.0f} s before {off}"
            before.append(f"{w} s before {off}: {_counts_text(pre['counts'])} - {when}")
        else:
            before.append(f"No drive warnings or errors in the {w} s before {off}" + coverage_note(pre))

        if post is None:
            after.append("No wake logged - the session ended while asleep")
        elif post["state"] == "no data":
            after.append(f"No log covers the {w} s after {on}")
        elif post["state"] not in quiet:
            after.append(f"{w} s after {on}: {_counts_text(post['counts'])} - "
                         f"the first one {post['first_issue_s']:.0f} s after {on}")
        else:
            after.append(f"No drive warnings or errors in the {w} s after {on}" + coverage_note(post))

        typ = it["type"]
        if sleep:
            cause, cause_label = "n/a", "n/a"
        elif typ in ("shutdown", "restart"):
            cause, cause_label = "n/a", CAUSE_LABELS["n/a"]
        else:
            crash = self._crash_says(it)
            ds = pre["drive_state"] if pre else None
            ps = pre["state"] if pre else None
            if crash:
                before.append(("Crash code " if crash[0] else "The crash was no drive fault, ") + f"{crash_code(it['bugcheck'])}: {crash[1]}")
            if (crash and crash[0]) or ds in ("missing", "reset", "error"):
                cause = "likely"
            elif ds in ("slow", "warning") or ps not in (None, "healthy", "no data"):
                cause = "possible"
            elif ps == "healthy":
                cause = "no_evidence"
            else:
                cause = "unknown"
            waits = self._waits(it) if cause in ("no_evidence", "unknown") else []
            if waits:
                cause = "possible"
                for ts, e in waits[-3:]:
                    notes.append(f"{e.software['label']} ({e.provider} {e.eid}, {_fmt_dur(max(0.0, it['off_ts'] - ts))} before {off})"
                                 + "".join(f": {x}" for x in [", ".join(y for y in (e.software["subject"], e.software["detail"]) if y)] if x))
            if self.finder.kept(it["id"]):
                cause = "possible" if cause in ("no_evidence", "unknown") else cause
                notes.append("Windows logs a fatal hardware error after the restart: the one after boot tells of the failure before it")
            if typ == "unknown":
                cause = {"likely": "possible", "no_evidence": "unknown"}.get(cause, cause)
            if cause in ("likely", "possible") and ds not in (None, *quiet) and "long-press" in it["subtype"].lower():
                notes.append("The power button was held right after these drive problems")
            cause_label = before_label(d, cause) if not waits else "Slow disk" if waits[-1][1].software["kind"] == "slowio" else "A file could not be read"

        if post is None or post["state"] == "no data":
            effect = "unknown"
        else:
            effect = {"missing": "missing", "reset": "errors", "error": "errors", "slow": "warnings",
                      "warning": "warnings"}.get(post["drive_state"], "none" if post["state"] == "healthy" else "warnings")
        hl, v = self._highlight(pre, post), self.hl_vendor
        lines = [x for win, when in ((pre, f"before {off}"), (post, f"after {on}")) if win for x in self._drive_lines(win, when)]
        for win, when in ((pre, f"before {off}"), (post, f"after {on}")):
            if win and win["says"]:
                lines.append(f"What Windows recorded of the failed I/O {when}: {_counts_text(win['says'])}")
            if win and win.get("summed"):
                lines.append(f"The Storport summary logged {when} counts {', '.join(win['summed'])}: when they happened is not in it")
        d.update(cause=cause, cause_label=cause_label, effect=effect, effect_label=EFFECT_LABELS[effect].format(on=on), highlight=hl,
                 highlight_label=HL_LABELS[hl].format(v=v), reasons=before + after + lines + notes)
        d["points"] = drive_points(it, v, w) + [x.rstrip(".") + "." for x in lines + notes]

    # ------------------------------------------------------------------ 8b. what triggered it (software)?
    def _software_between(self, t0: float, t1: float) -> List[Event]:
        i = bisect.bisect_left(self.software_times, t0)
        j = bisect.bisect_right(self.software_times, t1)
        return self.software[i:j]

    @staticmethod
    def _sw_ev(e: Event, anchor: Optional[float] = None) -> dict:
        out = {"idx": e.idx, "time": iso(e.time), "provider": e.provider, "eid": e.eid, "channel": e.channel, **e.software}
        if anchor is not None:
            out["offset_s"] = round(e.ts - anchor, 1)
        return out

    def _spans(self) -> Dict[str, tuple]:
        """Where the app / update lists of every power cycle and sleep start and end:
        id -> ((time, id) of the boot / wake that ended the one before it,
               (time, id) of the power-off / sleep that started the one after it).
        The ends of the log stand in, with id None. One's "after" list is the next one's "before" list.
        A sleep never resumed ends no stretch; one whose start was not logged ends the stretch before it at its wake."""
        marks = []
        for x in self.transitions + self.sleeps:
            off, on = (x["start_ts"], x["end_ts"]) if x["type"] == "sleep" else (x["off_ts"], x["boot_ts"])
            marks.append((x["id"], off if off is not None else on, on))
        ons = sorted((on, i) for i, _, on in marks if on is not None)
        offs = sorted((off, i) for i, off, _ in marks if off is not None)
        on_ts, off_ts = [t for t, _ in ons], [t for t, _ in offs]
        first, last = (self.events[0].ts, self.events[-1].ts) if self.events else (0.0, 0.0)
        out = {}
        for i, off, on in marks:
            j = bisect.bisect_right(on_ts, off) - 1 if off is not None else -1
            while j >= 0 and ons[j][1] == i:
                j -= 1
            k = bisect.bisect_left(off_ts, on) if on is not None else len(offs)
            while k < len(offs) and offs[k][1] == i:
                k += 1
            out[i] = (ons[j] if j >= 0 else (first, None), offs[k] if k < len(offs) else (last, None))
        return out

    def _sw_window(self, t0: float, t1: float, anchor: float, **edge) -> Tuple[List[Event], dict]:
        """Every app / update / service event in [t0, t1]. The software_list_max nearest the power cycle are listed
        (the last ones before it, the first ones after it); the UI loads the rest on request.
        edge: since=<id> for a "before" list (the power cycle it starts at), until=<id> for an "after" list."""
        evs = self._software_between(t0, t1)
        n = max(0, int(self.s["software_list_max"]))
        shown = evs[max(0, len(evs) - n):] if "since" in edge else evs[:n]
        return evs, {"from": _dt(t0), "to": _dt(t1), "anchor": _dt(anchor), **edge,
                     "app_covered": self._covered("application", t0, t1), "total": len(evs),
                     "counts": _problems(evs), "events": [self._sw_ev(e, anchor) for e in shown]}

    def _initiator(self, e: Event) -> dict:
        """Who asked for a shutdown / restart (User32 1074): process + reason code -> category."""
        d = e.data or {}
        path = re.sub(r"\s*\([^()]*\)\s*$", "", (d.get("param1") or "").strip())  # drop " (COMPUTERNAME)"
        low = path.lower()
        pc = next((cat for pat, cat in self.cfg.get("shutdown_initiators", []) if pat.lower() in low), "app" if path else None)
        code = _int(d.get("param4"))
        rc, rtext, planned = _reason(code)
        comment = (d.get("param6") or "").strip()
        if rc == "update":                    # e.g. "Update and restart" from the Start menu: the reason says update
            cat = "update"
        elif pc in ("update", "vendor", "management", "installer", "service", "script"):
            cat = pc
        elif pc == "system" and (rc == "unstable" or re.search(r"terminat|unexpected", comment, re.I)):
            cat = "critical"
        elif rc in ("installer", "hardware", "power", "unstable"):
            cat = rc
        else:
            cat = pc or "app"
        agrees = ((rc is not None and rc == pc) or cat == "critical" or (pc == "user" and rc is None)
                  or (pc in ("vendor", "management") and rc in ("installer", "update")))
        # Windows' own reason text is localised; the decoded code is added when it says more than that text.
        # "Other: Other" / "Other: None" (0x0, 0x800000FF from shutdown.exe without /d) is no reason at all: none is shown
        reason = (d.get("param3") or "").strip()
        if no_reason(code):
            reason, rtext = "", ""
        words = set(re.findall(r"[a-z]+", rtext.lower())) - {"planned", "unplanned"}
        same = bool(words) and words <= set(re.findall(r"[a-z]+", reason.lower()))
        code_txt = (f"0x{code:X}" + ("" if same else f" = {rtext}")) if code is not None and rtext else ""
        user = (d.get("param7") or "").strip()
        kind = account_kind(user, self.cfg)
        return {"process": re.split(r"[\\/]", path)[-1] if path else "", "path": path, "category": cat,
                "label": TRIGGER_LABELS.get(cat, cat), "reason": reason,
                "reason_text": reason + (f" [{code_txt}]" if reason and code_txt else code_txt),
                "reason_code": f"0x{code:X}" if code is not None else "", "reason_decoded": rtext, "planned": planned,
                "type": (d.get("param5") or "").strip(), "user": user,
                "account_kind": kind, "account_label": ACCOUNT_LABELS.get(kind, ""),
                "comment": comment[:300], "time": iso(e.time), "idx": e.idx, "agrees": bool(agrees)}

    def _running(self, t0: float, t1: float) -> Optional[Event]:
        """An update / install that started in [t0, t1] and had not finished by t1."""
        open_: Dict[tuple, Event] = {}
        for e in self._software_between(t0, t1):
            g, kind, subj = e.software["group"], e.software["kind"], e.software["subject"]
            kb = re.search(r"KB\d{6,8}", subj, re.I)
            key = (g, (kb.group(0) if kb else subj).upper()) if g == "update" else (g, "")
            if kind == "start" and g in ("update", "install"):
                open_[key] = e
            elif g == "update" and kind in ("done", "fail", "restart", "reboot"):
                for x in [x for x in open_ if x[0] == "update" and (x == key or not key[1] or not x[1])]:
                    del open_[x]
            elif g == "install" and kind in ("end", "done", "fail", "reboot"):
                open_.pop(key, None)
        return max(open_.values(), key=lambda x: x.ts) if open_ else None

    def _assess_software(self, it: dict, sleep: bool, bounds: tuple):
        """What triggered it on the software side, from the 1074 request and the app / update / service events.

        The verdict reads the software_window_s before power-off / sleep and the software_after_s after boot / wake;
        the lists shown with it run back to the power cycle before and on to the one after (see _spans).
        The verdict never reads past those ends: what came before the power cycle before belongs to that one."""
        s, W = self.s, self.cfg["weights"]["software"]
        win, after_s = s["software_window_s"], s["software_after_s"]
        t_off = it["start_ts"] if sleep else it["off_ts"]
        t_on = it["end_ts"] if sleep else it["boot_ts"]
        (t_since, since), (t_until, until) = bounds
        pre_all, pre = self._sw_window(min(t_since, t_off), t_off + 5, t_off, since=since) if t_off else ([], None)
        post = self._sw_window(t_on, max(t_until, t_on), t_on, until=until)[1] if t_on else None
        t0 = max(t_off - win, t_since) if t_off else None
        t1 = min(t_on + after_s, t_until) if t_on else None
        pre_ev = self._software_between(t0, t_off + 5) if t_off else []
        post_ev = self._software_between(t_on, t1) if t_on else []
        app_covered = bool(t_off) and self._covered("application", t0, t_off)
        off, on = ("sleep", "wake") if sleep else ("power-off", "boot")
        since_txt = f"{since} {'wake' if since.startswith('S') else 'boot'}" if since else "the start of the log"
        # "15 min before power-off", or "30s since T33 boot" when the power cycle before is closer than that
        read = f"{_span(win)} before {off}" if not t_off or t0 <= t_off - win else f"{_fmt_dur(t_off - t0)} since {since_txt}"
        read_after = (f"{_span(after_s)} after {on}" if not (t_on and until) or t1 >= t_on + after_s
                      else f"{_fmt_dur(t1 - t_on)} after {on}, until {until}")
        sw = {"before": pre, "after": post, "window_s": win, "initiator": None, "pending": None, "running": None}
        it["software"] = sw
        tail = []
        if pre is not None:
            counts, earlier = _problems(pre_ev), _problems(e for e in pre_all if e.ts < t0)
            tail.append(f"{read}: {_counts_text(counts)}" if counts else
                        f"No app crash or hang, failed update or service failure in the {read}"
                        + ("" if app_covered else " (no Application log for this time - only System-log events checked)"))
            if earlier:   # older than the verdict reads, but since the PC last came on
                tail.append(f"Earlier, since {since_txt}: {_counts_text(earlier)}")
        post_counts = _problems(post_ev)
        if post_counts:
            tail.append(f"{read_after}: {_counts_text(post_counts)}")
        if sleep:
            sw.update(trigger="n/a", label="n/a", strength="n/a", strength_label="n/a", confidence=None, reasons=tail)
            return

        typ, k, bc = it["type"], it["boot_index"], it.get("bugcheck")
        req = self._requests.get(k)
        init = self._initiator(req) if req else None
        sess0 = self.boots[k - 1]["start_ts"] if k >= 1 else (self.events[0].ts if self.events else 0)
        pending = running = None
        if t_off:
            marks = [e for e in self._software_between(sess0, t_off + 5)
                     if e.software["group"] in ("update", "install") and e.software["kind"] in ("restart", "reboot")]
            pending = marks[-1] if marks else None
            running = self._running(max(sess0, t_off - s["running_lookback_s"]), t_off + 5)

        def has(group, *kinds):
            return [e for e in pre_ev if e.software["group"] == group and (not kinds or e.software["kind"] in kinds)]

        def what(e):
            return e.software["label"] + (f": {e.software['subject']}" if e.software["subject"] else "")

        def ago(e):   # a pending update or the battery state can be older than a sleep: say which list has it
            return (f"{_fmt_dur(t_off - e.ts)} before {off}" if e.ts < t_off - 0.5 else "the last thing logged") \
                + (f", logged before {since}" if since and e.ts < t_since else "")

        def names(evs):
            return ", ".join(sorted({e.software["subject"] or e.software["label"] for e in evs}))[:200]

        reasons, trigger, strength, conf = [], "unknown", "unknown", 0.0
        if init:
            trigger, strength = init["category"], "confirmed"
            conf = W["initiator"] + (W["reason_agrees"] if init["agrees"] else 0)
            reasons.append(f"{(init['type'] or 'shutdown').capitalize()} requested by {init['process'] or 'an unnamed process'}"
                           + (f" for {init['user']}" if init["user"] else "") + f" ({init['label']})")
            if init["reason_text"]:
                reasons.append(f"Reason given: {init['reason_text']}")
            if init["comment"]:
                reasons.append(f"Comment: {init['comment']}")
            support = {"update": has("update") + ([pending] if pending and pending.software["group"] == "update" else []),
                       "installer": has("install") + ([pending] if pending and pending.software["group"] == "install" else []),
                       "service": has("service", "reboot", "crash"), "critical": has("app", "critical")}.get(trigger, [])
            support = sorted({e.idx: e for e in support}.values(), key=lambda e: e.idx)
            if support:
                conf += W["supporting_events"]
                reasons.append(f"Backed up by: {_counts_text(Counter(e.software['label'] for e in support))} "
                               f"(latest: {what(support[-1])}, {ago(support[-1])})")
            if typ == "hard":
                reasons.append("The shutdown was requested but never finished - the PC hung or lost power on the way down")
                held = has("service", "hang")
                if held:
                    reasons.append(f"Held up by: {names(held)}")
        elif typ in ("shutdown", "restart"):
            svc, inst, upd = has("service", "reboot"), has("install", "reboot"), has("update", "reboot")
            why = has("system", "battery", "heat")
            if why:
                trigger, strength, conf = why[-1].software["kind"], "likely", W["battery"]
                reasons.append(f"{what(why[-1])} ({ago(why[-1])}, Kernel-Power {why[-1].eid}) - Windows then switches the PC off "
                               f"by itself, so no request (1074) is logged")
            elif svc or inst or upd:
                e = (svc or inst or upd)[-1]
                trigger = "service" if svc else "installer" if inst else "update"
                strength, conf = "likely", W["restart_logged"]
                reasons.append(f"{what(e)} ({ago(e)})")
                reasons.append("No User32 1074 was logged, so the request itself is not on record")
            elif pending and typ == "restart":
                trigger = "update" if pending.software["group"] == "update" else "installer"
                strength, conf = "possible", W["restart_pending"]
                reasons.append(f"{what(pending)} ({ago(pending)}) - this restart would complete it, "
                               f"but no User32 1074 says who asked for the restart")
            else:
                trigger = "not_logged"
                reasons.append("Who asked for this shutdown was not logged (no User32 1074) - for example a short "
                               "power-button press, a lid or battery action, or Windows itself")
        elif pre is None:
            reasons.append("The log has nothing before this boot, so what led up to it is not in it")
        else:
            covered = app_covered or self._covered("system", t0, t_off)
            crit, svc, drv = has("app", "critical"), has("service", "reboot"), has("system", "driver")
            flat = has("system", "battery", "heat")
            seen = [("memory", has("system", "memory")), ("running", [running] if running else []), ("leak", has("app", "leak")),
                    ("hang", has("app", "hang") + has("service", "hang")), ("driver", drv + has("app", "driver")), ("kernel", has("app", "kernel")),
                    ("crash", has("app", "crash") + has("service", "crash"))]
            # of these, what also comes before the normal stops of this log goes last: it tells nothing (lens/issues.py)
            seen = sorted((x for x in seen if x[1]), key=lambda x: not any(self.finder.tells_event(e) for e in x[1]))
            sign, evs = seen[0] if seen else self.finder.earlier(it["id"])       # a leak lasts: it can be from earlier in the session
            if crit:
                hit = bc is not None and any(_int(x) == bc for x in self.cfg.get("critical_bugchecks", []))
                trigger, strength = "critical", "likely" if hit else "possible"
                conf = W["critical_crash"] + (W["critical_bugcheck"] if hit else 0)
                reasons.append(f"{what(crit[-1])} ({ago(crit[-1])}) - Windows cannot keep running without it")
                if hit:
                    reasons.append(f"Crash code 0x{bc:X} is the one Windows raises when a system process dies")
            elif svc:
                trigger, strength, conf = "service", "likely", W["restart_logged"]
                reasons.append(f"{what(svc[-1])} ({ago(svc[-1])}) - the restart it started did not complete")
            elif flat and not bc:      # a crash has a cause of its own
                trigger, strength, conf = flat[-1].software["kind"], "likely", W["battery"]
                reasons.append(f"{what(flat[-1])} ({ago(flat[-1])}, Kernel-Power {flat[-1].eid}) - "
                               + ("an empty battery cuts the power" if trigger == "battery" else "a PC that overheats switches itself off"))
            elif sign == "running":
                trigger = "update_running" if running.software["group"] == "update" else "install_running"
                strength, conf = "possible", W["work_in_progress"]
                reasons.append(f"{what(running)} ({ago(running)}) and had not finished when the PC went down")
            elif sign:
                trigger, strength, conf = sign, "possible", W[sign]
                last = evs[-1]
                full = f": {last.software['detail']}" if last.software["detail"] else ""
                reasons.append({
                    "memory": f"{last.software['label']}{full} ({ago(last)}). The most is held by {last.software['subject'] or 'no process it names'}",
                    "leak": f"Windows reported a memory leak in {names(evs)} ({last.software['detail'].split(',')[0]}, {ago(last)}): a diagnosis of its own, "
                            "not a crash",
                    "hang": f"Stopped responding right before {off}: {names(evs)}",
                    "driver": f"{what(last)} ({ago(last)})",
                    "kernel": f"{what(last)} ({ago(last)}). Windows wrote a dump of it and went on",
                    "crash": f"Crashed right before {off}: {names(evs)}. An app that crashes does not take Windows down by itself",
                }[sign])
                rest = [k for k, _ in seen[1:] if k != "running"]
                if rest:
                    reasons.append("Also logged before it: " + _and([f"{TRIGGER_LABELS[k].lower()} ({names(x)})" for k, x in seen[1:] if k in rest]))
            elif covered and typ != "unknown":
                trigger, strength = "none", "none"
            elif covered:
                tail = [f"The log does not show how this session ended ({it['subtype'].lower()})"] + tail
            else:
                tail = [f"No Application or System log covers the {read}"]
            if typ == "unknown" and strength == "likely":
                strength = "possible"
            pw = [e for e in self._software_between(sess0, t_off + 5) if e.software["kind"] == "power" and e.software["subject"]]
            if pw and pw[-1].software["subject"] == "on battery":
                left = pw[-1].software["detail"]
                reasons.append(f"Running on battery (switched {ago(pw[-1])}{', ' + left if left else ''}, Kernel-Power 105) - "
                               f"a drained battery cuts power without warning")
        if pending and trigger not in ("update", "installer"):
            reasons.append(f"Waiting for a restart: {what(pending)} ({ago(pending)})")
        if trigger == "update":
            done = [e for e in post_ev if e.software["group"] == "update" and e.software["kind"] == "done"]
            if done:
                reasons.append(f"Finished after the {on}: {what(done[-1])}")
        # only real drive events count here, not a crash code that both verdicts already read
        drive = it.get("drive", {})
        if strength in SW_FOUND and trigger in ("critical", "memory", "leak", "hang", "crash", "driver", "kernel", "update_running", "install_running") \
                and drive.get("cause") in ("likely", "possible") \
                and (drive.get("before") or {}).get("drive_state") not in (None, "healthy", "no data"):
            conf -= W["drive_conflict"]
            reasons.append(f"The drive had problems right before it too ({drive.get('cause_label')}): apps and services stop when their "
                           f"drive does, so look at the drive first")
        sw.update(trigger=trigger, label=TRIGGER_LABELS.get(trigger, trigger), strength=strength,
                  strength_label=STRENGTH_LABELS[strength], confidence=_clamp(conf) if strength in SW_FOUND else None,
                  initiator=init, pending=self._sw_ev(pending) if pending else None,
                  running=self._sw_ev(running) if running else None, reasons=reasons + tail)

    # ------------------------------------------------------------------ LENS's boots against Windows' own count
    def boot_check(self) -> dict:
        """Windows logs how long it has been up (6013: at every start, and once a day). Counted back from there lies the
        start it means: every reading must meet a boot LENS found, with none in between. This checks the power cycles by a
        source the rules never read. -> {"readings", "agree", "off": [{"time", "says", "found"}], "early": readings that
        go back to before the log}."""
        tol, first = self.s["uptime_tolerance_s"], self.events[0].ts if self.events else 0
        changes = [(e.ts, (new - old).total_seconds()) for e in self.events if e.signal == "TIME_CHANGE"
                   for new, old in ((_try_time(e.data.get("NewTime")), _try_time(e.data.get("OldTime"))),) if new and old]
        out = {"readings": 0, "agree": 0, "early": 0, "off": [], "log_restarts": self.log_restarts}
        for e, up in self.uptimes:
            start = e.ts - up
            k = bisect.bisect_right(self.boot_ts, e.ts) - 1
            # a Fast Startup keeps Windows' core, and its counter, running: the start meant is that of the last full boot
            chain = []
            while k >= 0:
                chain.append(self.boot_ts[k])
                if not self.boots[k]["fast"]:
                    break
                k -= 1
            if start < first - tol and not any(abs(start - b) <= tol for b in chain):
                if not chain or self.boots[max(k, 0)]["fast"]:   # it was already running when the log starts
                    out["early"] += 1
                    continue
            out["readings"] += 1
            nearest = min(chain, key=lambda b: abs(start - b)) if chain else None
            moved = sum(d for t, d in changes if nearest is not None and nearest <= t <= e.ts)
            slept = sum((sl["end_ts"] or 0) - (sl["start_ts"] or 0) for sl in self.sleeps
                        if sl["start_ts"] and sl["end_ts"] and nearest is not None and nearest <= sl["start_ts"] <= e.ts)
            # it agrees too when only a clock change, or time asleep, lies between the two
            if nearest is not None and any(abs(start - nearest - x) <= tol for x in (0, moved, slept, moved + slept)):
                out["agree"] += 1
            else:
                out["off"].append({"time": iso(e.time), "says": _dt(start), "found": _dt(nearest) if nearest is not None else None})
        return out

    # ------------------------------------------------------------------ extra data-quality checks
    def quality(self):
        s = self.s
        self.integrity_out["boot_check"] = self.boot_check()
        tc = []
        for e in self.events:
            if e.signal != "TIME_CHANGE":
                continue
            new, old = _try_time(e.data.get("NewTime")), _try_time(e.data.get("OldTime"))
            if not (new and old):
                continue
            delta = (new - old).total_seconds()
            k = self._session_of(e.ts)
            near_boot = k >= 0 and e.ts - self.boot_ts[k] < 180
            if abs(delta) >= s["time_change_flag_s"] and not near_boot:
                tc.append({"time": iso(e.time), "idx": e.idx, "delta_s": round(delta),
                           "delta": ("+" if delta > 0 else "-") + _fmt_dur(abs(delta)),
                           "process": e.data.get("ProcessName", "")})
        self.integrity_out["time_changes"] = tc

        sleep_spans = [(sl["start_ts"] or sl["end_ts"], sl["end_ts"] or sl["start_ts"]) for sl in self.sleeps]
        ug = []
        for k, evs in self.session_events.items():
            for a, b in zip(evs, evs[1:]):
                if b.ts - a.ts >= s["unexplained_gap_s"]:
                    if any(x0 is not None and x0 <= b.ts and (x1 or x0) >= a.ts for x0, x1 in sleep_spans):
                        continue
                    ug.append({"start": iso(a.time), "end": iso(b.time), "duration": _fmt_dur(b.ts - a.ts),
                               "session": k, "idx": a.idx})
        self.integrity_out["unexplained_gaps"] = ug

    # ------------------------------------------------------------------ disk inventory
    def inventory(self):
        seen, out = set(), []
        keys = ("model", "serial", "revision", "firmware", "manufacturer", "bustype", "capacity", "location", "disknumber")
        for e in self.storage:
            if e.storage["label"] != "Disk inventory":
                continue
            d = {k: v for k, v in e.data.items() if any(x in k.lower() for x in keys) and v and _asked(k)}
            sig = (d.get("Model"), d.get("SerialNumber"))
            if d and sig not in seen:
                seen.add(sig)
                vendor = (e.storage.get("device") or {}).get("vendor")
                if vendor:
                    d["Vendor"] = vendor
                d.update(first_seen=iso(e.time), source="Partition inventory",
                         highlight=bool(vendor and vendor == self.hl_vendor))
                out.append(d)
        for drv in self.drives:  # drives that only storage events name (no Partition log for them)
            if not drv["from_inventory"]:
                d = {"Model": drv["model"], "SerialNumber": drv["serial"], "Revision": drv["fw"], "Vendor": drv["vendor"]}
                d = {k: v for k, v in d.items() if v}
                d.update(first_seen=_dt(drv["first_ts"]), source="named in storage events",
                         highlight=bool(drv["vendor"] and drv["vendor"] == self.hl_vendor))
                out.append(d)
        self.disks = out

    # ------------------------------------------------------------------ run
    def run(self, progress=None) -> dict:
        """progress(step, **counts) as each step starts - merge, classify, correlate, review - for a progress view.
        It may raise to stop the analysis."""
        step = progress or (lambda *a, **k: None)
        step("merge", events=len(self.events))
        self.tag()
        self.integrity()
        step("classify", events=len(self.events))
        self.find_boots()
        self.build_sessions()
        self.identify()
        self.find_sleeps()
        self.classify()
        for prefix, xs in (("T", self.transitions), ("S", self.sleeps)):   # numbered first: lists name their neighbours
            for i, x in enumerate(xs):
                x["id"] = f"{prefix}{i + 1}"
        found = {"events": len(self.events), "power_cycles": len(self.transitions), "sleeps": len(self.sleeps)}
        step("correlate", **found)
        self.correlate()
        self.assess()
        step("review", **found)
        self.quality()
        self.inventory()
        thr = self.s["review_threshold"]
        items = self.transitions + self.sleeps
        for x in items:
            x["needs_review"] = x["confidence"] < thr or any(f["severity"] == "warn" for f in x["flags"])
        items.sort(key=lambda x: x["time_ts"] or 0)
        _starts(items, self.sessions)

        counts = Counter(t["type"] for t in self.transitions)
        sleep_kinds = Counter(sl["kind"] for sl in self.sleeps)
        hard_breakdown = Counter(t["subtype"] for t in self.transitions if t["type"] == "hard")
        computers = Counter(e.computer for e in self.events if e.computer)
        storage_counts = Counter(e.storage["label"] for e in self.storage if e.storage["state"] != "info")
        flags_total = sum(len(x["flags"]) for x in items)
        causes = Counter(t["drive"]["cause"] for t in self.transitions)
        effects = Counter(x["drive"]["effect"] for x in items)
        hl_set = ("yes", "probably")
        triggers = Counter(t["software"]["trigger"] for t in self.transitions)
        bad_storage = [e for e in self.storage if e.storage["state"] != "info"]
        return {
            "lens_version": __version__,
            "generated": iso(datetime.now(timezone.utc)),
            "computer": self.prep.get("computer") or (computers.most_common(1)[0][0] if computers else ""),
            "event_count": len(self.events),
            "coverage": {"start": iso(self.events[0].time) if self.events else None,
                         "end": iso(self.events[-1].time) if self.events else None,
                         "start_ts": self.events[0].ts if self.events else None,
                         "end_ts": self.events[-1].ts if self.events else None},
            "sources": self.sources,
            "channels": self.channels,
            "counts": {
                "shutdown": counts.get("shutdown", 0), "restart": counts.get("restart", 0),
                "hard": counts.get("hard", 0), "unknown": counts.get("unknown", 0),
                "sleep": sleep_kinds.get("sleep", 0), "hibernate": sleep_kinds.get("hibernate", 0),
                "modern_standby": sleep_kinds.get("modern_standby", 0),
                "boots": len(self.boots), "power_cycles": len(self.transitions),
                "needs_review": sum(1 for x in items if x["needs_review"]), "flags": flags_total,
                "drive_likely": causes.get("likely", 0), "drive_possible": causes.get("possible", 0),
                "drive_no_evidence": causes.get("no_evidence", 0), "drive_unknown": causes.get("unknown", 0),
                "drive_effect": effects.get("errors", 0) + effects.get("missing", 0),
                "hl_events": sum(1 for e in bad_storage if e.storage["device"]["hl"] in hl_set),
                "hl_cycles": sum(1 for x in items if x["drive"]["highlight"] in hl_set),
                "hl_suspect": sum(1 for t in self.transitions
                                  if t["drive"]["cause"] in ("likely", "possible") and t["drive"]["highlight"] in hl_set),
                "software": sum(1 for t in self.transitions if t["software"]["strength"] in SW_FOUND
                                and t["software"]["trigger"] != "user"),
                "software_events": sum(1 for e in self.software if e.software["state"] != "info"),
            },
            "hard_breakdown": dict(hard_breakdown),
            "storage_counts": dict(storage_counts),
            "software_breakdown": dict(triggers),
            "software_counts": _problems(self.software),
            "trigger_labels": TRIGGER_LABELS,
            "highlight_vendor": self.hl_vendor,
            "items": items,
            "issues": self.finder.table(),       # by name, each with how often it came before a hard shutdown and before a normal stop
            "issue_tally": self.finder.tally(),
            "compared": self.finder.any.summary(),       # how many kinds of event, over how many sessions (lens/patterns.py)
            "sessions": self.sessions,
            # every storage and app / update / service event, normal activity too, in time order: no cap
            "storage_events": [{"idx": e.idx, "time": iso(e.time), "provider": e.provider, "eid": e.eid,
                                "channel": e.channel, "label": e.storage["label"], "state": e.storage["state"],
                                "level": e.level, **self._dev_fields(e)} for e in sorted(self.storage, key=lambda e: e.idx)],
            "software_events": [self._sw_ev(e) for e in sorted(self.software, key=lambda e: e.idx)],
            "disks": self.disks,
            "integrity": self.integrity_out,
            "settings": self.s,
        }


def before_label(d: dict, cause: str) -> str:
    """The drive before a power cycle, in two or three words: what was logged of it."""
    state = (d.get("before") or {}).get("drive_state")
    return BEFORE_LABELS[state] if cause in ("likely", "possible") and state in BEFORE_LABELS else CAUSE_LABELS.get(cause, "")


def crash_text(it: dict) -> str:
    """The crash a power cycle ended with, in words: its code and name, or that the code was not saved. "" when it was none."""
    return crash_code(it["bugcheck"]) if it.get("bugcheck") else "its code was not saved" if it.get("subtype") == NO_CODE else ""


def last_sign(it: dict) -> Tuple[Optional[str], str]:
    """(when this PC last showed it was running before the power cycle, how that is known): the last event it logged, or
    the later time Windows itself noted (event 6008). (None, "") when the log starts at the boot."""
    if "off_ts" not in it:      # a case analysed before that time was read
        return it.get("last_alive"), ""
    if it["off_ts"] is None:
        return None, ""
    return it["time"], {"heartbeat": "noted by Windows in event 6008", "fast_report": "noted by Windows in event 1"}.get(it.get("off_basis"), "")


def whose(x: dict, vendor: str = "Samsung", name: bool = False) -> str:
    """Whose drive a window's warnings and errors were on, counted: ", 8 of them on the Samsung drive"; name: its model too."""
    groups = (x or {}).get("by_drive") or []
    ours, n = [g for g in groups if g["highlight"]], sum(g["total"] for g in groups)
    k = sum(g["total"] for g in ours)
    if not groups:
        return ""
    model = f" ({groups[0]['name']})" if name and len(groups) == 1 and groups[0]["name"] else ""
    if ours:
        return f", {f'{k} of them ' if k < n else ''}on the {vendor} drive{model}"
    named = [g["identified"] for g in groups]
    if not any(named):
        return ", in events that name no drive" if n > 1 else ", in an event that names no drive"
    return f", on another drive{model}, not the {vendor} drive" if all(named) else f", none of them tied to the {vendor} drive"


def drive_points(it: dict, vendor: str = "Samsung", window_s: float = 60) -> List[str]:
    """The drive at a power cycle, a sentence each, as the panel and the exports say it: what it logged before power-off and on
    which drive, what the crash code says of it, and how it was after boot."""
    d, sleep = it.get("drive") or {}, it.get("type") == "sleep"
    w = d.get("window_s") or window_s
    off, on = ("sleep", "wake") if sleep else ("power-off", "boot")
    pre, post, cause = d.get("before"), d.get("after"), d.get("cause")

    def quiet(x):
        return bool(x) and x.get("state") == "healthy"

    def what(x, when):
        p = sorted((x.get("counts") or {}).items(), key=lambda kv: -kv[1])
        n = sum(v for _, v in p)
        kind = "hardware" if x.get("drive_state") in ("healthy", "no data", None) else "drive"
        return (f"{n} {kind} {'warning or error' if n == 1 else 'warnings or errors'} {when}{whose(x, vendor, True)}: " + ", ".join(f"{k} x{v}" for k, v in p[:3])
                + (", ..." if len(p) > 3 else "."))

    out = []
    both = quiet(pre) and quiet(post)
    if both:
        out.append(f"No drive warnings or errors in the {w} s before {off} or after {on}.")
    elif not pre:
        out.append("The start of this sleep was not logged." if sleep else "The log has nothing before this boot.")
    elif pre.get("state") == "no data":
        out.append(f"No log covers the {w} s before {off}.")
    else:
        out.append(f"No drive warnings or errors in the {w} s before {off}." if quiet(pre) else what(pre, f"in the {w} s before {off}"))
    if not sleep:
        crash = next((r for r in d.get("reasons") or [] if r.startswith(("Crash code ", "The crash was no drive fault"))), None)
        if crash:
            out.append(crash.rstrip(".") + ".")
        if cause == "no_evidence":
            out.append("If the system drive itself froze, its last events were never saved: read its SMART and error logs.")
        elif cause == "unknown" and it.get("type") == "unknown" and pre:
            out.append("The log does not show how this session ended.")
        elif cause == "n/a" and pre and not quiet(pre) and pre.get("state") != "no data":
            out.append("The shutdown completed, so these did not cause it; check for failed writes or flushes.")
    if not both:
        if not post:
            out.append("No wake was logged." if sleep else "")
        elif post.get("state") == "no data":
            out.append(f"No log covers the {w} s after {on}.")
        elif quiet(post):
            out.append(f"Healthy after {on}.")
        else:
            out.append(f"The drive went missing after {on}." if d.get("effect") == "missing" else
                       what(post, f"in the first {w} s after {on}"))
    if any(quiet(x) and not x.get("storport_covered", True) for x in (pre, post)):
        out.append("No Storport log covers this time: only the System log's drive events could be read.")
    return [x for x in out if x]


def upgrade(result: dict) -> dict:
    """A case analysed before the renames shows today's words (the page does the same when it opens one), and what is read from it now."""
    _starts(result.get("items") or [], result.get("sessions") or [])
    for d in result.get("disks") or []:
        for k in [k for k in d if not _asked(k)]:
            del d[k]
    for x in result.get("items", []):
        x["subtype"] = RENAMED.get(x.get("subtype"), x.get("subtype"))
        (x.get("claim") or {}).pop("lead", None)             # a verdict for the claim, no longer shown
        for f in x.get("flags", []):
            f["text"] = RENAMED.get(f.get("text"), f.get("text"))
        sw = x.get("software") or {}
        d = x.get("drive") or {}
        if d.get("cause") and x.get("type") != "sleep":      # said as a guess before 23 Dec 2026
            d["cause_label"] = before_label(d, d["cause"])
        if str(d.get("highlight_label") or "").startswith("Probably the "):
            d["highlight_label"] = HL_LABELS["probably"].format(v=result.get("highlight_vendor") or "Samsung")
        if d and "points" not in d:
            d["points"] = drive_points(x, result.get("highlight_vendor") or "Samsung")
        for k in ("label", "strength_label"):
            if sw.get(k) in RELABEL:
                sw[k] = RELABEL[sw[k]]
        init = sw.get("initiator") or {}
        if init.get("reason_code") and no_reason(_int(init["reason_code"])) and init.get("reason_text"):
            sw["reasons"] = [r for r in sw.get("reasons") or [] if r != f"Reason given: {init['reason_text']}"]
            init.update(reason="", reason_text="", reason_decoded="")
    result["trigger_labels"] = {k: RELABEL.get(v, v) for k, v in (result.get("trigger_labels") or {}).items()}
    hb = Counter()
    for k, v in (result.get("hard_breakdown") or {}).items():
        hb[RENAMED.get(k, k)] += v
    result["hard_breakdown"] = dict(hb)
    return result


def analyze(events: List[Event], cfg: dict = None, sources: List[dict] = None, progress=None) -> dict:
    with no_gc():
        if progress:   # the logs are put in one time order first
            progress("merge", events=len(events))
        return Analyzer(events, cfg, sources).run(progress)
