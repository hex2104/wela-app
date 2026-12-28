"""The numbers inside Windows' events, read as Microsoft documents them: why a crash points at the drive or does not, and
why the drive did not finish a read or a write. Each table names its page on learn.microsoft.com."""
from __future__ import annotations

import re
from typing import List, Optional, Tuple

BUGCHECK_PAGES = "https://learn.microsoft.com/en-us/windows-hardware/drivers/debugger/bug-check-code-reference2"
# The crash codes whose own page names the disk or the storage driver, and what that page says. No other code is held against
# the drive: 0xF4, 0xEF, 0x9F, 0x133 and 0x154 (whose "store" is a memory store) name no storage at all
STORAGE_CRASHES = {
    0x7A: "a memory page could not be read back from the drive",
    0x77: "a memory page could not be read back from the drive",
    0x7B: "Windows lost the system drive while starting",
    0xED: "Windows could not mount the system volume",
    0x24: "the NTFS driver failed; Microsoft names disk corruption and bad sectors as its cause",
    0x23: "the FAT driver failed; Microsoft names disk corruption and bad sectors as its cause",
    0xF0: "the storage driver never finished a request",
    0x140: "the storage stack stopped answering in time",
    0xEB: "Windows could not write its changed memory out; Microsoft names a storage driver or a drive that does not answer as a cause",
    0x6B: "Windows failed to start; Microsoft names the drive, its connection or a missing system file as its cause",
    0xC0000221: "a system file was damaged; Microsoft names a disk error, faulty memory (RAM) or a damaged page file as its cause",
}
# 0xA0 is a power failure in Windows, unless parameter 1 says that the hibernation file was the trouble
HIBERNATION = {0x108: "the drive failed to write part of the hibernation file",
               0x10A: "the drive failed to read or write part of the hibernation file",
               0x10E: "the drive returned corrupt data from the hibernation file"}
# The codes whose own page names another part of the PC: (what that page says, who takes it up). The rest, 0x9F, 0x133 and 0xEF
# among them, name no part at all: only the crash dump says which driver it was
BY_HAND = 0xE2
OTHER_PARTS = {
    0x116: ("the display driver stopped answering and could not be restarted", "the maker of the graphics driver"),
    0x119: ("Windows' video scheduler ran into a fatal error", "the maker of the graphics driver"),
    0x101: ("a processor no longer answered interrupts", "the PC's maker"),
    BY_HAND: ("somebody started this crash on purpose, from the keyboard or a debugger", ""),
}
# 0x124, a fatal hardware error: parameter 1 says who reported it. An NVMe drive is a PCI Express device too
WHEA = {0x0: "a machine check: the processor reported a fatal hardware error", 0x4: "an uncorrectable PCI Express error"}
# the status in 0x7A (parameter 2) and 0x77 (parameter 1 or 2): (what it means, whether the drive or its connection is at fault)
STATUS = {
    0xC000009C: ("bad sectors on the drive", True),
    0xC000016A: ("bad sectors on the drive", True),
    0xC000009D: ("the drive was not connected, or the controller did not see it", True),
    0xC000000E: ("Windows found no such drive", True),
    0xC0000185: ("the drive or its connection returned an I/O error", True),
    0xC000009A: ("Windows had run out of memory for the read", False),
}


def number(v) -> Optional[int]:
    """0x9F, 159 or 0000009f as Windows' messages write a parameter; None when it is no number."""
    s = str(v if v is not None else "").strip()
    try:
        return int(s, 16) if re.match(r"(?i)0x[0-9a-f]+$", s) else int(s)
    except ValueError:
        return None


def bugcheck_params(f41: dict, report: str = "") -> List[int]:
    """A crash's four parameters: from event 41, or from the crash report's text (1001), "0x0000007a (0x..., 0x..., ...)"."""
    got = [number(f41.get(f"BugcheckParameter{i}")) for i in (1, 2, 3, 4)]
    if any(got):
        return [x or 0 for x in got]
    m = re.search(r"\(([^()]*0x[^()]*)\)", report or "")
    return [number(x) or 0 for x in m.group(1).split(",")][:4] if m else []


def _status(x: int) -> Optional[int]:
    """An NTSTATUS in a parameter: 64-bit Windows writes 0xffffffffc000009c."""
    return x & 0xFFFFFFFF if x >> 32 in (0, 0xFFFFFFFF) and x & 0xFFFFFFFF in STATUS else None


def crash_says(code: Optional[int], params: List[int]) -> Optional[Tuple[bool, str]]:
    """What a crash says of the drive: (whether it points at it, in words), or None when its page names no storage."""
    p = list(params or []) + [0] * 4
    if code == 0xA0:
        return (True, HIBERNATION[p[0]]) if p[0] in HIBERNATION else None
    text = STORAGE_CRASHES.get(code)
    if text is None or code not in (0x7A, 0x77):
        return (True, text) if text else None
    if code == 0x77 and params and p[0] in (0, 1) and any(params):
        return False, "a memory page came back damaged; Microsoft names defective memory (RAM) for this one"
    status = next((s for s in ([_status(p[1])] if code == 0x7A else [_status(p[0]), _status(p[1])]) if s), None)
    if status is None:
        return True, text
    why, drive = STATUS[status]
    return drive, f"{text}: {why} (status 0x{status:X})"


# ---- disk 153 and 51: the driver's record of the read or write that failed, in the event's binary data
# https://learn.microsoft.com/en-us/archive/blogs/ntdebugging/interpreting-event-153-errors
# https://learn.microsoft.com/en-us/troubleshoot/windows-server/backup-and-storage/event-id-51-information
SRB = {0x04: "it came back with an error", 0x05: "the drive was busy", 0x08: "the drive did not respond",
       0x09: "no answer in time", 0x0A: "the drive could not be reached", 0x0B: "no answer in time",
       0x0E: "the drive was reset meanwhile", 0x0F: "the data was damaged on its way", 0x11: "the controller did not respond",
       0x30: "the driver could not deliver it"}
SENSE = {0x03: "bad sectors (the drive reported a medium error)", 0x04: "the drive reported a hardware error"}      # 51 only
COMMAND = {0x28: "Read", 0x88: "Read", 0x2A: "Write", 0x8A: "Write", 0x35: "Flush", 0x91: "Flush", 0x42: "TRIM"}
_AT = {153: (0x29, 0x2A, 0x2B), 51: (0x38, 0x39, 0x40)}      # the SCSI status, the SRB status, the command


def io_says(eid: int, binary: str) -> str:
    """Why a read or write was retried (153) or failed (51): "Write: no answer in time". "" when the data does not say it."""
    try:
        raw = bytes.fromhex(str(binary or "").strip())
    except ValueError:
        return ""
    at = _AT.get(eid)
    # the record carries its own event number: anything else is not the layout Microsoft describes
    if not at or len(raw) <= max(at) or int.from_bytes(raw[0x0C:0x10], "little") != 0x80040000 + eid:
        return ""
    scsi, srb, command = (raw[i] for i in at)
    why = SRB.get(srb & 0x3F)      # the top two bits are flags
    if srb & 0x3F == 0x04 and scsi == 0x02:
        why = "the drive reported an error"
        if eid == 51 and srb & 0x80:      # the drive's own reason came with it: sense key at 0x3E, its detail at 0x3D
            why = SRB[0x0E] if raw[0x3D] == 0x29 else SENSE.get(raw[0x3E], why)
    return f"{COMMAND.get(command, 'Request')}: {why}" if why else ""


# ---- Storport 504, 505 and 506: the storage driver's own summaries. Windows logs them as Information whatever they count, so their
# counters are read here. Only those that stand for trouble: 504's total also counts every command that a drive does not know
SUMMARIES = {504: "Errors in the Storport summary", 505: "Slow I/O in the Storport summary", 506: "Timeouts in the Storport summary"}
_COUNTERS = {504: (("TotalReadWriteErrors", "read/write error{s}"), ("TotalImpendingDeviceFailureErrors", "warning{s} of a failing drive"),
                   ("TotalDeviceFailureErrors", "drive failure{s}"), ("TimeoutsInMiniport", "timeout{s}"), ("HierarchicalResetSuccessCount", "reset{s}")),
             505: (("DeviceQueueIoWaitExceededTimeoutCount", "request{s} that waited past the timeout"),),
             506: (("UnitQueueTimeoutCount", "timeout{s} in the drive's queue"), ("AdapterQueueTimeoutCount", "timeout{s} in the adapter's queue"),
                   ("HwQueueTimeoutCount", "hardware timeout{s}"))}
_STEP = re.compile(r"(\d+)(\+?)(us|ms|s)")


def _slow(d: dict, limit_s: float) -> Tuple[int, float]:
    """505: (how many requests took limit_s or longer, how long they took at least). The event names its own time steps, which differ from
    one Windows to the next: "..., 6000ms, 10000ms, 20000ms, 20000+ms". Steps that cannot be read count for nothing."""
    steps = [_STEP.fullmatch(x.strip()) for x in str(d.get("IoLatencyBuckets") or "").split(",")]
    if not all(steps):
        return 0, 0.0
    ends = [int(m[1]) * {"us": 1e-6, "ms": 1e-3, "s": 1.0}[m[3]] for m in steps]
    least = [end if m[2] else ends[i - 1] if i else 0.0 for i, (m, end) in enumerate(zip(steps, ends))]
    got = [(s, sum(number(d.get(f"BucketIo{how}{i}")) or 0 for how in ("Success", "Failed"))) for i, s in enumerate(least, 1) if s >= limit_s]
    return sum(n for _, n in got), min((s for s, n in got if n), default=0.0)


def summary_says(eid: int, d: dict, limit_s: float) -> str:
    """The trouble that a Storport summary counts: "12 read/write errors, 4 timeouts"; "" when it counts none, as most do. limit_s: a
    request that took this long was stuck. When they happened is not in it: how far back a summary goes is not documented."""
    out = [(number(d.get(key)) or 0, words) for key, words in _COUNTERS.get(eid, ())]
    n, least = _slow(d, limit_s) if eid == 505 else (0, 0.0)
    if eid == 506 and (number(d.get("QosGuaranteeThreshold_s")) or 0) >= limit_s:
        n, least = number(d.get("QosGuaranteeFailures")) or 0, number(d.get("QosGuaranteeThreshold_s"))
    return ", ".join(f"{n:,} {words.format(s='' if n == 1 else 's')}" for n, words in [*out, (n, f"request{{s}} that took over {least:g} s")] if n > 0)
