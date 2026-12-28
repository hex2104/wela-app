"""What was installed in the days before a PC's first failure.

A PC works for weeks and then begins to fail: what was installed in between is the first thing to ask. Windows logs it as
Information, in several places:

  firmware  the same drive with another firmware (Partition 1006)
  windows   another build of Windows than at the start before (Kernel-General 12)
  driver    a driver for a device (UserPnp 20001), or one added as a service (Service Control Manager 7045 with a .sys file)
  update    what Windows Update installed (WindowsUpdateClient 19), and Windows' own packages (Servicing 2)
  service   a service that was added (Service Control Manager 7045)
  software  a program that came as an .msi, or an update of it (MsiInstaller 1033, 1036, 11707)

Left out is what is installed all the time and so tells nothing: virus definitions, apps of the Store, and whatever had been installed
on REGULAR different days by then. Nor the drivers that come with Windows: its build tells of those.

Only for the first hard shutdown of a log, and only when enough normal stops came before it: the PC worked until then. It says what
was installed and when, never that this is why the PC fails.
"""
from __future__ import annotations

import re
from collections import defaultdict
from typing import Dict, List, NamedTuple, Optional, Tuple

from .patterns import ENOUGH

DAY = 86400
REGULAR = 3           # installed on this many days by the first failure: it is so all the time
IDS = (2, 12, 19, 1006, 1033, 1036, 7045, 11707, 20001)
# told of first
LABELS = {"firmware": "Drive firmware changed", "windows": "Windows updated", "driver": "Driver installed", "update": "Update installed",
          "service": "Service added", "software": "Software installed"}
RANK = {k: i for i, k in enumerate(LABELS)}
# Microsoft Defender's definitions and its platform, Windows Security's platform, and the removal tool that comes every month
# https://learn.microsoft.com/en-us/defender-endpoint/microsoft-defender-antivirus-updates
EVERY_DAY = ("KB2267602", "KB2461484", "KB4052623", "KB5007651", "KB890830")
_KB = re.compile(r"\bKB\d{6,8}\b", re.I)
_STORE = re.compile(r"^9[A-Z0-9]{11}-")             # an app of the Store: "9NBLGGH4NNS1-Microsoft.DesktopAppInstaller"
_GUID = re.compile(r"^\{[0-9A-Fa-f-]{36}\}$")
# https://learn.microsoft.com/en-us/windows/win32/msi/error-codes: done, done and restarting, done and waiting for a restart
MSI_DONE = ("0", "1641", "3010")


class Change(NamedTuple):
    kind: str
    about: str        # the same for two events of one change
    name: str
    version: str = ""


def _no_digits(s: str) -> str:
    """A name without its version and the letters Windows makes up for it: "MpKsl3f2a1b4c" -> "mpksl", "CDPUserSvc_4a5b6" -> "cdpusersvc"."""
    return re.sub(r"[\d.\s]+", " ", re.sub(r"_?[0-9a-f]{5,}$", "", s.strip().lower())).strip()


def _update(title: str) -> Optional[Change]:
    kb = _KB.search(title)
    if not title or _STORE.match(title) or kb and kb.group(0).upper() in EVERY_DAY:
        return None
    return Change("update", kb.group(0).upper() if kb else _no_digits(title), title)


def read(e) -> Optional[Change]:
    """What an event says was installed; None when it says nothing of the kind. Not the two that need the event before (firmware, windows)."""
    p, d = e.provider.lower(), e.data or {}

    def v(*keys):
        return next((str(d[k]).strip() for k in keys if str(d.get(k) or "").strip()), "")

    if p == "microsoft-windows-windowsupdateclient" and e.eid == 19:
        return _update(v("updateTitle", "param1"))
    if p == "microsoft-windows-servicing" and e.eid == 2:       # the same event says that a package was staged, or taken away
        return _update(v("PackageIdentifier", "identifier")) if v("IntendedPackageStateTextized", "targetPackageStateTextized").lower() == "installed" else None
    if p == "microsoft-windows-userpnp" and e.eid == 20001:
        if v("InstallStatus").lower() not in ("0", "0x0") or v("IsDriverOEM").lower() in ("false", "0") or v("DriverProvider").lower().startswith("microsoft"):
            return None
        name = v("DriverDescription", "DriverName")
        return Change("driver", name.lower(), " ".join(x for x in (name, v("DriverVersion")) if x), v("DriverVersion")) if name else None
    if p == "service control manager" and e.eid == 7045:
        name = v("ServiceName", "param1")
        return Change("driver" if re.search(r'\.sys"?$', v("ImagePath", "param2"), re.I) else "service", _no_digits(name), name) if name else None
    if p == "msiinstaller" and e.eid == 11707:                  # "Product: X -- Installation completed successfully.", in the PC's language
        m = re.match(r"[^:]{1,40}:\s*(.+?)\s+--", v("param1"))
        return Change("software", _no_digits(m.group(1)), m.group(1)) if m else None
    if p == "msiinstaller" and e.eid in (1033, 1036):
        product, update = v("param1"), v("param4") if e.eid == 1036 else ""
        if not product or v("param5" if e.eid == 1036 else "param4") not in MSI_DONE:
            return None
        name = update if update and not _GUID.match(update) else f"{product} {v('param2')}".strip()
        return Change("software", _no_digits(product), name)
    return None


def before_first(eng, days: float) -> Tuple[Optional[dict], List[dict]]:
    """(the first power cycle that was a hard shutdown, what was installed in the days before it: the drive's firmware and Windows first,
    then the latest first). Nothing for a log whose first failure came before enough normal stops."""
    stops, first = 0, None
    for t in eng.transitions:
        if t["type"] == "hard":
            first = t
            break
        stops += t["type"] in ("shutdown", "restart")
    if not first or first.get("off_ts") is None or stops < ENOUGH:
        return None, []
    off, wide = first["off_ts"], days * DAY
    on: Dict[Tuple[str, str], set] = defaultdict(set)      # what -> the days it was installed on
    got: Dict[Tuple[str, str], tuple] = {}                 # ... -> its last event in the days before the failure
    build, firmware = "", {}

    def add(c: Change, e) -> None:
        key = c.kind, c.about
        on[key].add(int(e.ts // DAY))
        if e.ts >= off - wide:
            had = got.get(key)
            got[key] = (c if not had or len(c.name) >= len(had[0].name) else had[0], e)      # 11707 has no version, 1033 has

    for e in eng.events:
        if e.ts > off:
            break
        if e.eid not in IDS:
            continue
        d = e.data or {}
        if e.eid == 12 and e.provider.lower() == "microsoft-windows-kernel-general":
            now = ".".join(str(d.get(k) or "").strip() for k in ("BuildVersion", "QfeVersion"))
            if re.fullmatch(r"\d+\.\d+", now):
                if build and build != now:
                    add(Change("windows", now, f"{build} to {now}", now), e)
                build = now
        elif e.storage and e.storage["label"] == "Disk inventory":
            serial, now, model = (str(d.get(k) or "").strip() for k in ("SerialNumber", "Revision", "Model"))
            if serial and now:
                if firmware.get(serial, now) != now:
                    add(Change("firmware", serial, f"{firmware[serial]} to {now}" + (f" ({model})" if model else "")), e)
                firmware[serial] = now
        else:
            c = read(e)
            if c:
                add(c, e)

    out = [(c, e) for key, (c, e) in got.items() if len(on[key]) < REGULAR]
    # one change that two places tell of: an update whose title has the new build of Windows, or the version of the driver it brought
    titles = [c.name for c, _ in out if c.kind == "update"]
    told = [c.version for c, _ in out if c.kind == "driver" and c.version]
    out = [(c, e) for c, e in out if not (c.kind == "windows" and any(c.version in x for x in titles)
                                          or c.kind == "update" and not _KB.search(c.name) and any(v in c.name for v in told))]
    out.sort(key=lambda x: (RANK[x[0].kind], -x[1].ts))
    begins = min((c["start_ts"] for c in eng.channels if c["kind"] == "system"), default=off - wide)
    return first, [{"kind": c.kind, "what": c.name[:160], "name": f"{LABELS[c.kind]}: {c.name}"[:200], "idx": e.idx, "provider": e.provider,
                    "eid": e.eid, "ago_s": round(off - e.ts, 1), "span_s": round(min(wide, off - begins))} for c, e in out]


def short(x: dict) -> str:
    """For a sentence: "Windows 26100.1742 to 26100.4946", "driver secnvme", "drive firmware A to B"."""
    word = {"firmware": "drive firmware ", "windows": "Windows ", "driver": "driver ", "service": "service "}.get(x["kind"], "")
    return word + x["what"]
