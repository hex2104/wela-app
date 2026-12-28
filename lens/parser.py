"""Load event logs into normalised Event objects.

Supported inputs
  * .evtx  - on Windows via the built-in `wevtutil` (no install needed),
             falling back to PowerShell Get-WinEvent; on other OSes via the
             optional `python-evtx` package.
  * .xml   - events exported as XML (wevtutil qe ... /f:xml, Event Viewer's
             "Save as XML", or LENS demo logs).
Several .evtx files are read at the same time, each parsed while Windows is still
exporting it. Their messages - the words Event Viewer shows on the General tab -
come later (read_messages, lens/messages.py): Windows words them one by one, and
no verdict reads them.
A path may be a file or a folder (searched recursively). From a folder only the
FOLDER_LOGS are read; a file given by itself is always read.
"""
from __future__ import annotations

import codecs
import locale
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import xml.etree.ElementTree as ET
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from typing import Iterable, Iterator, List, Tuple

from .models import Event, iso, no_gc, parse_time

_INVALID_XML = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]")
MSG_MAX = 8000
SUPPORTED = (".evtx", ".xml")
# A claim folder - often a copy of C:\Windows\System32\winevt\Logs - holds hundreds of logs; only these are read
# from it. winevt\Logs names each file after its channel, with %4 for "/".
FOLDER_LOGS = ("System", "Application", "Microsoft-Windows-Storage-Storport/Operational",
               "Microsoft-Windows-Storage-Storport/Health", "Microsoft-Windows-Partition/Diagnostic")   # the last names the drives


WINDOWS = os.name == "nt"
AT_ONCE = 4                           # .evtx files read at the same time
MESSAGE_RESTARTS = 25                 # how often reading messages goes on after one Windows could not word
_PIECE = 1 << 20                      # XML is read 1M characters at a time
_TAGS: dict = {}


def _local(tag: str) -> str:
    """'{namespace}EventData' -> 'EventData' (worked out once per tag name)."""
    name = _TAGS.get(tag)
    if name is None:
        name = _TAGS[tag] = sys.intern(tag.rsplit("}", 1)[-1])
    return name


def _user_data(root: ET.Element) -> dict:
    """The values under UserData by their element's name. A name that comes more than once is told apart by the elements around it:
    Process_1.Name and Process_2.Name, PagedPoolInfo.Tag_1.Name and NonPagedPoolInfo.Tag_1.Name (event 2004)."""
    leaves = []

    def walk(x: ET.Element, path: tuple) -> None:
        for child in x:
            here = path + (_local(child.tag),)
            if len(child):
                walk(child, here)
            else:
                leaves.append((here, (child.text or "").strip()))
    walk(root, ())
    same = Counter(p for p, _ in leaves)      # the very same element again and again cannot be told apart: the last one counts
    n, names = 1, [p[-1:] for p, _ in leaves]
    while True:
        twice = {x for x, k in Counter(x for x, (p, _) in zip(names, leaves) if same[p] == 1).items() if k > 1}
        if not twice:
            return {sys.intern(".".join(x)): text for x, (_, text) in zip(names, leaves) if text}
        n += 1
        names = [p[-n:] if x in twice and same[p] == 1 else x for x, (p, _) in zip(names, leaves)]


def _message(text: str | None) -> str:
    """The General text, tidied: Windows line ends, trailing spaces and the invisible direction marks before times."""
    s = (text or "").replace("\r\n", "\n").replace("\r", "\n").replace("\u200e", "").replace("\u200f", "")
    s = "\n".join(line.rstrip() for line in s.split("\n"))
    return (re.sub(r"\n{3,}", "\n\n", s) if "\n\n\n" in s else s).strip()[:MSG_MAX]


def _event_from_elem(ev: ET.Element, source: str) -> Event | None:
    system = None
    payload: dict = {}
    msg = binary = ""
    for child in ev:
        name = _local(child.tag)
        if name == "System":
            system = child
        elif name == "EventData":
            n = 0
            for d in child:
                if _local(d.tag) != "Data":
                    if _local(d.tag) == "Binary":
                        binary = (d.text or "").strip()
                    continue
                key = d.get("Name")
                if not key:
                    n += 1
                    key = f"param{n}"
                payload[sys.intern(key)] = (d.text or "").strip()
        elif name == "UserData":
            payload.update(_user_data(child))
        elif name == "RenderingInfo":     # RenderedXml / Event Viewer's "Save as XML": the message in words
            m = next((r for r in child if _local(r.tag) == "Message"), None)
            msg = _message(m.text if m is not None else "")
    if system is None:
        return None
    prov, eid, rid, level, chan, comp, t = "", 0, None, 4, "", "", None
    for s in system:
        name = _local(s.tag)
        if name == "Provider":
            prov = s.get("Name") or s.get("EventSourceName") or ""
        elif name == "EventID":
            try:
                eid = int((s.text or "0").strip()) & 0xFFFF
            except ValueError:
                eid = 0
        elif name == "EventRecordID":
            try:
                rid = int((s.text or "").strip())
            except ValueError:
                rid = None
        elif name == "Level":
            try:
                level = int((s.text or "4").strip())
            except ValueError:
                level = 4
        elif name == "Channel":
            chan = (s.text or "").strip()
        elif name == "Computer":
            comp = (s.text or "").strip()
        elif name == "TimeCreated":
            st = s.get("SystemTime")
            if st:
                try:
                    t = parse_time(st)
                except ValueError:
                    t = None
    if t is None:
        return None
    # 6008: when Windows was last known to be running (engine.heartbeat); disk 51 and 153: why the I/O failed (codes.io_says)
    if binary and (eid == 6008 or (eid in (51, 153) and prov.lower() == "disk")):
        payload["Binary"] = binary
    # the same few names in every event: one copy of each instead of one per event
    return Event(time=t, channel=sys.intern(chan), provider=sys.intern(prov), eid=eid, rid=rid, level=level,
                 computer=sys.intern(comp), data=payload, msg=msg, source=source)


def parse_xml_text(text: str, source: str, partial: bool = False, tick=None) -> List[Event]:
    """Parse a blob of XML containing <Event> elements (with or without a root).
    partial: the text may stop part way - keep the events read up to there.
    tick(events, fraction): called after each piece, for a progress view."""
    return _parse_pieces((text[i:i + _PIECE] for i in range(0, len(text), _PIECE)), source, partial, tick, len(text))


def parse_xml_file(path: str, tick=None, into: List[Event] = None) -> List[Event]:
    """Parse an XML log file a piece at a time: the whole file is never in memory. into: see _parse_pieces."""
    with open(path, "r", encoding="utf-8-sig", errors="replace") as fh:
        return _parse_pieces(iter(lambda: fh.read(_PIECE), ""), path, tick=tick, total=os.path.getsize(path), into=into)


def _parse_xml(path: str, tick=None) -> Tuple[List[Event], str, str]:
    """-> (events, reader, why it ends too early: "" for a whole file), as parse_evtx. An export that was cut short, or is damaged part
    way, still gives everything before that place."""
    events: List[Event] = []
    try:
        parse_xml_file(path, tick, into=events)
    except ET.ParseError as exc:
        if not events:                    # no log at all
            raise
        return events, "xml", f"its events can't be read past this point ({exc})"
    return events, "xml", ""


def _parse_pieces(pieces: Iterator[str], source: str, partial: bool = False, tick=None, total: int = 0,
                  into: List[Event] = None) -> List[Event]:
    """Events from XML text that arrives in pieces. No copy of the whole text is made, and each event's elements
    are dropped as soon as it is read, so memory holds the events, not the XML.
    tick(events read, fraction of total read) after each piece, when given. into: a list to add them to, which keeps
    those read before an error."""
    source = os.path.basename(source)
    p = ET.XMLPullParser(events=("end",))
    out: List[Event] = [] if into is None else into
    first, wrapped, done = True, False, 0
    try:
        for s in pieces:
            done += len(s)
            s = _INVALID_XML.sub("", s)
            if first:
                s = re.sub(r"^\s*<\?xml[^>]*\?>", "", s.lstrip("\ufeff"))
                wrapped = not re.match(r"\s*<Events[\s>]", s)    # wevtutil without /e, several roots: give them one
                if wrapped:
                    p.feed("<Events>")
                first = False
            p.feed(s)
            _take(p, out, source)
            if tick:
                tick(len(out), min(1.0, done / total) if total else None)
        if first:                                                    # no text at all: no events
            p.feed("<Events>")
            wrapped = True
        if wrapped:
            p.feed("</Events>")
        p.close()
        _take(p, out, source)
    except ET.ParseError:
        if not partial:
            raise
    return out


def _take(p: ET.XMLPullParser, out: List[Event], source: str) -> None:
    for _, elem in p.read_events():
        if _local(elem.tag) == "Event":
            e = _event_from_elem(elem, source)
            if e:
                out.append(e)
            elem.clear()


def _decode(raw: bytes) -> str:
    if raw[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return raw.decode("utf-16", errors="replace")
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw.decode(locale.getpreferredencoding(False) or "cp1252", errors="replace")


class Partial(RuntimeError):
    """A log that could only be read up to some point - a damaged file: what was read, and why it stopped."""

    def __init__(self, events: List[Event], why: str):
        super().__init__(why)
        self.events = events


def _decoded(pieces: Iterable[bytes]) -> Iterator[str]:
    """A program's output as text, as it arrives: UTF-16 (wevtutil /uni:true), else UTF-8, else this PC's code page."""
    dec = None
    for raw in pieces:
        if dec is None:
            wide = "utf-16-be" if raw[:2] == b"\xfe\xff" else "utf-16-le" if raw[:2] == b"\xff\xfe" or raw[1:2] == b"\0" else ""
            dec = codecs.getincrementaldecoder(wide or "utf-8")("replace" if wide else "strict")
        held = dec.getstate()[0]          # the start of a character that the piece before ended in
        try:
            yield dec.decode(raw)
        except UnicodeDecodeError:
            dec = codecs.getincrementaldecoder(locale.getpreferredencoding(False) or "cp1252")("replace")
            yield dec.decode(held + raw)


def _tool() -> List[str]:
    """Windows' event log tool, as the start of a command line."""
    exe = shutil.which("wevtutil")
    if not exe:
        raise RuntimeError("wevtutil not found")
    return [exe]


def _wevtutil(path: str, fmt: str, tick=None, total: int = 0, query: str = "", low: bool = False) -> Tuple[List[Event], str]:
    """The events of an .evtx as wevtutil prints them -> (events, why it stopped: "" when it read the whole log).
    fmt: "xml", or "RenderedXml" with each event's message. total: how many there are, for tick. low: at a lower priority,
    for work in the background. In UTF-16, so that text in any language arrives whole; plainly, should that give nothing."""
    events, why = _export(path, fmt, tick, total, query, low, ["/uni:true"])
    return (events, why) if events or not why else _export(path, fmt, tick, total, query, low, [])


def _export(path: str, fmt: str, tick, total: int, query: str, low: bool, more: List[str]) -> Tuple[List[Event], str]:
    """One run of wevtutil, parsed while it is still running."""
    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0) | (getattr(subprocess, "BELOW_NORMAL_PRIORITY_CLASS", 0) if low else 0)
    args = _tool() + ["qe", path, "/lf:true", f"/f:{fmt}", "/e:Events"] + more + ([f"/q:{query}"] if query else [])
    step = tick and (lambda n, _: tick(n, min(1.0, n / total) if total else None))
    events: List[Event] = []
    why, whole = "", False
    with tempfile.TemporaryFile() as err:
        proc = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=err, creationflags=flags)
        try:
            _parse_pieces(_decoded(iter(lambda: proc.stdout.read(_PIECE), b"")), path, tick=step, into=events)
            whole = True
        except ET.ParseError as exc:         # its output ends or breaks part way: what came before that is good
            why = f"its events can't be read past this point ({exc})"
        finally:
            if not whole:                    # or it was stopped from the page
                proc.kill()
            proc.stdout.close()
            code = proc.wait()
        err.seek(0)
        said = _decode(err.read()).strip()
    return events, said or why or ("" if code == 0 else f"wevtutil exit {code}")


def _record_count(path: str) -> int:
    """How many records Windows says are in the file, for the progress bar; 0 when it does not say."""
    try:
        r = subprocess.run(_tool() + ["gli", path, "/lf:true"], stdin=subprocess.DEVNULL, capture_output=True, timeout=30,
                           creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    except (OSError, subprocess.SubprocessError):
        return 0
    m = re.search(r"numberOfLogRecords:\s*(\d+)", _decode(r.stdout))
    return int(m.group(1)) if m else 0


def _parse_evtx_wevtutil(path: str, tick=None) -> List[Event]:
    """The events themselves, without their messages: Windows looks up and words every single one, which takes many times
    longer than reading them. lens/messages.py adds them once the case is open."""
    events, why = _wevtutil(path, "xml", tick, _record_count(path) if tick else 0)
    if why:
        raise Partial(events, why)
    return events


def read_messages(path: str, tick=None, after: int = 0, only: int = 0) -> Iterator[Event]:
    """The events of an .evtx again, each with its message as this PC's Windows words it (empty for a provider it does not
    have). Where Windows gives up at an event whose message it cannot load, reading goes on after that one.
    after: from this record ID on. only: just this record."""
    for _ in range(MESSAGE_RESTARTS):
        query = f"*[System[(EventRecordID={only})]]" if only else f"*[System[(EventRecordID>{after})]]" if after else ""
        events, why = _wevtutil(path, "RenderedXml", tick, query=query, low=not only)
        yield from events
        if not why or only:
            return
        last = max((e.rid for e in events if e.rid is not None), default=after)
        after = last + 1        # the one it could not word


def _parse_evtx_powershell(path: str, tick=None) -> List[Event]:
    exe = shutil.which("powershell") or shutil.which("pwsh")
    if not exe:
        raise RuntimeError("PowerShell not found")
    # each event's XML with its message added the way RenderedXml carries it. The path goes in as a variable, never as
    # part of the script: a file name can hold quotes
    script = ("[Console]::OutputEncoding=[Text.Encoding]::UTF8;"
              "Get-WinEvent -Path $env:LENS_LOG -Oldest -ErrorAction SilentlyContinue | "
              "ForEach-Object { $x = $_.ToXml(); $m = $null; try { $m = $_.Message } catch { }; "
              "if ($m) { $x = $x.Substring(0, $x.LastIndexOf('</Event>')) + '<RenderingInfo><Message>' + "
              "[Security.SecurityElement]::Escape($m) + '</Message></RenderingInfo></Event>' }; $x }")
    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    proc = subprocess.run([exe, "-NoProfile", "-NonInteractive", "-Command", script], env={**os.environ, "LENS_LOG": path},
                          capture_output=True, creationflags=flags)
    if proc.returncode != 0 and not proc.stdout:
        raise RuntimeError(_decode(proc.stderr).strip() or "PowerShell failed")
    return parse_xml_text(_decode(proc.stdout), path, tick=tick)


def _parse_evtx_python(path: str, tick=None) -> List[Event]:
    try:
        import Evtx.Evtx as evtx  # optional: pip install python-evtx
    except ImportError as exc:
        raise RuntimeError("Reading .evtx outside Windows needs the optional "
                           "package python-evtx (pip install python-evtx)") from exc
    out: List[Event] = []
    with evtx.Evtx(path) as log:
        for rec in log.records():
            try:
                elem = ET.fromstring(_INVALID_XML.sub("", rec.xml()))
            except Exception:
                continue
            e = _event_from_elem(elem, os.path.basename(path))
            if e:
                out.append(e)
                if tick and len(out) % 2000 == 0:   # how far into the file is not known: the count is
                    tick(len(out), None)
    return out


def parse_evtx(path: str, tick=None) -> Tuple[List[Event], str, str]:
    """-> (events, which reader read them, why Windows stopped part way: "" for a whole log). A damaged log still gives
    everything before the damage - more, when the optional python-evtx, which reads past it, is installed."""
    errors, part = [], None
    readers = [("wevtutil", _parse_evtx_wevtutil), ("powershell", _parse_evtx_powershell)] if WINDOWS else []
    for name, fn in readers + [("python-evtx", _parse_evtx_python)]:
        if part and name == "powershell":      # it asks the same part of Windows: the same damage would stop it
            continue
        try:
            events = fn(path, tick)
        except Exception as exc:               # try the next reader
            errors.append(f"{name}: {exc}")
            if getattr(exc, "events", None):
                part = (exc.events, name, str(exc))
            continue
        if part and len(events) <= len(part[0]):
            break
        return events, name, part[2] if part else ""
    if part:
        return part
    raise RuntimeError("; ".join(errors))


def folder_log(name: str) -> bool:
    """Is this file in a folder one of the FOLDER_LOGS? Judged by its name, as exported or as in winevt\\Logs."""
    s = os.path.splitext(os.path.basename(name))[0].lower()
    if "%4" in s:                         # named after its channel: Microsoft-Windows-Storage-Storport%4Health
        return s.replace("%4", "/") in {c.lower() for c in FOLDER_LOGS}
    if "storport" in s or (s.startswith("partition") or "partition-diagnostic" in s or "partition_diagnostic" in s):
        return True                       # exported under a name of its own: Storport.evtx, Storport-Health.evtx, Partition.evtx
    if s.startswith("microsoft-"):        # another log named after its channel
        return False
    return bool(re.search(r"(?<![a-z])(system|application)", s))   # System.evtx, PC01_Application.evtx


def expand_paths(paths: Iterable[str]) -> Tuple[List[str], List[str]]:
    """Return (files to read, files skipped in folders because they are not FOLDER_LOGS)."""
    files: List[str] = []
    skipped: List[str] = []
    for p in paths:
        p = os.path.expanduser(p.strip().strip('"').strip("'"))
        if not p:
            continue
        if os.path.isdir(p):
            for root, _, names in os.walk(p):
                for n in sorted(names):
                    if n.lower().endswith(SUPPORTED):
                        (files if folder_log(n) else skipped).append(os.path.join(root, n))
        elif os.path.isfile(p):
            files.append(p)
        else:
            raise FileNotFoundError(f"Path not found: {p}")
    return files, skipped


def _size(path: str) -> int:
    try:
        return os.path.getsize(path)
    except OSError:   # reading it will say what is wrong
        return 0


class _Reading:
    """How far reading the logs has got, for progress("read", ...): files read at the same time report in one count."""

    def __init__(self, files: List[str], progress):
        self.names, self.progress = [os.path.basename(f) for f in files], progress
        self.sizes = [_size(f) for f in files] if progress else []
        self.events, self.frac, self.done = [0] * len(files), [None] * len(files), [False] * len(files)
        self.lock = threading.Lock()

    def tick(self, k: int, n: int, frac, done: bool = False) -> None:
        if not self.progress:
            return
        with self.lock:
            self.events[k], self.frac[k], self.done[k] = n, 1.0 if done else frac, done
            now = next((i for i, d in enumerate(self.done) if not d), k)      # the first one still being read
            all_ = sum((f or 0) * s for f, s in zip(self.frac, self.sizes)) / max(1, sum(self.sizes))
            self.progress("read", file=self.names[now], i=now, n=len(self.names), events=sum(self.events),
                          frac=self.frac[now], all=round(min(1.0, all_), 4))


def load(paths: Iterable[str], progress=None) -> Tuple[List[Event], List[dict], List[str]]:
    """Return (events, per-file source info, files skipped in folders).
    progress("read", file=, i=, n=, events=, frac=, all=): the log being read, which of how many, the events read so far,
    how far into it (None while that is not known) and through all of them, by size. It may raise to stop."""
    with no_gc():
        return _load(paths, progress)


def _load(paths: Iterable[str], progress=None) -> Tuple[List[Event], List[dict], List[str]]:
    files, skipped = expand_paths(paths)
    read = _Reading(files, progress)

    def one(k: int) -> Tuple[List[Event], dict]:
        f, evs = files[k], []
        info = {"file": os.path.basename(f), "path": f, "events": 0, "reader": None, "error": None}
        xml = f.lower().endswith(".xml")
        read.tick(k, 0, 0.0 if xml else None)
        try:
            evs, info["reader"], cut = (_parse_xml if xml else parse_evtx)(f, lambda n, frac: read.tick(k, n, frac))
            if cut:                            # damaged: what could be read of it, up to when
                info.update(cut=cut, until=iso(max(evs, key=lambda e: e.ts).time))
            info["events"] = len(evs)
            info["messages"] = sum(1 for e in evs if e.msg)
            info["channels"] = sorted({e.channel for e in evs})
        except Exception as exc:
            evs, info["error"] = [], str(exc)
        read.tick(k, len(evs), 1.0, True)
        return evs, info

    # Windows exports several .evtx side by side while LENS parses them; .xml is parsed here alone, one after another
    together = [k for k, f in enumerate(files) if not f.lower().endswith(".xml")]
    got = {}
    if len(together) > 1:
        with ThreadPoolExecutor(min(AT_ONCE, len(together))) as pool:
            got = dict(zip(together, pool.map(one, together)))
    events: List[Event] = []
    sources: List[dict] = []
    for k in range(len(files)):
        evs, info = got.get(k) or one(k)
        events.extend(evs)
        sources.append(info)
    return events, sources, skipped
