"""Exports: self-contained HTML report (also printed to PDF, see pdf.py), Excel (.xlsx, no dependencies), CSV, JSON.

An export can hold some of the power cycles (select) and some of the parts (include): the summary, the power cycles
table, the details of each power cycle (its evidence and the drive and app events around it), every drive warning and
error, every app and update event, and log coverage with data quality."""
from __future__ import annotations

import csv
import html
import io
import json
import re
import zipfile
from collections import Counter
from datetime import datetime, timedelta, timezone
from xml.sax.saxutils import escape

from . import brief, engine, issues
from .confidence import explain, percent
from .engine import ACCOUNT_LABELS, account_kind

TYPE_LABEL = {"shutdown": "Normal shutdown", "restart": "Restart", "hard": "Hard shutdown",
              "unknown": "Undetermined", "sleep": "Sleep / resume"}

# ----------------------------------------------------------------- what an export holds
PARTS = ("summary", "cycles", "details", "drive", "apps", "quality", "ai")
REPORT_PARTS = {"summary": True, "cycles": True, "details": True, "drive": False, "apps": False, "quality": True, "ai": True}
# the decision layer (lens/decision.py), when the export carries it as result["ai"]
AI_CAUSE = {"drive": "The drive", "software": "Software", "user": "A person", "power": "Power", "unknown": "Can't tell"}
AI_STATUS = {"agree": "Agreed", "partial": "Rules and model agree", "review": "They differ", "confirmed": "Engineer"}


# the export dialog's four parts -> the report's own: the case overview (counts, causes, triggers, the AI's summary, log
# coverage and data quality), the power cycles table, each power cycle in full (everything its panel shows, the AI's
# review with it) and every drive and app event in the log
UI_PARTS = {"overview": ("summary", "quality"), "cycles": ("cycles",), "details": ("details",), "logs": ("drive", "apps")}


def include_of(include=None, every=False) -> dict:
    """The parts an export holds: those named true in `include` (the dialog's four, or the report's own seven); without
    it the report's usual ones (every=False: no whole-log lists) or all of them (the Excel workbook's sheets). The AI's
    part goes with the overview, the table and the details unless `include` says otherwise."""
    if include is None:
        return {p: every or REPORT_PARTS[p] for p in PARTS}
    out = {p: bool(include.get(p)) for p in PARTS}
    for k, ps in UI_PARTS.items():
        if include.get(k):
            out.update({p: True for p in ps})
    if "ai" not in include:
        out["ai"] = any(include.get(k) for k in ("overview", "cycles", "details"))
    return out


def select(result: dict, ids=None) -> dict:
    """The result with only these power cycles (their IDs, in the case's order; None keeps them all). The case's counts
    stay whole: the summary describes the case, the rest the power cycles chosen."""
    if ids is None:
        return result
    keep = {str(i) for i in ids}
    out = dict(result)
    out["items"] = [it for it in result["items"] if it["id"] in keep]
    out["selection"] = {"of": len(result["items"]), "ids": [it["id"] for it in out["items"]]}
    return out


def scope_text(result: dict) -> str:
    """'6 of 21 power cycles: T5, T7, ...' for an export of some of them; '' for all."""
    sel = result.get("selection")
    if not sel:
        return ""
    ids = sel["ids"]
    shown = ", ".join(ids[:12]) + (f" and {len(ids) - 12:,} more" if len(ids) > 12 else "")
    return f"{len(ids):,} of {sel['of']:,} power cycles" + (f": {shown}" if ids else "")

# ----------------------------------------------------------------- people's names stay on the PC
HIDDEN = "[user account]"
_PROFILE = re.compile(r"(?i)(\\users\\)[^\\/\s\"'()]+")


def redact(result: dict) -> dict:
    """A copy of the result for an export that leaves the PC: a user account named in a shutdown request becomes
    "[user account]" wherever it appears, and so does a profile folder in a path (C:\\Users\\<name>\\...). A claim
    needs to know that a user shut the PC down, not who. Windows' own accounts (SYSTEM, services) are no person: kept."""
    names = set()
    for it in result.get("items", []):
        init = (it.get("software") or {}).get("initiator") or {}
        u = (init.get("user") or "").strip()
        if u and (init.get("account_kind") or account_kind(u)) == "user":
            names.add(u)
    pats = [(n, re.compile(r"(?<![\w.\\-])" + re.escape(n) + r"(?![\w.-])")) for n in sorted(names, key=len, reverse=True)]

    def clean(v):
        if isinstance(v, str):
            for n, p in pats:
                if n in v:
                    v = p.sub(HIDDEN, v)
            return _PROFILE.sub(lambda m: m.group(1) + HIDDEN, v) if "\\" in v else v
        if isinstance(v, list):
            return [clean(x) for x in v]
        if isinstance(v, dict):
            return {k: clean(x) for k, x in v.items()}
        return v

    out = clean(result)
    out["account_names"] = "hidden"
    return out


def _account(init: dict) -> str:
    u = init.get("user") or ""
    if not u or u == HIDDEN:
        return u
    label = init.get("account_label") or ACCOUNT_LABELS.get(account_kind(u), "")
    return f"{u} · {label}" if label else u


def _fmt(ts_iso, offset_min=0):
    if not ts_iso:
        return ""
    t = datetime.strptime(ts_iso[:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc)
    return (t + timedelta(minutes=offset_min)).strftime("%Y-%m-%d %H:%M:%S")


def _tz_label(offset_min):
    if not offset_min:
        return "UTC"
    sign = "+" if offset_min > 0 else "-"
    m = abs(offset_min)
    return f"UTC{sign}{m // 60:02d}:{m % 60:02d}"


FILTERED_LOG = ("The System log holds no Information events, so it looks like an export of errors and warnings only. Windows logs "
                "shutdowns, starts and sleeps as Information: ask for the whole log.")


def _hv(result: dict) -> str:
    return result.get("highlight_vendor") or "Samsung"


def _hl_text(hl: str, hv: str) -> str:
    """Per-event drive attribution as a filterable cell value."""
    return {"yes": hv, "probably": f"{hv} (the only drive)", "no": "other drive"}.get(hl, "not identified")


def rows(result: dict, offset_min: int = 0):
    out, hv = [], _hv(result)
    for it in result["items"]:
        drv, sw = it.get("drive", {}), it.get("software") or {}
        init = sw.get("initiator") or {}
        out.append({
            "ID": it["id"],
            f"Time ({_tz_label(offset_min)})": _fmt(it.get("time"), offset_min),
            "Type": TYPE_LABEL.get(it["type"], it["type"]),
            "Detail": it.get("subtype") or "",
            "Confidence": "" if it["type"] == "unknown" else it["confidence"],
            "Why this confidence": explain(it),
            "Drive state": drv.get("state", ""),
            "Drive before it": drv.get("cause_label", ""),
            f"{hv} drive?": drv.get("highlight_label", ""),
            "Effect on drive": drv.get("effect_label", ""),
            "Storage events": "; ".join(f"{k} x{v}" for d in (drv.get("before"), drv.get("after"))
                                        if d for k, v in d.get("counts", {}).items()),
            "Drive reasons": " ".join(drv.get("points") or []),
            "Software trigger": sw.get("label", ""),
            "Software verdict": sw.get("strength_label") or "",
            "Requested by": " - ".join(x for x in (init.get("process"), init.get("reason"), init.get("reason_code")) if x),
            "Account": _account(init),
            "Software reasons": "; ".join(sw.get("reasons", [])),
            "Logged before it": _logged(it),
            "Issues logged before it": "; ".join(_issue(x) for x in it.get("issues") or []),
            "Off / gap": it.get("gap") or it.get("duration") or "",
            "Boot type": it.get("boot_type") or "",
            "Wake source": it.get("wake_source") or "",
            "Evidence found": "; ".join(f"{e['eid']} {e['label']}" for e in it.get("evidence_found", [])),
            "Evidence missing": "; ".join(it.get("evidence_missing", [])),
            "Flags": "; ".join(f["text"] for f in it.get("flags", [])),
        })
        if result.get("ai"):
            out[-1].update(_ai_cols(_ai_of(result, it["id"])))
    return out


def _logged(it: dict) -> str:
    """What was logged before it, in a sentence, and what this log cannot show (lens/issues.py)."""
    c = it.get("claim") or {}
    return " ".join(x for x in (c.get("text"), c.get("open")) if x)


def _issue(x: dict) -> str:
    """An issue by the name the team uses for it, else by LENS's own, with how it lines up with the failures."""
    known = issues.called(x)
    return ", ".join(w for w in (f"{known} - {x['name']}" if known else x["name"], x.get("when"), x.get("counted")) if w)


def _ai_of(result: dict, cycle: str):
    return ((result.get("ai") or {}).get("items") or {}).get(cycle)


def _cause(c) -> str:
    return AI_CAUSE.get(c, c or "")


def _ai_cols(a) -> dict:
    """The decision layer in a row: the decision, its probability, each voice, what the AI says and the engineer's answer."""
    if not a or a.get("sleep"):      # a sleep is described, not judged
        return {"AI decision": "", "AI probability": "", "Rules say": "", "Model says": "", "AI reviewer says": "",
                "What the AI says": ((a or {}).get("said") or {}).get("technical") or "", "Engineer": ""}
    d, m, c = a.get("decision") or {}, a.get("model"), a.get("confirmed")
    rv = a.get("reviewer")
    return {"AI decision": AI_STATUS.get(d.get("status"), "") + (f": {d.get('label') or _cause(d.get('cause'))}" if d.get("cause") else ""),
            "AI probability": round(d["probability"], 3) if d.get("probability") is not None else "",
            "Rules say": _cause(a.get("rules")), "Model says": f"{_cause(m[0])} ({round(m[1] * 100)}%)" if m else "",
            "AI reviewer says": "answer could not be checked" if rv == "unchecked" else _cause(rv) if rv else "not asked",
            "What the AI says": (a.get("said") or {}).get("technical") or "",
            "Engineer": f"{_cause(c['cause'])} - {c.get('by') or 'engineer'}" + (f" ({c['issue']['name']})" if c.get("issue") else "")
                        + (f": {c['note']}" if c.get("note") else "") if c else ""}


def _voices(a: dict, cols: dict) -> str:
    """Who said what, on paper: without the model's odds, so that a power cycle has one percentage, its confidence."""
    return f"Rules: {cols['Rules say']} · Model: {_cause((a.get('model') or [''])[0]) or '-'} · AI: {cols['AI reviewer says']}"


def _uncite(t: str) -> str:
    """[T5] -> T5, [E3] -> E3: on paper there is nothing to click."""
    return re.sub(r"\[((?:[ETS]\d+)(?:\s*,\s*[ETS]\d+)*)\]", r"\1", t or "")


def _plain(t: str) -> str:
    """The app's small Markdown as plain text, for a cell."""
    return re.sub(r"\*\*(.+?)\*\*", r"\1", _uncite(t))


def _rich(t: str) -> str:
    """The app's small Markdown in a report: **bold**, and "- " lines as a list."""
    out, items = [], []

    def flush():
        if items:
            out.append("<ul>" + "".join(f"<li>{x}</li>" for x in items) + "</ul>")
            items.clear()

    for line in _uncite(t).split("\n"):
        bullet, line = line.lstrip().startswith("- "), line.strip()
        text = re.sub(r"\*\*(.+?)\*\*", r"<b>\1</b>", html.escape(line[2:] if bullet else line))
        if bullet:
            items.append(text)
        else:
            flush()
            if text:
                out.append(f"<p>{text}</p>")
    flush()
    return "".join(out)


def _brief_of(result: dict) -> dict:
    """The case in a few bullets; of the whole case, also in a report of some of its power cycles."""
    return result.get("brief") or brief.case(result)


def _ai_sheets(result: dict, offset_min: int) -> list:
    """The AI part as Excel sheets: the AI's summary (when there is one), then each shutdown's decision and what the AI
    says about it."""
    ai, out = result["ai"], []
    sm = ai.get("summary") or {}
    if sm.get("technical") or sm.get("simple"):
        said = [[title if not i else "", re.sub(r"^- ", "", x)] for k, title in (("technical", "For an engineer"), ("simple", "In simple words"))
                for i, x in enumerate(_plain(sm.get(k)).split("\n")) if x.strip()]
        out.append(("AI summary", [[sm.get("scope") or "AI summary of the case", ""]] + said, [30, 120], None))
    hdr = ["ID", f"Time ({_tz_label(offset_min)})", "Type", "Detail", "AI decision", "AI probability", "Rules say", "Model says",
           "AI reviewer says", "What the AI says", "In simple words", "Engineer"]
    rows_ = [hdr]
    for it in result["items"]:
        a = _ai_of(result, it["id"])
        if not a:
            continue
        cols, said = _ai_cols(a), a.get("said") or {}
        rows_.append([it["id"], _fmt(it.get("time"), offset_min), TYPE_LABEL.get(it["type"], it["type"]), it.get("subtype") or "",
                      cols["AI decision"], cols["AI probability"], cols["Rules say"], cols["Model says"], cols["AI reviewer says"],
                      _plain(said.get("technical")), _plain(said.get("simple")), cols["Engineer"]])
    out.append(("AI decisions", rows_, [7, 20, 15, 32, 28, 12, 14, 18, 18, 80, 60, 40], None))
    return out


def drive_rows(result: dict, offset_min: int = 0):
    """One row per storage event in the before / after window of every power cycle and sleep."""
    hv = _hv(result)
    hdr = ["ID", "Type", "Detail", "Drive before it", "Window", "Offset (s)", f"Time ({_tz_label(offset_min)})",
           "Provider", "Event ID", "Meaning", "State", f"{hv}?", "Drive", "How identified", "Log", "Fields"]
    out = [hdr]
    for it in result["items"]:
        drv = it.get("drive", {})
        sleep = it["type"] == "sleep"
        for side, label in (("before", "before sleep" if sleep else "before power-off"),
                            ("after", "after wake" if sleep else "after boot")):
            w = drv.get(side)
            if not w:
                continue
            head = [it["id"], TYPE_LABEL.get(it["type"], it["type"]), it.get("subtype") or "",
                    drv.get("cause_label", ""), label]
            if not w["events"]:
                out.append(head + ["", "", "", "", "(no drive events in this window)", w["state"], "", "", "", "", ""])
            for e in w["events"]:
                out.append(head + [e.get("offset_s", ""), _fmt(e["time"], offset_min), e["provider"], e["eid"],
                                   e["label"], e["state"], _hl_text(e.get("hl", ""), hv), e.get("dev", ""),
                                   e.get("dev_basis", ""), e.get("channel", ""), e.get("fields", "")])
    return out


def software_rows(result: dict, offset_min: int = 0):
    """One row per app / update / service event in the before / after window of every power cycle and sleep."""
    hdr = ["ID", "Type", "Detail", "Software trigger", "Window", "Offset (s)", f"Time ({_tz_label(offset_min)})",
           "Provider", "Event ID", "What", "App / update / service", "Details", "Severity", "Log"]
    out = [hdr]
    for it in result["items"]:
        sw = it.get("software") or {}
        sleep = it["type"] == "sleep"
        for side, label in (("before", "before sleep" if sleep else "before power-off"),
                            ("after", "after wake" if sleep else "after boot")):
            w = sw.get(side)
            if not w:
                continue
            head = [it["id"], TYPE_LABEL.get(it["type"], it["type"]), it.get("subtype") or "", sw.get("label", ""), label]
            if not w["events"]:
                out.append(head + ["", "", "", "", "(no app, update or service events in this window)", "", "", "", ""])
            for e in w["events"]:
                out.append(head + [e.get("offset_s", ""), _fmt(e["time"], offset_min), e["provider"], e["eid"],
                                   e["label"], e.get("subject", ""), e.get("detail", ""), e.get("state", ""),
                                   e.get("channel", "")])
    return out


def to_json(result: dict) -> bytes:
    def item(it: dict) -> dict:
        c = it.get("claim")
        return {**{k: v for k, v in it.items() if k not in ("claim", "more")}, **({"logged_before": {"text": c["text"], "open": c["open"]}} if c else {})}

    result = {**result, "items": [item(it) for it in result.get("items") or []]}
    return json.dumps(result, indent=2, ensure_ascii=False).encode("utf-8")


def _no_formula(v):
    """Text from a log that a spreadsheet would run as a formula (=, +, -, @ first) is marked as text."""
    return "'" + v if isinstance(v, str) and v[:1] in ("=", "+", "-", "@", "\t", "\r") and v[:1] else v


def to_csv(result: dict, offset_min: int = 0) -> bytes:
    data = rows(result, offset_min)
    buf = io.StringIO()
    if data:
        w = csv.DictWriter(buf, fieldnames=list(data[0].keys()))
        w.writeheader()
        w.writerows({k: _no_formula(v) for k, v in row.items()} for row in data)
    return ("﻿" + buf.getvalue()).encode("utf-8")


# ----------------------------------------------------------------- minimal XLSX writer
def _col(n):
    s = ""
    while n:
        n, r = divmod(n - 1, 26)
        s = chr(65 + r) + s
    return s


def _sheet_xml(table, widths, fill=None):
    """fill: row -> bool; rows it accepts get the highlight fill (the highlighted vendor's drive)."""
    out = ['<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
           '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
           '<sheetViews><sheetView workbookViewId="0"><pane ySplit="1" topLeftCell="A2" activePane="bottomLeft" state="frozen"/></sheetView></sheetViews>'
           "<cols>"]
    for i, w in enumerate(widths, 1):
        out.append(f'<col min="{i}" max="{i}" width="{w}" customWidth="1"/>')
    out.append("</cols><sheetData>")
    for r, row in enumerate(table, 1):
        out.append(f'<row r="{r}">')
        filled = r > 1 and fill is not None and fill(row)
        for c, v in enumerate(row, 1):
            ref = f"{_col(c)}{r}"
            style = ' s="1"' if r == 1 else ' s="2"' if filled else ""
            if isinstance(v, (int, float)) and not isinstance(v, bool):
                out.append(f'<c r="{ref}"{style}><v>{v}</v></c>')
            else:
                out.append(f'<c r="{ref}" t="inlineStr"{style}><is><t xml:space="preserve">{escape(str(v or ""))}</t></is></c>')
        out.append("</row>")
    out.append("</sheetData>")
    if len(table) > 1:
        out.append(f'<autoFilter ref="A1:{_col(len(table[0]))}{len(table)}"/>')
    out.append("</worksheet>")
    return "".join(out)


def to_xlsx(result: dict, offset_min: int = 0, include=None) -> bytes:
    """include: the parts to write as sheets (include_of); all 7 sheets without it."""
    inc = include_of(include, every=True)
    data = rows(result, offset_min)
    hv = _hv(result)
    hl_cells = (hv, _hl_text("probably", hv))

    def hl_problem(state_col, who_col):   # a warning / error on the highlighted vendor's drive
        return lambda row: row[who_col] in hl_cells and row[state_col] not in ("info", "healthy", "no data")

    sheets = []   # (name, table, widths, which rows get the highlight fill)
    if data and inc["cycles"]:
        hdr = list(data[0].keys())
        col = hdr.index(f"{hv} drive?")
        sheets.append(("Power cycles", [hdr] + [[r[h] for h in hdr] for r in data],
                       [6, 20, 16, 34, 11, 70, 12, 12, 16, 22, 22, 34, 70, 22, 18, 40, 30, 70, 28, 80, 60, 12, 26, 14, 60, 50, 60]
                       + ([30, 12, 14, 18, 22, 70, 40] if result.get("ai") else []),
                       lambda row: str(row[col]).startswith(f"{hv} drive")))
    if data and inc["details"]:
        sheets.append(("Drive windows", drive_rows(result, offset_min),
                       [6, 16, 30, 14, 16, 10, 20, 28, 9, 26, 10, 16, 30, 34, 36, 70], hl_problem(10, 11)))
        sheets.append(("Software windows", software_rows(result, offset_min),
                       [6, 16, 30, 22, 16, 10, 20, 34, 9, 30, 44, 40, 10, 16], None))
    c, b = result["counts"], _brief_of(result)
    summary = [["Summary", b["headline"]]] + [[r["title"] if not i else "", _plain(p["text"])] for r in b["rows"] for i, p in enumerate(r["points"])] + [
               ["Metric", "Value"], ["Computer", result.get("computer", "")],
               ["Coverage start (UTC)", _fmt(result["coverage"]["start"])],
               ["Coverage end (UTC)", _fmt(result["coverage"]["end"])],
               ["Events analysed", result["event_count"]],
               ["Normal shutdowns", c["shutdown"]], ["Restarts", c["restart"]],
               ["Hard shutdowns", c["hard"]], ["Undetermined", c["unknown"]],
               ["Sleep (S3)", c["sleep"]], ["Hibernate", c["hibernate"]],
               ["Modern Standby", c["modern_standby"]],
               ["Hard shutdowns with drive errors before them", c.get("drive_likely", "")],
               ["Hard shutdowns with drive warnings or hardware errors before them", c.get("drive_possible", "")],
               ["Hard shutdowns with no drive problem before them", c.get("drive_no_evidence", "")],
               ["Hard shutdowns the log does not cover", c.get("drive_unknown", "")],
               ["Drive errors right after boot / wake", c.get("drive_effect", "")],
               [f"Power cycles with {hv} drive problems", c.get("hl_cycles", "")],
               [f"Hard shutdowns with {hv} drive problems before them", c.get("hl_suspect", "")],
               [f"{hv} drive warning / error events", c.get("hl_events", "")],
               ["Power cycles triggered by software (not the user)", c.get("software", "")]]
    for k, v in result.get("hard_breakdown", {}).items():
        summary.append([f"Hard shutdown - {k}", v])
    labels = result.get("trigger_labels", {})
    for k, v in sorted(result.get("software_breakdown", {}).items(), key=lambda kv: -kv[1]):
        summary.append([f"Triggered by - {labels.get(k, k)}", v])
    ac = (result.get("ai") or {}).get("counts")
    if ac:
        summary += [["AI decision - agreed (rules, model and AI reviewer)", ac.get("agree", 0)],
                    ["AI decision - rules and model agree, AI reviewer not asked", ac.get("partial", 0)],
                    ["AI decision - rules, model and AI reviewer differ", ac.get("review", 0)],
                    ["AI decision - confirmed by an engineer", ac.get("confirmed", 0)]]
    if scope_text(result):
        summary.insert(1, ["Power cycles in this export", scope_text(result)])
    if inc["summary"]:
        sheets.insert(0, ("Summary", summary, [44, 110], None))
    if inc["drive"]:
        st = [["Time (UTC)", "Provider", "Event ID", "Meaning", "State", f"{hv}?", "Drive", "How identified", "Channel"]] + [
            [_fmt(e["time"]), e["provider"], e["eid"], e["label"], e["state"], _hl_text(e.get("hl", ""), hv),
             e.get("dev", ""), e.get("dev_basis", ""), e["channel"]] for e in result.get("storage_events", [])]
        sheets.append(("Storage events", st, [20, 34, 9, 30, 10, 16, 30, 34, 44], hl_problem(4, 5)))
    if inc["apps"]:
        se = [["Time (UTC)", "Provider", "Event ID", "What", "App / update / service", "Details", "Severity", "Channel"]] + [
            [_fmt(e["time"]), e["provider"], e["eid"], e["label"], e.get("subject", ""), e.get("detail", ""),
             e.get("state", ""), e["channel"]] for e in result.get("software_events", [])]
        sheets.append(("Software events", se, [20, 34, 9, 30, 44, 40, 10, 30], None))
    if inc["ai"] and result.get("ai"):
        sheets += _ai_sheets(result, offset_min)
    if inc["quality"]:
        ch = [["Channel", "Events", "From (UTC)", "To (UTC)"]] + [
            [x["channel"], x["events"], _fmt(x["start"]), _fmt(x["end"])] for x in result["channels"]]
        sheets.append(("Coverage", ch, [48, 10, 20, 20], None))
    if not sheets:   # a workbook needs a sheet
        sheets.append(("Summary", summary, [44, 110], None))

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("[Content_Types].xml",
                   '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
                   '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
                   '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
                   '<Default Extension="xml" ContentType="application/xml"/>'
                   '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>'
                   '<Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/>'
                   + "".join(f'<Override PartName="/xl/worksheets/sheet{i}.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>'
                             for i in range(1, len(sheets) + 1)) + "</Types>")
        z.writestr("_rels/.rels",
                   '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
                   '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
                   '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>'
                   "</Relationships>")
        z.writestr("xl/workbook.xml",
                   '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
                   '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
                   'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets>'
                   + "".join(f'<sheet name="{escape(s[0])}" sheetId="{i}" r:id="rId{i}"/>' for i, s in enumerate(sheets, 1))
                   + "</sheets></workbook>")
        z.writestr("xl/_rels/workbook.xml.rels",
                   '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
                   '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
                   + "".join(f'<Relationship Id="rId{i}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet{i}.xml"/>'
                             for i in range(1, len(sheets) + 1))
                   + f'<Relationship Id="rId{len(sheets) + 1}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/>'
                   "</Relationships>")
        z.writestr("xl/styles.xml",
                   '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
                   '<styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
                   '<fonts count="2"><font><sz val="11"/><name val="Calibri"/></font>'
                   '<font><b/><sz val="11"/><color rgb="FFFFFFFF"/><name val="Calibri"/></font></fonts>'
                   '<fills count="4"><fill><patternFill patternType="none"/></fill><fill><patternFill patternType="gray125"/></fill>'
                   '<fill><patternFill patternType="solid"><fgColor rgb="FF1428A0"/></patternFill></fill>'
                   '<fill><patternFill patternType="solid"><fgColor rgb="FFD3EFF3"/></patternFill></fill></fills>'
                   '<borders count="1"><border/></borders><cellStyleXfs count="1"><xf/></cellStyleXfs>'
                   '<cellXfs count="3"><xf/><xf fontId="1" fillId="2" applyFont="1" applyFill="1"/>'
                   '<xf fillId="3" applyFill="1"/></cellXfs>'
                   "</styleSheet>")
        for i, (_, table, widths, fill) in enumerate(sheets, 1):
            z.writestr(f"xl/worksheets/sheet{i}.xml", _sheet_xml(table, widths, fill))
    return buf.getvalue()


# ----------------------------------------------------------------- HTML report (and PDF)
# the app's "Soft indigo" colours and pastel chips (web/app.css), so a shared report looks like the app; printed (the
# PDF) it is A4 with page numbers, its colours kept and each table's header repeated on every page
CSS = """
:root{--ink:#1f2433;--muted:#666d80;--line:#e5e8f2;--bg:#f5f6fb;--card:#fff;--card-2:#f8f9fd;--accent:#4655c4;--accent-soft:#eceffd;
--ok:#277656;--ok-soft:#e7f5ee;--warn:#9a6418;--warn-soft:#fdf3e2;--bad:#b2453c;--bad-soft:#fcecea;
--purple:#6e56bd;--purple-soft:#f1edfc;--grey:#646b7d;--grey-soft:#f0f2f5;--sam:#187682;--sam-soft:#e2f4f6}
*{box-sizing:border-box}body{margin:0;font:14px/1.45 "Segoe UI",system-ui,-apple-system,sans-serif;color:var(--ink);background:var(--bg)}
.wrap{max-width:1180px;margin:0 auto;padding:28px 20px}h1{margin:0;color:var(--accent);font-size:24px}
.sub{color:var(--muted);margin:4px 0 16px}.tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;margin-bottom:20px}
.scope{background:var(--accent-soft);color:var(--accent);border-radius:8px;padding:7px 12px;margin:0 0 18px;font-size:13px;font-weight:600}
.tile{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:14px 16px;border-top:4px solid var(--c)}
.tile b{display:block;font-size:28px;line-height:1.1}.tile span{color:var(--muted);font-size:12.5px}
/* the case in a few bullets, and the AI's */
.brf{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:14px 16px 8px;margin-bottom:20px}
.brf>p{margin:0 0 8px;font-size:15px;font-weight:600}.brf table{border:0}.brf th{background:none;border:0;width:112px;vertical-align:top;padding:5px 10px 5px 0}
.brf td{background:none!important;border:0;padding:4px 0;font-size:13.5px}.brf ul,.aisum ul{margin:0;padding-left:16px}.brf li,.aisum li{margin:2px 0}
.aisum{font-size:13px}.aisum p{margin:0}
h2{font-size:16px;margin:26px 0 10px;break-after:avoid}.two{display:grid;grid-template-columns:1fr 1fr;gap:16px}.two h2{margin-top:4px}
table{width:100%;border-collapse:collapse;background:var(--card);border:1px solid var(--line);border-radius:10px;overflow:hidden}
th{background:var(--card-2);color:var(--muted);text-align:left;font-weight:600;font-size:12.5px;padding:8px 10px;border-bottom:1px solid var(--line)}
td{padding:7px 10px;border-top:1px solid var(--line);vertical-align:top;font-size:13px}tr:nth-child(even) td{background:#fbfbfe}
.chip{display:inline-block;padding:1px 8px;border-radius:999px;font-size:11.5px;font-weight:600;white-space:nowrap}
.shutdown,.healthy{background:var(--ok-soft);color:var(--ok)}.restart{background:var(--accent-soft);color:var(--accent)}
.hard,.reset,.error,.missing{background:var(--bad-soft);color:var(--bad)}.sleep{background:var(--purple-soft);color:var(--purple)}
.unknown,.nodata,.info{background:var(--grey-soft);color:var(--grey)}.slow,.warning{background:var(--warn-soft);color:var(--warn)}
.small{color:var(--muted);font-size:12px}.flag{color:var(--warn)}.cid{font-family:ui-monospace,Consolas,monospace;font-weight:600}
.samchip{background:var(--sam);color:#fff}.samp{background:var(--sam-soft);color:var(--sam);box-shadow:inset 0 0 0 1px var(--sam)}
tr.sam td{background:var(--sam-soft)!important}tr.sam td:first-child{box-shadow:inset 4px 0 0 var(--sam)}
.legend{font-size:12px;color:var(--muted);margin:-4px 0 8px}
/* the details: one block per power cycle - what happened, the drive, what triggered it, the evidence */
.cy{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:12px 14px 6px;margin:0 0 12px}
.cy h3{margin:0 0 6px;font-size:15px;display:flex;gap:8px;align-items:baseline;flex-wrap:wrap;break-after:avoid}
.kv{display:flex;flex-wrap:wrap;gap:2px 18px;font-size:12.5px;margin-bottom:2px}.kv i{font-style:normal;color:var(--muted)}
h4{font-size:11px;text-transform:uppercase;letter-spacing:.06em;color:var(--muted);margin:12px 0 4px;break-after:avoid}
.cy ul{margin:4px 0 6px;padding-left:18px;font-size:12.5px}.cy li{margin:2px 0}
.brief{font-size:13px;margin:2px 0 6px}.cy ul.why{color:var(--muted);font-size:11.5px}tr.info td{color:var(--muted)}
.cy table{margin:4px 0 8px}.cy td,.cy th{font-size:12px;padding:5px 8px}.cy td.t{white-space:nowrap}table.fx{table-layout:fixed}table.fx td{overflow-wrap:anywhere}
tr.grp td{background:var(--card-2)!important;color:var(--muted);font-size:11px;font-weight:600;padding:4px 8px;box-shadow:none!important}.none{color:var(--muted);font-size:12.5px;margin:2px 0 8px}
@page{size:A4;margin:14mm 12mm 15mm;
@bottom-left{content:"LENS power-cycle report";font:9px sans-serif;color:#8a8fa0}
@bottom-right{content:counter(page) " / " counter(pages);font:9px sans-serif;color:#8a8fa0}}
@media print{body{background:#fff;font-size:12px;-webkit-print-color-adjust:exact;print-color-adjust:exact}.wrap{max-width:none;padding:0}
table{border-radius:0}thead{display:table-header-group}tr{break-inside:avoid}td{font-size:11.5px}th{font-size:11px}
.tiles{grid-template-columns:repeat(6,1fr);gap:8px}.tile{padding:10px 12px}.tile b{font-size:22px}.cy h3,.kv{break-inside:avoid}}
"""


_SAM = " class='sam'"   # a row on the highlighted vendor's drive


def _chip(cls: str, text: str) -> str:
    return f"<span class='chip {cls}'>{html.escape(text)}</span>"


def _sam_chip(hl: str, label: str) -> str:
    return _chip("samchip" if hl == "yes" else "samp", label) if hl in ("yes", "probably") else ""


def _table(head, body_rows, widths=None) -> str:
    """widths: each column's share (%), for a table whose long cells must not squeeze the short ones."""
    cols = "<colgroup>" + "".join(f"<col style='width:{w}%'>" for w in widths) + "</colgroup>" if widths else ""
    return (f"<table{' class=fx' if widths else ''}>{cols}<thead><tr>" + "".join(f"<th>{h}</th>" for h in head)
            + "</tr></thead><tbody>" + "".join(body_rows) + "</tbody></table>")


def _summary_html(result: dict) -> list:
    e, c = html.escape, result["counts"]
    tiles = [("Normal shutdowns", c["shutdown"], "var(--ok)"), ("Restarts", c["restart"], "var(--accent)"),
             ("Hard shutdowns", c["hard"], "var(--bad)"),
             ("Sleep / hibernate", c["sleep"] + c["hibernate"] + c["modern_standby"], "var(--purple)"),
             ("Undetermined", c["unknown"], "var(--grey)")]
    out = ["<div class='tiles'>"] + [f"<div class='tile' style='--c:{col}'><b>{val}</b><span>{label}</span></div>"
                                    for label, val, col in tiles] + ["</div>"]
    b = _brief_of(result)
    out.append(f"<div class='brf'><p>{_rich(b['headline'])[3:-4]}</p><table>" + "".join(
        f"<tr><th>{e(r['title'])}</th><td>{_rich(chr(10).join('- ' + p['text'] for p in r['points']))}</td></tr>" for r in b["rows"])
        + "</table></div>")
    hard = sorted(result.get("hard_breakdown", {}).items(), key=lambda kv: -kv[1])
    labels = result.get("trigger_labels", {})
    trig = sorted(result.get("software_breakdown", {}).items(), key=lambda kv: -kv[1])
    if hard or trig:
        out.append("<div class='two'>")
        out.append("<div><h2>Hard shutdowns by kind</h2>" + (_table(["Kind", "Count"], [f"<tr><td>{e(k)}</td><td>{v}</td></tr>" for k, v in hard])
                   if hard else "<div class='none'>No hard shutdowns.</div>") + "</div>")
        out.append("<div><h2>Triggers</h2>" + (_table(["Trigger", "Power cycles"], [f"<tr><td>{e(labels.get(k, k))}</td><td>{v}</td></tr>" for k, v in trig])
                   if trig else "<div class='none'>No power cycles.</div>") + "</div>")
        out.append("</div>")
    return out


def _cycles_html(result: dict, offset_min: int, tz: str) -> list:
    """One row per power cycle, as the app's Power cycles tab: what happened, the drive, what triggered it, confidence."""
    e, hv, rows_ = html.escape, _hv(result), []
    for it in result["items"]:
        drv, sw = it.get("drive") or {}, it.get("software") or {}
        sleep, ds = it["type"] == "sleep", drv.get("state", "")
        sam = _sam_chip(drv.get("highlight"), drv.get("highlight_label", ""))
        off = f"asleep {it['duration']}" if sleep and it.get("duration") else f"off for {it['gap']}" if it.get("gap") else ""
        flags = "".join(f"<div class='small flag'>{e(f['text'])}</div>" for f in it["flags"] if f.get("severity") == "warn")
        cause = drv.get("cause_label", "") if not sleep else ""
        drive = (_chip(ds.replace(" ", ""), ds) + f" {sam}" + (f"<div class='small'>{e(cause)}</div>" if cause else "")
                 + (f"<div class='small'>{e(drv['effect_label'])}</div>" if drv.get("effect_label") else ""))
        swc = f"<b>{e(sw.get('label', ''))}</b><div class='small'>{e(sw.get('strength_label') or '')}</div>" if sw and not sleep else ""
        rows_.append(f"<tr{_SAM if sam else ''}><td class='cid'>{it['id']}</td><td>{_fmt(it.get('time'), offset_min)}</td>"
                     f"<td>{_chip(it['type'], TYPE_LABEL.get(it['type'], it['type']))} {e(it.get('subtype') or '')}"
                     f"<div class='small'>{e(off)}</div>{flags}</td><td>{drive}</td><td>{swc}</td>"
                     f"<td><b>{percent(it)}</b><div class='small'>{e(it.get('confidence_short') or '')}</div></td></tr>")
    return [f"<h2>Power cycles</h2><div class='legend'>Highlighted rows: problems on the {e(hv)} drive</div>",
            _table(["ID", f"When ({tz})", "What happened", "Drive", "Trigger", "Confidence, and why"], rows_)]


def _ai_summary_html(result: dict) -> list:
    """The AI's summary: of the case, or (scope) of the power cycles chosen in the AI panel."""
    e, sm = html.escape, (result["ai"].get("summary") or {})
    if not (sm.get("technical") or sm.get("simple")):
        return []
    head = sm.get("scope") or "AI summary"
    return [f"<h2>{e(head)}</h2><div class='two'>" + "".join(
        f"<div class='aisum'><h4>{t}</h4>{_rich(sm.get(k))}</div>"
        for k, t in (("technical", "For an engineer"), ("simple", "In simple words")) if sm.get(k)) + "</div>"]


def _ai_html(result: dict, offset_min: int, tz: str, summary: bool = True) -> list:
    """The decision layer: (summary: the AI's summary, then) each shutdown's decision (with the three voices), what the AI
    says about it and the engineer's answer."""
    e, ai = html.escape, result["ai"]
    out = ["<h2>AI decisions</h2><div class='legend'>For each shutdown: LENS's rules, its ML model"
           + (f" (v{ai['model_v']})" if ai.get("model_v") else "") + " and the AI reviewer (CodeMate). All three agree: the "
           "verdict. Otherwise each one's answer is shown and an engineer decides.</div>"]
    if summary:
        out = _ai_summary_html(result) + out
    rows_ = []
    for it in result["items"]:
        a = _ai_of(result, it["id"])
        if not a:
            continue
        cols, d = _ai_cols(a), a.get("decision") or {}
        cls = {"agree": "healthy", "partial": "restart", "confirmed": "healthy"}.get(d.get("status"), "info")
        tag = "" if d.get("status") == "review" else _chip(cls, cols["AI decision"])   # they differ: who said what
        said_by = f"{tag}<div class='small'>{e(_voices(a, cols))}</div>" if not a.get("sleep") else "<div class='small'>A sleep: no cause to decide</div>"
        rows_.append(f"<tr><td class='cid'>{it['id']}</td><td>{_fmt(it.get('time'), offset_min)}</td>"
                     f"<td>{said_by}</td>"
                     f"<td>{e(_plain(cols['What the AI says'])) or '<span class=small>Not read by the AI</span>'}</td><td>{e(cols['Engineer'])}</td></tr>")
    out.append(_table(["ID", f"When ({tz})", "Decision", "What the AI says", "Engineer"], rows_, [6, 15, 29, 34, 16])
               if rows_ else "<div class='none'>No shutdowns among the power cycles chosen.</div>")
    return out


def _ai_block(a: dict) -> str:
    """The AI's review of a power cycle, as the panel's AI card says it: the decision, the three voices, what the AI says
    and the engineer's answer."""
    e, cols, d = html.escape, _ai_cols(a), a.get("decision") or {}
    cls = {"agree": "healthy", "partial": "restart", "confirmed": "healthy"}.get(d.get("status"), "info")
    said = _plain(cols["What the AI says"])
    tag = "" if d.get("status") == "review" else _chip(cls, cols["AI decision"]) + " "
    out = ["<h4>AI review</h4>" + (f"<div>{tag}<span class='small'>{e(_voices(a, cols))}</span></div>" if not a.get("sleep") else ""),
           f"<div class='brief'>{e(said)}</div>" if said else "<div class='small'>Not read by the AI.</div>"]
    if cols["Engineer"]:
        out.append(f"<div><span class='small'>Engineer:</span> {e(cols['Engineer'])}</div>")
    return "".join(out)


def _list_title(w: dict, before: bool, off: str, on: str) -> str:
    """Where an app list runs, as the panel says it: since the boot of the power cycle before, until the next power-off."""
    if before:
        x = w.get("since")
        return f"{off.capitalize()} · since " + (f"{x} {'wake' if x.startswith('S') else 'boot'}" if x else "the start of the log")
    x = w.get("until")
    return f"{on.capitalize()} · until " + (f"{x} {'sleep' if x.startswith('S') else 'power-off'}" if x else "the end of the log")


def _detail_html(it: dict, result: dict, offset_min: int, tz: str) -> str:
    """One power cycle with everything its panel shows: its times, what was logged before it, the AI's review, the drive (the analysis, how LENS
    judged it, every event before power-off and after boot), apps, updates and services (the trigger, who asked for
    it, the analysis, every event before and after), the confidence, flags and the evidence."""
    e, hv = html.escape, _hv(result)
    drv, sw = it.get("drive") or {}, it.get("software") or {}
    sleep = it["type"] == "sleep"
    f = lambda t: _fmt(t, offset_min)   # noqa: E731
    seen, how = engine.last_sign(it)
    early = "before the log begins"
    kv = [("Started", f(it.get("start_time")) or early)] + (
        [("Asleep from", f(it.get("time"))), ("Woke at", f(it.get("end"))), ("Duration", it.get("duration")), ("Wake source", it.get("wake_source"))]
        if sleep else
        [("Went off", f(seen) + (f" ({how})" if how else "") if seen else early), ("Clean stop logged", f(it.get("stop_time")) or "none"),
         ("Off for", "not in the log" if it.get("gap") == "?" else it.get("gap")),
         ("Next start", f(it.get("boot_time")) + ("" if it.get("boot_logged", True) else " (the start itself is not logged)")),
         ("Boot type", it.get("boot_type") or "not logged")])
    out = [f"<div class='cy'><h3><span class='cid'>{it['id']}</span>{_chip(it['type'], TYPE_LABEL.get(it['type'], it['type']))}"
           f"{e(it.get('subtype') or '')}<span class='small'>{f(it.get('time'))} {tz} &middot; {'no verdict' if it['type'] == 'unknown' else percent(it) + ' confidence'}</span></h3>",
           "<div class='kv'>" + "".join(f"<span><i>{k}</i> {e(str(v))}</span>" for k, v in kv if v) + "</div>"]
    off, on = ("before sleep", "after wake") if sleep else ("before power-off", "after boot")
    a = _ai_of(result, it["id"])
    if it.get("claim"):
        out.append(f"<h4>Logged before it</h4><div>{e(it['claim']['text'])}</div>"
                   + (f"<div class='small'>{e(it['claim']['open'])}</div>" if it["claim"].get("open") else ""))
        more = [x for x in it.get("issues") or [] if x["key"] != it["claim"].get("issue")]
        if more:
            out.append("<div class='small'>Logged as well: " + "; ".join(e(_issue(x)) for x in more) + ".</div>")
    if a:
        out.append(_ai_block(a))
    # the drive: what it comes to, a line each, then every event in its windows
    sam = _sam_chip(drv.get("highlight"), drv.get("highlight_label", "")) if drv.get("highlight") in ("yes", "probably") else ""
    out.append(f"<h4>Drive {sam}</h4>")
    dw = drv.get("window_s") or (result.get("settings") or {}).get("drive_window_s") or 60
    if drv.get("cause"):
        out.append("<ul class='why'>" + "".join(f"<li>{e(r)}</li>" for r in drv.get("points") or []) + "</ul>")
    groups = [g for g in ((f"{off.capitalize()} · last {dw} s", drv.get("before")), (f"{on.capitalize()} · first {dw} s", drv.get("after"))) if g[1]]
    devs = Counter(x.get("dev") for _, w in groups for x in w["events"] if x.get("dev") and x.get("state") != "info")
    main = devs.most_common(1)[0][0] if devs else ""   # named once, above the table; a row names any other drive
    if main:
        out.append(f"<div class='small'>Drive in these events: {e(main)}</div>")
    rows_ = []
    for title, w in groups:
        evs = w["events"]
        rows_.append(f"<tr class='grp'><td colspan='5'>{e(title)} &middot; {len(evs):,} event{'' if len(evs) == 1 else 's'} &middot; {e(w.get('state') or '')}</td></tr>")
        if not evs:
            rows_.append(f"<tr><td colspan='5' class='small'>{'No log covers this window.' if w.get('state') == 'no data' else 'No drive events in this window.'}</td></tr>")
        for x in evs:
            who, info = x.get("hl", ""), x.get("state") == "info"
            badge = _sam_chip(who, hv)
            where = " · ".join(v for v in (x.get("dev") if x.get("dev") != main else "", x.get("dev_basis")) if v)
            rows_.append(f"<tr{_SAM if badge and not info else ' class=info' if info else ''}><td class='t'>{_off(x.get('offset_s'))}</td>"
                         f"<td class='t'>{f(x['time'])[11:]}</td><td>{x['eid']} {e(x['label'])} <span class='small'>&middot; {e(x['provider'])}</span>"
                         f"{'<div class=small>' + e(x['fields']) + '</div>' if x.get('fields') else ''}</td>"
                         f"<td>{_chip(x['state'].replace(' ', ''), x['state'])}</td>"
                         f"<td class='dv'>{badge}<div class='small'>{e(where)}</div></td></tr>")
    if rows_:
        out.append(_table(["Offset", "Time", "Event", "State", "Drive"], rows_, [8, 10, 50, 10, 22]))
    cut = sum(max(0, (w.get("total") or 0) - len(w["events"])) for _, w in groups)
    if cut:
        out.append(f"<div class='none'>Not listed: {cut:,} more event{'s' if cut > 1 else ''} - in the Excel export.</div>")
    # apps, updates and services: the trigger, who asked, the analysis, then every event before and after
    if sw:
        out.append("<h4>Apps, updates &amp; services</h4>")
        init = sw.get("initiator") or {}
        if not sleep:
            how = sw.get("strength_label") if sw.get("strength") in ("confirmed", "likely", "possible") else ""
            out.append(f"<div><span class='small'>Trigger:</span> <b>{e(sw.get('label', ''))}</b> <span class='small'>{e(how)}</span></div>")
        who = [("Requested by", init.get("process")), ("Account", _account(init)), ("Path", init.get("path")),
               ("Reason", init.get("reason_text")), ("Type", init.get("type")), ("Comment", init.get("comment")),
               ("Logged at", f(init.get("time")) if init.get("time") else "")]
        if any(v for _, v in who):
            out.append("<div class='kv'>" + "".join(f"<span><i>{k}</i> {e(str(v))}</span>" for k, v in who if v) + "</div>")
        said = [r for r in sw.get("reasons", []) if not (init and (r.startswith(("Reason given: ", "Comment: ")) or " requested by " in r))]
        if said:
            out.append(f"<div class='brief'>{e(' '.join(r if r.rstrip().endswith(('.', '!', '?')) else r.rstrip() + '.' for r in said))}</div>")
        rows_ = []
        for side in ("before", "after"):
            w = sw.get(side)
            if not w:
                continue
            evs = w.get("events") or []
            more = (w.get("total") or 0) - len(evs)
            rows_.append(f"<tr class='grp'><td colspan='5'>{e(_list_title(w, side == 'before', off, on))} &middot; {len(evs):,} event{'' if len(evs) == 1 else 's'}"
                         + (f" (the nearest of {w['total']:,})" if more > 0 else "") + "</td></tr>")
            if not evs:
                rows_.append("<tr><td colspan='5' class='small'>No app, update or service events in this window."
                             + ("" if w.get("app_covered", True) else " No Application log for this time.") + "</td></tr>")
            rows_ += [f"<tr{' class=info' if (x.get('state') or 'info') == 'info' else ''}><td class='t'>{_off(x.get('offset_s'))}</td><td class='t'>{f(x['time'])[5:]}</td>"
                      f"<td>{x['eid']} {e(x['label'])} <span class='small'>&middot; {e(x['provider'])}</span></td>"
                      f"<td>{e(x.get('subject') or '')}<div class='small'>{e(x.get('detail') or '')}</div></td>"
                      f"<td>{_chip(x.get('state') or 'info', x.get('state') or 'info')}</td></tr>" for x in evs]
        if rows_:
            out.append(_table(["Offset", "Time", "Event", "App / update / service", "Severity"], rows_, [9, 14, 36, 29, 12]))
    # confidence, flags, the evidence
    miss = it.get("evidence_missing", [])
    out.append(_confidence_html(it))
    if it.get("flags"):
        out.append("<h4>Flags</h4><ul>" + "".join(f"<li class='{'flag' if x.get('severity') == 'warn' else ''}'>{e(x['text'])}</li>"
                                                  for x in it["flags"]) + "</ul>")
    out.append("<h4>Evidence</h4><ul>" + "".join(
        f"<li><b>{x['eid']}</b> {e(x['label'])} <span class='small'>&middot; {e(x['provider'])} &middot; {f(x['time'])}"
        f"{' &middot; ' + e(x['note']) if x.get('note') else ''}</span></li>" for x in it.get("evidence_found", []))
        + "".join(f"<li class='small'>not in the log: {e(m)}</li>" for m in miss)
        + ("" if it.get("evidence_found") or miss else "<li class='small'>No direct evidence - the verdict rests on what is missing.</li>")
        + "</ul>")
    out.append("</div>")
    return "".join(out)


def _confidence_html(it: dict) -> str:
    """The confidence and every reason it is not 100%: the points add up to it (lens/confidence.py)."""
    e, why = html.escape, it.get("confidence_why")
    if why is None:
        return (f"<h4>Confidence</h4><div><b>{percent(it)}</b> <span class='small'>This case was analysed by an older LENS, which "
                "did not keep the reasons. Analyse it again to see them.</span></div>")
    undecided = it["type"] == "unknown"
    rows_ = "".join(f"<li>{'' if undecided else '-' + str(w['points']) + ': '}{e(w['text'])}</li>" for w in why)
    return (f"<h4>Confidence</h4><div><b>{'No verdict' if undecided else percent(it)}</b> "
            f"<span class='small'>{e('' if undecided else it.get('confidence_ok') or '')}</span></div>" + (f"<ul>{rows_}</ul>" if rows_ else ""))


def _off(s) -> str:
    if not isinstance(s, (int, float)):
        return ""
    a = abs(s)
    if a < 60:
        return f"{s:+.0f} s"
    m, sec = divmod(int(round(a)), 60)
    h, m = divmod(m, 60)
    return ("-" if s < 0 else "+") + (f"{h}h {m}m" if h else f"{m}m {sec}s")


def _drive_list_html(result: dict, offset_min: int, tz: str) -> list:
    """Every drive warning and error in the logs (normal activity is counted, not listed)."""
    e, hv = html.escape, _hv(result)
    evs = result.get("storage_events", [])
    bad = [x for x in evs if x.get("state") != "info"]
    rows_ = []
    for x in bad:
        who = x.get("hl", "")
        badge = _sam_chip(who, hv)
        rows_.append(f"<tr{_SAM if badge else ''}><td>{_fmt(x['time'], offset_min)}</td>"
                     f"<td>{x['eid']} {e(x['label'])} <span class='small'>&middot; {e(x['provider'])}</span></td>"
                     f"<td>{_chip(x['state'].replace(' ', ''), x['state'])}</td><td>{badge} {e(x.get('dev') or '')}"
                     f"<div class='small'>{e(x.get('dev_basis') or '')}</div></td><td class='small'>{e(x.get('channel', ''))}</td></tr>")
    note = f"{len(evs) - len(bad):,} normal-activity events are counted, not listed." if len(evs) > len(bad) else ""
    return [f"<h2>Every drive warning and error</h2><div class='legend'>{len(bad):,} in the logs. {note}</div>",
            _table([f"Time ({tz})", "Event", "State", "Drive", "Log"], rows_) if rows_ else "<div class='none'>None logged.</div>"]


def _apps_list_html(result: dict, offset_min: int, tz: str) -> list:
    """Every app, update and service event in the logs."""
    e, evs = html.escape, result.get("software_events", [])
    rows_ = [f"<tr><td>{_fmt(x['time'], offset_min)}</td><td>{x['eid']} {e(x['label'])} <span class='small'>&middot; {e(x['provider'])}</span></td>"
             f"<td>{e(x.get('subject') or '')}<div class='small'>{e(x.get('detail') or '')}</div></td>"
             f"<td>{_chip(x.get('state') or 'info', x.get('state') or 'info')}</td></tr>" for x in evs]
    return [f"<h2>Every app, update and service event</h2><div class='legend'>{len(evs):,} in the logs</div>",
            _table([f"Time ({tz})", "Event", "App / update / service", "Severity"], rows_) if rows_ else "<div class='none'>None logged.</div>"]


def _quality_html(result: dict, offset_min: int) -> list:
    e = html.escape
    out = ["<h2>Log coverage</h2>", _table(["Log", "Events", "From", "To"], [
        f"<tr><td>{e(ch['channel'])}</td><td>{ch['events']:,}</td><td>{_fmt(ch['start'], offset_min)}</td>"
        f"<td>{_fmt(ch['end'], offset_min)}</td></tr>" for ch in result["channels"]])]
    integ, notes = result["integrity"], []
    if integ.get("filtered"):
        notes.append(FILTERED_LOG)
    for x in integ.get("cut_files") or []:
        notes.append(f"{x['file']} is damaged: Windows could read {x['events']:,} events of it, up to {_fmt(x.get('until'), offset_min)}. "
                     "What came after that is missing")
    for x in integ.get("unreadable_files") or []:
        notes.append(f"{x['file']} could not be read: {x['error']}")
    if integ["missing_channels"]:
        notes.append("Missing logs: " + ", ".join(integ["missing_channels"]))
    for g in integ["record_gaps"]:
        notes.append(f"{g['channel']}: {g['missing']} records missing between {_fmt(g['start'], offset_min)} and {_fmt(g['end'], offset_min)}")
    for x in integ["clears"]:
        notes.append(f"Log cleared at {_fmt(x['time'], offset_min)}")
    for x in integ["time_changes"]:
        notes.append(f"System clock changed by {x['delta']} at {_fmt(x['time'], offset_min)}")
    for o in integ.get("other_computers") or []:
        notes.append(f"Logs from another PC left out: {o['computer']} ({o['events']:,} events) - analyse each PC on its own")
    if integ.get("duplicates"):
        notes.append(f"{integ['duplicates']:,} duplicate events counted once")
    for x in integ.get("time_fixes") or []:
        notes.append(f"Clock wrong at the boot of {_fmt(x['time'], offset_min)}: {x['events']} events moved by {x['delta']}"
                     + ("" if x.get("other_logs") else " (System log only)"))
    chk = integ.get("boot_check") or {}
    for x in chk.get("off") or []:
        notes.append(f"Windows' uptime counter at {_fmt(x['time'], offset_min)} points to a start at {_fmt(x['says'], offset_min)}, "
                     + (f"LENS found one at {_fmt(x['found'], offset_min)}" if x.get("found") else "which is not in the log"))
    out.append("<h2>Data quality</h2>" + (_table(["Finding"], [f"<tr><td>{e(n)}</td></tr>" for n in notes]) if notes
                                          else "<div class='none'>No missing logs or records, no cleared logs, no clock changes.</div>"))
    if chk.get("readings"):
        out.append(f"<div class='legend' style='margin-top:8px'>Self-check: the starts LENS found agree with Windows' own uptime counter "
                   f"(event 6013) in {chk['agree']:,} of {chk['readings']:,} readings.</div>")
    return out


def to_html(result: dict, offset_min: int = 0, include=None) -> bytes:
    """The report: the parts in `include` (include_of; without it the summary, the power cycles, their details and
    data quality) for the power cycles in the result (select). Printed, it is the PDF."""
    e, inc, tz = html.escape, include_of(include), _tz_label(offset_min)
    parts = [f"<!doctype html><html><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'>"
             f"<title>LENS report - {e(result.get('computer') or 'case')}</title><style>{CSS}</style></head><body><div class='wrap'>",
             f"<h1>LENS power-cycle report</h1><div class='sub'>{e(result.get('computer') or '')} &middot; "
             f"{_fmt(result['coverage']['start'], offset_min)} to {_fmt(result['coverage']['end'], offset_min)} ({tz}) &middot; "
             f"{result['event_count']:,} events &middot; generated {_fmt(result['generated'], offset_min)}</div>"]
    if scope_text(result):
        parts.append(f"<div class='scope'>This report: {e(scope_text(result))}</div>")
    ai = inc["ai"] and result.get("ai")
    if inc["summary"]:
        parts += _summary_html(result)
    if ai and (inc["summary"] or (ai.get("summary") or {}).get("scope")):   # the case's, or the AI panel's of these
        parts += _ai_summary_html(result)
    if inc["cycles"]:
        parts += _cycles_html(result, offset_min, tz) if result["items"] else ["<h2>Power cycles</h2><div class='none'>None chosen.</div>"]
    if ai and (inc["cycles"] or not (inc["summary"] or inc["details"])):
        parts += _ai_html(result, offset_min, tz, summary=False)
    if inc["details"] and result["items"]:
        parts.append("<h2>Power cycle details</h2>")
        parts += [_detail_html(it, result, offset_min, tz) for it in result["items"]]
    if inc["drive"]:
        parts += _drive_list_html(result, offset_min, tz)
    if inc["apps"]:
        parts += _apps_list_html(result, offset_min, tz)
    if inc["quality"]:
        parts += _quality_html(result, offset_min)
    parts.append("<p class='small'>Generated by LENS. Verdicts come from fixed rules, so the same logs always give the same ones; every "
                 "confidence says why it is what it is.</p></div></body></html>")
    return "".join(parts).encode("utf-8")
