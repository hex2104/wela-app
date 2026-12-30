"""What LENS asks the AI, and how it checks each answer: the AI boxes of LENS's flow diagram.

  review   the LLM reviewer: one power cycle, from its own lists only - the power signals, the drive's events and the
           apps' around it - each event tagged E1, E2 ... - with the most similar power cycles engineers confirmed
           before (past cases P1, P2 ...) and the issues LENS found by name (I1, I2 ...: lens/issues.py). The AI gives a
           verdict, a cause, the issue it was, reasons citing those tags, and what to decide about the drive. LENS checks
           every citation against what it sent; lens/decision.py sets the AI's cause beside the rules' and the model's.
           The AI is not told the rules' verdict: a second opinion, not an echo.
  explain  the event learner: what an event ID in the case means, its category and severity, beside what LENS knows.
  summary  the AI summary: the case in a few bullets, for an engineer and in simple words.
  chat     Ask LENS: any question about the case (or one power cycle of it), answered in short Markdown that cites the
           case's power cycles and events; LENS marks every citation it cannot find in what it sent.

Before a question leaves the PC the computer's name, people's accounts, profile folders and the drives' serial numbers
in it become [PC-1], [USER-1], [SERIAL-1] ... (Settings can turn masking off). Only the data is masked, never the task.
"""
from __future__ import annotations

import re
from typing import Dict, List, Optional

from . import ai, brief, catalog, decision, issues, people, reference
from .confidence import explain as why_confidence
from .confidence import percent
from .engine import account_kind, last_sign

VERDICTS = ("shutdown", "restart", "hard", "sleep", "unknown")
CAUSES = ("drive", "software", "user", "power", "unknown")
CATEGORIES = ("power", "storage", "hardware", "driver", "app", "update", "service", "security", "other")
SEVERITIES = ("info", "warning", "error", "critical")
TYPE_WORDS = {"shutdown": "Normal shutdown", "restart": "Restart", "hard": "Hard shutdown", "sleep": "Sleep / resume",
              "unknown": "Undetermined"}
LEVEL = {1: "critical", 2: "error", 3: "warning"}
LOG_NAMES = {"s": "System", "a": "Application", "p": "Storport", "o": "another log"}
PER_LIST = 60          # events sent from one list: the nearest to the power cycle
FIELDS = 260           # characters of an event's fields or message
STATUS_LINE = re.compile(r"\s*\([^()]*\)$")


# ------------------------------------------------------------------ masking
class Masker:
    """Replaces the PC's name, people's accounts and the drives' serial numbers with [PC-1], [USER-1], [SERIAL-1] ...,
    and a profile folder (C:\\Users\\<name>) with C:\\Users\\[USER]. Whose names those are: lens/people.py."""

    def __init__(self, result: dict, on: bool = True):
        self.on, self.pairs = bool(on), []
        if not self.on:
            return

        def add(value, kind):
            v = str(value or "").strip()
            if len(v) < 3 or any(v.lower() == r.lower() for r, _ in self.pairs):
                return
            n = 1 + sum(1 for _, t in self.pairs if t.startswith(f"[{kind}-"))
            self.pairs.append((v, f"[{kind}-{n}]"))

        add(result.get("computer"), "PC")
        for d in result.get("disks") or []:
            add(d.get("SerialNumber"), "SERIAL")
        for it in result.get("items") or []:
            u = ((it.get("software") or {}).get("initiator") or {}).get("user")
            if u and account_kind(u) == "user":
                add(u, "USER")
        host = str(result.get("computer") or "").split(".")[0]     # Windows logs it with its domain, the events' fields have it without
        alone = [(host, "[PC-1]")] if len(host) >= 3 and host.lower() not in people.words() else []
        pats = sorted(self.pairs + [x for x in alone if all(host.lower() != r.lower() for r, _ in self.pairs)], key=lambda p: -len(p[0]))
        self.pats = [(re.compile(r"(?<![\w-])" + re.escape(r) + people.END, re.I), t) for r, t in pats]
        for a in people.of(result):              # the other people the events name
            add(a, "USER")
        self.pairs.sort(key=lambda p: -len(p[0]))
        stands = {r.lower(): t for r, t in self.pairs}
        self.names = people.Names([r for r, t in self.pairs if t.startswith("[USER-")], lambda who: stands.get((who or "").lower()) or "[USER]")

    def __call__(self, text: str) -> str:
        if not self.on:
            return text
        text = self.names(text)
        for p, t in self.pats:
            text = p.sub(t, text)
        return people.PROFILE.sub(lambda m: m.group(1) + "[USER]", text)

    def legend(self, text: str) -> List[list]:
        """[token, what it stands for] for the tokens in a question - shown on this PC only, never sent."""
        out = [[t, r] for r, t in self.pairs if t in text]
        return out + ([["[USER]", "a person's account, SID, e-mail address or profile folder"]] if self.on and "[USER]" in text else [])


# ------------------------------------------------------------------ helpers
def _t(iso: Optional[str]) -> str:
    return f"{iso[:10]} {iso[11:19]} UTC" if iso and len(iso) >= 19 else "not logged"


def _prov(p: str) -> str:
    return (p or "").replace("Microsoft-Windows-", "")


def _clip(s, n: int = FIELDS) -> str:
    s = " ".join(str(s or "").split())
    return s if len(s) <= n else s[:n - 1] + "…"


def _level(e: dict) -> str:
    return LEVEL.get(e.get("level")) or (e.get("state") if e.get("state") in ("error", "warning") else "info")


def _off(e: dict) -> str:
    o = e.get("offset_s")
    return f"{o:+.1f} s" if isinstance(o, (int, float)) else _t(e.get("time"))


def _task(text: str) -> str:
    return "\n\nTASK\n" + text.strip()


# every answer about a case: what the log shows, or that it does not show it
PLAIN = ("Write what the log shows as facts. Where it does not show something, write that the log does not show it. "
         "Never write likely, possibly, probably, maybe, perhaps, might or may have.")
# the tags are for LENS's check: whoever reads the answer has never seen them
WORDS = ("Say in words what each event was and when, as for a reader who has no list of tags: \"the drive was reset 17 s before the end "
         "[E5]\", never \"after E5\" or \"between E5 and E9\". A tag stands only in brackets, after the words it backs, and the sentence must read right without it.")
# most power cycles are normal, and the AI has to be able to say so
NORMAL = ("Most power cycles are normal. When the events show an orderly stop, or a sleep that woke, and nothing that failed, say that it was normal "
          "and that there is nothing to look into: that is a full answer. Do not look for a problem, and do not present a routine event as one.")


# ------------------------------------------------------------------ review: the LLM reviewer
def lens_cause(it: dict) -> str:
    """The rules' verdict for a power cycle, in the AI's words (lens/decision.py): drive, software, user, power, unknown."""
    return decision.rule_cause(it) or "unknown"


def issue_lines(xs: List[dict], by_idx: Dict[int, str] = None) -> tuple:
    """Issues by name as the AI reads them, tagged I1, I2 ... -> (lines, {tag: {"key", "name", "event": its E tag}})."""
    out, got = [], {}
    for i, x in enumerate(xs, 1):
        t, like, seen, e = x.get("team"), x.get("like"), x.get("seen"), (by_idx or {}).get(x.get("idx"))
        team = f'the team knows it as "{t["name"]}"' + (f" ({t['ticket']})" if t.get("ticket") else "") + (f", cause: {t['cause']}" if t.get("cause") else "") if t else \
            f'the team had this kind before: {like["issue"]}, "{like["name"]}"' if like else ""
        out.append(" | ".join(c for c in (f"I{i}", x["name"], x.get("facts") or "", issues.when(x) if "ago_s" in x else "", issues.counted(x),
                                          f"also on {seen['pcs']} other PC{'s' if seen['pcs'] > 1 else ''}" if seen else "", team,
                                          f"power cycles {', '.join(x['at'][:12])}" if x.get("at") else "", f"event {e}" if e else "") if c))
        got[f"I{i}"] = {"key": x["key"], "name": x["name"], "event": e}
    return out, got


def review(result: dict, cycle_id: str, mask: bool = True, past: List[dict] = None, rows: Dict[int, dict] = None) -> dict:
    """past: confirmed power cycles like this one (decision.similar), shown as examples. rows: the events LENS has no rule for that
    came right before it (it["others"]), as the case's lists show them: {event idx: row}, with what Windows wrote."""
    it = next((x for x in result.get("items") or [] if x.get("id") == cycle_id), None)
    if not it:
        raise ValueError(f"There is no power cycle {cycle_id or '(none chosen)'} in this case")
    m = Masker(result, mask)
    out, tags, by_idx = cycle_block(it, rows)
    named, known = issue_lines((it.get("issues") or []) + (it.get("others") or []), by_idx)
    if named:
        out += ["\nISSUES BY NAME - what came right before it, and how often each came before this PC's hard shutdowns and normal stops"] + named
    past_lines = []
    for i, p in enumerate(past or [], 1):
        note = (f" | it was: {p['issue'].get('name')}" if p.get("issue") else "") + (f' | engineer\'s note: "{_clip(p.get("note"), 200)}"' if p.get("note") else "")
        past_lines.append(f"P{i} | similarity {p.get('similarity')} | {p.get('desc')} | confirmed cause: {p.get('cause')}{note}")
    if past_lines:
        out += ["\nPAST CASES - similar power cycles from earlier cases, their cause confirmed by an engineer; examples "
                "only: judge this power cycle by its own events"] + past_lines
    data = m("\n".join(out))
    sleep = it.get("type") == "sleep"
    prompt = data + _task(f"""
You describe sleep {it['id']} of a PC with an SSD, for engineers. From the events above only, say what kind of sleep it was, what
put the PC to sleep, what woke it, and whether the drive or an app logged a problem right before the sleep or right after the wake.
Reply with JSON only, in exactly this shape:
{{"reasons": [{{"text": "one short sentence", "events": ["E1"]}}], "technical_summary": "two or three sentences for an engineer", "simple_summary": "one or two plain sentences for someone who is not an engineer"}}
{PLAIN}
{WORDS}
{NORMAL}
Give at most 5 reasons. Every reason cites at least one event by its tag, and only tags listed above (E1, E2 ...).""" if sleep else f"""
You are the second opinion on power cycle {it['id']} for engineers who read the logs of PCs with an SSD. From the events above only, decide:
- verdict: what kind of power cycle it was - "shutdown" (an orderly power-off), "restart", "hard" (a hard shutdown:
  power lost, a hang, a crash or a forced reset, with no clean stop), "sleep" (sleep, hibernate or modern standby, then
  a wake) or "unknown";
- cause: what brought it about; for an orderly stop that is who or what asked for it, and no fault - "drive" (the storage drive), "software" (an app, a driver, an update, an installer or
  a service), "user" (a person chose to shut down, restart or crash it), "power" (events say so: the battery was empty, the PC too
  hot) or "unknown" (no event shows a cause: a power cut, a hang and a system drive that stops answering all leave none);
- issue: the issue by name above that explains it, by its tag ("I1"), or "none" when none of them does. What comes as often
  before normal stops explains nothing;
- confidence: from 0 to 1.
Reply with JSON only, in exactly this shape:
{{"verdict": "one of the five above", "cause": "one of the five above", "issue": "none", "confidence": 0.5, "reasons": [{{"text": "one short sentence", "events": ["E1"]}}], "technical_summary": "two or three sentences for an engineer", "simple_summary": "one or two plain sentences for someone who is not an engineer"}}
{PLAIN}
{WORDS}
{NORMAL}
Give at most 5 reasons. Every reason cites at least one event by its tag, and only tags listed above (E1, E2 ...: never
a past case's P1 or an issue's I1).""")
    return {"prompt": prompt, "tags": {t: m(x) for t, x in tags.items()}, "idx": {t: i for i, t in by_idx.items()}, "issues": known,
            "names": tag_names(it, by_idx, m), "masked": m.legend(data), "cycle": it["id"], "past": past or [], "sleep": sleep,
            "lens": {"verdict": it.get("type"), "cause": lens_cause(it), "confidence": it.get("confidence"),
                     "subtype": it.get("subtype"), "needs_review": bool(it.get("needs_review"))}}


def tag_names(it: dict, by_idx: Dict[int, str], m=lambda t: t) -> Dict[str, dict]:
    """{tag: {"src", "eid", "name"}} - Kernel-Power, 41, "Unclean shutdown reported": what the page and the reports call an event the AI cited, in place of its tag."""
    d, sw, out = it.get("drive") or {}, it.get("software") or {}, {}
    lists = [it.get("evidence_found")] + [(w or {}).get("events") for w in (d.get("before"), d.get("after"), sw.get("before"), sw.get("after"))]
    for e in [e for xs in lists for e in xs or []] + [{**x, "label": x["name"]} for x in issues.loose(it)]:
        t = by_idx.get(e.get("idx"))
        if t and t not in out:
            out[t] = {"src": _prov(e.get("provider")), "name": m(STATUS_LINE.sub("", e.get("label") or "") or _prov(e.get("provider"))), "eid": e.get("eid")}
    return out


def cycle_block(it: dict, rows: Dict[int, dict] = None):
    """One power cycle as the AI reads it - its times, power signals and its own lists (drive before and after, apps
    before and after, other warnings and errors before: rows, see review), each event on a line tagged E1, E2 ...
    -> (lines, {tag: line}, {event idx: tag})."""
    tags, by_idx, out = {}, {}, []

    def line(e: dict, cells: List[str]) -> None:
        i = e.get("idx")
        tag = by_idx.get(i) if i is not None else None
        text = " | ".join(c for c in cells if c)
        if not tag:
            tag = f"E{len(tags) + 1}"
            tags[tag] = text
            if i is not None:
                by_idx[i] = tag
        out.append(f"{tag} | {text}")

    sleep, d, sw = it.get("type") == "sleep", it.get("drive") or {}, it.get("software") or {}
    off, on = ("it went to sleep", "it woke") if sleep else ("it went off", "boot")
    out.append(f"POWER CYCLE {it['id']}")
    if sleep:
        out.append(f"Went to sleep: {_t(it.get('time'))}. Woke: {_t(it.get('end'))}. Asleep for {it.get('duration') or '?'}. "
                   f"Wake source: {it.get('wake_source') or 'not logged'}.")
    else:
        seen, how = last_sign(it)
        out.append(f"Last sign of life: {_t(seen)}{f' ({how})' if how else ''}. Clean stop logged: "
                   f"{_t(it.get('stop_time')) if it.get('stop_time') else 'none'}. Next boot: {_t(it.get('boot_time'))} "
                   f"({it.get('boot_type') or 'boot type not logged'}). Off for {it.get('gap') or '?'}.")
    init = sw.get("initiator") or {}
    out.append("\nPOWER SIGNALS (times in UTC)")
    for e in it.get("evidence_found") or []:
        extra = ""
        if e.get("signal") == "SHUTDOWN_REQUEST" and init and not e.get("note"):
            extra = "; ".join(f"{k}: {_clip(v, 160)}" for k, v in (("process", init.get("process")), ("on behalf of", init.get("user")),
                              ("type", init.get("type")), ("reason", init.get("reason_text") or init.get("reason")),
                              ("comment", init.get("comment"))) if v)
        line(e, [_t(e.get("time")), f"{_prov(e.get('provider'))} {e.get('eid')}", STATUS_LINE.sub("", e.get("label") or ""),
                 _clip(e.get("note")), extra])
    if not it.get("evidence_found"):
        out.append("(none)")

    def drive_list(w: dict, before: bool) -> None:
        if not w:
            return
        evs = w.get("events") or []
        sent = evs[-PER_LIST:] if before else evs[:PER_LIST]
        span = f"{'last' if before else 'first'} {d.get('window_s') or '?'} s {'before ' + off if before else 'after ' + on}"
        out.append(f"\nDRIVE EVENTS - {span}; offsets from {'the last sign of life' if before and not sleep else off if before else on}"
                   + ("" if w.get("storport_covered", True) else " (no Storport log covers this time)")
                   + (f"; the {len(sent)} nearest of {len(evs)}" if len(sent) < len(evs) else ""))
        for e in sent:
            dev = f"drive: {e['dev']}" + (f" ({e['vendor']})" if e.get("vendor") else "") if e.get("dev") else ""
            line(e, [_off(e), _level(e), f"{_prov(e.get('provider'))} {e.get('eid')}", e.get("label") or "",
                     _clip(e.get("fields")), dev])
        if not sent:
            out.append("(none)")

    def app_list(w: dict, before: bool) -> None:
        if not w:
            return
        evs, total = w.get("events") or [], w.get("total") or 0
        sent = evs[-PER_LIST:] if before else evs[:PER_LIST]
        edge = ("since the power cycle before it" if w.get("since") else "since the log starts") if before \
            else ("until the power cycle after it" if w.get("until") else "until the log ends")
        out.append(f"\nAPPS, UPDATES AND SERVICES - {'before ' + off if before else 'after ' + on}, {edge}"
                   + ("" if w.get("app_covered", True) else " (no Application log covers this time)")
                   + (f"; the {len(sent)} nearest of {total}" if len(sent) < total else ""))
        for e in sent:
            line(e, [_off(e), _level(e), f"{_prov(e.get('provider'))} {e.get('eid')}", e.get("label") or "",
                     _clip(" · ".join(x for x in (e.get("subject"), e.get("detail")) if x))])
        if not sent:
            out.append("(none)")

    drive_list(d.get("before"), True)
    drive_list(d.get("after"), False)
    app_list(sw.get("before"), True)
    rest = sorted((x for x in issues.loose(it) if x.get("ago_s") is not None), key=lambda x: -x["ago_s"])
    if rest:
        out.append(f"\nOTHER EVENTS before {off} - those that go with the failures, and warnings and errors LENS has no rule for (counted under ISSUES BY NAME)"
                   + ("; and the last of each kind that the drive logged in the days before" if it.get("days") else ""))
        for x in rest:
            r = (rows or {}).get(x["idx"]) or {}
            line({"idx": x["idx"]}, [f"{-x['ago_s']:+.1f} s", _level(r) if r else "", f"{_prov(x['provider'])} {x['eid']}", x["name"],
                                     _clip(r.get("msg") or r.get("text")), next((issues.counted(y) for y in it.get("days") or [] if y["idx"] == x["idx"]), "")])
    app_list(sw.get("after"), False)
    return out, tags, by_idx


_VERDICT_WORDS = [("hard", "hard"), ("crash", "hard"), ("power loss", "hard"), ("unexpected", "hard"),
                  ("restart", "restart"), ("reboot", "restart"), ("sleep", "sleep"), ("hibernat", "sleep"),
                  ("standby", "sleep"), ("shutdown", "shutdown"), ("shut down", "shutdown"), ("orderly", "shutdown")]
_CAUSE_WORDS = [("drive", "drive"), ("storage", "drive"), ("ssd", "drive"), ("disk", "drive"), ("nvme", "drive"),
                ("software", "software"), ("app", "software"), ("update", "software"), ("install", "software"),
                ("service", "software"), ("user", "user"), ("person", "user"), ("manual", "user"), ("power", "power")]


def _word(v, allowed, words) -> str:
    v = str(v or "").strip().lower()
    if v in allowed:
        return v
    return next((to for w, to in words if w in v), "unknown" if "unknown" in allowed else "")


def _conf(v) -> Optional[float]:
    try:
        f = float(v)
    except (TypeError, ValueError):
        return None
    f = f / 100 if 1 < f <= 100 else f
    return round(min(1.0, max(0.0, f)), 2)


def _tag(x) -> str:
    s = str(x or "").strip().upper().strip("[]()")
    return f"E{s}" if s.isdigit() else s


def said_of(obj: dict, reasons: List[dict], q: dict) -> dict:
    """The two summaries and the reasons, and what every tag in them stands for: {"technical", "simple", "refs"}."""
    said = {k: untag(str(obj.get(f"{k}_summary") or ""), q.get("issues")) for k in ("technical", "simple")}
    for r in reasons:
        r["text"] = untag(r["text"], q.get("issues"))
    tags = " ".join(f"[{e['tag']}]" for r in reasons for e in r["events"])
    refs = check_refs(" ".join([*said.values(), *(r["text"] for r in reasons), tags]), {**q, "ids": [q["cycle"]]})
    return {**said, "refs": {t: r for t, r in refs.items() if t[0] == "E"}}


def check_review(answer: str, q: dict) -> dict:
    obj, strict = ai.extract_json(answer)
    lens = q["lens"]
    if not obj:
        return {"json": False, "strict": False, "lens": lens, "decision": "review",
                "problems": ["The answer was not the JSON asked for: LENS cannot check it"]}
    problems = []
    v, c = _word(obj.get("verdict"), VERDICTS, _VERDICT_WORDS), _word(obj.get("cause"), CAUSES, _CAUSE_WORDS)
    if q.get("sleep"):          # described, not judged: a sleep that woke has no cause to find
        v, c = "sleep", None
    reasons, cited, found = [], 0, 0
    for r in obj.get("reasons") or []:
        if isinstance(r, str):
            r = {"text": r, "events": re.findall(r"\bE\d+\b", r)}
        if not isinstance(r, dict):
            continue
        evs = r.get("events") or []
        evs = evs if isinstance(evs, list) else [evs]
        refs = []
        for x in evs:
            t = _tag(x)
            ok = t in q["tags"]
            refs.append({"tag": t, "ok": ok, "line": q["tags"].get(t, "")})
            cited, found = cited + 1, found + ok
        reasons.append({"text": str(r.get("text") or r.get("reason") or ""), "events": refs})
    if not reasons:
        problems.append("It gave no reasons")
    if any(not r["events"] for r in reasons):
        problems.append("A reason cites no event")
    if found < cited:
        n = cited - found
        problems.append(f"{n} cited event{'s are' if n > 1 else ' is'} not in this power cycle's lists")
    said = re.search(r"\bI\d+\b", str(obj.get("issue") or "").upper())
    what = q.get("issues", {}).get(said.group(0)) if said else None
    if said and not what:
        problems.append("The issue it names is not one of this power cycle's")
    elif what and what["event"] and what["event"] not in {e["tag"] for r in reasons for e in r["events"]}:
        problems.append("It names an issue, but none of its reasons cites that issue's event")
    agree_v = v == lens["verdict"]
    agree_c = None if q.get("sleep") or "unknown" in (c, lens["cause"]) else c == lens["cause"]
    if not agree_v:
        problems.insert(0, f"The kinds differ: the rules say {TYPE_WORDS.get(lens['verdict'], lens['verdict'])}, "
                           f"the AI {TYPE_WORDS.get(v, v)}")
    if agree_c is False:
        problems.insert(1 if not agree_v else 0, f"The causes differ: the rules point at {lens['cause']}, the AI at {c}")
    return {"json": True, "strict": strict, "verdict": v, "cause": c, "confidence": _conf(obj.get("confidence")),
            "reasons": reasons, "cited": cited, "found": found, "lens": lens,
            "agree": {"verdict": agree_v, "cause": agree_c}, "decision": "agree" if not problems else "review",
            "problems": problems, **said_of(obj, reasons, q), "issue": {"key": what["key"], "name": what["name"]} if what else None}


# ------------------------------------------------------------------ explain: the event learner
def lens_knows(provider: str, eid: int, cfg: dict = None, row: dict = None) -> dict:
    """What LENS's reference says of an event ID, and what LENS uses it for: never sent, shown beside the AI's answer."""
    cfg = cfg or catalog.load_config()
    p = (provider or "").lower()
    title = text = ""
    for _, provs, ids, t, x in reference.table(cfg):
        if p in provs.lower().split("|") and eid in reference._ids(ids):
            title, text = t, x
            break
    return {"title": title, "text": text, "use": reference.use_of(provider, eid, cfg, row=row)}


def explain(result: dict, row: dict, example: dict = None, mask: bool = True, again: bool = False) -> dict:
    """again: the same type a second time, for an answer of its own to compare the first with (lens/learning.py)."""
    m = Masker(result, mask)
    lines = [f"Log: {LOG_NAMES.get(row.get('k'), 'another log')}", f"Provider: {row['p']}", f"Event ID: {row['e']}",
             f"Logged {row.get('n', 0):,} time{'' if row.get('n') == 1 else 's'} in this case ({row.get('er', 0):,} errors, "
             f"{row.get('wa', 0):,} warnings), "
             f"first {_t(row.get('ft'))}, last {_t(row.get('lt'))}."]
    msg = row.get("m") or (example or {}).get("msg") or ""
    lines.append(f'What Windows says (the most severe of them): "{_clip(msg, 600)}"' if msg
                 else "Windows gave no message text for it in these logs.")
    if row.get("said"):
        lines.append("What the storage driver said (Storport miniport events), by count: "
                     + "; ".join(f'"{_clip(t, 120)}" x{n}' for t, n in row["said"]))
    data = (example or {}).get("data") or {}
    if data:
        lines.append("Its fields, from one of them: " + _clip("  ".join(f"{k}={v}" for k, v in list(data.items())[:14]), 700))
    body = m("AN EVENT ID FROM A WINDOWS PC'S EVENT LOGS\n" + "\n".join(lines))
    prompt = body + _task("""
Explain what this event ID means, and how much it matters when judging why a PC shut down, restarted, crashed or
slept, and whether its NVMe drive was involved. Reply with JSON only, in exactly this shape:
{"title": "a name of at most 6 words", "meaning": "one or two sentences", "category": "service", "severity": "info", "drive_related": false, "use": "one sentence: what this event tells an engineer who has to decide between the drive, an app, Windows and the power supply, or 'ignore'", "confidence": 0.8}
category is one of: power, storage, hardware, driver, app, update, service, security, other.
severity is one of: info, warning, error, critical.
Go by what Windows says above and by what is documented for this provider. drive_related is true only when the event is about
a storage drive, its driver, its link or its file system. If you do not know this event, say what its text shows and give a
confidence below 0.5. Do not guess a problem.""" + (SECOND if again else ""))
    return {"prompt": prompt, "masked": m.legend(body), "event": {"log": row.get("k"), "provider": row["p"], "eid": row["e"]},
            "lens": lens_knows(row["p"], int(row["e"]), row=row)}


# asked again: worded so that the answer is worked out afresh, not repeated
SECOND = """
This is a second, separate check of the event. Work out severity first: is the PC, an app or the drive worse off after it, or is it
routine housekeeping? Then category and drive_related, then the title and the meaning."""


def check_explain(answer: str, q: dict) -> dict:
    obj, strict = ai.extract_json(answer)
    if not obj:
        return {"json": False, "strict": False, "lens": q["lens"], "problems": ["The answer was not the JSON asked for"]}
    problems = []
    cat = str(obj.get("category") or "").strip().lower()
    sev = str(obj.get("severity") or "").strip().lower()
    if cat not in CATEGORIES:
        problems.append(f"Category “{cat}” is not one of the ones asked for")
    if sev not in SEVERITIES:
        problems.append(f"Severity “{sev}” is not one of the ones asked for")
    dr = obj.get("drive_related")
    return {"json": True, "strict": strict, "title": " ".join(str(obj.get("title") or "").split())[:60],
            "meaning": str(obj.get("meaning") or ""), "category": cat, "severity": sev,
            "drive_related": dr if isinstance(dr, bool) else str(dr).lower() in ("true", "yes"),
            "use": str(obj.get("use") or ""), "confidence": _conf(obj.get("confidence")), "problems": problems,
            "lens": q["lens"]}


# ------------------------------------------------------------------ summary: the AI summary
# the Overview's: three bullets of two sentences, enough to know the case by
CASE_LONG = "Two full sentences per bullet, 35 to 50 words together, each with facts from the data: no filler, nothing said twice."
CASE_FORM = """ Name no cause the log does not state. Name power cycles by their ID in brackets, e.g. [T5]; no other tag in brackets exists here. """ + CASE_LONG + """ Reply with JSON only, in exactly this shape:
{"technical": ["**What happened:** the pattern behind the failures: how the PC went down, over what time, and what these power cycles have in common", "**Logged before:** what the logs hold right before the failures and how long before, and whether the normal stops had it too", "**The drive:** which drive it is, what it logged and when, and how it was after the next start"], "simple": ["three plain bullets for a manager or a customer, without jargon, one or two sentences each: what went wrong, what the log shows of it, and how the drive was"]}"""
# ... of a case in which nothing failed
CASE_NORMAL = "No power cycle of this case failed: these are the logs of a PC that works normally. Say that first and plainly. Do not look for a problem and do not hint at one. "
CASE_NORMAL_FORM = CASE_FORM.split("{", 1)[0] + """{"technical": ["**What happened:** that every stop was orderly: how many shutdowns and restarts over what time, who or what asked for them, and that the sleeps woke again", "**Logged before:** that nothing failed before the stops; a warning or an error the data lists is named, with the fact that no failure followed it", "**The drive:** which drive it is, and that it worked normally, or what it logged without a failure"], "simple": ["two or three plain bullets for a manager or a customer, without jargon, one or two sentences each: the PC works normally, and what the log shows of it"]}"""
# of the power cycles chosen in the AI panel: short bullets, the same ones every time, so it reads at a glance
SUMMARY_FORM = PLAIN + """ Name no cause the log does not state. Name power cycles by their ID in brackets, e.g. [T5]. One sentence per bullet, 25 words at most. Reply with JSON only, in exactly this shape:
{"technical": ["**What happened:** the pattern behind the failures", "**Logged before:** what the logs hold right before the failures and not before the normal stops", "**The drive:** what it logged, and when"], "simple": ["two or three plain bullets for a manager or a customer, without jargon: what went wrong, and what the log shows of it"]}"""
CHECK_NEXT = ', "**Check next:** the one or two checks that would settle it"'   # for chosen power cycles; the Overview's has none


def summary(result: dict, mask: bool = True, decisions: Dict[str, dict] = None, ids: List[str] = None,
            beside: List[str] = None) -> dict:
    """decisions: power cycle -> the decision layer's {"status", "cause", "said" (the AI reviewer's summary)}, to say where
    it stands. ids: summarize just these power cycles (the AI panel's Summary), else the case. beside: a failed power
    cycle set beside one that passed (compare.lines)."""
    m, c, cov = Masker(result, mask), result.get("counts") or {}, result.get("coverage") or {}
    dec = decisions or {}
    labels = result.get("trigger_labels") or {}
    kinds = ", ".join(ch.get("channel", "") for ch in result.get("channels") or [] if ch.get("events")) or "?"
    out = ["A WINDOWS PC'S EVENT LOGS, ANALYSED BY LENS",
           f"Logs: {kinds}; {result.get('event_count', 0):,} events from {_t(cov.get('start'))} to {_t(cov.get('end'))}."]
    for dk in (result.get("disks") or [])[:4]:
        out.append("Drive: " + ", ".join(x for x in (dk.get("Model"), dk.get("Revision") and f"firmware {dk['Revision']}",
                                                     dk.get("SerialNumber") and f"serial {dk['SerialNumber']}",
                                                     dk.get("highlight") and f"the {result.get('highlight_vendor')} drive LENS highlights") if x))
    sleeps = c.get("sleep", 0) + c.get("hibernate", 0) + c.get("modern_standby", 0)
    out.append(f"Power cycles: {c.get('power_cycles', 0)} - {c.get('shutdown', 0)} normal shutdowns, {c.get('restart', 0)} restarts, "
               f"{c.get('hard', 0)} hard shutdowns, {c.get('unknown', 0)} undetermined; and {sleeps} sleeps.")
    hb = sorted((result.get("hard_breakdown") or {}).items(), key=lambda x: -x[1])
    if hb:
        out.append("Hard shutdown kinds: " + "; ".join(f"{k} x{v}" for k, v in hb))
    out.append(f"Before them: drive errors {c.get('drive_likely', 0)}, drive warnings or hardware errors {c.get('drive_possible', 0)}, "
               f"no drive problem logged {c.get('drive_no_evidence', 0)}, not in the log {c.get('drive_unknown', 0)}. "
               f"Drive errors right after a boot or wake: {c.get('drive_effect', 0)}.")
    sb = sorted((result.get("software_breakdown") or {}).items(), key=lambda x: -x[1])
    if sb:
        out.append("What triggered them: " + "; ".join(f"{labels.get(k, k)} x{v}" for k, v in sb))
    st = sorted((result.get("storage_counts") or {}).items(), key=lambda x: -x[1])[:8]
    if st:
        out.append("Drive warnings and errors in the whole log: " + "; ".join(f"{k} x{v}" for k, v in st))
    swc = sorted((result.get("software_counts") or {}).items(), key=lambda x: -x[1])[:8]
    if swc:
        out.append("App, update and service problems: " + "; ".join(f"{k} x{v}" for k, v in swc))
    g = result.get("integrity") or {}
    out.append(f"Log quality: missing logs {', '.join(g.get('missing_channels') or []) or 'none'}; record gaps "
               f"{len(g.get('record_gaps') or [])}; logs cleared {len(g.get('clears') or [])}; clock changes "
               f"{len(g.get('time_changes') or [])}.")
    if dec:
        st = [d.get("status") for d in dec.values()]
        out.append(f"LENS's decision layer (its rules, its ML model and an AI reviewer): {st.count('agree') + st.count('partial')} "
                   f"verdicts agreed, {st.count('review')} where they differ and an engineer decides, {st.count('confirmed')} confirmed by an engineer.")
    normal = not ids and brief.normal(result)
    named = [x for x in result.get("issues") or [] if not ids or set(x["at"]) & set(ids)][:14]
    if named:
        out.append("\nISSUES BY NAME - what came right before the failures, and how often each came before hard shutdowns and before normal stops\n"
                   + "\n".join(issue_lines(named)[0]))
    if not ids:
        out.append("\nLENS'S OWN SUMMARY (counted from its verdicts)\n" + "\n".join(f"- {x}" for x in brief.lines(brief.case(result))))
        if beside:
            out.append("\nA FAILURE BESIDE A POWER CYCLE THAT PASSED\n" + "\n".join(f"- {x}" for x in beside))
    if ids:
        pick = [x for x in result.get("items") or [] if x.get("id") in set(ids)]
        out.append(f"\nTHE {len(pick)} POWER CYCLES TO SUMMARIZE (LENS's verdicts)")
    else:
        pick = [x for x in result.get("items") or [] if x.get("type") in ("hard", "unknown") or x.get("needs_review")
                or (dec.get(x.get("id")) or {}).get("status") == "review"][:30]
        if normal:      # the first start, whose stop is before the log begins, is no question
            pick = []
        if pick:
            out.append("\nHARD AND UNDETERMINED POWER CYCLES, AND ANY THE CHECKS DIFFER ON (LENS's verdicts)")
    if pick:
        for x in pick:
            d, s = x.get("drive") or {}, x.get("software") or {}
            hl = f" ({d.get('highlight_label')})" if d.get("highlight") in ("yes", "probably") else ""
            out.append(" | ".join([x["id"], _t(x.get("time")), f"{TYPE_WORDS.get(x.get('type'), x.get('type'))} - {x.get('subtype')}",
                                   f"drive before it: {d.get('cause_label', '?')}{hl}", f"trigger: {s.get('label', '?')}",
                                   f"confidence {percent(x)}: {why_confidence(x)}" if why_confidence(x) else f"confidence {percent(x)}"]
                                  + ([f"what was logged: {x['claim']['text']}"] if x.get("claim") else [])
                                  + ([_dec_text(dec[x["id"]])] if x.get("id") in dec else [])))
    body = m("\n".join(out))
    what = (f"Summarize these {len(pick)} power cycles twice, as bullets: what happened to them, what they have in common and "
            "what to check next. Where all of them were normal, say so and leave it at that. " if ids else "Summarize this case twice, as bullets. The engineer "
            "already sees LENS's own summary above: do not repeat it as it is, say what it means together. " + (CASE_NORMAL if normal else ""))
    form = SUMMARY_FORM.replace('], "simple"', CHECK_NEXT + '], "simple"') if ids else PLAIN + (CASE_NORMAL_FORM if normal else CASE_FORM)
    return {"prompt": body + _task(what + form), "masked": m.legend(body), "issues": issue_lines(named)[1]}


def bullets(v) -> str:
    """A summary as "- " lines, whichever way the AI put it: a list, labels with their text, or plain text (kept as it is)."""
    if isinstance(v, dict):
        v = [f"**{k}:** {x}" for k, x in v.items()]
    if not isinstance(v, list):
        return str(v or "").strip()
    rows = [" ".join(str(y) for y in x.values()) if isinstance(x, dict) else str(x) for x in v if x]
    rows = [re.sub(r"^\s*(?:[-*•]|\d+[.)])\s+", "", " ".join(x.split())) for x in rows]
    return "\n".join(f"- {x}" for x in rows if x)


def check_summary(answer: str, q: dict) -> dict:
    obj, strict = ai.extract_json(answer)
    if not obj:
        return {"json": False, "strict": False, "technical": answer, "simple": "",
                "problems": ["The answer was not the JSON asked for: shown as it came"]}
    got = {k: in_words(untag(bullets(obj.get(k)), q.get("issues")), None) for k in ("technical", "simple")}
    return {"json": True, "strict": strict, **got, "problems": [f"No {k} summary" for k, v in got.items() if not v]}


def _dec_text(d: dict) -> str:
    st, said = d.get("status"), f" | the AI reviewer said: {_clip(d['said'], 240)}" if d.get("said") else ""
    if st == "review":
        return "decision layer: the rules, the model and the AI reviewer differ" + said
    word = {"agree": "agreed", "partial": "rules and model agree", "confirmed": "confirmed by an engineer"}.get(st, st)
    return f"decision layer: {word} - {d.get('cause')}{said}"


# ------------------------------------------------------------------ chat: Ask LENS
AUDIENCE = {
    "technical": "Write for an engineer: precise, with the event IDs, providers, times and offsets that matter.",
    "simple": ("Write for someone who is not an engineer (customer service, a manager): plain words, no jargon or event "
               "IDs in the sentences - keep the tags in brackets at the end of a sentence, so it can be checked.")}
CHAT_CYCLES = 150     # power cycles listed for a chat about the whole case
CHAT_STYLE = """How to answer:
- Answer the question that was asked, starting with the answer in one sentence, in bold.
- About this case: say what the log shows as facts, and that the log does not show it where it does not; never write
  likely, possibly, probably, maybe, might or may have about it. Back it with the events and power cycles that show it: say in words what the
  event was and when, then its tag in brackets, e.g. "the drive was reset 17 s before the end [E12]" or "in [T5]". Never "after E12": the reader has no list of tags.
- Asked about something that was normal: say that it was, and leave it at that. Do not look for a problem.
- About an error, an event ID, a bug check, a driver, the SSD, memory, firmware, power or Windows in general: explain it
  from what you know - what it is, its usual causes, how to confirm it, what to do about it - then add what this case's
  logs show about it, if anything (the event types that match the question are listed with the data when there are any).
- Asked whose problem it is or what to do: say first what the log points to - the drive, something else by its name, or that it
  does not show it. Then what speaks for it and what against it, with
  tags; then what is missing, and where it is found (the drive's SMART log, the crash dump, the app's maker).
- Put the general part under a line "**General knowledge**", so it is never mistaken for this PC's evidence.
- When it helps, end with "**What to check next**" and a few numbered steps.
- Markdown: **bold**, bullet and numbered lists, a small table to compare. No HTML.
- As long as the question needs, and no longer."""


def chat_system(audience: str = "technical") -> str:
    """The instructions for Ask LENS: LENS's rules, how to lay out an answer, and whom it is for."""
    return ai.SYSTEM + "\n\n" + CHAT_STYLE + "\n- " + AUDIENCE.get(audience, AUDIENCE["technical"])


_STOP = set("""a an the and or of to in on at for from with about into over is are was were be been being do does did
what which who whom why how when where this that these those it its there here can could would should will may might
you your me my we our us i please tell explain mean means meaning error errors event events log logs windows pc
case cause caused causes power cycle cycles shutdown shutdowns happen happened happens fix issue problem any all""".split())


def matching_types(rows: List[dict], question: str, limit: int = 8) -> List[dict]:
    """The event types in a case (store.event_ids) whose provider, ID or message has a word of the question: an error
    asked about is sent with what Windows wrote for it. A number matches an event ID exactly."""
    words = {w for w in re.findall(r"[a-z0-9][a-z0-9_.-]+", (question or "").lower()) if w not in _STOP and (len(w) >= 3 or w.isdigit())}
    out = []
    for r in rows if words else []:
        hay = f"{r['p']} {r.get('m') or ''} {' '.join(t for t, _ in r.get('said') or [])}".lower()
        hit = sum(1 for w in words if (w == str(r["e"]) if w.isdigit() else w in hay))
        if hit:
            out.append((hit, r))
    out.sort(key=lambda x: (-x[0], -(x[1]["er"] + x[1]["wa"]), -x[1]["n"]))
    return [r for _, r in out[:limit]]


def chat_context(result: Optional[dict], cycle_id: str = None, mask: bool = True, decisions: Dict[str, dict] = None,
                 question: str = "", types: List[dict] = None, beside: List[str] = None, others: Dict[int, dict] = None) -> dict:
    """What a chat about a case reads: its overview, the issues by name, a failure beside a power cycle that passed (beside: compare.lines),
    one line per power cycle (with the decision layer's verdict), the case's event types that match the question (types:
    store.event_ids) with what Windows wrote, and - when a power cycle is chosen - its own lists, events tagged E1 ... (others: see review)
    -> {"text", "tags", "idx", "ids", "masked"}."""
    if not result:
        return {"text": "", "tags": {}, "idx": {}, "ids": [], "masked": []}
    m, dec = Masker(result, mask), decisions or {}
    over = summary(result, mask=False, decisions=dec, beside=beside)["prompt"].split("\n\nTASK\n")[0]
    over = over.split("\nHARD AND UNDETERMINED")[0]
    items = result.get("items") or []

    def notable(x):
        return x.get("type") in ("hard", "unknown") or x.get("needs_review") or (dec.get(x.get("id")) or {}).get("status") == "review"
    keep = [x["id"] for x in items if notable(x)][:CHAT_CYCLES]
    keep = set(keep + [x["id"] for x in items if not notable(x)][:max(0, CHAT_CYCLES - len(keep))])
    rows = []
    for x in items:
        if x["id"] not in keep:
            continue
        d = dec.get(x.get("id"))
        rows.append(" | ".join([x["id"], _t(x.get("time")), f"{TYPE_WORDS.get(x.get('type'), x.get('type'))} - {x.get('subtype')}",
                                f"rules: {lens_cause(x) if x.get('type') != 'sleep' else 'n/a'}"]
                               + ([f"what was logged: {x['claim']['text']}"] if x.get("claim") else [])
                               + ([_dec_text(d)] if d else [])))
    head = f"\nPOWER CYCLES ({len(items)}" + (f"; {len(rows)} listed - the hard, undetermined and reviewed ones first"
                                            if len(rows) < len(items) else "") + ")"
    out = [over, head] + rows
    match = matching_types(types or [], question)
    if match:
        out.append("\nEVENT TYPES IN THIS CASE THAT MATCH THE QUESTION (log | provider and ID | how often | first and last | "
                   "what Windows wrote, from the most severe one)")
        out += [" | ".join([LOG_NAMES.get(r["k"], "another log"), f"{r['p']} {r['e']}",
                            f"{r['n']:,} times ({r['er']:,} errors, {r['wa']:,} warnings)", f"first {_t(r.get('ft'))}, last {_t(r.get('lt'))}",
                            f'"{_clip(r.get("m"), 400)}"' if r.get("m") else "no message text"]) for r in match]
    tags, idx, names, known = {}, {}, {}, {}
    it = next((x for x in items if x.get("id") == cycle_id), None) if cycle_id else None
    if it:
        lines, tags, by_idx = cycle_block(it, others)
        out += ["", "THE POWER CYCLE THIS QUESTION IS ABOUT"] + lines
        named, known = issue_lines((it.get("issues") or []) + (it.get("others") or []), by_idx)
        names = tag_names(it, by_idx, m)
        if named:
            out += ["\nISSUES BY NAME - what came right before it (cite their events, not their I tags)"] + named
        idx = {t: i for i, t in by_idx.items()}
    text = m("\n".join(out))
    return {"text": text, "tags": {t: m(x) for t, x in tags.items()}, "idx": idx, "ids": [x["id"] for x in items], "names": names, "issues": known,
            "masked": m.legend(text)}


_REF = re.compile(r"\[((?:[ETSP]\d+)(?:\s*[,;]\s*[ETSP]\d+)*)\]")
_LOOSE = re.compile(r"(?<![\w.\[-])E\d{1,3}\b(?!\.[SL]\b|-\d)")      # a tag written into a sentence (not E1.S, a drive's form, nor a Xeon E5-2690)
_EVENTS = re.compile(r"\s*\[(E\d+(?:\s*[,;]\s*E\d+)*)\]")
_OTHER = re.compile(r"\[([IP]\d+)\]|(?<![\w.\[-])(I\d{1,2})\b(?!-)")


def untag(text: str, known: Dict[str, dict] = None) -> str:
    """An issue's tag (I1) as its name and a past case's (P1) as what it is: neither can be opened with a click."""
    def one(g):
        t = g.group(1) or g.group(2)
        return "a past case" if t[0] == "P" else f"“{known[t]['name']}”" if t in (known or {}) else "" if g.group(1) else t
    return _OTHER.sub(one, text or "")


def in_words(text: str, refs: Optional[Dict[str, dict]]) -> str:
    """The AI's text without event tags, for paper and for another question: what each stands for in its place, or nothing."""
    def name(t, whole=False):
        r = (refs or {}).get(t) or {}
        return "" if not r.get("src") else f"{r['name']} ({r['src']} {r['eid']})" if whole else f"{r['src']} {r['eid']}"

    def group(g):
        got = [n for n in dict.fromkeys(name(t) for t in re.split(r"\s*[,;]\s*", g.group(1))) if n]
        return f" ({', '.join(got)})" if got else ""
    return _LOOSE.sub(lambda g: name(g.group(0), True) or g.group(0), _EVENTS.sub(group, text or ""))


def read_again(rv: Optional[dict], it: dict) -> Optional[dict]:
    """A review saved before its tags were kept with their names: LENS numbers the events of a power cycle the same way every time, so they
    are worked out again. Where the lists have changed since (its own citations tell), only the events it kept are known."""
    # nothing to read again: no review, one with its names, or an answer that could not be read
    if not rv or "refs" in rv or not rv.get("json"):
        return rv
    _, _, by_idx = cycle_block(it)
    names, idx = tag_names(it, by_idx), {t: i for i, t in by_idx.items()}
    kept = {e["tag"]: e for r in rv.get("reasons") or [] for e in r["events"]}
    refs = {t: {"ok": e["ok"], "line": e.get("line", ""), "idx": e.get("idx"), **names.get(by_idx.get(e.get("idx")), {})} for t, e in kept.items()}
    if all(idx.get(t) == e.get("idx") for t, e in kept.items() if e["ok"]):
        said = " ".join(str(rv.get(k) or "") for k in ("technical", "simple")) + " ".join(r["text"] for r in rv.get("reasons") or [])
        refs = {**{t: {"ok": True, "line": "", "idx": idx[t], **names.get(t, {})} for t in set(re.findall(r"\bE\d+\b", said)) & set(idx)}, **refs}
    return {**rv, "refs": refs}


def check_refs(answer: str, ctx: dict) -> Dict[str, dict]:
    """Every [E12], [T5] or [S2] an answer cites, and whether LENS sent it: {tag: {"ok", "line", "idx"}}."""
    out = {}

    def event(t: str) -> dict:
        return {"ok": t in ctx["tags"], "line": ctx["tags"].get(t, ""), "idx": ctx["idx"].get(t), **(ctx.get("names") or {}).get(t, {})}
    for grp in _REF.findall(answer or ""):
        for t in re.split(r"\s*[,;]\s*", grp):
            if t in out:
                continue
            if t.startswith("E"):
                out[t] = event(t)
            elif t[0] in "TS":
                out[t] = {"ok": t in ctx["ids"], "line": "", "idx": None}
    for t in _LOOSE.findall(answer or ""):
        if t in ctx["tags"]:
            out.setdefault(t, event(t))
    return out


CHECKS = {"review": check_review, "explain": check_explain, "summary": check_summary}


def check(task: str, answer: str, q: dict) -> Optional[dict]:
    fn = CHECKS.get(task)
    return fn(answer, q) if fn and answer else None
