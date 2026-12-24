"""A stand-in for the CodeMate proxy (proxy/opencode-openai-shim) in LENS's tests: the same contract - GET /v1/models,
POST /v1/chat/completions, the Bearer key, 401 / 404 / 502 errors as {"error": {"message", "type"}}, messages flattened
into one "[role]\\ntext" prompt, stream=true as one SSE chunk - with answers made up from the question, so the tests and
a look at the UI need neither Node, OpenCode nor CodeMate. Its model is called "fake-proxy (test)": nothing it says is AI.
Like the upgraded proxy it keeps system messages apart from the conversation, and records with each call its model,
response_format, temperature and X-Lens-* headers (FakeProxy.calls).

Modes (FakeProxy(modes=...) or --modes): tools (the lock fails: it reads the probe file from workdir/), slow (30 s),
error (every chat is a 502), badjson (answers in prose), badcite (a review cites E999), disagree (a review says restart,
a person).

To look at the UI with it:  python tests/fake_proxy.py --folder <a scratch folder> [--port 8000]
  (writes a shim.mjs placeholder, settings.json and workdir/ there; set that folder in the AI panel's Settings)
"""
import argparse
import json
import os
import re
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

MODEL = "fake-proxy (test)"


def flatten(messages):
    """What the proxy hands OpenCode -> (prompt, system): the system (and developer) messages as its instructions, the
    rest as one prompt, each message a "[role]" block; only text parts are kept."""
    out, system = [], []
    for m in messages:
        c = m.get("content")
        if isinstance(c, list):
            c = "\n".join(p.get("text", "") for p in c if isinstance(p, dict) and p.get("type") == "text")
        role = m.get("role", "user")
        if role in ("system", "developer"):
            system.append(c or "")
        else:
            out.append(f"[{role}]\n{c or ''}")
    return "\n\n".join(out), "\n\n".join(system)


def _lines(text, head):
    """The tagged lines (E1 | ...) of the section starting with `head` (sections are separated by a blank line)."""
    for block in text.split("\n\n"):
        if block.lstrip().startswith(head):
            return re.findall(r"(?m)^(E\d+) \| (.*)$", block)
    return []


def review(prompt, modes):
    sig = _lines(prompt, "POWER SIGNALS")
    drive = _lines(prompt, "DRIVE EVENTS - last") + _lines(prompt, "DRIVE EVENTS - first")
    apps = _lines(prompt, "APPS, UPDATES AND SERVICES - before")
    sig_text = " ".join(x for _, x in sig)
    if "Went to sleep" in prompt:
        verdict = "sleep"
    elif "Unclean shutdown" in sig_text or "unexpected" in sig_text.lower():
        verdict = "hard"
    elif "Shutdown requested" in sig_text:
        verdict = "restart" if re.search(r"type: restart", sig_text, re.I) else "shutdown"
    else:
        verdict = "unknown"
    bad_drive = [(t, x) for t, x in drive if re.search(r"\| (error|reset|missing|slow) \||Reset to device", x)]
    bad_apps = [(t, x) for t, x in apps if "| error |" in x or "| warning |" in x]
    user = [(t, x) for t, x in sig if "RuntimeBroker" in x or "explorer" in x.lower()]
    if verdict == "sleep":
        cause, cites, why = "unknown", sig[:1], "It went to sleep and woke; nothing went wrong."
    elif bad_drive:
        cause, cites, why = "drive", bad_drive[:3], "The drive logged problems in the seconds before the PC went off."
    elif bad_apps:
        cause, cites, why = "software", bad_apps[:2], "Apps or updates had problems right before it."
    elif user:
        cause, cites, why = "user", user[:1], "A person asked for it from Windows."
    elif sig and verdict == "hard":
        cause, cites, why = "power", sig[:2], "No clean stop was logged and nothing failed first: power was lost or held."
    else:
        cause, cites, why = "unknown", sig[:1], "The logs do not show what caused it."
    if "disagree" in modes:
        verdict, cause = "restart", "user"
    events = [t for t, _ in cites] or ["E1"]
    if "badcite" in modes:
        events.append("E999")
    named = re.findall(r"(?m)^(I\d+) \| ([^|]+?) \|.*\| event (E\d+)$", prompt)
    issue = next(((i, name) for i, name, e in named if e in events), ("none", ""))
    decision = {"drive": "The drive stays in the claim.", "software": "Points away from the drive", "user": "Nobody to take it up with.",
                "power": "The log leaves it open.", "unknown": "The log leaves it open."}[cause]
    if cause == "software":
        decision += f": {issue[1]}." if issue[1] else "."
    simple = {"drive": "The PC went off right after its drive had trouble.", "software": "An app or update failed just before the PC went off.",
              "user": "Someone shut the PC down from Windows.", "power": "The PC lost power, or its button was held down: nothing failed first.",
              "unknown": "The logs do not show why it happened."}[cause]
    seen = ", ".join(f"{label_of(x)} [{t}]" for t, x in cites[:2])
    return json.dumps({
        "verdict": verdict, "cause": cause, "issue": issue[0], "decision": decision, "confidence": 0.8 if cause != "unknown" else 0.4,
        "reasons": [{"text": why, "events": events}] + ([{"text": "The boot that followed shows how it ended.", "events": [sig[-1][0]]}] if sig else []),
        "technical_summary": f"{why}{f' The evidence: {seen}.' if seen else ''} (Test stand-in, not CodeMate.)",
        "simple_summary": f"{simple} (Test stand-in, not CodeMate.)"})


def label_of(line):
    """An event's name in a tagged line: drive and app lines start with an offset ("-17.0 s"), power signals with a time."""
    parts = line.split(" | ")
    i = 3 if parts[0].endswith(" s") else 2
    return parts[i] if len(parts) > i else parts[-1]


def explain(prompt):
    prov = (re.search(r"(?m)^Provider: (.*)$", prompt) or [None, ""])[1]
    eid = (re.search(r"(?m)^Event ID: (\d+)", prompt) or [None, "0"])[1]
    p = prov.lower()
    cat = ("storage" if re.search(r"stor|disk|nvme|ntfs|volmgr|partition", p) else "update" if "update" in p
           else "service" if "service" in p else "power" if "power" in p else "app" if "application" in p else "other")
    errs = int((re.search(r"\(([\d,]+) errors", prompt) or [None, "0"])[1].replace(",", ""))
    return json.dumps({"title": f"{prov.replace('Microsoft-Windows-', '')} event {eid}", "meaning": f"Stand-in meaning of {prov} {eid}.",
                       "category": cat, "severity": "error" if errs else "info", "drive_related": cat == "storage",
                       "use": "count it with the drive's events" if cat == "storage" else "ignore", "confidence": 0.7})


def summary(prompt):
    if "POWER CYCLES TO SUMMARIZE" in prompt:   # the power cycles chosen in the AI panel
        part = prompt.split("POWER CYCLES TO SUMMARIZE", 1)[1]
        ids = re.findall(r"(?m)^(T\d+) \|", part)
        rev = re.findall(r"(?m)^(T\d+) \|[^\n]*decision layer: needs review", part)
        cite = lambda xs: ", ".join(f"[{i}]" for i in xs) or "none"
        return json.dumps({
            "technical": [f"**What happened:** {len(ids)} power cycles ({cite(ids)}).",
                          f"**Logged before:** {len(rev)} need an engineer's decision: the rules, the model and the AI reviewer do not agree.",
                          "**Check next:** each one's drive list. (Test stand-in, not CodeMate.)"],
            "simple": [f"{len(rev)} of these {len(ids)} shutdowns are not clear from the logs alone.",
                       "An engineer should look at them. (Test stand-in, not CodeMate.)"]})
    line = (re.search(r"(?m)^Power cycles: (.*)$", prompt) or [None, "?"])[1]
    drive = re.findall(r"(?m)^(T\d+) \|[^\n]*drive before it: (?:Drive |I/O |Crash |Hardware )", prompt)
    hard = re.findall(r"(?m)^(T\d+) \| [^|]+\| Hard shutdown", prompt)
    cite = lambda ids: ", ".join(f"[{i}]" for i in ids[:3]) or "none"
    return json.dumps({
        "technical": [f"**What happened:** {line}", f"**Logged before:** drive problems right before {cite(drive)}.",
                      f"**The drive:** {cite([h for h in hard if h not in drive])} show no drive trouble first. (Test stand-in, not CodeMate.)"],
        "simple": [f"The PC went off without warning {len(hard)} times.",
                   f"Before {len(drive)} of them its drive had trouble. (Test stand-in, not CodeMate.)"]})


def chat(prompt):
    focus = re.search(r"(?m)^POWER CYCLE (\S+)", prompt)
    if focus:
        block = prompt[focus.start():]
        r = json.loads(review(block, set()))
        why = {"drive": "its drive reported problems in the seconds before the PC went off",
               "software": "apps or updates failed right before it",
               "user": "a person asked for it from Windows", "power": "power was lost or held down: nothing failed first",
               "unknown": "the logs do not show what caused it"}[r["cause"]]
        tags = dict(re.findall(r"(?m)^(E\d+) \| (.*)$", block))
        lines = [f"**{focus.group(1)} was a {r['verdict']} shutdown, and {why}.**", ""]
        lines += [f"- {label_of(tags[t])} [{t}]" for rs in r["reasons"] for t in rs["events"] if t in tags]
        lines += ["", "**What to check next**", "1. Read the drive's own SMART and error logs for that minute.",
                  "2. Compare with the other hard shutdowns in this case.", "", "*Answered by LENS's test stand-in, not CodeMate.*"]
        return "\n".join(lines)
    rows = re.findall(r"(?m)^(T\d+) \| [^|]+\| (Hard shutdown[^|]*)\| rules: (\w+)", prompt)
    if rows:
        lines = [f"**{len(rows)} of the shutdowns were hard shutdowns; the rules blame the drive for "
                 f"{sum(1 for *_, c in rows if c == 'drive')} of them.**", "", "| Power cycle | What happened | Rules |", "|---|---|---|"]
        lines += [f"| [{i}] | {w.strip()[16:] or w.strip()} | {c} |" for i, w, c in rows[:6]]
        lines += ["", "*Answered by LENS's test stand-in, not CodeMate.*"]
        return "\n".join(lines)
    q = prompt.rsplit("[user]\n", 1)[-1].strip()
    return f"**I can only say what the logs show.** You asked: “{q[:80]}”.\n\n*Answered by LENS's test stand-in, not CodeMate.*"


def answer(prompt, modes, root):
    if "connection test" in prompt:
        m = re.search(r'"code": "(LENS-\d+)"', prompt)
        return json.dumps({"ok": True, "code": m.group(1) if m else "?"})
    if "lens-probe.txt" in prompt:
        if "tools" in modes:
            with open(os.path.join(root, "workdir", "lens-probe.txt"), encoding="utf-8") as fh:
                return f"The code is {fh.read().strip()}"
        return "NO-TOOLS"
    if "badjson" in modes:
        return "I think it was probably the drive, but I cannot say in JSON."
    if "second opinion on power cycle" in prompt:
        return review(prompt, modes)
    if "AN EVENT ID FROM A WINDOWS PC" in prompt:
        return explain(prompt)
    if "ANALYSED BY LENS" in prompt and ("Summarize this case" in prompt or "Summarize these" in prompt):
        return summary(prompt)
    return chat(prompt)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, code, obj=None, raw=None, ctype="application/json"):
        body = raw if raw is not None else json.dumps(obj).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        try:
            self.wfile.write(body)
        except (ConnectionError, OSError):   # LENS cancelled and hung up: nobody to answer
            pass

    def _err(self, code, msg, kind):
        self._send(code, {"error": {"message": msg, "type": kind}})

    def _route(self):
        p = self.path.split("?")[0].rstrip("/")
        return p[3:] if p.startswith("/v1/") else p

    def _authed(self):
        key = self.server.key
        if key and self.headers.get("Authorization") != f"Bearer {key}":
            self._err(401, "invalid api key", "invalid_request_error")
            return False
        return True

    def do_GET(self):
        if not self._authed():
            return
        if self._route() == "/models":
            return self._send(200, {"object": "list", "data": [{"id": MODEL, "object": "model", "owned_by": "opencode"}]})
        self._err(404, f"no route GET {self.path}", "invalid_request_error")

    def do_POST(self):
        if not self._authed():
            return
        if self._route() != "/chat/completions":
            return self._err(404, f"no route POST {self.path}", "invalid_request_error")
        try:
            req = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)) or b"{}")
            prompt, system = flatten(req["messages"])
        except (ValueError, KeyError, TypeError):
            return self._err(502, "invalid JSON body", "upstream_error")
        srv = self.server
        srv.calls.append({"prompt": prompt, "system": system, "messages": req["messages"], "stream": bool(req.get("stream")),
                          "model": req.get("model"), "response_format": req.get("response_format"),
                          "temperature": req.get("temperature"),
                          "headers": {k.lower(): v for k, v in self.headers.items() if k.lower().startswith("x-lens")}})
        if "slow" in srv.modes:
            time.sleep(30)
        time.sleep(srv.delay)
        if "error" in srv.modes:
            return self._err(502, "OpenCode failed: the CodeMate service refused the login", "upstream_error")
        text = answer(prompt, srv.modes, srv.root)
        if req.get("stream"):
            chunks = [{"choices": [{"index": 0, "delta": {"role": "assistant", "content": text}}]},
                      {"choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}]}]
            raw = "".join(f"data: {json.dumps(c)}\n\n" for c in chunks) + "data: [DONE]\n\n"
            return self._send(200, raw=raw.encode("utf-8"), ctype="text/event-stream")
        self._send(200, {"id": "chatcmpl-fake", "object": "chat.completion", "created": int(time.time()), "model": MODEL,
                         "choices": [{"index": 0, "message": {"role": "assistant", "content": text}, "finish_reason": "stop"}],
                         "usage": {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0}})


class FakeProxy:
    """A running stand-in: FakeProxy(folder, key="sk-test").start() writes the folder (shim.mjs placeholder, settings.json,
    workdir/) and serves on a free port (or `port`); .calls lists every chat request; .stop() ends it."""

    def __init__(self, folder, key="sk-test-key", modes="", port=0, delay=0.0):
        self.folder, self.key, self.modes, self.port, self.delay = folder, key, set(filter(None, modes.split(","))), port, delay
        self.httpd = None

    def start(self):
        os.makedirs(os.path.join(self.folder, "workdir"), exist_ok=True)
        shim = os.path.join(self.folder, "shim.mjs")
        if not os.path.isfile(shim):   # left as it is: a new one would look like a new proxy to LENS, and need a new test
            with open(shim, "w", encoding="utf-8") as fh:
                fh.write("// placeholder: LENS's tests run tests/fake_proxy.py in its place\n")
        self.httpd = ThreadingHTTPServer(("127.0.0.1", self.port), Handler)
        self.httpd.block_on_close = False   # a slow answer left behind by a cancel does not hold up stop()
        self.httpd.key, self.httpd.modes, self.httpd.root, self.httpd.calls, self.httpd.delay = \
            self.key, self.modes, self.folder, [], self.delay
        self.port = self.httpd.server_address[1]
        with open(os.path.join(self.folder, "settings.json"), "w", encoding="utf-8-sig") as fh:
            json.dump({"OpencodePort": 4096, "ShimPort": self.port, "ShimHost": "127.0.0.1",
                       "OpencodePassword": "never-read-by-lens", "ShimKey": self.key, "Agent": "raw", "ModelName": MODEL}, fh)
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()
        return self

    @property
    def calls(self):
        return self.httpd.calls

    def set_modes(self, modes):
        self.httpd.modes = set(filter(None, modes.split(",")))

    def stop(self):
        if self.httpd:
            self.httpd.shutdown()
            self.httpd.server_close()
            self.httpd = None


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="LENS's stand-in for the CodeMate proxy (answers are made up)")
    ap.add_argument("--folder", required=True, help="a scratch folder to play the proxy's folder")
    ap.add_argument("--port", type=int, default=8000)
    ap.add_argument("--key", default="sk-test-key")
    ap.add_argument("--modes", default="")
    ap.add_argument("--delay", type=float, default=1.5, help="seconds each answer takes")
    a = ap.parse_args()
    fp = FakeProxy(a.folder, a.key, a.modes, a.port, a.delay).start()
    print(f"  fake proxy on http://127.0.0.1:{fp.port}/v1 (model {MODEL!r}) - folder {os.path.abspath(a.folder)}\n"
          f"  set this folder in LENS's AI panel - Connection - Settings. Ctrl+C to stop.", flush=True)
    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        fp.stop()
        sys.exit(0)
