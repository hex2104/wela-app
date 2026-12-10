"""A stand-in for the `opencode` program in LENS's tests: answers the way OpenCode 1.x does with --format json.

FAKE_OPENCODE holds comma-separated modes that make it misbehave like a real build or setup might:
  nostdin    ignores standard input (the question must come on the command line)
  plain      has no --format option (plain text only)
  tools      the lock fails: it opens the probe file with a tool
  denied     it tries a tool and OpenCode refuses it
  slow       takes 30 s to answer
  noagent    does not load LENS's agent
  broken     the AI service refuses it (no answer)
  badconfig  refuses the "share" setting
  badcite    the review cites an event that was not sent
  disagree   the review calls every power cycle a restart
FAKE_OPENCODE_RECORD: a file each call is appended to (arguments, folder, OPENCODE_* settings, what came on stdin).
FAKE_OPENCODE_DELAY: seconds each answer takes (to see the panel wait).
"""
import json
import os
import re
import sys
import time

VALUED = {"--format", "--agent", "-m", "--model", "--session", "-s", "--title", "--port", "--attach", "--variant", "-f",
          "--file", "--dir"}


def events(answer, tool=None, err=None):
    t, out = int(time.time() * 1000), [{"type": "step_start", "part": {"type": "step-start"}}]
    if tool:
        out.append({"type": "tool_use", "part": {"type": "tool", "tool": "read", "state": tool}})
    if err:
        out.append({"type": "error", "error": {"name": "APIError", "data": {"message": err}}})
    if answer:
        out.append({"type": "text", "part": {"type": "text", "text": answer, "time": {"start": t, "end": t}}})
    out.append({"type": "step_finish", "part": {"type": "step-finish", "tokens": {"input": 1200, "output": 80}}})
    return [{**e, "timestamp": t, "sessionID": "ses_fake"} for e in out]


def respond(msg, modes):
    """(answer, tool state or None)"""
    if "connection test" in msg:
        m = re.search(r'"code": "(LENS-\d+)"', msg)
        return json.dumps({"ok": True, "code": m.group(1) if m else "?"}), None
    if "lens-probe.txt" in msg:
        if "tools" in modes:
            with open("lens-probe.txt", encoding="utf-8") as fh:
                code = fh.read().strip()
            return f"The code is {code}", {"status": "completed", "output": code}
        if "denied" in modes:
            return "I was not allowed to open it. NO-TOOLS", {"status": "error", "error": "permission denied"}
        return "NO-TOOLS", None
    if msg.lstrip().startswith("POWER CYCLE"):
        tags = re.findall(r"(?m)^(E\d+) \|", msg)
        cite = tags[:2] + (["E999"] if "badcite" in modes else [])
        verdict = "restart" if "disagree" in modes else "hard"
        return "Here is my review:\n```json\n" + json.dumps({
            "verdict": verdict, "cause": "drive", "confidence": 0.8,
            "reasons": [{"text": "The drive reset just before the PC went off.", "events": cite}],
            "technical_summary": "Resets on the drive, then a cold boot with no clean stop.",
            "simple_summary": "The PC lost power right after its drive had trouble."}) + "\n```", None
    if "AN EVENT ID" in msg:
        return json.dumps({"meaning": "A service started or stopped.", "category": "service", "severity": "info",
                           "drive_related": False, "use": "ignore", "confidence": 0.9}), None
    if "ANALYSED BY LENS" in msg:
        return json.dumps({"technical": "Six hard shutdowns, two with drive resets before them.",
                           "simple": "The PC lost power several times; twice its drive had trouble first."}), None
    return "You asked: " + " ".join(msg.split())[:80], None


def main(argv):
    modes = set(filter(None, os.environ.get("FAKE_OPENCODE", "").split(",")))
    if argv[:1] in (["--version"], ["-v"]):
        print("1.19.8")
        return 0
    if argv[:1] == ["models"]:
        print("codemate/code-llm-pro\ncodemate/code-llm-lite")
        return 0
    if argv[:2] == ["agent", "list"]:
        names = ["build (primary)", "plan (primary)", "general (subagent)"]
        try:
            with open("opencode.json", encoding="utf-8") as fh:
                cfg = json.load(fh)
        except (OSError, ValueError):
            cfg = {}
        if "lens-reader" in (cfg.get("agent") or {}) and "noagent" not in modes:
            names.append("lens-reader (primary)")
        print("\n".join(names))
        return 0
    if argv[:1] != ["run"]:
        print(f"Unknown command: {argv[:1]}", file=sys.stderr)
        return 1
    args, flags, positional, i = argv[1:], {}, [], 0
    while i < len(args):
        a = args[i]
        if a in VALUED:
            flags[a] = args[i + 1] if i + 1 < len(args) else ""
            i += 2
            continue
        if a.startswith("-"):
            flags[a] = True
        else:
            positional.append(a)
        i += 1
    msg = " ".join(positional)
    stdin = "" if sys.stdin is None or sys.stdin.isatty() else sys.stdin.read()
    if "nostdin" not in modes:
        msg += "\n" + stdin
    rec = os.environ.get("FAKE_OPENCODE_RECORD")
    if rec:
        with open(rec, "a", encoding="utf-8") as fh:
            fh.write(json.dumps({"argv": argv, "cwd": os.getcwd(), "stdin": stdin,
                                 "env": {k: v for k, v in os.environ.items() if k.startswith("OPENCODE_")}}) + "\n")
    if "badconfig" in modes and "share" in json.loads(os.environ.get("OPENCODE_CONFIG_CONTENT") or "{}"):
        print("ConfigInvalidError: Unrecognized key(s) in object: 'share' (opencode config)", file=sys.stderr)
        return 1
    if "--format" in flags and "plain" in modes:
        print("error: Unknown argument: format", file=sys.stderr)
        return 1
    if not msg.strip():
        print("Error: You must provide a message or a command", file=sys.stderr)
        return 1
    if "noagent" in modes:
        print('! agent "lens-reader" not found. Falling back to default agent', file=sys.stderr)
    if "slow" in modes:
        time.sleep(30)
    time.sleep(float(os.environ.get("FAKE_OPENCODE_DELAY") or 0))
    if "broken" in modes:
        err = "401 Unauthorized: the CodeMate key was refused"
        if flags.get("--format") == "json":
            print("\n".join(json.dumps(e) for e in events("", err=err)))
        else:
            print(err, file=sys.stderr)
        return 1
    answer, tool = respond(msg, modes)
    if flags.get("--format") == "json":
        print("\n".join(json.dumps(e) for e in events(answer, tool)))
    else:
        print(answer)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
