"""Command line:
    python -m lens                      start the UI (default)
    python -m lens serve [--port 8765] [--no-browser]
    python -m lens analyze <path> [<path> ...] [--out report.pdf|.html|.xlsx|.csv|.json] [--tz 330] [--names]
    python -m lens demo [folder]        write demo logs
    python -m lens ai-check [--program PATH] [--model provider/model]
                                        test the AI connection (the CodeMate proxy, or OpenCode; settings given are kept)
    python -m lens ai-ask "question"    ask the AI something (only your words are sent)
    python -m lens proxy [status|start|stop] [--folder PATH]
                                        the CodeMate proxy: is it up, start it, stop it (--folder is kept)
    python -m lens auth-check           sign in once against Samsung Jira, as the sign-in page does, and say what Jira
                                        answered (asks for the username and password; the password is never shown)
"""
from __future__ import annotations

import argparse
import sys

from . import catalog, demo, engine, parser, pdf, report
from .confidence import percent


def main(argv=None):
    ap = argparse.ArgumentParser(prog="lens", description="LENS - Log Event Navigation System")
    sub = ap.add_subparsers(dest="cmd")
    s = sub.add_parser("serve", help="start the local UI")
    s.add_argument("--port", type=int, default=8765)
    s.add_argument("--no-browser", action="store_true")
    a = sub.add_parser("analyze", help="analyse logs from the command line")
    a.add_argument("paths", nargs="+")
    a.add_argument("--out", help="write report (.pdf, .html, .xlsx, .csv or .json)")
    a.add_argument("--tz", type=int, default=0, help="display offset in minutes, e.g. 330 for IST")
    a.add_argument("--names", action="store_true",
                   help="keep people's account names in the report (hidden by default: a report leaves the PC)")
    d = sub.add_parser("demo", help="write demo logs")
    d.add_argument("folder", nargs="?", default="demo_logs")
    c = sub.add_parser("ai-check", help="test the AI connection (OpenCode on this PC)")
    c.add_argument("--program", help="OpenCode's path, e.g. C:\\Users\\me\\.opencode\\bin\\opencode.exe (kept for next time)")
    c.add_argument("--model", help="provider/model, as `opencode models` lists them (kept for next time; \"\" = OpenCode's default)")
    q = sub.add_parser("ai-ask", help="ask the AI something (only your words are sent)")
    q.add_argument("question", nargs="+")
    x = sub.add_parser("proxy", help="the CodeMate proxy: status, start or stop")
    x.add_argument("action", nargs="?", default="status", choices=("status", "start", "stop"))
    x.add_argument("--folder", help="the proxy's folder, with shim.mjs in it (kept for next time)")
    sub.add_parser("auth-check", help="check a SECDS sign-in against Samsung Jira, as the sign-in page does")
    args = ap.parse_args(argv)

    if args.cmd in (None, "serve"):
        from .server import serve
        return serve(getattr(args, "port", 8765), not getattr(args, "no_browser", False))
    if args.cmd == "ai-check":
        return _ai_check(args)
    if args.cmd == "proxy":
        return _proxy(args)
    if args.cmd == "auth-check":
        return _auth_check()
    if args.cmd == "ai-ask":
        from . import ai
        try:
            r = ai.ask(" ".join(args.question), task="ask")
        except (ValueError, ai.Busy) as exc:
            sys.exit(f"  {exc}")
        print(f"\n{r['answer']}\n" if r["ok"] else f"\n  No answer: {r['error']}\n")
        print(f"  {r['seconds']} s · {r['model']} · OpenCode {r['version']}")
        return
    if args.cmd == "demo":
        for f in demo.build(args.folder):
            print(f)
        return
    events, sources, skipped = parser.load(args.paths)
    for s_ in sources:
        status = s_["error"] or f"{s_['events']} events via {s_['reader']}"
        print(f"  {s_['file']}: {status}")
    if skipped:
        print(f"  {len(skipped)} other log(s) in the folder skipped - only System, Application, Storport and Partition are read")
    if not events:
        sys.exit("No events read.")
    r = engine.analyze(events, catalog.load_config(), sources)
    c = r["counts"]
    print(f"\n  {r['computer']}  {r['coverage']['start']} .. {r['coverage']['end']}")
    print(f"  shutdown {c['shutdown']}  restart {c['restart']}  hard {c['hard']}  undetermined {c['unknown']}  "
          f"sleep {c['sleep']}  hibernate {c['hibernate']}  modern-standby {c['modern_standby']}")
    hv = r["highlight_vendor"]
    print(f"  before hard shutdowns: drive errors {c['drive_likely']}  drive warnings or hardware errors {c['drive_possible']}  "
          f"no drive problem {c['drive_no_evidence']}  not in the log {c['drive_unknown']}  "
          f"drive errors after boot/wake {c['drive_effect']}")
    print(f"  {hv} drive: problems before {c['hl_suspect']} hard shutdown(s), around {c['hl_cycles']} power cycle(s), "
          f"{c['hl_events']} warning/error event(s)   triggered by software: {c['software']}\n")
    for it in r["items"]:
        mark = "!" if it["needs_review"] else " "
        d, sw = it["drive"], it["software"]
        cause = f"  before it: {d['cause_label']}" if it["type"] != "sleep" else ""
        sam = {"yes": f" [{hv}]", "probably": f" [{hv}]"}.get(d["highlight"], "")
        strength = f" ({sw['strength_label']})" if sw["strength"] in ("confirmed", "likely", "possible") else ""
        trig = f"  trigger: {sw['label']}{strength}" if it["type"] != "sleep" else ""
        print(f" {mark} {it['id']:>4}  {it['time'][:19]}  {it['type']:<9} {it['subtype'][:44]:<44} "
              f"{percent(it):>4}  drive:{d['state']:<8}{cause}{sam}{trig}")
        for w in it["confidence_why"]:
            print(f"          {'' if it['type'] == 'unknown' else '-' + str(w['points']) + ' '}{w['text']}")
    if args.out:
        fmt = args.out.rsplit(".", 1)[-1].lower()
        fn = {"html": report.to_html, "xlsx": report.to_xlsx, "csv": report.to_csv}.get(fmt)
        out = r if args.names else report.redact(r)
        if fmt == "pdf":   # printed by Edge or Chrome, headless
            try:
                data = pdf.html_to_pdf(report.to_html(out, args.tz))
            except pdf.Unavailable as exc:
                sys.exit(f"  {exc} Write --out report.html and print it to PDF from a browser.")
        else:
            data = fn(out, args.tz) if fn else report.to_json(out)
        with open(args.out, "wb") as fh:
            fh.write(data)
        print(f"\n  report written to {args.out}")


def _ai_check(args):
    """The AI panel's connection test, in the terminal: each step as it finishes."""
    from . import ai
    try:   # a console or a file that cannot show a character gets a "?" rather than an error
        sys.stdout.reconfigure(errors="replace")
    except (AttributeError, ValueError):
        pass
    new = {k: v for k, v in (("program", args.program), ("model", args.model)) if v is not None}
    try:
        if new:
            ai.save_settings(new)
    except ValueError as exc:
        sys.exit(f"  {exc}")
    road = "the CodeMate proxy" if ai.backend_in_use() == "proxy" else "OpenCode on this PC"
    print(f"\n  LENS AI connection test - {road} (a minute or two)\n")
    shown = {}
    mark = {True: "[ok]", False: "[no]", None: "[--]"}

    def show(steps):
        for x in steps:
            if shown.get(x["key"]) != (x["ok"], x["detail"]):
                shown[x["key"]] = (x["ok"], x["detail"])
                print(f"  {mark[x['ok']]} {x['label']}: {x['detail']}", flush=True)

    try:
        out = ai.check(progress=show)
    except (ai.Busy, ai.Cancelled) as exc:
        sys.exit(f"  {exc}")
    s = ai.status()
    print(f"\n  {'Ready: LENS can send case data to the AI.' if out['ok'] else 'Not ready: ' + (s['why'] or 'see above')}")
    print(f"  Settings: {s['file']}\n  Log of every question and answer: {s['log']}\n")


def _proxy(args):
    """The CodeMate proxy from the terminal. Never prints its key: only where LENS found it."""
    from . import ai
    try:
        if args.folder:
            ai.save_settings({"proxy_folder": args.folder})
        if args.action == "start":
            print("\n  Starting the CodeMate proxy (start.ps1: up to 2 minutes)...", flush=True)
            print(f"  {ai.start_proxy()['message']}")
        elif args.action == "stop":
            print(f"\n  {ai.stop_proxy()['message']}")
    except (ValueError, ai.Busy) as exc:
        sys.exit(f"  {exc}")
    p = ai.proxy_status(fresh=True)
    up = "up, and it takes LENS's key" if p["up"] and p["auth"] else "up, but it refused LENS's key" if p["up"] else p["error"]
    print(f"\n  CodeMate proxy: {up}\n  Folder: {p['folder'] or p['how']}\n  Address: http://127.0.0.1:{p['port']}/v1 · model {p['model']}"
          f"\n  Key: {p['key']}\n  Tested: {(p['verified'] or {}).get('time') or 'not yet - run: python run_lens.py ai-check'}\n")


def _auth_check():
    """The sign-in page's check, in the terminal: for trying LENS's sign-in at the office. Nothing is kept. Under the
    answer it prints each request LENS sent and what came back (never the password), to send on when the answer is
    unclear."""
    import getpass
    from . import auth
    print(f"\n  Asking {auth.JIRA} whether a SECDS username and password are good, as the sign-in page does"
          f" (nothing is kept)\n")
    user = input("  SECDS username: ").strip()
    password = getpass.getpass("  Password (not shown): ")
    steps, ok, version = [], False, ""
    try:
        p = auth.check(user, password, steps)
        ok = True
        said = (f"Yes: Jira knows {p['user']}" + (f" ({p['name']}" + (f", {p['email']}" if p["email"] else "") + ")" if p["name"] != p["user"] else "")
                + ". LENS's sign-in page will let this person in.")
    except auth.Unreachable as exc:
        said = f"Not reached: {exc}"
    except (auth.Refused, ValueError) as exc:
        said = "No: " + str(exc).replace(auth.SEND, "Send the lines below.")
    password = None
    if steps and "error" not in steps[-1]:
        try:
            version = auth.server_info(steps)   # asked without the password
        except auth.Unreachable:
            pass
    print(f"\n  {said}\n\n  What LENS sent to Jira and what came back (the password is never shown):")
    print("\n".join("    " + line for line in auth.describe(steps, version)) + "\n")
    if not ok:
        sys.exit(1)


if __name__ == "__main__":
    main()
