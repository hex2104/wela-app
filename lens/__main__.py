"""Command line:
    python -m lens                      start the UI (default)
    python -m lens serve [--port 8765] [--no-browser]
    python -m lens analyze <path> [<path> ...] [--out report.pdf|.html|.xlsx|.csv|.json] [--tz 330] [--names]
    python -m lens demo [folder]        write demo logs
"""
from __future__ import annotations

import argparse
import sys

from . import catalog, demo, engine, parser, pdf, report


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
    args = ap.parse_args(argv)

    if args.cmd in (None, "serve"):
        from .server import serve
        return serve(getattr(args, "port", 8765), not getattr(args, "no_browser", False))
    if args.cmd == "demo":
        for f in demo.build(args.folder):
            print(f)
        return
    events, sources, skipped = parser.load(args.paths)
    for s_ in sources:
        status = s_["error"] or f"{s_['events']} events via {s_['reader']}"
        print(f"  {s_['file']}: {status}")
    if skipped:
        print(f"  {len(skipped)} other log(s) in the folder skipped - only System, Application and Storport are read")
    if not events:
        sys.exit("No events read.")
    r = engine.analyze(events, catalog.load_config(), sources)
    c = r["counts"]
    print(f"\n  {r['computer']}  {r['coverage']['start']} .. {r['coverage']['end']}")
    print(f"  shutdown {c['shutdown']}  restart {c['restart']}  hard {c['hard']}  undetermined {c['unknown']}  "
          f"sleep {c['sleep']}  hibernate {c['hibernate']}  modern-standby {c['modern_standby']}  "
          f"needs review {c['needs_review']}")
    hv = r["highlight_vendor"]
    print(f"  drive caused it: likely {c['drive_likely']}  possibly {c['drive_possible']}  "
          f"no drive evidence {c['drive_no_evidence']}  can't tell {c['drive_unknown']}  "
          f"drive errors after boot/wake {c['drive_effect']}")
    print(f"  {hv} drive: suspected in {c['hl_suspect']}, problems around {c['hl_cycles']} power cycle(s), "
          f"{c['hl_events']} warning/error event(s)   triggered by software: {c['software']}\n")
    for it in r["items"]:
        mark = "!" if it["needs_review"] else " "
        d, sw = it["drive"], it["software"]
        cause = f"  caused it? {d['cause_label']}" if it["type"] != "sleep" else ""
        sam = {"yes": f" [{hv}]", "probably": f" [{hv}?]"}.get(d["highlight"], "")
        strength = f" ({sw['strength_label']})" if sw["strength"] in ("confirmed", "likely", "possible") else ""
        trig = f"  trigger: {sw['label']}{strength}" if it["type"] != "sleep" else ""
        print(f" {mark} {it['id']:>4}  {it['time'][:19]}  {it['type']:<9} {it['subtype'][:44]:<44} "
              f"{int(it['confidence'] * 100):>3}%  drive:{d['state']:<8}{cause}{sam}{trig}")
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


if __name__ == "__main__":
    main()
