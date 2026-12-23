"""A stand-in for Windows' wevtutil, so that reading .evtx files can be tested on any PC: the "log" is an XML export with
messages (tests/winsim.py), and it prints what wevtutil would - without the messages for /f:xml, with them for
/f:RenderedXml, in UTF-16 for /uni:true. What can go wrong is set in the environment:
  FAKE_LOG       a file each call's arguments are added to
  FAKE_BAD       "format:record": that format stops at this record ID with an error, as Windows does
  FAKE_NO_UNI    set: it does not know /uni
  FAKE_WAIT_MS   how long each event takes in RenderedXml, the slow part on a real PC"""
import os
import re
import sys
import time


def main(args):
    with open(os.environ.get("FAKE_LOG") or os.devnull, "a", encoding="utf-8") as fh:
        fh.write(" ".join(args[:1] + args[2:]) + "\n")
    with open(args[1], encoding="utf-8") as fh:
        events = re.findall(r"<Event xmlns.*?</Event>", fh.read(), re.S)
    if args[0] == "gli":
        print(f"creationTime: 2026-01-01T00:00:00.000Z\nnumberOfLogRecords: {len(events)}\noldestRecordNumber: 1")
        return 0
    opt = dict(a[1:].split(":", 1) for a in args[2:])
    if "uni" in opt and os.environ.get("FAKE_NO_UNI"):
        sys.stderr.write("Invalid option uni. Option is not supported.")
        return 87
    rendered, wait = opt["f"] == "RenderedXml", float(os.environ.get("FAKE_WAIT_MS") or 0) / 1000
    bad_format, _, bad = (os.environ.get("FAKE_BAD") or "").partition(":")
    q = re.search(r"EventRecordID(>|=)(\d+)", opt.get("q", ""))
    out = open(sys.stdout.fileno(), "w", encoding="utf-16-le" if opt.get("uni") == "true" else "utf-8", newline="", closefd=False)
    out.write("\ufeff<Events>" if opt.get("uni") == "true" else "<Events>")
    for x in events:
        rid = int(re.search(r"<EventRecordID>(\d+)<", x).group(1))
        if q and not (rid > int(q.group(2)) if q.group(1) == ">" else rid == int(q.group(2))):
            continue
        if bad and bad_format == opt["f"] and rid == int(bad):
            out.flush()
            sys.stderr.write("The event log file is corrupted.")
            return 1500 % 256
        if rendered and wait:
            time.sleep(wait)
        out.write(x if rendered else re.sub(r"<RenderingInfo>.*?</RenderingInfo>", "", x, flags=re.S))
    out.write("</Events>")
    out.flush()
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
