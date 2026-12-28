"""PDF export: the HTML report, printed to PDF by a Chromium browser already on the PC - Microsoft Edge (part of
Windows 10 and 11), else Google Chrome or Chromium - run headless, with a profile of its own that is deleted after, and
kept off the network. Nothing to install. With no such browser, Unavailable: the UI then prints the report itself (Save as PDF).

LENS_BROWSER (an environment variable) can name the browser to use.
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Optional


# a browser asks its maker's servers for updates, lists and settings whenever it starts; the report needs nothing from anywhere, so
# this one looks up no address, with or without a proxy
OFFLINE = ("--disable-background-networking", "--disable-component-update", "--disable-sync", "--disable-default-apps",
           "--disable-domain-reliability", "--no-pings", "--metrics-recording-only", "--no-proxy-server",
           "--host-resolver-rules=MAP * ~NOTFOUND")


class Unavailable(RuntimeError):
    """No browser could make the PDF."""


def browser() -> Optional[str]:
    """The browser that prints the PDF: LENS_BROWSER, else Edge, else Chrome / Chromium where they install."""
    own = os.environ.get("LENS_BROWSER")
    if own and os.path.isfile(own):
        return own
    places = []
    if sys.platform.startswith("win"):
        for base in (os.environ.get("PROGRAMFILES(X86)"), os.environ.get("PROGRAMFILES"), os.environ.get("LOCALAPPDATA")):
            if base:
                places += [os.path.join(base, "Microsoft", "Edge", "Application", "msedge.exe"),
                           os.path.join(base, "Google", "Chrome", "Application", "chrome.exe")]
    elif sys.platform == "darwin":
        places += ["/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
                   "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
                   "/Applications/Chromium.app/Contents/MacOS/Chromium"]
    for p in places:
        if os.path.isfile(p):
            return p
    for name in ("msedge", "microsoft-edge", "google-chrome", "google-chrome-stable", "chromium", "chromium-browser"):
        p = shutil.which(name)
        if p:
            return p
    return None


def html_to_pdf(html: bytes, timeout: float = 180) -> bytes:
    """The report as an A4 PDF (its own page numbers, no browser header or footer)."""
    exe = browser()
    if not exe:
        raise Unavailable("No Microsoft Edge or Google Chrome found on this PC to make the PDF.")
    tmp = tempfile.mkdtemp(prefix="lens-pdf-")
    try:
        src, out = os.path.join(tmp, "report.html"), os.path.join(tmp, "report.pdf")
        with open(src, "wb") as fh:
            fh.write(html)
        args = [exe, "--headless=new", "--disable-gpu", "--no-first-run", "--no-default-browser-check",
                "--disable-extensions", *OFFLINE, "--no-pdf-header-footer", "--print-to-pdf-no-header",
                f"--user-data-dir={os.path.join(tmp, 'profile')}", f"--print-to-pdf={out}", Path(src).as_uri()]
        quiet = 0x08000000 if sys.platform.startswith("win") else 0   # CREATE_NO_WINDOW: no console window flashes up
        try:
            subprocess.run(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=timeout, creationflags=quiet)
        except (OSError, subprocess.SubprocessError) as exc:
            raise Unavailable(f"{os.path.basename(exe)} could not make the PDF ({exc.__class__.__name__}).") from exc
        if not os.path.isfile(out) or os.path.getsize(out) < 64:
            raise Unavailable(f"{os.path.basename(exe)} made no PDF.")
        with open(out, "rb") as fh:
            return fh.read()
    finally:
        shutil.rmtree(tmp, ignore_errors=True)   # the browser may hold a file a moment longer on Windows: left to the OS
