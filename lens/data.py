"""Where LENS keeps what people make and what it learned: a folder of its own, outside the program's. A new version takes the
program's place, by hand or by git, and goes on with the same cases, answers and model.

    C:\\Users\\<you>\\LENS-data
      cases                the cases with their logs, the engineers' answers, every version of the model, the issues' names, the
                           team's list, and a copy of what was learned for every day (_backup)
      lens_ai.json, lens_host.json, lens_config.json       the settings

Another place: python run_lens.py --data <folder>, or the environment variable LENS_DATA.

Until 24 Dec 2026 all of this was in the program's folder. use(), at every start, takes over what it still finds there: the whole
folder when there is no LENS-data yet, else what LENS-data does not have. What LENS-data has is never replaced, nothing is ever
deleted, and what cannot be finished is not begun: LENS then says why and does not start with half of it.
"""
from __future__ import annotations

import os
import shutil
from typing import List, Tuple

from . import ai, catalog, disk, learning, store

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
NAME, OWN = "LENS-data", "LENS_DATA"
SETTINGS = ("lens_ai.json", "lens_host.json", "lens_config.json", "wela_config.json")
TAKEN = "taken-over.txt"                         # in a cases folder whose content LENS-data has
WAIT = "\n  Copying your cases, answers and the model to LENS-data. With many logs this takes a few minutes: leave this window open."
NOT_MADE = {"_new", "_log"}                      # half-done analyses and the server's log
LISTS = {"library.json": ("case", "cycle"), "issues.json": ("key",), "learned.json": ("provider", "eid")}      # and what a row goes by


class Problem(Exception):
    """Why the data cannot be used, and what to do."""


def usual() -> str:
    return os.path.join(os.path.expanduser("~"), NAME)


def folder() -> str:
    own = os.environ.get(OWN, "").strip().strip('"')
    return os.path.abspath(os.path.expanduser(own or usual()))


def now() -> str:
    """The folder in use."""
    return os.path.dirname(store.ROOT)


def same(a: str, b: str) -> bool:
    return os.path.normcase(os.path.realpath(a)) == os.path.normcase(os.path.realpath(b))


def use() -> List[str]:
    """LENS works with its data folder from here on. -> what there is to tell: something was taken over."""
    if store.ROOT != os.path.join(HERE, "cases"):        # somebody has said already where: a test
        return []
    to, old, said = folder(), os.path.join(HERE, "cases"), []
    if not same(to, HERE):
        try:
            os.makedirs(to, exist_ok=True)
            only = disk.Only(os.path.join(to, "taking-over.lock"))
            if not only.take():
                raise Problem("Another LENS starts just now: try again in a minute")
            try:
                if made(old) and not os.path.exists(os.path.join(old, TAKEN)):
                    said.append(_take(old, os.path.join(to, "cases")))
                for n in SETTINGS:
                    if os.path.isfile(os.path.join(HERE, n)) and not os.path.exists(os.path.join(to, n)):
                        shutil.copy2(os.path.join(HERE, n), os.path.join(to, n))
            finally:
                only.drop()
        except (OSError, ValueError, shutil.Error) as exc:
            raise Problem(f"LENS keeps its cases, answers and model in {to}, and that did not work: {exc}\n  Nothing was deleted. "
                          "Another place for them: python run_lens.py --data <folder>")
    _point(to)
    return said


def _point(to: str) -> None:
    from . import host
    store.ROOT, ai.SETTINGS = os.path.join(to, "cases"), os.path.join(to, "lens_ai.json")
    catalog.FOLDER, host.CONFIG = to, os.path.join(to, "lens_host.json")


def made(cases: str) -> bool:
    """There is something in it that people made: a case, an answer, a name, a list."""
    if not os.path.isdir(cases):
        return False
    return any(os.path.isfile(os.path.join(cases, *p)) for p in [("_ai", n) for n in LISTS] + [("_auth", "team.json")]) \
        or any(os.path.isfile(os.path.join(cases, n, "result.json")) for n in os.listdir(cases))


# ------------------------------------------------------------------ taking over
def _take(old: str, new: str) -> str:
    for place in (old, new):
        for name in ("team", "one") if os.path.isdir(place) else ():
            it = disk.Only(os.path.join(place, "_auth", f"{name}.lock"))
            if not it.take():
                raise Problem(f"A LENS still runs with the cases in {place}: close it first, then start this one again")
            it.drop()
    what = f"Your cases, answers and the model are now in {os.path.dirname(new)}. A new version of LENS finds them there by itself."
    if not os.path.isdir(new):
        try:
            disk.replace(old, new, tries=4)      # on the same disk: at once, all of it or nothing
            return what
        except OSError:                          # another disk, or a file is held open: a copy, which is there only when it is complete
            print(WAIT, flush=True)
            part = new + ".part"
            shutil.rmtree(part, ignore_errors=True)
            try:
                shutil.copytree(old, part)
                if _size(part) != _size(old):
                    raise OSError("the copy is not complete")
                disk.replace(part, new)
            except BaseException:
                shutil.rmtree(part, ignore_errors=True)
                raise
    else:
        print(WAIT, flush=True)
        _join(old, new)
    try:
        with open(os.path.join(old, TAKEN), "w", encoding="utf-8") as fh:
            fh.write(f"All of this is in {new} now. LENS does not use this folder any more.\n")
    except OSError:
        pass                                     # looked at again at the next start, when there is nothing left to take over
    return what


def _size(d: str) -> Tuple[int, int]:
    files = [os.path.join(p, f) for p, _, names in os.walk(d) for f in names]
    return len(files), sum(os.path.getsize(f) for f in files)


def _join(old: str, new: str) -> None:
    """What `new` does not have. A case comes whole or not at all; the lists are read first, so that one that cannot be read stops
    this before it begins, and written last, so that an answer never comes without its case. The model stays the one in use and is
    trained again with the answers that came."""
    lists = {n: [disk.read_json(os.path.join(d, "_ai", n), [], sure=True) for d in (old, new)] for n in LISTS}
    for n in sorted(os.listdir(old)):
        a, b = os.path.join(old, n), os.path.join(new, n)
        if n in NOT_MADE or not os.path.isdir(a):
            continue
        if n in ("_ai", "_auth", "_backup"):
            _missing(a, b)
        elif not os.path.exists(b):
            shutil.rmtree(b + ".part", ignore_errors=True)
            shutil.copytree(a, b + ".part")
            disk.replace(b + ".part", b)
    for n, by in LISTS.items():
        rows, mine = lists[n]
        have = {tuple(str(r.get(k)).lower() for k in by) for r in mine}
        more = [r for r in rows if tuple(str(r.get(k)).lower() for k in by) not in have]
        if more:
            if n == "library.json":              # new to this model, however old they are
                more = [{**r, "came": learning.now()} for r in more]
            disk.write_json(os.path.join(new, "_ai", n), more + mine, sure=True)


def _missing(a: str, b: str) -> None:
    """The files of a that b does not have. The model's versions belong together, and so do the certificate and its key."""
    for d, _, files in os.walk(a):
        to = os.path.join(b, os.path.relpath(d, a))
        if os.path.basename(d) == "models" and os.path.isdir(to):
            continue
        for f in files:
            whole = f.startswith("certificate") and os.path.exists(os.path.join(b, "certificate.pem"))
            if f in LISTS or whole or f.endswith((".lock", ".tmp", ".part")) or f in ("stop", "sessions.json") or os.path.exists(os.path.join(to, f)):
                continue
            os.makedirs(to, exist_ok=True)
            shutil.copy2(os.path.join(d, f), os.path.join(to, f))


# ------------------------------------------------------------------ what is still inside the program's folder
def proxy_inside() -> str:
    """The CodeMate proxy's folder, when it is in the program's: it would go with an old version. LENS only looks."""
    f = ai._proxy(ai.settings())["folder"]
    return f if f and os.path.normcase(os.path.realpath(f) + os.sep).startswith(os.path.normcase(os.path.realpath(HERE) + os.sep)) else ""


def lines() -> str:
    """For the window LENS runs in."""
    p = proxy_inside()
    return f"  Cases, answers and the model: {now()}\n" + (f"  The CodeMate proxy is inside the program's folder ({p}): take it along when you replace LENS\n" if p else "")
