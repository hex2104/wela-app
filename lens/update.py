"""update-lens.cmd (python run_lens.py update): the newest version from GitHub, by Git, and LENS started with it.

For a program folder made with `git clone`. No account and no password: what is public is only read, and nothing is ever sent. LENS
itself never looks for a new version; this runs when somebody asks for it.

  - Not while LENS runs, and not over a program file somebody changed by hand.
  - First a copy of the answers and the model. They are not in the program's folder (lens/data.py) and stay as they are.
  - The new version has to load. One that does not is taken back at once.
  - `update back` goes to the version before, and the one it left is not taken again: the next update waits for a newer one.
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
from typing import List

from . import data, disk, host, pc, store

HERE = data.HERE
FROM = "https://github.com/hex2104/wela-app.git"
BRANCH = "ai-integration"
WAIT_S = 180
SHOWN = 8                   # changes named; the rest are counted


class Problem(Exception):
    """Why there is no update, and what to do. LENS is as it was."""


def _git(*args: str, timeout: float = 60) -> str:
    """Raises Problem with what Git said. It never asks for a login: it could not be answered here, and none is needed."""
    exe = shutil.which("git")
    if not exe:
        raise Problem("Git is not on this PC, or Windows does not find it: open Command Prompt and try: git --version")
    try:
        p = subprocess.run([exe, "-C", HERE, *args], stdin=subprocess.DEVNULL, capture_output=True, timeout=timeout,
                           env={**os.environ, "GIT_TERMINAL_PROMPT": "0", "GCM_INTERACTIVE": "never", "LC_ALL": "C"})
    except subprocess.TimeoutExpired:
        raise Problem(f"GitHub did not answer in {timeout:g} s: is this PC on the network?")
    out, err = (x.decode("utf-8", "replace").strip() for x in (p.stdout, p.stderr))
    if p.returncode:
        raise Problem(err or out or f"git {args[0]} ended with {p.returncode}")
    return out


def _note() -> str:
    return os.path.join(data.now(), "update.json")


def _when(commit: str) -> str:
    return _git("log", "-1", "--format=%cd", "--date=format:%d %b %Y, %H:%M", commit)


def _ready() -> str:
    """The version there is. Raises Problem when it must not be touched."""
    if not os.path.exists(os.path.join(HERE, ".git")):
        raise Problem(f"This LENS folder was not made by Git (it came from a ZIP), so Git cannot update it. Once, in Command Prompt or PowerShell:\n\n"
                      f"    git clone -b {BRANCH} {FROM} LENS/lens-app\n\n  Then use update-lens.cmd in LENS\\lens-app, and keep the CodeMate proxy beside it (LENS\\proxy). Your cases and the model are in "
                      f"{data.now()}: the new one finds them there")
    if any(not _free(name) for name in ("one", "team")):
        raise Problem("LENS is open. Close it first (its window; for a team: host\\setup.cmd, number 3), then start this again")
    mine = _git("status", "--porcelain", "--untracked-files=no").splitlines()
    if mine:
        raise Problem("Somebody changed LENS's own files in this folder, and an update would take that away:\n\n"
                      + "\n".join(f"    {x[2:].strip()}" for x in mine[:SHOWN]) + "\n\n  Keep a copy of them elsewhere, then: git restore .")
    return _git("rev-parse", "HEAD")


def _free(name: str) -> bool:
    it = host.lock(name)
    if it.take():
        it.drop()
        return True
    return False


def _loads() -> bool:
    """The program there is now can be started: every part of it is read, by a Python of its own."""
    try:
        return subprocess.run([sys.executable, "-B", "-c", "import lens.__main__, lens.server, lens.teamserver, lens.update"], cwd=HERE,
                              stdin=subprocess.DEVNULL, capture_output=True, timeout=60).returncode == 0
    except subprocess.TimeoutExpired:
        return False


def _go(to: str, was: str) -> None:
    """To this version, and back to the one before should it not load. (_ready has made sure that no change of anybody's is lost.)"""
    _git("reset", "--keep", to)
    if not _loads():
        _git("reset", "--keep", was)
        raise Problem("That version does not start on this PC. LENS is back at the one it had")


def newest() -> List[str]:
    """-> what there is to tell."""
    was = _ready()
    _git("fetch", "--quiet", "origin", BRANCH, timeout=WAIT_S)
    new = _git("rev-parse", "FETCH_HEAD")
    note = disk.read_json(_note(), {}) or {}
    if new == was:
        return [f"LENS is the newest version ({_when(was)})."]
    if new == note.get("left"):
        return [f"You went back from the newest version ({_when(new)}). LENS stays at the one of {_when(was)} until there is a newer one."]
    try:
        ours = _git("merge-base", was, new) != was
    except Problem:                          # nothing in common at all
        ours = True
    if ours:
        raise Problem(f"This folder has changes of its own that GitHub does not have. Make a new one: git clone -b {BRANCH} {FROM}")
    what = _git("log", "--format=%s", f"{was}..{new}").splitlines()
    if os.path.isdir(os.path.join(store.ROOT, "_ai")):
        host.backup(keep=host.KEEP_DAYS)
    _go(new, was)
    disk.write_json(_note(), {"before": was})
    return [f"LENS is updated: from {_when(was)} to {_when(new)}.", *(f"  - {x}" for x in what[:SHOWN]),
            *([f"  and {len(what) - SHOWN} more"] if len(what) > SHOWN else []), "Should something not work: update-lens.cmd back"]


def back() -> List[str]:
    was = _ready()
    to = (disk.read_json(_note(), {}) or {}).get("before")
    if not to:
        raise Problem("There is no version to go back to: the last one that came by update-lens.cmd is remembered, and none has")
    _go(to, was)
    disk.write_json(_note(), {"left": was})
    return [f"LENS is back at the version of {_when(to)}. The cases, the answers and the model are as they were."]


def run(go_back: bool = False, only: bool = False) -> int:
    try:
        said, ok = (back if go_back else newest)(), True
    except (Problem, host.Problem, ValueError, OSError) as exc:
        said, ok = [f"No update. {exc}."], False
    print("\n  " + "\n  ".join(said) + "\n", flush=True)
    if only or not _free("one") or not _free("team"):
        return 0 if ok else 1
    how = _how()
    try:                                     # a Python of its own: this one still has the old program loaded
        code = subprocess.call([sys.executable, os.path.join(HERE, "run_lens.py"), *how], cwd=HERE)
    except KeyboardInterrupt:
        return 0
    if how[:1] == ["setup"] and not code:    # nothing keeps this window open, and what is new is in it
        host._ask("  Enter closes this window. ")
    return code


def _how() -> List[str]:
    """LENS as it ran before: for one person; for a team in this window, or in the background where Windows has a task for it. That
    task is made anew (number 2 of host/setup.cmd), so it starts the program in this folder, wherever it was made."""
    if not os.path.isfile(host.CONFIG):
        return []
    return ["setup", "background"] if pc.background() else ["host"]
