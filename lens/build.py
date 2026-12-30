"""Which LENS this is: its version, its build and the time of the latest update in it. Shown under the person's initials, top right.

The build is the commit on GitHub, so it is another one with every update, and nobody has to count. A folder made with `git clone`
says it itself; into a ZIP from GitHub it is written when GitHub packs it (.gitattributes: export-subst).
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
from functools import lru_cache
from typing import Dict

from . import __version__

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_ZIP = "$Format:%H %cI$"


def read(here: str, zipped: str = "") -> Dict[str, str]:
    """{"version", "build", "date"}: the last two are "" where the folder does not say."""
    said = zipped
    if os.path.exists(os.path.join(here, ".git")):          # not the Git folder of something LENS was unpacked into
        try:
            said = subprocess.run([shutil.which("git") or "git", "-C", here, "log", "-1", "--format=%H %cI"], stdin=subprocess.DEVNULL, capture_output=True,
                                  timeout=10, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0)).stdout.decode("utf-8", "replace")
        except (OSError, subprocess.SubprocessError):       # no Git on this PC any more
            pass
    m = re.search(r"^([0-9a-f]{7})[0-9a-f]* (\d{4}-\d\d-\d\dT\S+)\s*$", said, re.M)
    return {"version": __version__, "build": m[1] if m else "", "date": m[2] if m else ""}


@lru_cache(maxsize=None)
def about() -> Dict[str, str]:
    """Read once, when LENS starts: the files of an update can be there before the LENS that runs is the new one."""
    return read(HERE, _ZIP)


def name() -> str:
    a = about()
    return a["version"] + (f" (build {a['build']})" if a["build"] else "")
