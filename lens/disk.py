"""Files that several people's requests - and on Windows a virus scanner - touch at the same time: each is written whole or
not at all, and one LENS at a time serves a cases folder to a team."""
from __future__ import annotations

import json
import os
import threading
import time


def replace(src: str, dst: str, tries: int = 7) -> None:
    """os.replace, tried again for a moment: on Windows a virus scanner or a search indexer can hold a new file open."""
    wait = 0.05
    while True:
        try:
            return os.replace(src, dst)
        except PermissionError:
            tries -= 1
            if tries <= 0:
                raise
            time.sleep(wait)
            wait = min(2.0, wait * 2)


def read_json(path: str, default=None, sure: bool = False):
    """sure: only a file that is not there gives the default. One that is there and cannot be read is an error, because what is
    written next would take the place of everything in it (the engineers' answers, the model, the team)."""
    for wait in (0.05, 0.1, 0.2, 0.4, None):
        try:
            with open(path, "r", encoding="utf-8") as fh:
                return json.load(fh)
        except FileNotFoundError:
            return default
        except PermissionError as exc:      # held by a virus scanner: a moment later it can be read
            if wait is not None:
                time.sleep(wait)
                continue
            why = exc
        except (OSError, ValueError) as exc:
            why = exc
        break
    if sure:
        raise ValueError(f"{os.path.basename(path)} cannot be read ({why}). Nothing was changed; a copy of every day is in the "
                         "cases folder of LENS-data, under _backup")
    return default


def write_json(path: str, obj, sure: bool = False, **dump) -> None:
    """Whole or not at all: beside the file first, then in its place. sure: on the disk before it takes the place of the one
    before (the engineers' answers, the model, the team), should the PC lose power."""
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    tmp = f"{path}.{os.getpid()}-{threading.get_ident()}.tmp"
    try:
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(obj, fh, ensure_ascii=False, **dump)
            if sure:
                fh.flush()
                os.fsync(fh.fileno())
        replace(tmp, path)
    except BaseException:
        try:
            os.remove(tmp)
        except OSError:
            pass
        raise


class Only:
    """A lock on a file that one process at a time can hold; the system lets go of it when that process ends, however it ends."""

    def __init__(self, path: str):
        self.path, self._fh = path, None

    def take(self) -> bool:
        os.makedirs(os.path.dirname(self.path), exist_ok=True)
        fh = open(self.path, "a+")
        try:
            if os.name == "nt":
                import msvcrt
                fh.seek(0)
                msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            fh.close()
            return False
        self._fh = fh
        return True

    def drop(self) -> None:
        if self._fh:
            self._fh.close()      # closing lets go of the lock
            self._fh = None
