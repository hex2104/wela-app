"""Who may use a LENS that serves a team: SECDS usernames, kept in cases/_auth/team.json. Samsung Jira says whether the password
is good (lens/auth.py); this list says whether that person may come in, and who looks after LENS (an admin). Nobody is on it
until the first admin is named on the PC that hosts LENS (python run_lens.py host, or: team add NAME --admin).

  everybody   analyses, opens every case, asks the AI, answers for the model, deletes their own cases
  an admin    also deletes other people's cases, changes the AI connection, starts and stops the proxy, puts an earlier model
              back in use, and keeps this list
"""
from __future__ import annotations

import os
import re
import threading
from datetime import datetime
from typing import List, Optional

from . import store
from .disk import read_json, write_json

_lock = threading.Lock()
_cache: dict = {}            # the file -> (its time and size, the people): asked for with every request


def _file() -> str:
    return os.path.join(store.ROOT, "_auth", "team.json")


def _key(name) -> str:
    return str(name or "").strip().casefold()


def people() -> List[dict]:
    """[{"user", "name", "admin", "since", "by", "last"}], in the order they were added."""
    p = _file()
    try:
        st = os.stat(p)
    except OSError:
        return []
    now = (st.st_mtime_ns, st.st_size)
    hit = _cache.get(p)
    if not hit or hit[0] != now:
        got = read_json(p, {}, sure=True)
        hit = _cache[p] = (now, [x for x in (got.get("people") if isinstance(got, dict) else None) or [] if isinstance(x, dict) and x.get("user")])
    return [dict(x) for x in hit[1]]


def _write(rows: List[dict]) -> None:
    write_json(_file(), {"people": rows}, sure=True, indent=1)
    _cache.pop(_file(), None)


def find(person: Optional[dict]) -> Optional[dict]:
    """This person's line, by the username Jira gave (or the e-mail address, when that is what the admin typed)."""
    names = {_key((person or {}).get(k)) for k in ("user", "email")} - {""}
    return next((x for x in people() if _key(x["user"]) in names), None)


def admins() -> List[dict]:
    return [x for x in people() if x.get("admin")]


def add(user: str, admin: bool = False, by: str = "") -> List[dict]:
    """Put someone on the list, or make them an admin (admin) or no longer one."""
    user = str(user or "").strip()
    if not re.fullmatch(r"[^\s,;:<>\"'/\\]{2,120}", user):
        raise ValueError("Give one SECDS username, as typed in Jira")
    with _lock:
        rows = people()
        hit = next((x for x in rows if _key(x["user"]) == _key(user)), None)
        if hit:
            if hit.get("admin") and not admin and sum(1 for x in rows if x.get("admin")) == 1:
                raise ValueError("LENS needs one admin: make somebody else an admin first")
            hit["admin"] = bool(admin)
        else:
            rows.append({"user": user, "name": "", "admin": bool(admin), "by": str(by or "")[:120],
                         "since": datetime.now().astimezone().isoformat(timespec="seconds")})
        _write(rows)
    return people()


def remove(user: str) -> List[dict]:
    """Off the list: this person's next request is refused, whatever sign-in they still have."""
    with _lock:
        rows = people()
        hit = next((x for x in rows if _key(x["user"]) == _key(user)), None)
        if not hit:
            raise ValueError("Not on the list")
        if hit.get("admin") and sum(1 for x in rows if x.get("admin")) == 1:
            raise ValueError("LENS needs one admin: make somebody else an admin first")
        _write([x for x in rows if x is not hit])
    return people()


def came_in(person: dict) -> None:
    """Remember the name Jira gave and when this person last signed in, for the Team list."""
    with _lock:
        rows = people()
        names = {_key(person.get("user")), _key(person.get("email"))}
        hit = next((x for x in rows if _key(x["user"]) in names), None)
        if hit:
            hit.update(name=person.get("name") or hit.get("name") or "", last=datetime.now().astimezone().isoformat(timespec="seconds"))
            _write(rows)
