"""Waiting in line for what only a few can use at a time: the AI, and the analyses' processes. It is fair: whoever was served
longest ago goes next, so one person's twenty questions do not hold up a colleague's one."""
from __future__ import annotations

import contextvars
import threading
import time
from contextlib import contextmanager
from typing import Callable, Dict, List, Optional

WHO = contextvars.ContextVar("who", default="")      # who the current request is from (a username); "" is LENS itself


class TooLong(Exception):
    """The time to wait ran out before it was this one's turn."""


class Left(Exception):
    """Stopped while it waited."""


class _Place:
    __slots__ = ("who", "rank", "job", "n", "since")

    def __init__(self, who, rank, job, n):
        self.who, self.rank, self.job, self.n, self.since = who, rank, job, n, time.monotonic()


class Line:
    def __init__(self, at_once: int = 1):
        self.at_once = at_once
        self._cv = threading.Condition()
        self._waiting: List[_Place] = []
        self._using: List[_Place] = []
        self._served: Dict[str, float] = {}      # who -> when their last turn began
        self._n = 0

    def _order(self) -> List[_Place]:
        """The line as it will be served: people before LENS's own work (rank), each person one at a time in turn."""
        served, left, out = dict(self._served), sorted(self._waiting, key=lambda p: p.n), []
        t = time.monotonic()
        while left:
            p = min(left, key=lambda p: (p.rank, served.get(p.who, 0.0), p.n))
            left.remove(p)
            out.append(p)
            t += 1
            served[p.who] = t
        return out

    @contextmanager
    def turn(self, who: str = "", rank: int = 0, job: str = None, wait: float = 0.0, stopped: Callable[[], bool] = lambda: False):
        """Waits for a turn, up to `wait` seconds (0: only when it is free now), and holds it. Raises TooLong or Left."""
        with self._cv:
            self._n += 1
            me = _Place(who, rank, job, self._n)
            self._waiting.append(me)
            until = time.monotonic() + wait
            try:
                while not (len(self._using) < self.at_once and self._order()[0] is me):
                    if stopped():
                        raise Left()
                    left = until - time.monotonic()
                    if left <= 0:
                        raise TooLong()
                    self._cv.wait(min(0.5, left))
                self._using.append(me)
                self._served[who] = time.monotonic()
            finally:
                self._waiting.remove(me)
                self._cv.notify_all()
        try:
            yield me
        finally:
            with self._cv:
                self._using.remove(me)
                self._cv.notify_all()

    def place(self, job: str) -> Optional[int]:
        """How many are served before this job (1: it is next); 0 when it has its turn, None when it is not in the line."""
        if not job:
            return None
        with self._cv:
            if any(p.job == job for p in self._using):
                return 0
            return next((i for i, p in enumerate(self._order(), 1) if p.job == job), None)

    def busy(self) -> bool:
        return bool(self._using)

    def count(self, who: str = None) -> int:
        """How many turns are taken or waited for (by this person)."""
        with self._cv:
            return sum(1 for p in self._using + self._waiting if who is None or p.who == who)
