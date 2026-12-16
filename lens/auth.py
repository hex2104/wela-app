"""Sign-in to LENS with a SECDS username and password, checked by Samsung Jira.

LENS keeps no accounts. The sign-in page sends the username and password to this PC's LENS server (127.0.0.1), which
posts them once to Jira's login.jsp over HTTPS (certificate checks on; on Windows the system's certificates, so the
company's own work) and reads Jira's answer: X-Seraph-LoginReason OK is a yes. LENS then asks Jira the person's name,
signs out of Jira again and gives the browser a session of its own (a random code in an HttpOnly cookie) that every
/api request needs. The password is never stored, logged or sent anywhere else; only a hash of the session code is
kept, for 12 hours, so a restart of LENS does not sign everyone out.

When Jira cannot be reached, nobody gets in: there is no offline mode. Jira's CAPTCHA, asked after repeated wrong
passwords, is reported, never got around. After MAX_FAILS wrong passwords in FAIL_WINDOW_S LENS stops asking Jira for
that username for WAIT_S, so a mistyped password does not lock the account."""
from __future__ import annotations

import hashlib
import http.cookiejar
import json
import os
import secrets
import socket
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Dict, List, Optional

from . import store

JIRA = "https://ssirjirasw.samsungds.net"   # Samsung Jira: its login.jsp says whether a SECDS username and password are good
SESSION_S = 12 * 3600                        # a sign-in lasts 12 hours (or until Sign out)
TIMEOUT_S = 20
MAX_FAILS, FAIL_WINDOW_S, WAIT_S = 5, 300, 60
COOKIE = "lens_session"
ENABLED = True                               # the tests turn it off for the routes they are not about

_lock = threading.Lock()
_fails: Dict[str, List[float]] = {}


def _now() -> float:   # the sessions' clock (the tests move it)
    return time.time()


class Unreachable(Exception):
    """Jira did not answer: no network, VPN off, a name that does not resolve, a certificate that fails."""


class Refused(Exception):
    """Jira answered, and the answer is no (or not one LENS can read): the message says which."""


def host() -> str:
    return urllib.parse.urlparse(JIRA).hostname or JIRA


def _base() -> str:
    u = urllib.parse.urlparse(JIRA)
    if u.scheme != "https" and u.hostname not in ("127.0.0.1", "localhost"):   # plain http only for the tests' stand-in
        raise ValueError("The Jira address must start with https://")
    return JIRA.rstrip("/")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """login.jsp answers a good sign-in with a redirect: its headers are the answer, the page it points to is not needed."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _opener(jar):
    return urllib.request.build_opener(_NoRedirect(), urllib.request.HTTPCookieProcessor(jar),
                                       urllib.request.HTTPSHandler(context=ssl.create_default_context()))


def _open(op, req, timeout=TIMEOUT_S):
    """-> (status, headers, body); a 3xx or 4xx answer is an answer too."""
    try:
        with op.open(req, timeout=timeout) as r:
            return r.status, r.headers, r.read(200000)
    except urllib.error.HTTPError as e:
        return e.code, e.headers, b""
    except (urllib.error.URLError, socket.timeout, ssl.SSLError, ConnectionError, OSError) as e:
        why = getattr(e, "reason", e)
        raise Unreachable(f"Can't reach Samsung Jira ({host()}): {why}. Connect to the company network, then try again.") from None


def _guard(user: str) -> None:
    now = time.time()
    with _lock:
        recent = [t for t in _fails.get(user, []) if now - t < FAIL_WINDOW_S]
        _fails[user] = recent
        if len(recent) >= MAX_FAILS and now - recent[-1] < WAIT_S:
            raise Refused(f"Too many wrong passwords for {user}. Wait a minute before trying again, so Jira does not lock the account.")


def _failed(user: str) -> None:
    with _lock:
        _fails.setdefault(user, []).append(time.time())


def check(username: str, password: str) -> dict:
    """Ask Jira whether this SECDS username and password are good. -> {"user", "name", "email"}; raises Refused (no, or
    an answer LENS cannot read) or Unreachable. The password goes to Jira's login.jsp and nowhere else."""
    user = (username or "").strip()
    if not user or not password:
        raise Refused("Enter your username and password.")
    key = user.casefold()
    _guard(key)
    base, jar = _base(), http.cookiejar.CookieJar()
    op = _opener(jar)
    form = urllib.parse.urlencode({"os_username": user, "os_password": password, "os_destination": "", "user_role": "",
                                   "atl_token": "", "login": "Log In"}).encode()
    status, h, _ = _open(op, urllib.request.Request(base + "/login.jsp", data=form, method="POST", headers={
        "Content-Type": "application/x-www-form-urlencoded", "X-Atlassian-Token": "no-check", "User-Agent": "LENS"}))
    reason = (h.get("X-Seraph-LoginReason") or "").upper()
    denied = (h.get("X-Authentication-Denied-Reason") or "").upper()
    who = (h.get("X-AUSERNAME") or "").strip()
    if "CAPTCHA" in denied:
        raise Refused("Jira wants a CAPTCHA after earlier wrong passwords: sign in to Jira once in your browser, then try again here.")
    if "OK" in [x.strip() for x in reason.split(",")]:
        user = who if who and who.lower() != "anonymous" else user
        out = {"user": user, "name": user, "email": ""}
        try:   # the person's name for the top bar; then out of Jira again - LENS only needed the yes
            s, _, body = _open(op, urllib.request.Request(base + "/rest/api/2/myself", headers={"Accept": "application/json", "User-Agent": "LENS"}), 10)
            if s == 200:
                me = json.loads(body.decode("utf-8", "replace"))
                out.update(name=str(me.get("displayName") or user)[:120], email=str(me.get("emailAddress") or "")[:200])
        except (Unreachable, ValueError):
            pass
        try:
            _open(op, urllib.request.Request(base + "/rest/auth/1/session", method="DELETE", headers={"User-Agent": "LENS"}), 10)
        except Unreachable:
            pass
        with _lock:
            _fails.pop(key, None)
        return out
    if "AUTHENTICATED_FAILED" in reason or "AUTHENTICATION_DENIED" in reason or (who.lower() == "anonymous" and reason):
        _failed(key)
        raise Refused("Wrong username or password.")
    raise Refused(f"Jira's answer did not say whether the sign-in worked (HTTP {status}). "
                  f"Run `python run_lens.py auth-check` and send its output.")


# ------------------------------------------------------------------ LENS's own sessions
def _file() -> str:
    return os.path.join(store.ROOT, "_auth", "sessions.json")


def _digest(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def _read() -> dict:
    try:
        with open(_file(), encoding="utf-8") as fh:
            d = json.load(fh)
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def _write(d: dict) -> None:
    os.makedirs(os.path.dirname(_file()), exist_ok=True)
    tmp = _file() + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(d, fh)
    os.replace(tmp, _file())


def start(person: dict) -> str:
    """A new session for this person: the code goes to the browser, only its hash is kept."""
    token = secrets.token_urlsafe(32)
    now = _now()
    with _lock:
        d = {k: v for k, v in _read().items() if v.get("expires", 0) > now}
        d[_digest(token)] = {"user": person["user"], "name": person.get("name") or person["user"],
                             "email": person.get("email") or "", "since": now, "expires": now + SESSION_S}
        _write(d)
    return token


def who(token: Optional[str]) -> Optional[dict]:
    """The person signed in with this session code, while it lasts."""
    if not token:
        return None
    with _lock:
        rec = _read().get(_digest(token))
    if not rec or rec.get("expires", 0) <= _now():
        return None
    return {k: rec.get(k) for k in ("user", "name", "email", "expires")}


def end(token: Optional[str]) -> None:
    if not token:
        return
    with _lock:
        d = _read()
        if d.pop(_digest(token), None) is not None:
            _write(d)


def token_of(cookie_header: Optional[str]) -> Optional[str]:
    for part in (cookie_header or "").split(";"):
        k, _, v = part.strip().partition("=")
        if k == COOKIE and v:
            return v
    return None


def cookie(token: str, keep: bool) -> str:
    """The session cookie: HttpOnly (no page script reads it), SameSite=Strict (no other site sends it). keep: it lasts
    the 12 hours even when the browser is closed; otherwise it goes with the browser."""
    return f"{COOKIE}={token}; Path=/; HttpOnly; SameSite=Strict" + (f"; Max-Age={SESSION_S}" if keep else "")


def gone_cookie() -> str:
    return f"{COOKIE}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0"
