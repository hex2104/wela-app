"""Sign-in to LENS with a Jira personal access token, checked by Samsung Jira.

Samsung Jira (ssirjirasw) signs people in through single sign-on, so it takes no password from a program: the way in
is a personal access token, which each person makes in Jira (Profile > Personal Access Tokens > Create token). LENS
keeps no accounts. The sign-in page seals the token in the browser (lens/seal.py) and sends it to this PC's LENS
server (127.0.0.1), which asks Jira once whose it is: GET /rest/api/2/myself with "Authorization: Bearer <token>",
over HTTPS with certificate checks on (on Windows the system's certificates, so the company's own work). Jira's answer,
the person's username, name and email, gives the browser a session of LENS's own (a random code in an HttpOnly
cookie) that every /api request needs. The token is never stored, logged or sent anywhere else; only a hash of the
session code is kept, for 12 hours, so a restart of LENS does not sign everyone out.

When Jira cannot be reached, nobody gets in: there is no offline mode."""
from __future__ import annotations

import hashlib
import http.cookiejar
import json
import os
import platform
import re
import secrets
import socket
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from html.parser import HTMLParser
from typing import List, Optional

from . import store

JIRA = "https://ssirjirasw.samsungds.net"   # Samsung Jira: says whose a personal access token is
TOKENS_PAGE = "/secure/ViewProfile.jspa?selectedTab=com.atlassian.pats.pats-plugin:jira-user-personal-access-tokens"
SESSION_S = 12 * 3600                        # a sign-in lasts 12 hours (or until Sign out)
TIMEOUT_S = 20
COOKIE = "lens_session"
ENABLED = True                               # the tests turn it off for the routes they are not about
UA = "LENS/1.0 (Jira token sign-in)"         # an honest name for LENS's requests
SEND = "Run `python run_lens.py auth-check` and send what it prints."
NOT_TAKEN = "Jira didn't accept this token: it may be mistyped, expired or revoked. Make a new one in Jira."
_TOKEN = re.compile(r"[A-Za-z0-9+/=_.:\-]{16,512}")

_lock = threading.Lock()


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


def tokens_url() -> str:
    """Jira's page where a person makes a personal access token (the sign-in page links to it)."""
    return JIRA.rstrip("/") + TOKENS_PAGE


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """A redirect is Jira's answer, not a page to follow: a sign-on page elsewhere gets no token."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _opener(jar):
    return urllib.request.build_opener(_NoRedirect(), urllib.request.HTTPCookieProcessor(jar),
                                       urllib.request.HTTPSHandler(context=ssl.create_default_context()))


# ------------------------------------------------------------------ what Jira answered, for auth-check
SHOWN = ("Server", "Via", "Content-Type", "Location", "WWW-Authenticate", "X-Seraph-LoginReason",
         "X-Authentication-Denied-Reason", "X-AUSERNAME")   # auth-check prints these headers' values, the others by name
JIRA_MARKS = ("X-AREQUESTID", "X-ASESSIONID", "X-Seraph-LoginReason", "X-AUSERNAME")   # headers Jira itself sets


class _Page(HTMLParser):
    """What auth-check shows of a page: its title and its visible text."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.title, self.words = "", []
        self._title = self._skip = 0

    def handle_starttag(self, tag, attrs):
        if tag == "title":
            self._title = 1
        elif tag in ("script", "style", "noscript", "template"):
            self._skip += 1

    def handle_endtag(self, tag):
        if tag == "title":
            self._title = 0
        elif tag in ("script", "style", "noscript", "template"):
            self._skip = max(0, self._skip - 1)

    def handle_data(self, data):
        if self._title:
            self.title += data
        elif not self._skip:
            self.words.append(data)


def _hide(text: str, hide=()) -> str:
    """Text from Jira, fit to print: never the token, never a session id in a link."""
    text = re.sub(r"(?i)(;jsessionid=)[^?#&\s]*", r"\1***", str(text or ""))
    for s in hide:
        if s:
            text = re.sub(re.escape(s), "***", text, flags=re.I)
    return text


def _json(body: bytes):
    try:
        return json.loads(body.decode("utf-8", "replace"))
    except ValueError:
        return None


def _step(req, status, reason, h, body, secs, hide) -> dict:
    """One request and its answer, as auth-check prints it: header values only for SHOWN, cookies by name, a JSON
    answer by its keys (or Jira's errorMessages), a page by its title and text. Never what was sent."""
    get_all = getattr(h, "get_all", None)
    step = {"method": req.get_method(), "path": urllib.parse.urlparse(req.full_url).path, "status": status,
            "reason": str(reason or ""), "secs": round(secs, 2),
            "headers": {k: _hide(h.get(k), hide)[:160] for k in SHOWN if h.get(k)},
            "names": sorted(set(h.keys()), key=str.lower), "jira": any(h.get(k) for k in JIRA_MARKS),
            "cookies": [c.split("=", 1)[0].strip() for c in ((get_all("Set-Cookie") if get_all else None) or [])],
            "title": "", "text": ""}
    if "json" in (h.get("Content-Type") or "").lower():
        j = _json(body)
        if isinstance(j, dict):
            errs = j.get("errorMessages")
            step["text"] = _hide("errorMessages: " + "; ".join(map(str, errs)) if errs else "JSON with " + ", ".join(list(j)[:12]), hide)[:300]
    elif body:
        p = _Page()
        m = re.search(r"charset=([\w-]+)", h.get("Content-Type") or "", re.I)
        try:
            p.feed(body.decode(m.group(1) if m else "utf-8", "replace"))
            p.close()
        except (LookupError, AssertionError, ValueError):
            pass
        step.update(title=_hide(" ".join(p.title.split()), hide)[:120], text=_hide(" ".join(" ".join(p.words).split()), hide)[:300])
    return step


def _open(op, req, timeout=TIMEOUT_S, steps=None, hide=()):
    """-> (status, headers, body); a 3xx or 4xx answer is an answer too. steps: a list that gets the request and its
    answer (never the token), for auth-check."""
    t = time.time()
    try:
        with op.open(req, timeout=timeout) as r:
            status, reason, h, body = r.status, r.reason, r.headers, r.read(200000)
    except urllib.error.HTTPError as e:
        status, reason, h = e.code, e.reason, e.headers
        try:
            body = e.read(200000) or b""
        except Exception:
            body = b""
    except (urllib.error.URLError, socket.timeout, ssl.SSLError, ConnectionError, OSError) as e:
        why = getattr(e, "reason", e)
        if steps is not None:
            steps.append({"method": req.get_method(), "path": urllib.parse.urlparse(req.full_url).path,
                          "error": _hide(str(why), hide)[:200], "secs": round(time.time() - t, 2)})
        raise Unreachable(f"Can't reach Samsung Jira ({host()}): {why}. Connect to the company network, then try again.") from None
    h = h if h is not None else {}
    if steps is not None:
        steps.append(_step(req, status, reason, h, body, time.time() - t, hide))
    return status, h, body


def _req(url, headers=None):
    h = {"User-Agent": UA, "Accept": "application/json"}
    h.update(headers or {})
    return urllib.request.Request(url, headers=h)


def _said(steps) -> str:
    """The answers in a line, for the message: myself: HTTP 403 "Forbidden"."""
    out = [f"{s['path'].rsplit('/', 1)[-1]}: " + (f"not reached ({s['error']})" if "error" in s else
                                                  f"HTTP {s['status']}" + (f' "{s["title"][:60]}"' if s.get("title") else ""))
           for s in steps]
    return "; ".join(out) or "no answer"


def clean(token) -> str:
    """The token as pasted, without a "Bearer " in front or the spaces and line breaks a copy may bring."""
    t = str(token or "").strip()
    t = re.sub(r"(?i)^bearer\s+", "", t)
    return "".join(t.split())


# ------------------------------------------------------------------ the sign-in
def check(token: str, steps: Optional[list] = None) -> dict:
    """Ask Jira whose this personal access token is. -> {"user", "name", "email"}; raises Refused (no, or an answer
    LENS cannot read) or Unreachable. The token goes to Jira's /rest/api/2/myself and nowhere else; a redirect (to a
    sign-on page) is not followed. steps: a list that gets the request and its answer (never the token), for auth-check."""
    tok = clean(token)
    if not tok:
        raise Refused("Paste your Jira access token.")
    if not _TOKEN.fullmatch(tok):
        raise Refused("That doesn't look like a Jira access token: copy it again from Jira.")
    base, steps = _base(), ([] if steps is None else steps)
    status, h, body = _open(_opener(http.cookiejar.CookieJar()), _req(base + "/rest/api/2/myself", {
        "Authorization": "Bearer " + tok}), TIMEOUT_S, steps, [tok])
    me = _json(body) if "json" in (h.get("Content-Type") or "").lower() else None
    if status == 200 and isinstance(me, dict) and (me.get("name") or me.get("key")):
        if me.get("active") is False:
            raise Refused("This Jira account is not active.")
        user = str(me.get("name") or me.get("key"))[:120]
        return {"user": user, "name": str(me.get("displayName") or user)[:120], "email": str(me.get("emailAddress") or "")[:200]}
    if status == 401:
        raise Refused(NOT_TAKEN)
    if 300 <= status < 400:
        where = urllib.parse.urlparse(urllib.parse.urljoin(base + "/", h.get("Location") or "")).hostname or "another page"
        raise Refused(f"Jira sent LENS on to {where} (a sign-on page) instead of answering, so it did not take the token. {SEND}")
    errs = me.get("errorMessages") if isinstance(me, dict) else None
    if status == 403 and errs:
        raise Refused("Jira refused this token: " + _hide("; ".join(map(str, errs)), [tok])[:200])
    raise Refused(f"Jira's answer did not say whose token this is ({_said(steps)}). {SEND}")


def server_info(steps: Optional[list] = None) -> str:
    """Jira's version, asked without a token (for auth-check): "Jira 9.12.3 (Server)", or "" when it does not say."""
    status, _, body = _open(_opener(http.cookiejar.CookieJar()), _req(_base() + "/rest/api/2/serverInfo"), 10, steps)
    j = _json(body) if status == 200 else None
    if not isinstance(j, dict) or not j.get("version"):
        return ""
    return f"Jira {str(j['version'])[:20]}" + (f" ({str(j['deploymentType'])[:20]})" if j.get("deploymentType") else "")


def _proxy() -> str:
    """The proxy Python sends Jira's requests through (from the environment, or Windows' Internet settings), if any."""
    try:
        if urllib.request.proxy_bypass(host()):
            return "none (bypassed for this host)"
        p = urllib.request.getproxies().get("https") or ""
    except Exception:
        return "unknown"
    if not p:
        return "none"
    u = urllib.parse.urlparse(p if "://" in p else "http://" + p)
    return f"{u.hostname}:{u.port}" if u.hostname and u.port else (u.hostname or "set")


def describe(steps, version: str = "") -> List[str]:
    """What auth-check prints under the answer: each request LENS sent and what came back, in plain ASCII (it may be
    sent on): status, whether Jira itself answered, Jira's headers, cookie names, the page's title and text. Never the
    token or a cookie's value."""
    lines = [f"Python {platform.python_version()} on {platform.platform(terse=True)} | proxy for {host()}: {_proxy()}"
             + (f" | {version}" if version else "")]
    for i, s in enumerate(steps, 1):
        head = f"{i}. {s['method']} {s['path']}"
        if "error" in s:
            lines.append(f"{head} -> not reached: {s['error']} ({s['secs']} s)")
            continue
        lines.append(f"{head} -> {s['status']} {s['reason']} ({s['secs']} s), " +
                     ("Jira answered" if s["jira"] else "no Jira headers: something in front of Jira may have answered"))
        if s["headers"]:
            lines.append("     " + " | ".join(f"{k}: {v}" for k, v in s["headers"].items()))
        if s["cookies"]:
            lines.append("     Cookies set (names only): " + ", ".join(s["cookies"]))
        if s.get("title") or s.get("text"):
            lines.append("     Answer: " + (f'"{s["title"]}" ' if s.get("title") else "") + s.get("text", "")[:220])
        if s["names"]:
            lines.append("     Headers: " + ", ".join(s["names"]))
    return [line.encode("ascii", "replace").decode("ascii") for line in lines]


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
