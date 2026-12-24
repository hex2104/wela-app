"""Sign-in to LENS with a SECDS username and password, checked by Samsung Jira.

LENS keeps no accounts. The sign-in page seals the username and password in the browser (lens/seal.py) and sends them
to this PC's LENS server (127.0.0.1), which asks Samsung Jira once whether they are good, over HTTPS with certificate
checks on (on Windows the system's certificates, so the company's own work). Jira's sign-in page (login.jsp) is for
browsers; Jira Data Center takes a password from a program in three ways, which LENS tries in this order:

  1. GET  /rest/api/2/myself             "Authorization: Basic" (Jira's way for scripts; an administrator can turn it
                                          off: Authentication methods > "Allow basic authentication on API calls")
  2. POST /rest/auth/1/session           {"username", "password"} (up to Jira 10.1; 10.2 and later refuse it while
                                          two-step verification is on)
  3. POST /rest/tsv/latest/authenticate  {"username", "password"} (Jira 10.2 and later, the new sign-in)

A way that is turned off does not check the password, so LENS goes on to the next. A wrong password, or a CAPTCHA that
Jira wants after earlier wrong ones, is Jira's answer: LENS stops there, so a mistyped password counts once. After
MAX_FAILS wrong passwords in FAIL_WINDOW_S LENS stops asking Jira for that username for WAIT_S, so mistakes do not lock
the account. A yes gives the person's username, name and email (/rest/api/2/myself); LENS then signs out of Jira again
and gives the browser a session of its own (a random code in an HttpOnly cookie) that every /api request needs. The
password is never stored, logged or sent anywhere else; only a hash of the session code is kept, for 12 hours, so a
restart of LENS does not sign everyone out.

When Jira cannot be reached, nobody gets in: there is no offline mode."""
from __future__ import annotations

import base64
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
from typing import Dict, List, Optional

from . import store
from .disk import read_json, write_json

JIRA = "https://ssirjirasw.samsungds.net"   # Samsung Jira: says whether a SECDS username and password are good
MYSELF = "/rest/api/2/myself"                 # who is signed in (with Basic: the way 1 above)
SESSION = "/rest/auth/1/session"              # way 2; DELETE on it signs out of Jira again
TSV = "/rest/tsv/latest/authenticate"         # way 3, Jira 10.2 and later
SESSION_S = 12 * 3600                        # a sign-in lasts 12 hours (or until Sign out)
TIMEOUT_S = 20
MAX_FAILS, FAIL_WINDOW_S, WAIT_S = 5, 300, 60
PC_FAILS = 20                                # ... and from one PC, whatever the usernames, in the same time
COOKIE = "lens_session"
ENABLED = True                               # the tests turn it off for the routes they are not about
UA = "LENS/1.0 (Jira sign-in)"               # an honest name for LENS's requests
SEND = "Run `python run_lens.py auth-check` and send what it prints."
WRONG = "Wrong username or password."
ADMIN = ("Jira's administrators can allow it: Administration > System > Authentication methods > "
         "\"Allow basic authentication on API calls\".")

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
    """A redirect is Jira's answer, not a page to follow: a sign-on page elsewhere gets no password."""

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
    """Text from Jira, fit to print: never the password, never a session id in a link."""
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
    answer by its keys (or Jira's errorMessages or message), a page by its title and text. Never what was sent."""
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
            errs, msg = j.get("errorMessages"), j.get("message")
            said = ("errorMessages: " + "; ".join(map(str, errs)) if errs else f"message: {msg}" if isinstance(msg, str)
                    else "JSON with " + ", ".join(list(j)[:12]))
            step["text"] = _hide(said, hide)[:300]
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


def _open(op, req, timeout=TIMEOUT_S, steps=None, hide=(), how=""):
    """-> (status, headers, body); a 3xx or 4xx answer is an answer too. steps: a list that gets the request and its
    answer (never the password), for auth-check; how: what the request carried, in words."""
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
            steps.append({"method": req.get_method(), "path": urllib.parse.urlparse(req.full_url).path, "as": how,
                          "error": _hide(str(why), hide)[:200], "secs": round(time.time() - t, 2)})
        raise Unreachable(f"Can't reach Samsung Jira ({host()}): {why}. Connect to the company network, then try again.") from None
    h = h if h is not None else {}
    if steps is not None:
        steps.append({**_step(req, status, reason, h, body, time.time() - t, hide), "as": how})
    return status, h, body


def _req(url, headers=None, data=None, method=None):
    h = {"User-Agent": UA, "Accept": "application/json"}
    if data is not None:   # Jira's REST answers a POST from a program only with its form-token check off
        h.update({"Content-Type": "application/json", "X-Atlassian-Token": "no-check"})
    h.update(headers or {})
    return urllib.request.Request(url, data=data, headers=h, method=method)


def _said(steps) -> str:
    """The answers in a line, for the message: myself: HTTP 403 "Forbidden"."""
    out = [f"{s['path'].rsplit('/', 1)[-1]}: " + (f"not reached ({s['error']})" if "error" in s else
                                                  f"HTTP {s['status']}" + (f' "{s["title"][:60]}"' if s.get("title") else ""))
           for s in steps]
    return "; ".join(out) or "no answer"


# ------------------------------------------------------------------ the sign-in
def _guard(key: str) -> None:
    now = _now()
    with _lock:
        recent = [t for t in _fails.get(key, []) if now - t < FAIL_WINDOW_S]
        _fails[key] = recent
        if len(recent) >= MAX_FAILS and now - recent[-1] < WAIT_S:
            raise Refused("Too many wrong passwords for this username. Wait a minute before trying again, so the "
                          "account does not get locked.")


def _failed(key: str) -> None:
    with _lock:
        _fails.setdefault(key, []).append(_now())


def from_pc(address: str, failed: bool = False) -> None:
    """For a LENS that serves a team: one PC trying many usernames has to wait as well. Raises Refused; failed: count one."""
    key, now = "pc " + address, _now()
    with _lock:
        recent = _fails[key] = [t for t in _fails.get(key, []) if now - t < FAIL_WINDOW_S]
        if failed:
            recent.append(now)
        elif len(recent) >= PC_FAILS:
            raise Refused("Too many wrong sign-ins from this PC. Wait five minutes, then try again.")
        for k in [k for k, v in _fails.items() if not v and k != key]:
            del _fails[k]


def _verdict(key: str, h) -> None:
    """Raises when Jira's headers give its answer about the password: wrong, or not checked because Jira wants a
    CAPTCHA first. Otherwise this way said nothing about the password (turned off, or not there), and LENS goes on."""
    reason = [x.strip() for x in (h.get("X-Seraph-LoginReason") or "").upper().split(",")]
    denied = (h.get("X-Authentication-Denied-Reason") or "").upper()
    if "CAPTCHA" in denied:
        raise Refused("Jira wants a CAPTCHA after earlier wrong passwords, and checks no password from LENS until it "
                      "gets one: sign in to Jira once in your browser and answer it, then try again here.")
    if "AUTHENTICATION_DENIED" in reason:
        raise Refused("Jira refused to check the password for this account. Sign in to Jira once in your browser "
                      "(answer a CAPTCHA if it asks), then try again here.")
    if "AUTHENTICATED_FAILED" in reason:
        _failed(key)
        raise Refused(WRONG)


def _me(status, h, body) -> Optional[dict]:
    """The person in a /rest/api/2/myself answer, when it is one."""
    j = _json(body) if status == 200 and "json" in (h.get("Content-Type") or "").lower() else None
    return j if isinstance(j, dict) and (j.get("name") or j.get("key")) else None


def _stuck(steps) -> str:
    """Why no way gave an answer, from what came back: a sign-on page, something in front of Jira, or Jira itself."""
    said = _said(steps)
    for s in steps:
        if 300 <= s.get("status", 0) < 400:
            u = urllib.parse.urlparse(urllib.parse.urljoin(JIRA + "/", s["headers"].get("Location") or ""))
            where = u.hostname if u.hostname != host() else (u.path or "another page")
            return f"Jira sent LENS on to {where} (a sign-on page) instead of checking the password ({said})."
    if not any(s.get("jira") for s in steps):
        return f"Something in front of Jira answered instead of Jira ({said})."
    return (f"Samsung Jira didn't check the password: each way it takes one from a program is turned off ({said}). "
            + ADMIN)


def check(username: str, password: str, steps: Optional[list] = None) -> dict:
    """Ask Jira whether this SECDS username and password are good. -> {"user", "name", "email"}; raises Refused (no, or
    an answer LENS cannot read) or Unreachable. The password goes to Jira and nowhere else; a redirect (to a sign-on
    page) is not followed. steps: a list that gets each request and its answer (never the password), for auth-check."""
    user, password = str(username or "").strip(), str(password or "")
    if not user or not password:
        raise Refused("Enter your username and password.")
    if len(user) > 255 or len(password) > 1024:
        raise Refused("That username or password is too long.")
    key = user.casefold()
    _guard(key)
    base, steps = _base(), ([] if steps is None else steps)
    basic = base64.b64encode(f"{user}:{password}".encode("utf-8")).decode("ascii")
    hide = [password, basic]
    jar = http.cookiejar.CookieJar()
    op = _opener(jar)

    # 1. HTTP Basic: one request, no Jira session needed
    status, h, body = _open(op, _req(base + MYSELF, {"Authorization": "Basic " + basic}), TIMEOUT_S, steps, hide,
                            "username and password, HTTP Basic")
    _verdict(key, h)
    me = _me(status, h, body)
    if not me and not steps[-1].get("jira"):   # a sign-on page or a firewall answered, not Jira: no more passwords to it
        raise Refused(f"{_stuck(steps)} {SEND}")

    # 2 and 3: a Jira session from the username and password, then who it is
    creds = json.dumps({"username": user, "password": password}).encode("utf-8")
    for path in (SESSION, TSV):
        if me:
            break
        status, h, body = _open(op, _req(base + path, data=creds), TIMEOUT_S, steps, hide, "username and password")
        _verdict(key, h)
        if not 200 <= status < 300:
            continue
        took = "json" in (h.get("Content-Type") or "").lower()
        me = _me(*_open(op, _req(base + MYSELF), TIMEOUT_S, steps, hide, "the Jira session just made"))
        if not me and took and path == TSV:
            raise Refused("Jira took the password but did not sign LENS in: it may want a second step "
                          f"(two-step verification) for this account. {SEND}")
    if not me:
        raise Refused(f"{_stuck(steps)} {SEND}")

    if len(jar):   # out of Jira again, when it kept a session: LENS only needed the yes
        try:
            _open(op, _req(base + SESSION, method="DELETE"), 10, steps, hide, "sign out of Jira")
        except Unreachable:
            pass
    with _lock:
        _fails.pop(key, None)
    if me.get("active") is False:
        raise Refused("This Jira account is not active.")
    uname = str(me.get("name") or me.get("key"))[:120]
    return {"user": uname, "name": str(me.get("displayName") or uname)[:120], "email": str(me.get("emailAddress") or "")[:200]}


def server_info(steps: Optional[list] = None) -> str:
    """Jira's version, asked without a password (for auth-check): "Jira 9.12.3 (Server)", or "" when it does not say."""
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
    sent on): the way each request took, status, whether Jira itself answered, Jira's headers, cookie names, the
    page's title and text. Never the password or a cookie's value."""
    lines = [f"Python {platform.python_version()} on {platform.platform(terse=True)} | proxy for {host()}: {_proxy()}"
             + (f" | {version}" if version else "")]
    for i, s in enumerate(steps, 1):
        head = f"{i}. {s['method']} {s['path']}" + (f" ({s['as']})" if s.get("as") else "")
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


_kept: dict = {}      # the file -> (its time and size, the sessions): every request asks who sent it


def _read() -> dict:
    p = _file()
    try:
        st = os.stat(p)
    except OSError:
        return {}
    now, hit = (st.st_mtime_ns, st.st_size), _kept.get(p)
    if not hit or hit[0] != now:
        d = read_json(p, {})
        hit = _kept[p] = (now, d if isinstance(d, dict) else {})
    return dict(hit[1])


def _write(d: dict) -> None:
    write_json(_file(), d)
    _kept.pop(_file(), None)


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


def end_all(users) -> None:
    """Every session of these people (usernames) ends: they were taken off the team's list."""
    gone = {str(u).casefold() for u in users}
    with _lock:
        d = _read()
        keep = {k: v for k, v in d.items() if str(v.get("user") or "").casefold() not in gone}
        if len(keep) < len(d):
            _write(keep)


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


def cookie(token: str, keep: bool, secure: bool = False) -> str:
    """The session cookie: HttpOnly (no page script reads it), SameSite=Strict (no other site sends it), Secure over https
    (never sent in the clear). keep: it lasts the 12 hours even when the browser is closed; otherwise it goes with it."""
    return (f"{COOKIE}={token}; Path=/; HttpOnly; SameSite=Strict" + ("; Secure" if secure else "")
            + (f"; Max-Age={SESSION_S}" if keep else ""))


def gone_cookie(secure: bool = False) -> str:
    return f"{COOKIE}=; Path=/; HttpOnly; SameSite=Strict" + ("; Secure" if secure else "") + "; Max-Age=0"
