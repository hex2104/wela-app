"""LENS for a team: one PC runs it, everybody else opens it in a browser (python run_lens.py host, lens/host.py).

The routes are lens/server.py's, over https and for the people on the team's list only (lens/team.py). What several people at once
need besides:
  sessions   every request names its person by the session cookie; what the page says about that is not read
  uploads    logs come from each one's own PC, a file at a time, into a folder only their next analysis can use. No path on the
             PC that hosts LENS can be named
  analyses   in processes of their own, waiting in one fair line (lens/work.py); so do the questions to the AI (lens/turns.py)
  the model  one for everybody, trained in the background (lens/work.py)
  pulse      a small answer every page asks for now and then: which lists have changed, so that everybody sees the same
"""
from __future__ import annotations

import hashlib
import ipaddress
import logging
import logging.handlers
import os
import queue
import re
import secrets
import shutil
import socket
import socketserver
import ssl
import sys
import threading
import time
import traceback
import zlib
from http.server import ThreadingHTTPServer
from typing import Iterable, Optional
from urllib.parse import parse_qs, unquote, urlparse

from . import auth, build, decision, learning, messages, parser, server, store, team, turns, work
from .disk import replace

CONNECTIONS = 200            # at the same time: a browser holds up to six
HELLO_S = 10                 # for the encrypted connection to be set up
IDLE_S = 75                  # a connection nobody uses is closed; so is one that stops in the middle of a request
LINGER_S = 10                # the rest of a refused upload is read for so long
MAX_FILES = 60               # logs in one analysis
SPARE = 1 << 30              # bytes always left free on the disk
CHUNK = 1 << 20
_UPLOAD = re.compile(r"[A-Za-z0-9_-]{8,64}")


def clean_name(name: str) -> str:
    """A log's file name as it can be on any disk: no folders, no characters Windows refuses, the ending kept."""
    name = re.split(r"[\\/]", str(name or ""))[-1]
    stem, ext = os.path.splitext(re.sub(r'[\x00-\x1f<>:"|?*]', "_", name).strip(" ."))
    if ext.lower() not in parser.SUPPORTED:
        raise ValueError(f"{name[:80] or 'This file'} is not an event log: LENS reads .evtx and .xml files")
    if re.fullmatch(r"(?i)con|prn|aux|nul|com\d|lpt\d", stem) or not stem:
        stem = "log_" + stem
    return stem[:120] + ext


def looks_like_a_log(head: bytes, name: str) -> bool:
    if name.lower().endswith(".evtx"):
        return head[:8] == b"ElfFile\0"
    text = re.sub(rb"^(\xef\xbb\xbf|\xff\xfe|\xfe\xff)", b"", head).replace(b"\0", b"").lstrip()
    return text[:1] == b"<"


class Refused(Exception):
    """An answer that is a no: .code says which (403 not this person, 404 not there)."""

    def __init__(self, text: str, code: int = 403):
        super().__init__(text)
        self.code = code


class _Window(logging.Handler):
    """Lines for the window LENS runs in, printed by a thread of their own: on Windows a click into a window holds up whoever
    prints there, and that must not be everybody's requests. All of them are in the log file."""

    def __init__(self):
        super().__init__()
        self._q = queue.Queue(1000)
        threading.Thread(target=self._print, daemon=True, name="lens-window").start()

    def emit(self, record):
        try:
            self._q.put_nowait(self.format(record))
        except queue.Full:
            pass

    def _print(self):
        while True:
            print(self._q.get(), flush=True)


class _File(logging.handlers.RotatingFileHandler):
    def rotate(self, source, dest):
        try:
            super().rotate(source, dest)
        except OSError:              # Windows: somebody has the file open. It is written on, and the next line tries again
            pass


class Errors:
    """In the place of sys.stderr while LENS serves: what goes wrong belongs in its log, not only in a window nobody watches."""

    def __init__(self, log):
        self._log, self._rest = log, ""

    def write(self, text: str) -> int:
        *lines, self._rest = (self._rest + text).split("\n")
        for line in lines:
            if line.strip():
                self._log("! " + line)
        return len(text)

    def flush(self) -> None:
        pass


class App:
    """What the requests share: the settings, the lines, the trainer, the log."""
    links, fingerprint = [], ""    # LENS's addresses, and its own certificate's fingerprint (lens/host.py)

    def __init__(self, names: Iterable[str] = (), analyses: int = work.AT_ONCE, upload_gb: float = 4, console: bool = False):
        self.names = {"localhost"} | {n.lower().rstrip(".") for n in names}
        self.largest = int(upload_gb * (1 << 30))
        self.proxy_wanted = True       # an admin stopped the CodeMate proxy: LENS does not start it again by itself
        self._saying = self._open_log(console)
        self.trainer = work.Trainer(self.log)
        self.analyses = work.Analyses(analyses, self._made, self.log)
        self._naming = threading.Lock()
        shutil.rmtree(work.new_dir(), ignore_errors=True)      # what a LENS that was closed left half done
        decision.later = self.trainer.wake

    def close(self) -> None:
        decision.later = None
        self.analyses.close()
        self.trainer.close()
        for h in list(self._saying.handlers):
            h.close()
            self._saying.removeHandler(h)

    # ---- the log
    @staticmethod
    def _open_log(console: bool) -> logging.Logger:
        folder = os.path.join(store.ROOT, "_log")
        os.makedirs(folder, exist_ok=True)
        log = logging.Logger("lens")
        h = _File(os.path.join(folder, "lens.log"), maxBytes=5 << 20, backupCount=5, encoding="utf-8")
        for x in [h] + ([_Window()] if console else []):
            x.setFormatter(logging.Formatter("%(asctime)s %(message)s", "%Y-%m-%d %H:%M:%S"))
            log.addHandler(x)
        return log

    def log(self, text: str) -> None:
        """Who did what and how it went. Never a password, a session or a question's words."""
        self._saying.info(re.sub(r"[\x00-\x1f\x7f]", " ", str(text))[:2000])

    # ---- the names LENS answers to
    def knows(self, host: str) -> bool:
        """The address in the browser: this PC's name, or a number. A name somebody else points at this PC is refused; with a
        number that cannot be done."""
        m = re.fullmatch(r"(\[[0-9a-f:.]+\]|[^:\[\]]+)(?::\d{1,5})?", host.strip().lower())
        if not m:
            return False
        name = m.group(1).strip("[]").rstrip(".")
        try:
            ipaddress.ip_address(name)
            return True
        except ValueError:
            return name in self.names

    # ---- logs on their way in
    def folder(self, user: str, upload: str) -> str:
        if not isinstance(upload, str) or not _UPLOAD.fullmatch(upload):
            raise ValueError("upload: an ID made by the page")
        whose = hashlib.sha256(user.casefold().encode("utf-8")).hexdigest()[:12]
        return os.path.join(work.new_dir(), f"{whose}-{upload}")      # so a colleague's ID leads to a folder of one's own

    def place(self, folder: str, part: str, name: str) -> str:
        """The uploaded file gets its name; a second one of the same name gets a number."""
        stem, ext = os.path.splitext(name)
        with self._naming:
            n, to = 1, os.path.join(folder, name)
            while os.path.exists(to):
                n += 1
                to = os.path.join(folder, f"{stem} ({n}){ext}")
            replace(part, to)
        return os.path.basename(to)

    def _made(self, cid: str, demo: bool, user: str) -> None:
        """A case is in place: its words, its summary, and what LENS learns from it, in the background."""
        if demo:
            store.drop_demos(cid, user)
        messages.start(cid)
        server._auto_summary(cid)
        learning.wake(cid)


class _Pieces:
    """What goes out, in pieces, so that a slow line gets its time for each of them."""
    closed = False

    def __init__(self, sock):
        self._sock = sock

    def write(self, b) -> int:
        view = memoryview(b)
        for i in range(0, len(view), CHUNK // 4):
            self._sock.sendall(view[i:i + CHUNK // 4])
        return len(view)

    def flush(self) -> None:
        pass

    def close(self) -> None:
        self.closed = True


class TeamHandler(server.Handler):
    protocol_version, timeout, disable_nagle_algorithm, _secure = "HTTP/1.1", IDLE_S, True, True
    _left = 0                # bytes of this request's body not read yet
    _status, _who, _asked, _t0 = 0, None, False, 0.0

    @property
    def app(self) -> App:
        return self.server.app

    def setup(self):
        super().setup()
        self.wfile = _Pieces(self.connection)

    # ------------------------------------------------------------ every request
    def parse_request(self) -> bool:
        self._left, self._status, self._who, self._asked, self._t0 = 0, 0, None, False, time.monotonic()
        if not super().parse_request():
            return False
        n = self.headers.get("Content-Length") or "0"
        if self.headers.get("Transfer-Encoding") or len(self.headers.get_all("Content-Length") or []) > 1 or not re.fullmatch(r"\d{1,15}", n):
            self.close_connection = True      # its end cannot be told: neither can the next one's beginning
            self.send_error(400)
            return False
        self._left = int(n)
        return True

    def handle_one_request(self):
        self._status = 0
        super().handle_one_request()
        if self._status:
            path = (getattr(self, "path", "") or "").split("?")[0]
            if path.startswith("/api/") and not re.search(r"^/api/(pulse|progress/|ai/progress/)|/messages$", path) or self._status >= 500:
                who = (self._who or {}).get("user") or "-"
                self.app.log(f"{self.client_address[0]} {who} {self.command} {path[:200]} {self._status} {int(1000 * (time.monotonic() - self._t0))} ms")

    def send_response(self, code, message=None):
        self._status = code
        super().send_response(code, message)

    def log_message(self, fmt, *args):       # App.log has a line for each request
        pass

    def _body(self) -> dict:
        out = super()._body()
        self._left = 0
        return out

    def _send(self, code, body, ctype="application/json; charset=utf-8", headers=None):
        h = dict(headers or {})
        if self._left:       # not all of the request was read (a log that is refused): the connection ends with this answer
            h["Connection"] = "close"
        if len(body) > 4096 and re.match(r"text/|application/(json|javascript)", ctype) and "gzip" in (self.headers.get("Accept-Encoding") or ""):
            z = zlib.compressobj(2, zlib.DEFLATED, 31)
            body, h["Content-Encoding"], h["Vary"] = z.compress(body) + z.flush(), "gzip", "Accept-Encoding"
        super()._send(code, body, ctype, h)
        until = time.monotonic() + LINGER_S
        try:                 # ... and what is still on its way is thrown away for a moment, or the answer would not arrive
            self.connection.settimeout(2)
            while self._left > 0 and time.monotonic() < until:
                got = len(self.rfile.read1(CHUNK))
                self._left = self._left - got if got else 0
        except OSError:
            pass
        self.connection.settimeout(self.timeout)

    def _trusted(self) -> bool:
        """From LENS's own page, by an address that is this PC's; a POST carries JSON or an uploaded log."""
        host = (self.headers.get("Host") or "").strip().lower()
        origin = (self.headers.get("Origin") or "").strip().lower()
        if not self.app.knows(host) or (origin and origin != f"https://{host}") \
                or (self.headers.get("Sec-Fetch-Site") or "same-origin").lower() not in ("same-origin", "none"):
            return False
        ctype = (self.headers.get("Content-Type") or "").split(";")[0].strip().lower()
        return self.command != "POST" or ctype == ("application/octet-stream" if self.path.startswith("/api/upload/") else "application/json")

    def _refused(self) -> bool:
        if self._trusted():
            return False
        host = (self.headers.get("Host") or "").strip()[:80]
        self._err("Refused: LENS answers its own page only" if self.app.knows(host.lower()) else
                  f"LENS does not know itself as {host}: open it by its IP address, or add this name to \"names\" in lens_host.json", 403)
        return True

    def _needs_sign_in(self, parts) -> bool:
        if parts[:1] != ["api"] or parts[1:2] in (["health"], ["auth"]) or self._person():
            return False
        self._json({"error": "Sign in first", "signin": True}, 401)
        return True

    # ------------------------------------------------------------ who it is
    def _person(self) -> Optional[dict]:
        """The person signed in, while they are on the team's list: taken off it, their next request is refused."""
        if not self._asked:
            p = auth.who(auth.token_of(self.headers.get("Cookie")))
            on = team.find(p) if p else None
            self._who, self._asked = ({**p, "admin": bool(on.get("admin"))} if on else None), True
            turns.WHO.set(p["user"] if on else "")
        return self._who

    def _knock(self, wrong=False):
        auth.from_pc(self.client_address[0], wrong)

    def _welcome(self, person):
        if not team.find(person):
            self.app.log(f"{self.client_address[0]} {person['user']} is not on the team's list")
            who = " or ".join(x.get("name") or x["user"] for x in team.admins()) or "the person who runs LENS"
            raise auth.Refused(f"Your password is right, but {person['user']} is not on this LENS's team list. Ask {who} to add you.")
        team.came_in(person)

    def _kept(self) -> str:
        return super()._kept() if (self._person() or {}).get("admin") else ""

    # ------------------------------------------------------------ routes
    ADMIN = (["ai", "settings"], ["ai", "test"], ["ai", "learning"], ["ai", "model", "train"], ["ai", "model", "use"],
             ["ai", "proxy", "start"], ["ai", "proxy", "stop"])

    def _also(self, parts, q=None) -> bool:
        p, me, how = parts[1:], self._person(), self.command
        q = q if q is not None else {k: v[0] for k, v in parse_qs(urlparse(self.path).query).items()}
        if p[:1] == ["auth"] or p == ["health"]:
            if p == ["auth", "me"]:
                self._json({"user": me, "jira": auth.host(), "team": True})
                return True
            return False
        try:
            if how != "GET" and p in self.ADMIN:
                self._admin(me)
            out = self._route(how, p, q, me)
        except Refused as exc:
            self._err(str(exc), exc.code)
        except ValueError as exc:
            self._err(str(exc), 400)
        else:
            if out is None:
                return False
            self._json(out, 202 if isinstance(out, dict) and out.get("queued") else 200)
        return True

    def _route(self, how, p, q, me):
        """The answer to what only a team's LENS has; None for the rest."""
        if how == "GET":
            if p == ["pulse"]:
                return self._pulse(q.get("case") or "", me)
            if p == ["team"]:
                return [{k: x.get(k) for k in ("user", "name", "admin", "since") + (("last", "by") if me["admin"] else ())} for x in team.people()]
            if p == ["team", "address"]:
                self._admin(me)
                return {"links": self.app.links, "fingerprint": self.app.fingerprint}
            if len(p) == 2 and p[0] == "progress":
                st = self.app.analyses.state(p[1], me["user"])
                if not st:
                    raise Refused("This analysis is not there any more: LENS was started again. Analyse the logs once more", 404)
                return st
            return None
        if how == "DELETE":
            if len(p) == 2 and p[0] == "team":
                self._admin(me)
                name = unquote(p[1])
                if team._key(name) == team._key(team.find(me)["user"]):
                    raise ValueError("You cannot take yourself off the list")
                out = team.remove(name)
                auth.end_all([name])
                return out
            if len(p) == 2 and p[0] == "cases":
                own = self._whose(p[1])
                if not me["admin"] and own.get("user") != me["user"]:
                    raise Refused(f"{own.get('name') or own.get('user')} analysed this case: only they or an admin can delete it" if own else
                                  "Only an admin can delete a case from before LENS had a team")
            return None
        if len(p) == 3 and p[0] == "cases" and p[2] == "rename":
            own = self._whose(p[1])
            if own and own.get("user") != me["user"]:
                raise Refused(f"{own.get('name') or own.get('user')} analysed this case: only they can change its name")
            if not own and not me["admin"]:
                raise Refused("Only an admin can change the name of a case from before LENS had a team")
            return None
        if p[:1] == ["upload"] and len(p) == 3:
            return self._upload(p[1], q)
        if p in (["analyze"], ["demo"]) or (len(p) == 3 and p[0] == "cases" and p[2] == "reanalyze"):
            return self._analyze(p, self._body(), {k: me[k] for k in ("user", "name")})
        if len(p) == 3 and p[0] == "progress" and p[2] == "cancel":
            return {"ok": self.app.analyses.cancel(p[1], me["user"])}
        if p in (["ai", "proxy", "start"], ["ai", "proxy", "stop"]):
            self.app.proxy_wanted = p[2] == "start"
            return None
        if p == ["pick"]:
            raise ValueError("Choose the logs on your own PC")
        if p == ["team"]:
            self._admin(me)
            body = self._body()
            if team._key(body.get("user")) == team._key(team.find(me)["user"]) and not body.get("admin"):
                raise ValueError("You cannot take your own admin right away: another admin can")
            on = team.find({"user": body.get("user")}) or {}      # put on the list once more, an admin stays one
            return team.add(body.get("user"), bool(body.get("admin", on.get("admin"))), me["name"])
        return None

    @staticmethod
    def _whose(cid) -> dict:
        """Who analysed the case; {} when it is from before LENS had a team."""
        return next((c for c in store.list_cases() if c["id"] == cid), {}).get("owner") or {}

    @staticmethod
    def _admin(me):
        if not me["admin"]:
            raise Refused("Only an admin of this LENS can do that: " + ", ".join(x.get("name") or x["user"] for x in team.admins()))

    # ------------------------------------------------------------ uploads and analyses
    def _upload(self, upload, q):
        """One log, straight from the browser to a file: POST /api/upload/<upload>/<n>?name=System.evtx"""
        name = clean_name(q.get("name") or "")
        folder = os.path.join(self.app.folder(self._who["user"], upload), "logs")
        os.makedirs(folder, exist_ok=True)
        there = [os.path.join(folder, n) for n in os.listdir(folder)]
        size = self._left
        if size <= 0:
            raise ValueError(f"{name} is empty")
        if len(there) >= MAX_FILES:
            raise ValueError(f"At most {MAX_FILES} logs in one analysis")
        if size + sum(os.path.getsize(p) for p in there if os.path.isfile(p)) > self.app.largest:
            raise ValueError(f"These logs are larger than the {self.app.largest / (1 << 30):g} GB this LENS takes at a time")
        if shutil.disk_usage(folder).free < size + SPARE:
            raise ValueError("The PC that hosts LENS has too little free disk space for these logs: tell its admin")
        part = os.path.join(folder, f".{secrets.token_hex(8)}.part")
        try:
            with open(part, "wb") as fh:
                first = True
                while self._left:
                    data = self.rfile.read(min(CHUNK, self._left))
                    if not data:
                        raise ConnectionError("The upload stopped half way")
                    self._left -= len(data)
                    if first and not looks_like_a_log(data[:200], name):
                        raise ValueError(f"{name} is not an event log" + (" exported as XML" if name.lower().endswith(".xml") else " (.evtx)"))
                    first = False
                    fh.write(data)
            return {"name": self.app.place(folder, part, name)}
        finally:
            if os.path.exists(part):
                os.remove(part)

    def _analyze(self, p, body, me):
        """Into the line: the page asks for its progress, and opens the case once it is there."""
        jid = body.get("job")
        if not isinstance(jid, str) or not server._JOB_ID.fullmatch(jid):
            raise ValueError("job: an ID made by the page")
        settings = body.get("settings") if isinstance(body.get("settings"), dict) else {}
        name = str(body.get("name") or "").strip()[:120]
        if p == ["demo"]:
            self.app.analyses.add(jid, me, "Demo case", self.app.folder(me["user"], secrets.token_hex(12)), paths=[], settings=settings,
                                  owner=me, demo=True)
        elif p == ["analyze"]:
            into = self.app.folder(me["user"], body.get("upload"))
            paths = [os.path.join(into, "logs", n) for n in body.get("files") or [] if isinstance(n, str) and n == os.path.basename(n)
                     and not n.startswith(".")]
            if not paths or not all(os.path.isfile(x) for x in paths):
                raise ValueError("Choose the logs first")
            self.app.analyses.add(jid, me, name, into, paths=paths, settings=settings, owner=me)
        else:                # the same logs again, into the same case: the rules now hold what LENS has learned since
            cid = p[1]
            old = store.load_result(cid)
            if not old:
                raise ValueError("Case not found")
            paths = store.logs(cid, old.get("input_paths") or [])
            if not paths or not all(os.path.exists(x) for x in paths):
                raise ValueError("The logs this case was made from are not on the PC that hosts LENS: analyse them as a new case")
            store.warm(cid)
            self.app.analyses.add(jid, me, old.get("case_name"), self.app.folder(me["user"], secrets.token_hex(12)), paths=paths, settings=settings,
                                  case=cid, owner=old.get("owner"))
        return {"queued": True, "job": jid}

    def _pulse(self, cid, me):
        """What has changed since the page last asked, in marks it compares: the list of cases, the model, what the AI and the
        engineers have said of the case it shows, and what LENS learned of unknown events. And this person's analyses under way."""
        return {"version": build.name(), "cases": store.changes(), "model": decision.version(), "training": self.app.trainer.training,
                "case": decision.mark(cid) if cid else None, "learned": decision.learned_mark(), "jobs": self.app.analyses.mine(me["user"]), "admin": me["admin"],
                "largest": self.app.largest}


# ------------------------------------------------------------------ the server
class TeamServer(ThreadingHTTPServer):
    """https in each connection's own thread, so that one that is slow or never says a word holds up nobody."""
    daemon_threads, request_queue_size, allow_reuse_address = True, 64, os.name != "nt"

    def __init__(self, address, app: App, tls: ssl.SSLContext, handler=TeamHandler):
        self.app, self.tls, self._room = app, tls, threading.BoundedSemaphore(CONNECTIONS)
        super().__init__(address, handler)

    def server_bind(self):
        if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):      # Windows: no second program on this port
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        socketserver.TCPServer.server_bind(self)        # (HTTPServer's looks this PC up in the DNS first, which can take long)
        self.server_name, self.server_port = self.server_address[:2]

    def process_request(self, request, client_address):
        if not self._room.acquire(blocking=False):
            return self.shutdown_request(request)
        try:
            super().process_request(request, client_address)
        except BaseException:
            self._room.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._room.release()

    def finish_request(self, request, client_address):
        request.settimeout(HELLO_S)
        request.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)      # a question to the AI can take minutes without a word
        try:
            request.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPIDLE, 60)
        except (AttributeError, OSError):      # a system without it keeps its own pace
            pass
        try:
            first = request.recv(1, socket.MSG_PEEK)
            if first != b"\x16":      # not encrypted: http:// was typed
                return self._to_https(request) if first else None
            tls = self.tls.wrap_socket(request, server_side=True)
        except (OSError, ValueError):      # a port scan, a browser that does not trust the certificate yet, a line that broke
            return None
        try:
            self.RequestHandlerClass(tls, client_address, self)
        finally:
            tls.close()

    def _to_https(self, request):
        head = b""
        while b"\r\n\r\n" not in head and len(head) < 8192:
            data = request.recv(2048)
            if not data:
                break
            head += data
        line = head.split(b"\r\n", 1)[0].decode("latin-1").split(" ")
        host = re.search(rb"(?im)^host:[ \t]*([^\r\n]+)", head)
        host = host.group(1).decode("latin-1").strip() if host else ""
        path = line[1] if len(line) > 1 and re.fullmatch(r"/[!-~]*", line[1]) else "/"
        if line[0] == "GET" and self.app.knows(host):
            out = f"HTTP/1.1 307 Temporary Redirect\r\nLocation: https://{host}{path}\r\n"
        else:
            out = "HTTP/1.1 400 Bad Request\r\n"
        request.sendall((out + "Content-Length: 0\r\nConnection: close\r\n\r\n").encode("latin-1"))
        return None

    def handle_error(self, request, client_address):
        exc = sys.exc_info()[1]
        if not isinstance(exc, (ConnectionError, TimeoutError, socket.timeout, ssl.SSLError, BrokenPipeError)):
            self.app.log(f"{client_address[0]} request failed: {''.join(traceback.format_exc())[-1500:]}")


def context(cert: str, key: str) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(cert, key)
    return ctx
