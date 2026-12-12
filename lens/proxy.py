"""LENS's road to the AI on the Samsung PC: the CodeMate proxy.

The proxy (proxy/opencode-openai-shim: shim.mjs, run by its start.ps1) is a small OpenAI-compatible server on this PC in
front of `opencode serve`. LENS sends it each question as an OpenAI chat request and reads the answer; the CodeMate login
stays inside OpenCode. Its contract, from its README:
  * base URL http://127.0.0.1:<ShimPort>/v1 (ShimPort in its settings.json, 8000 by default);
  * "Authorization: Bearer <ShimKey>" (ShimKey in its settings.json; 401 "invalid api key" without it);
  * GET /v1/models is the health check: 200 = up and the key works, 401 = up but the key is wrong, refused = not running;
  * POST /v1/chat/completions -> choices[0].message.content. Every question runs in a fresh, tool-less OpenCode session
    in its empty workdir/, so every call sends the conversation again. Errors are {"error": {"message", "type"}} with
    401 / 404 / 502.
What LENS sends with each question - the payload the proxy handles:
  * "messages": its system messages are LENS's instructions, the others the conversation;
  * "model" (ModelName, else "opencode") and "stream": false;
  * "response_format": {"type": "json_object"} and "temperature": 0.2 for a task that must answer in JSON (ai.JSON_TASKS) -
    the proxy then asks for JSON and tries once more if the answer is not JSON;
  * headers X-Lens-Client: LENS, X-Lens-Timeout-S (how long LENS waits: the proxy keeps its own deadline under it) and
    X-Lens-Task (review, explain, summary, test, lock check, chat ...: for the proxy's log);
  * Cancel closes the connection: the proxy then aborts the OpenCode session.
An older proxy reads only messages and stream: the rest is ignored and everything still works, without those extras.
LENS reads the key from the environment (LENS_PROXY_KEY) or the proxy's settings.json when it needs it: it never writes
it, shows it or logs it. The proxy's other secret, OpencodePassword, is never read.
"""
from __future__ import annotations

import http.client
import json
import os
import select
import shutil
import socket
import subprocess
import tempfile
import threading
import time
from typing import Dict, List, Optional, Tuple

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))   # the LENS folder
SHIM = "shim.mjs"                     # a folder is the proxy's only if this is in it
DEFAULT_PORT = 8000
DEFAULT_MODEL = "opencode"            # the model name LENS asks for when the proxy's settings.json gives none
FIELDS = ("ShimPort", "ShimHost", "ModelName", "ShimKey", "Agent")   # all LENS reads of its settings.json
WAIT_S = 180                          # the proxy gives up after 120 s: LENS waits longer, so the proxy's own error arrives
PING_S, PING_CACHE_S = 1.5, 4.0       # the health check: a short timeout, and kept 4 s (the panel asks often)
START_S = 120                         # start.ps1 waits for OpenCode (60 s) and the shim (20 s); LENS polls the port this long
NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)


class Busy(Exception):
    """A question is on its way: the proxy is not stopped under it."""


# ------------------------------------------------------------------ where it is, and how to reach it
def find_folder(configured: str = "") -> Tuple[Optional[str], str]:
    """(the proxy's folder, how it was found) or (None, why not). The folder set in Settings, else the usual places
    next to LENS - always told apart by shim.mjs being in it, never by a fixed path."""
    if configured:
        p = os.path.abspath(os.path.expanduser(configured.strip().strip('"')))
        return (p, "set in Settings") if os.path.isfile(os.path.join(p, SHIM)) else (None, f"There is no {SHIM} in {p}")
    parent = os.path.dirname(HERE)
    for p in (os.path.join(HERE, "proxy", "opencode-openai-shim"), os.path.join(parent, "proxy", "opencode-openai-shim"),
              os.path.join(HERE, "opencode-openai-shim"), os.path.join(parent, "opencode-openai-shim"), HERE):
        if os.path.isfile(os.path.join(p, SHIM)):
            return p, "found next to LENS"
    return None, ("The proxy's folder (proxy/opencode-openai-shim, with shim.mjs in it) is not next to LENS: "
                  "set it in Settings")


def read_settings(folder: Optional[str]) -> dict:
    """The parts of the proxy's settings.json LENS uses (PowerShell writes it with a BOM)."""
    if not folder:
        return {}
    try:
        with open(os.path.join(folder, "settings.json"), "r", encoding="utf-8-sig") as fh:
            s = json.load(fh)
    except (OSError, ValueError):
        return {}
    return {k: s[k] for k in FIELDS if k in s} if isinstance(s, dict) else {}


def port_of(folder: Optional[str], override: int = 0) -> int:
    """The port set in Settings, else the proxy's ShimPort, else 8000. Its ShimHost is 127.0.0.1 or 0.0.0.0: either way
    this PC reaches it on 127.0.0.1, the only address LENS sends to."""
    for v in (override, read_settings(folder).get("ShimPort"), DEFAULT_PORT):
        try:
            p = int(v or 0)
        except (TypeError, ValueError):
            continue
        if 0 < p < 65536:
            return p
    return DEFAULT_PORT


def key_of(folder: Optional[str]) -> Tuple[str, str]:
    """(the key, where it came from). Read when needed, never kept."""
    env = os.environ.get("LENS_PROXY_KEY", "").strip()
    if env:
        return env, "from LENS_PROXY_KEY"
    k = str(read_settings(folder).get("ShimKey") or "").strip()
    if k:
        return k, "from the proxy's settings.json"
    return "", "none found (the proxy then answers anyone on this PC)"


def model_of(folder: Optional[str]) -> str:
    return str(read_settings(folder).get("ModelName") or DEFAULT_MODEL)


def stamp(folder: Optional[str]) -> str:
    """Changes when the proxy or its OpenCode agent is replaced: the lock check is then run again."""
    out = []
    for name in (SHIM, "opencode-shim.json"):
        try:
            st = os.stat(os.path.join(folder or "", name))
            out.append(f"{st.st_size}:{int(st.st_mtime)}")
        except OSError:
            out.append("-")
    return "/".join(out)


def workdir(folder: str) -> str:
    """The empty folder OpenCode runs in for the proxy: LENS's lock check drops its probe file here."""
    return os.path.join(folder, "workdir")


def port_open(port: int, timeout: float = 0.5) -> bool:
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=timeout):
            return True
    except OSError:
        return False


def run_info(folder: Optional[str]) -> Optional[dict]:
    """run.json while it runs: the PIDs of OpenCode and the shim. A hint only - the port says whether it is up."""
    try:
        with open(os.path.join(folder or "", "run.json"), "r", encoding="utf-8-sig") as fh:
            v = json.load(fh)
        return v if isinstance(v, dict) else None
    except (OSError, ValueError):
        return None


# ------------------------------------------------------------------ talking to it
def _headers(key: str) -> dict:
    return {"Authorization": f"Bearer {key}"} if key else {}


def _error_text(raw: bytes, status: int) -> str:
    try:
        e = json.loads(raw or b"{}").get("error") or {}
        msg = str(e.get("message") or "") if isinstance(e, dict) else str(e)
    except (ValueError, AttributeError):
        msg = (raw or b"").decode("utf-8", "replace").strip()[:300]
    return msg or f"HTTP {status}"


_pings: Dict[tuple, Tuple[float, dict]] = {}


def ping(port: int, key: str, fresh: bool = False) -> dict:
    """GET /v1/models: {"up", "auth" (True, False = key refused, None = not known), "models", "error"}."""
    ck = (port, hash(key))
    hit = _pings.get(ck)
    if hit and not fresh and time.monotonic() - hit[0] < PING_CACHE_S:
        return dict(hit[1])
    if not port_open(port):   # a closed port: "not running" now, not a time-out (Windows retries a refused connection)
        out = {"up": False, "auth": None, "models": [], "error": f"not running on 127.0.0.1:{port}"}
        _pings[ck] = (time.monotonic(), out)
        return dict(out)
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=PING_S)
    try:
        c.request("GET", "/v1/models", headers=_headers(key))
        r = c.getresponse()
        raw, status = r.read(), r.status
    except (OSError, http.client.HTTPException) as exc:
        refused = isinstance(exc, ConnectionRefusedError) or "refused" in str(exc).lower()
        out = {"up": False, "auth": None, "models": [],
               "error": f"not running on 127.0.0.1:{port}" if refused else f"no answer on 127.0.0.1:{port} ({exc})"}
    else:
        if status == 200:
            try:
                data = json.loads(raw).get("data") or []
                models = [str(m.get("id")) for m in data if isinstance(m, dict) and m.get("id")]
            except (ValueError, AttributeError):
                models = []
            out = {"up": True, "auth": True, "models": models, "error": ""}
        elif status == 401:
            out = {"up": True, "auth": False, "models": [], "error": "the proxy refused LENS's key (401)"}
        else:
            out = {"up": True, "auth": None, "models": [], "error": f"{_error_text(raw, status)} (HTTP {status})"}
    finally:
        c.close()
    _pings[ck] = (time.monotonic(), out)
    return dict(out)


_conns: Dict[str, http.client.HTTPConnection] = {}   # job id -> the connection its question is waiting on
_stopped: set = set()
_flight = threading.Lock()
_inflight = [0]


def busy() -> bool:
    return _inflight[0] > 0


class _Stopped(Exception):
    """Cancel was pressed while LENS waited."""


def _ready(sock, job: Optional[str], deadline: float) -> None:
    """Wait for the proxy's answer to start, 0.25 s at a time, watching the stop flag: on Windows closing a socket does not
    wake a read blocked on it, so Cancel must not rely on that."""
    while True:
        if job and job in _stopped:
            raise _Stopped()
        left = deadline - time.monotonic()
        if left <= 0:
            raise TimeoutError()
        try:
            readable, _, _ = select.select([sock], [], [], min(0.25, left))
        except (OSError, ValueError):   # the socket was shut from the panel's Cancel
            if job and job in _stopped:
                raise _Stopped()
            raise
        if readable:
            return


def chat(port: int, key: str, messages: List[dict], *, model: str = "", timeout: float = WAIT_S, job: str = None,
         response_format: dict = None, temperature: float = None, task: str = "") -> dict:
    """One POST /v1/chat/completions. {"ok", "answer", "error", "status", "seconds", "timed_out", "cancelled"}.
    response_format, temperature: for a task that must answer in JSON; task: named in X-Lens-Task."""
    t0 = time.monotonic()
    req = {"model": model or DEFAULT_MODEL, "messages": messages, "stream": False}
    if response_format:
        req["response_format"] = response_format
    if temperature is not None:
        req["temperature"] = temperature
    headers = {**_headers(key), "Content-Type": "application/json", "X-Lens-Client": "LENS",
               "X-Lens-Timeout-S": str(int(timeout))}
    if task:
        headers["X-Lens-Task"] = task
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    if job:
        _stopped.discard(job)
        _conns[job] = c
    with _flight:
        _inflight[0] += 1
    out = {"ok": False, "answer": "", "error": "", "status": 0, "timed_out": False, "cancelled": False}
    raw = None
    try:
        c.request("POST", "/v1/chat/completions", body=json.dumps(req, ensure_ascii=False).encode("utf-8"), headers=headers)
        _ready(c.sock, job, t0 + timeout)
        r = c.getresponse()
        raw, out["status"] = r.read(), r.status
    except _Stopped:
        out.update(cancelled=True, error="Stopped")
    except (TimeoutError, getattr(socket, "timeout", TimeoutError)):   # socket.timeout: Python 3.9's name for it
        out.update(timed_out=True, error=f"No answer within {int(timeout)} s")
    except (OSError, http.client.HTTPException) as exc:
        if job and job in _stopped:
            out.update(cancelled=True, error="Stopped")
        elif isinstance(exc, ConnectionRefusedError) or "refused" in str(exc).lower():
            out["error"] = f"The proxy is not running on 127.0.0.1:{port}: start it in the AI panel's Connection"
        else:
            out["error"] = f"The proxy did not answer: {exc}"
    finally:
        if job:
            _conns.pop(job, None)
        with _flight:
            _inflight[0] -= 1
        c.close()   # on a cancel or a time-out the proxy sees the connection go, and aborts the OpenCode session
    out["seconds"] = round(time.monotonic() - t0, 1)
    if raw is None:
        return out
    if out["status"] != 200:
        why = _error_text(raw, out["status"])
        out["error"] = {401: f"The proxy refused LENS's key (401): {why}",
                        404: f"The proxy has no such route (404): {why}",
                        502: f"The proxy could not get an answer from OpenCode (502): {why}"}.get(
            out["status"], f"The proxy answered HTTP {out['status']}: {why}")
        return out
    try:
        msg = json.loads(raw)["choices"][0]["message"]
        answer = msg.get("content") if isinstance(msg, dict) else None
    except (ValueError, KeyError, IndexError, TypeError):
        answer = None
    if not isinstance(answer, str):
        out["error"] = "The proxy's answer is not the OpenAI shape LENS reads (choices[0].message.content)"
        return out
    out.update(ok=bool(answer.strip()), answer=answer.strip(), error="" if answer.strip() else "The answer was empty")
    return out


def cancel(job: str) -> bool:
    """Stop waiting. The waiting call sees the flag within 0.25 s (_ready) and closes the connection itself - the proxy
    then aborts the question; the socket is also shut here, for a read that is already under way."""
    _stopped.add(job)
    c = _conns.get(job)
    if not c:
        return False
    try:
        if c.sock:
            c.sock.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass
    return True


# ------------------------------------------------------------------ starting and stopping it
def _powershell() -> Optional[str]:
    names = ("powershell", "pwsh") if os.name == "nt" else ("pwsh",)
    return next((p for p in map(shutil.which, names) if p), None)


def can_start(folder: Optional[str]) -> Tuple[bool, str]:
    if not folder:
        return False, "the proxy's folder is not known"
    if not os.path.isfile(os.path.join(folder, "start.ps1")):
        return False, f"there is no start.ps1 in {folder}"
    if not _powershell():
        return False, "PowerShell is not on this PC: start the proxy where it is installed"
    return True, ""


def _script(folder: str, name: str) -> List[str]:
    return [_powershell(), "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", os.path.join(folder, name)]


def _tail(fh, key: str) -> str:
    """The script's last lines, for an error: with the key taken out (start.ps1 prints it once)."""
    fh.seek(0)
    text = fh.read().decode("utf-8", "replace")
    if key:
        text = text.replace(key, "[key]")
    lines = [x.strip() for x in text.splitlines() if x.strip()]
    return " · ".join(lines[-3:])[:500]


def start(folder: str, port: int, wait: float = START_S) -> dict:
    """start.ps1, in a hidden window, then the port polled until it opens."""
    ok, why = can_start(folder)
    if not ok:
        raise ValueError(f"Cannot start the proxy: {why}")
    if port_open(port):
        return {"ok": True, "already": True, "message": f"Already running on 127.0.0.1:{port}"}
    if run_info(folder):
        raise ValueError("The proxy's run.json says it is running, but nothing answers on its port: press Stop first "
                         "(it clears run.json), then Start")
    t0, key = time.monotonic(), key_of(folder)[0]
    with tempfile.TemporaryFile() as out:
        proc = subprocess.Popen(_script(folder, "start.ps1"), cwd=folder, stdin=subprocess.DEVNULL, stdout=out,
                                stderr=subprocess.STDOUT, creationflags=NO_WINDOW)
        while time.monotonic() - t0 < wait:
            if port_open(port):
                _pings.clear()
                return {"ok": True, "message": f"Started on 127.0.0.1:{port} in {round(time.monotonic() - t0)} s"}
            if proc.poll() not in (None, 0):
                raise ValueError(f"start.ps1 failed: {_tail(out, key) or f'exit code {proc.returncode}'}")
            time.sleep(0.5)
        why = _tail(out, key)
    raise ValueError(f"The proxy did not open port {port} within {int(wait)} s"
                     + (f": {why}" if why else ": see logs/opencode.log and logs/shim.log in its folder"))


def stop(folder: str) -> dict:
    """stop.ps1: ends OpenCode and the shim (run.json's PIDs). Never while a question is on its way."""
    if busy():
        raise Busy("The AI is answering: stop the proxy once it is done (or cancel the question)")
    if not folder or not os.path.isfile(os.path.join(folder, "stop.ps1")):
        raise ValueError("Cannot stop the proxy: there is no stop.ps1 in its folder")
    if not _powershell():
        raise ValueError("Cannot stop the proxy: PowerShell is not on this PC")
    r = subprocess.run(_script(folder, "stop.ps1"), cwd=folder, stdin=subprocess.DEVNULL, capture_output=True,
                       timeout=60, creationflags=NO_WINDOW)
    _pings.clear()
    said = " ".join((r.stdout or b"").decode("utf-8", "replace").split())[:200]
    if r.returncode != 0:
        raise ValueError(f"stop.ps1 failed: {said or (r.stderr or b'').decode('utf-8', 'replace')[:200]}")
    return {"ok": True, "message": said or "Stopped"}
