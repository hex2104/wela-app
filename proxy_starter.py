"""Starts the CodeMate proxy, also after the PC went off without stopping it first. Double-click start-proxy.cmd.

The fault: the proxy writes run.json (the process numbers of OpenCode and the shim) when it starts, and only its stop.ps1 deletes that
file. After a power-off the processes are gone and the file is still there, so its start.ps1 says "Already running" and refuses.

What this does: looks whether those processes really run. If not, it sets the leftover aside (run.json.old), starts the proxy by its own
start.ps1, and asks CodeMate one short question, because the proxy can be up while its chat is broken.

The second fault: the proxy speaks to OpenCode 1.x only, and OpenCode on the PC became 2.x (POST /session -> 405). When that is so, or
when the 1.x it uses lies where an OpenCode update can delete it, this asks, and on a Yes puts a copy of 1.x into the proxy's folder
(opencode/opencode.exe) and names it in settings.json ("OpencodeExe"). If the proxy does not answer after that, settings.json is put back.

It changes nothing else: not start.ps1, nothing of LENS. The proxy's key is read to ask it, and never shown.
Needs Python 3.9 or later and nothing else. It talks to 127.0.0.1 only."""
from __future__ import annotations

import glob
import http.client
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from typing import Dict, List, Optional, Tuple

HERE = os.path.dirname(os.path.abspath(__file__))
REMEMBERED = os.path.join(HERE, "proxy-folder.txt")
SHIM = os.path.join("proxy", "opencode-openai-shim")
WINDOWS = os.name == "nt"
START_S = 120           # start.ps1 waits for OpenCode and then for the shim
CHAT_S = 150
SETTLE_S = 20           # at log on: a team's LENS can be starting the proxy at the same moment
SLACK_S = 30            # run.json is written right after the processes started
KEPT = os.path.join("opencode", "opencode.exe")          # in the proxy's folder: its own OpenCode 1.x
BACKUP = "settings.json.before"
OURS = ("node", "opencode", "cmd", "powershell", "pwsh")


class Problem(Exception):
    """Why it does not run, and what to do."""


def say(text: str) -> None:
    print("  " + text.replace("\n", "\n  "), flush=True)


# ------------------------------------------------------------------ the proxy's folder and settings
def is_proxy(folder: str) -> bool:
    return all(os.path.isfile(os.path.join(folder, f)) for f in ("shim.mjs", "start.ps1"))


def find(ask: bool) -> str:
    home, near = os.path.expanduser("~"), os.path.dirname(HERE)
    places = []
    try:
        with open(REMEMBERED, encoding="utf-8") as fh:
            places.append(fh.read().strip())
    except OSError:
        pass
    places += [os.path.join(base, *sub, SHIM) for base in (near, home) for sub in (("LENS",), ())]
    for p in places:
        if p and is_proxy(p):
            return os.path.abspath(p)
    if not ask:
        raise Problem("The proxy's folder was not found. Double-click start-proxy.cmd once: it asks for it.")
    say("The proxy was not found in LENS\\proxy. Open its folder in File Explorer (the one with shim.mjs and start.ps1 in it),\n"
        "click the address bar, copy the path, and paste it here.")
    p = input("  Folder: ").strip().strip('"')
    p = next((x for x in (p, os.path.join(p, "opencode-openai-shim"), os.path.join(p, SHIM)) if p and is_proxy(x)), "")
    if not p:
        raise Problem("There is no shim.mjs and start.ps1 in that folder.")
    with open(REMEMBERED, "w", encoding="utf-8") as fh:
        fh.write(os.path.abspath(p))
    return os.path.abspath(p)


def settings(folder: str) -> dict:
    try:
        with open(os.path.join(folder, "settings.json"), encoding="utf-8-sig") as fh:
            s = json.load(fh)
    except FileNotFoundError:
        return {}
    except (OSError, ValueError) as exc:
        raise Problem(f"The proxy's settings.json cannot be read: {exc}")
    return s if isinstance(s, dict) else {}


def ask(port: int, key: str, path: str, body: Optional[dict] = None, timeout: float = 5) -> Tuple[int, str]:
    """(HTTP status, text); status 0: nothing answers. (http.client: the company's web proxy is never asked)"""
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    try:
        c.request("POST" if body else "GET", path, json.dumps(body).encode() if body else None,
                  {"Content-Type": "application/json", **({"Authorization": f"Bearer {key}"} if key else {})})
        r = c.getresponse()
        return r.status, r.read().decode("utf-8", "replace")
    except (OSError, http.client.HTTPException) as exc:
        return 0, str(exc)
    finally:
        c.close()


# ------------------------------------------------------------------ run.json: a proxy that runs, or a leftover?
def recorded(folder: str, port: int) -> Optional[Tuple[List[int], float]]:
    """(the process numbers in run.json, when it was written), or None without one. A file the power-off left unreadable names none."""
    p = os.path.join(folder, "run.json")
    try:
        written = os.path.getmtime(p)
        with open(p, encoding="utf-8-sig", errors="replace") as fh:
            v = json.load(fh)
    except FileNotFoundError:
        return None
    except ValueError:
        return [], written
    named, other = [], []

    def walk(x, name=""):
        if isinstance(x, dict):
            for k, y in x.items():
                walk(y, str(k).lower())
        elif isinstance(x, list):
            for y in x:
                walk(y, name)
        elif isinstance(x, (int, str)) and not isinstance(x, bool) and re.fullmatch(r"\d{1,9}", str(x)):
            (named if "pid" in name else other).append(int(x))
    walk(v)
    return [n for n in dict.fromkeys(named or [n for n in other if n != port]) if n > 4], written


def powershell() -> str:
    exe = next((p for p in map(shutil.which, ("powershell", "pwsh") if WINDOWS else ("pwsh",)) if p), None)
    if not exe:
        raise Problem("PowerShell was not found on this PC, and the proxy is started by it.")
    return exe


def processes(pids: List[int]) -> Dict[int, Tuple[str, float]]:
    """{number: (name, when it started; 0 when Windows does not tell)} of those that run now."""
    if not pids:
        return {}
    if WINDOWS:
        cmd = [powershell(), "-NoProfile", "-Command",
               f"Get-Process -Id {','.join(map(str, pids))} -ErrorAction SilentlyContinue | ForEach-Object {{ $t = 0; "
               "try { $t = ([DateTimeOffset]$_.StartTime).ToUnixTimeSeconds() } catch { }; '{0}|{1}|{2}' -f $_.Id, $t, $_.ProcessName }; 'end'"]
    else:
        cmd = ["ps", "-o", "pid=,lstart=,comm=", "-p", ",".join(map(str, pids))]
    try:
        r = subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True, timeout=60, env={**os.environ, "LC_ALL": "C"}, **hidden())
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise Problem(f"Windows did not say which programs run: {exc}")
    text, out = r.stdout.decode("utf-8", "replace"), {}
    if WINDOWS:
        if "end" not in text.split():
            raise Problem("Windows did not say which programs run. Restart the PC, then start this again.")
        for m in re.finditer(r"(?m)^(\d+)\|(\d+)\|(.*?)\s*$", text):
            out[int(m[1])] = (m[3].lower(), float(m[2]))
    else:
        for m in re.finditer(r"(?m)^\s*(\d+)\s+(\w+ \w+ +\d+ [\d:]+ \d+)\s+(.*)$", text):
            out[int(m[1])] = (os.path.basename(m[3]).lower(), time.mktime(time.strptime(re.sub(" +", " ", m[2]), "%a %b %d %H:%M:%S %Y")))
    return out


def alive(pids: List[int], written: float) -> List[int]:
    """Those of run.json that are still the proxy's. Windows gives a number again to another program: that one started later than
    run.json was written, or, where Windows does not tell when, is no program the proxy uses."""
    return [n for n, (name, started) in processes(pids).items()
            if (started <= written + SLACK_S if started else name.startswith(OURS))]


def set_aside(folder: str) -> None:
    p = os.path.join(folder, "run.json")
    for left in range(10, -1, -1):
        try:
            return os.replace(p, p + ".old")
        except FileNotFoundError:
            return
        except OSError:              # a virus scanner can hold it for a moment
            if not left:
                raise
            time.sleep(0.3)


# ------------------------------------------------------------------ its own scripts
def hidden() -> dict:
    return {"creationflags": getattr(subprocess, "CREATE_NO_WINDOW", 0)}


def script(folder: str, name: str) -> List[str]:
    return [powershell(), "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", os.path.join(folder, name)]


def wait_up(port: int, key: str, until: float, go_on=lambda: True) -> bool:
    while time.monotonic() < until and go_on():
        if ask(port, key, "/v1/models")[0]:
            return True
        time.sleep(0.5)
    return bool(ask(port, key, "/v1/models")[0])


def start(folder: str, port: int, key: str) -> float:
    """start.ps1 in a hidden window, until the proxy answers -> seconds."""
    t0, env = time.monotonic(), dict(os.environ)
    if os.path.isfile(os.path.join(folder, KEPT)):      # found first by a start.ps1 that does not read OpencodeExe
        env["PATH"] = os.path.join(folder, "opencode") + os.pathsep + env.get("PATH", "")
    with tempfile.TemporaryFile() as out:
        p = subprocess.Popen(script(folder, "start.ps1"), cwd=folder, stdin=subprocess.DEVNULL, stdout=out, stderr=subprocess.STDOUT, env=env, **hidden())
        if wait_up(port, key, t0 + START_S, lambda: p.poll() in (None, 0)):
            return time.monotonic() - t0
        out.seek(0)
        said = out.read().decode("utf-8", "replace")
    said = "\n".join([x.strip() for x in (said.replace(key, "[key]") if key else said).splitlines() if x.strip()][-6:])
    raise Problem("The proxy did not start. " + (f"Its start.ps1 said:\n{said}" if said else "Its start.ps1 said nothing.")
                  + f"\nMore is in {os.path.join(folder, 'logs')}.")


def stop(folder: str) -> None:
    if not os.path.isfile(os.path.join(folder, "stop.ps1")):
        raise Problem("Half of the proxy still runs, and there is no stop.ps1 to end it. Restart the PC, then start this again.")
    subprocess.run(script(folder, "stop.ps1"), cwd=folder, stdin=subprocess.DEVNULL, capture_output=True, timeout=60, **hidden())


# ------------------------------------------------------------------ which OpenCode it uses
def version(exe: str) -> Tuple[int, ...]:
    try:
        r = subprocess.run([exe, "--version"], stdin=subprocess.DEVNULL, capture_output=True, timeout=30, **hidden())
    except (OSError, subprocess.TimeoutExpired):
        return ()
    m = re.search(r"(\d+)\.(\d+)\.(\d+)", (r.stdout + r.stderr).decode("utf-8", "replace"))
    return tuple(map(int, m.groups())) if m else ()


def reads_pin(folder: str) -> bool:
    with open(os.path.join(folder, "start.ps1"), encoding="utf-8-sig", errors="replace") as fh:
        return "opencodeexe" in fh.read().lower()


def pinned(folder: str, s: dict) -> str:
    pin = str(s.get("OpencodeExe") or "").strip()
    return os.path.normpath(os.path.join(folder, os.path.expandvars(os.path.expanduser(pin)))) if pin else ""


def opencode(folder: str, s: dict) -> str:
    """Why the OpenCode this proxy uses is wrong or not safe; "" when all is well."""
    exe, kept = pinned(folder, s), os.path.join(folder, KEPT)
    if exe and reads_pin(folder):
        v = version(exe) if os.path.isfile(exe) else ()
        if not os.path.isfile(exe):
            return f"The OpenCode the proxy is told to use is not there: {exe}"
        if v and v[0] > 1:
            return f"The proxy is told to use OpenCode {'.'.join(map(str, v))}, and it needs a 1.x."
        if os.path.normcase(exe).startswith(os.path.normcase(folder) + os.sep):
            return ""
        return "The OpenCode 1.x this proxy needs is in OpenCode's own folder, where an update can delete it."
    if os.path.isfile(kept):
        return ""
    exe = shutil.which("opencode")
    v = version(exe) if exe else ()
    return f"The proxy uses the PC's own OpenCode, version {'.'.join(map(str, v))}, and it needs a 1.x." if v and v[0] > 1 else ""


def keep(folder: str, s: dict) -> str:
    """A copy of OpenCode 1.x in the proxy's folder -> its version."""
    own = os.path.join(os.path.expanduser("~"), ".opencode", "bin")
    places = [pinned(folder, s), *sorted(glob.glob(os.path.join(own, "opencode-1.*.exe")), reverse=True),
              os.path.join(own, "opencode.exe.old"), shutil.which("opencode") or ""]
    kept = os.path.join(folder, KEPT)
    trial = os.path.join(folder, "opencode", "trial.exe")          # (Windows runs no file named .old)
    os.makedirs(os.path.dirname(kept), exist_ok=True)
    try:
        for p in dict.fromkeys(places):
            if not p or not os.path.isfile(p) or os.path.getsize(p) == 0:
                continue
            shutil.copy2(p, trial)
            v = version(trial)
            if v and v[0] == 1 and os.path.getsize(trial) == os.path.getsize(p):
                os.replace(trial, kept)
                return ".".join(map(str, v))
    finally:
        if os.path.exists(trial):
            os.remove(trial)
    raise Problem(f"No OpenCode 1.x was found on this PC. Looked in {own}. Nothing was changed.")


def pin(folder: str) -> bool:
    """settings.json names the copy; every other character of it stays. -> False when there was nothing to change."""
    p, name = os.path.join(folder, "settings.json"), KEPT.replace(os.sep, "/")
    with open(p, "rb") as fh:
        raw = fh.read()
    bom = b"\xef\xbb\xbf" if raw.startswith(b"\xef\xbb\xbf") else b""
    text = raw[len(bom):].decode("utf-8")
    old = json.loads(text)
    if old.get("OpencodeExe") == name:
        return False
    entry = f'"OpencodeExe": {json.dumps(name)}'
    if "OpencodeExe" in old:
        new = re.sub(r'"OpencodeExe"\s*:\s*(?:"(?:[^"\\]|\\.)*"|null)', lambda m: entry, text, count=1)
    else:
        new = re.sub(r"\{(\s*)", lambda m: "{" + m[1] + entry + ("," if old else "") + (m[1] or " "), text, count=1)
    if json.loads(new) != {**old, "OpencodeExe": name}:
        raise Problem("settings.json is written in a way this cannot change safely. Nothing was changed in it.")
    shutil.copy2(p, os.path.join(folder, BACKUP))
    with open(p + ".new", "wb") as fh:
        fh.write(bom + new.encode("utf-8"))
    os.replace(p + ".new", p)
    return True


# ------------------------------------------------------------------ all of it
def chat(port: int, key: str, s: dict) -> float:
    """One short question to CodeMate -> seconds."""
    t0 = time.monotonic()
    status, text = ask(port, key, "/v1/chat/completions", {"model": str(s.get("ModelName") or "opencode"), "stream": False,
                                                          "messages": [{"role": "user", "content": "Reply with one word: ready"}]}, CHAT_S)
    try:
        v = json.loads(text)
        if status == 200 and str(v["choices"][0]["message"]["content"]).strip():
            return time.monotonic() - t0
        text = str((v.get("error") or {}).get("message") or text)
    except (ValueError, KeyError, IndexError, TypeError, AttributeError):
        pass
    text = " ".join((text.replace(key, "[key]") if key else text).split())[:300]
    if "405" in text:
        raise Problem(f"The proxy runs, but with OpenCode 2.x, which it cannot talk to ({text}).")
    raise Problem(f"The proxy runs, but CodeMate did not answer: {text or f'HTTP {status}'}\n"
                  "Is this PC on the company's network, and is CodeMate signed in?")


def make_way(folder: str, port: int, key: str, restart: bool = False) -> None:
    """After this the proxy runs, or nothing is in the way of start.ps1. restart: also a proxy that runs well is stopped."""
    up = bool(ask(port, key, "/v1/models")[0])
    if up and not restart:
        return
    rec = recorded(folder, port)
    pids, written = rec or ([], 0.0)
    mine = alive(pids, written)
    if up and not mine:
        raise Problem(f"Another copy of the proxy runs on port {port}, from an older folder.\nStop that one (stop.cmd in its folder, or restart the PC), then start this again.")
    if mine and not up and time.time() - written < START_S:
        say("It is starting already. Waiting for it ...")
        if wait_up(port, key, time.monotonic() + START_S):
            return make_way(folder, port, key, True) if restart else None
    if mine:
        if len(mine) < len(processes(pids)):
            raise Problem("Half of the proxy still runs, and Windows gave the other half's number to another program.\n"
                          "Restart the PC, then start this again.")
        say("Stopping the proxy by its own stop.ps1 ..." if up else "Half of it still runs. Stopping that by the proxy's own stop.ps1 ...")
        stop(folder)
        for _ in range(20):
            if not alive(pids, written) and not ask(port, key, "/v1/models")[0]:
                break
            time.sleep(0.5)
        else:
            raise Problem("The proxy does not end. Restart the PC, then start this again.")
    if os.path.exists(os.path.join(folder, "run.json")):
        set_aside(folder)
        if not mine:
            say("The PC went off while the proxy ran, and its run.json was left behind. Set aside: run.json.old")


def run(auto: bool) -> None:
    folder = find(not auto)
    s = settings(folder)
    key = os.environ.get("LENS_PROXY_KEY", "").strip() or str(s.get("ShimKey") or "").strip()
    port = int(s.get("ShimPort") or 8000)
    say(f"The proxy: {folder}\n")
    if auto:
        time.sleep(SETTLE_S)
    note, fixed, changed = opencode(folder, s), False, False
    if note and not auto:
        say(note)
        if input("  Put a copy of OpenCode 1.x into the proxy's folder now (once, about 200 MB)? [Y/n]: ").strip().lower() not in ("n", "no"):
            say("Copying ...")
            v = keep(folder, s)
            make_way(folder, port, key, restart=True)
            changed = reads_pin(folder) and pin(folder)
            fixed = True
            say(f"The proxy has its own OpenCode {v} now. No update of OpenCode touches it.")
    make_way(folder, port, key)
    if ask(port, key, "/v1/models")[0]:
        say(f"It runs already, on port {port}.")
    else:
        say("Starting the proxy ...")
        try:
            say(f"Started on port {port} in {start(folder, port, key):.0f} s.")
        except Problem as exc:
            raise Problem(f"{exc}{undo(folder) if changed else ''}")
    status = ask(port, key, "/v1/models")[0]
    if status in (401, 403):
        raise Problem(f"What answers on port {port} does not take this proxy's key: another copy of the proxy runs, from an older folder.\n"
                      "Stop that one (stop.cmd in its folder, or restart the PC), then start this again.")
    if status != 200:
        raise Problem(f"Something answers on port {port}, but not as the proxy does (HTTP {status}).")
    if auto:
        return
    say("Asking CodeMate one short question ...")
    try:
        say(f"CodeMate answered in {chat(port, key, s):.0f} s. LENS can use it now.")
    except Problem as exc:
        raise Problem(f"{exc}{undo(folder) if changed and '405' in str(exc) else ''}")
    if fixed and not reads_pin(folder):
        say("\nThis copy of the proxy does not have the OpencodeExe repair, so start it with start-proxy.cmd (or start-at-log-on.cmd),\n"
            "not with the Start button in LENS: that one would use the PC's own OpenCode 2 again.")


def undo(folder: str) -> str:
    os.replace(os.path.join(folder, BACKUP), os.path.join(folder, "settings.json"))
    return "\nThe proxy's settings.json is as it was before."


def log_on() -> None:
    """Start it whenever this person logs on, or no longer: one small file in their Startup folder."""
    place = os.path.join(os.environ.get("APPDATA", ""), "Microsoft", "Windows", "Start Menu", "Programs", "Startup")
    if not os.path.isdir(place):
        raise Problem("The Startup folder was not found. Press Windows + R, type shell:startup, and put a shortcut to start-proxy.cmd there.")
    f, home = os.path.join(place, "CodeMate proxy.cmd"), os.path.expanduser("~")
    if os.path.exists(f):
        if input("  The proxy starts at every log on. Stop doing that? [y/N]: ").strip().lower() in ("y", "yes"):
            os.remove(f)
            say("Done: it no longer starts by itself.")
        return
    me = os.path.join(HERE, "start-proxy.cmd")
    if os.path.normcase(me).startswith(os.path.normcase(home) + os.sep):      # (no letters a .cmd file could get wrong)
        me = "%USERPROFILE%" + me[len(home):]
    with open(f, "w", encoding="oem" if WINDOWS else "utf-8", newline="\r\n") as fh:
        fh.write(f'@echo off\nrem  Made by start-at-log-on.cmd, which also takes it away again.\nstart "CodeMate proxy" /min cmd /c call "{me}" auto\n')
    say("Done: from now on the proxy starts whenever you log on to this PC, also after it was switched off.\nTo undo it, double-click start-at-log-on.cmd again.")


def main(args: List[str]) -> int:
    auto = args[:1] == ["auto"]
    print()
    try:
        log_on() if args[:1] == ["log-on"] else run(auto)
        code = 0
    except (Problem, OSError, ValueError, subprocess.SubprocessError) as exc:
        say(f"\nNOT RUNNING AS IT SHOULD\n{exc}" if args[:1] != ["log-on"] else str(exc))
        code = 1
    except (KeyboardInterrupt, EOFError):
        return 1
    if not auto:
        try:
            input("\n  Enter closes this window. ")
        except (EOFError, KeyboardInterrupt):
            pass
    return code


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
