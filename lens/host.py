"""python run_lens.py host - LENS for a team: this PC runs it, the others open https://<this PC>:8765 in Edge or Chrome.

What it needs is in lens_host.json in LENS-data (lens/data.py), made at the first start and never sent anywhere:

  port                 8765
  names                other names or addresses people use to reach this PC, for the certificate and for LENS to answer to
  certificate, key     a certificate from the company (PEM files). Empty: the one LENS makes for itself (lens/certs.py)
  analyses_at_once     2: each takes a processor core and, for a large log, some hundred megabytes
  questions_at_once    1: questions to the AI at the same time. The CodeMate proxy decides whether more is quicker
  largest_upload_gb    4: the logs of one analysis
  start_proxy          true: start the CodeMate proxy with LENS, and again should it stop (by its own start.ps1, which stays as it
                       is); asked at the first start. Stopped by an admin in the app, it stays stopped
  backup_to            another folder (a second disk, a share) for the daily copy; empty: only the one in cases/_backup

Everything people make - cases, answers, the model, the team's list - is in LENS-data's cases folder. What Windows has to know about LENS
(its firewall, the start in the background) is lens/pc.py's.
"""
from __future__ import annotations

import http.client
import ipaddress
import json
import os
import re
import shutil
import socket
import ssl
import sys
import threading
import time
import traceback
import webbrowser
import zipfile
from datetime import datetime
from typing import List, Optional, Tuple

from . import __version__, ai, auth, certs, data, decision, disk, proxy, seal, store, team, work

HERE = work.HERE
CONFIG = os.path.join(HERE, "lens_host.json")
DEFAULTS = {"port": 8765, "names": [], "certificate": "", "key": "", "analyses_at_once": work.AT_ONCE, "questions_at_once": 1,
            "largest_upload_gb": 4, "start_proxy": False, "backup_to": ""}
LIMITS = {"port": (1, 65535), "analyses_at_once": (1, 8), "questions_at_once": (1, 6), "largest_upload_gb": (0.1, 64)}
RENEW_DAYS = 30             # LENS's own certificate is made again this long before it runs out
KEEP_DAYS = 14              # daily copies kept


class Problem(Exception):
    """Why LENS cannot serve the team yet, and what to do."""


# ------------------------------------------------------------------ settings
def config() -> dict:
    """lens_host.json, checked. Raises Problem with the line that is wrong."""
    out = dict(DEFAULTS)
    if not os.path.isfile(CONFIG):
        return out
    try:
        with open(CONFIG, "r", encoding="utf-8-sig") as fh:
            got = json.load(fh)
    except ValueError as exc:
        raise Problem(f"lens_host.json is not valid JSON: {exc}")
    if not isinstance(got, dict):
        raise Problem("lens_host.json: { \"port\": 8765, ... } is expected")
    for k, v in got.items():
        if k not in DEFAULTS:
            raise Problem(f"lens_host.json: there is no setting \"{k}\". It has: {', '.join(DEFAULTS)}")
        want = DEFAULTS[k]
        if k in LIMITS:
            lo, hi = LIMITS[k]
            if isinstance(v, bool) or not isinstance(v, (int, float)) or not lo <= v <= hi or (k != "largest_upload_gb" and v != int(v)):
                raise Problem(f"lens_host.json: {k} is a number from {lo} to {hi}")
        elif isinstance(want, bool):
            if not isinstance(v, bool):
                raise Problem(f"lens_host.json: {k} is true or false")
        elif isinstance(want, list):
            if not isinstance(v, list) or not all(isinstance(x, str) for x in v):
                raise Problem(f"lens_host.json: {k} is a list, such as [\"lens.example.com\"]")
        elif not isinstance(v, str):
            raise Problem(f"lens_host.json: {k} is a text in quotes")
        out[k] = v
    if bool(out["certificate"]) != bool(out["key"]):
        raise Problem("lens_host.json: a certificate needs its key too (certificate and key, both PEM files)")
    return out


def save_config(cfg: dict) -> None:
    disk.write_json(CONFIG, cfg, indent=2)


# ------------------------------------------------------------------ this PC's names and addresses
def names() -> List[str]:
    """This PC's name, and with its domain when Windows knows it."""
    host = socket.gethostname()
    out = [host, host.split(".")[0]]
    domain = os.environ.get("USERDNSDOMAIN")
    if domain:
        out.append(f"{host.split('.')[0]}.{domain}")
    return certs.plain_names(out)


def addresses() -> List[str]:
    """This PC's IPv4 addresses on its networks, the one it goes out by first. Nothing is sent to find out."""
    out = []
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        try:
            s.connect(("10.255.255.255", 9))      # (a datagram socket only looks up the way)
            out.append(s.getsockname()[0])
        except OSError:
            pass
    try:
        out += socket.gethostbyname_ex(socket.gethostname())[2]
    except OSError:
        pass
    seen = []
    for a in out:
        ip = ipaddress.ip_address(a)
        if a not in seen and not ip.is_loopback and not ip.is_link_local and not ip.is_unspecified:
            seen.append(a)
    return seen


def _split(cfg: dict) -> Tuple[List[str], List[str]]:
    """The settings' names: (host names, addresses)."""
    hosts, ips = [], []
    for x in cfg["names"]:
        x = re.sub(r"^https?://|[:/].*$", "", x.strip())
        try:
            ips.append(str(ipaddress.ip_address(x)))
        except ValueError:
            hosts.append(x)
    return certs.plain_names(hosts), ips


def links(cfg: dict) -> List[str]:
    """What people type, the address first."""
    hosts, ips = _split(cfg)
    first = ips + hosts + addresses() + names()[:1]
    return [f"https://{h}:{cfg['port']}" for h in dict.fromkeys(first)]


# ------------------------------------------------------------------ the certificate
def _cert_files() -> Tuple[str, str, str, str]:
    d = os.path.join(store.ROOT, "_auth")
    return tuple(os.path.join(d, n) for n in ("certificate.pem", "certificate-key.pem", "certificate.json", "LENS-certificate.cer"))


def certificate(cfg: dict, renew: bool = False) -> dict:
    """The certificate LENS shows: {"cert", "key", "own", "names", "ips", "until", "sha1", "sha256", "file"}. LENS's own is made at
    the first start and again only before it runs out, when this PC has another name, or when asked (renew): each PC that
    trusted the one before has to trust the new one."""
    if cfg["certificate"]:
        cert, key = (next((p for p in (os.path.abspath(os.path.join(d, cfg[k])) for d in (os.path.dirname(CONFIG), HERE)) if os.path.isfile(p)),
                          os.path.abspath(os.path.join(os.path.dirname(CONFIG), cfg[k]))) for k in ("certificate", "key"))
        for p in (cert, key):
            if not os.path.isfile(p):
                raise Problem(f"lens_host.json: there is no file {p}")
        return {"cert": cert, "key": key, "own": False, **_look(cert)}
    cert, key, info, cer = _cert_files()
    hosts, ips = _split(cfg)
    hosts, ips = list(dict.fromkeys(names() + hosts + ["localhost"])), list(dict.fromkeys(addresses() + ips + ["127.0.0.1"]))
    now = disk.read_json(info, None)
    good = isinstance(now, dict) and all(os.path.isfile(p) for p in (cert, key, cer)) and now.get("until", 0) - time.time() > RENEW_DAYS * 86400
    if renew or not good or names()[0] not in now["names"] or not set(_split(cfg)[0]) <= set(now["names"]):
        der, pem, private = certs.make(f"LENS on {socket.gethostname().split('.')[0]}", hosts, ips)
        os.makedirs(os.path.dirname(cert), exist_ok=True)
        with open(cert, "w", encoding="ascii") as fh:
            fh.write(pem)
        certs.write_private(key, private)
        with open(cer, "wb") as fh:
            fh.write(der)
        now = {"names": hosts, "ips": ips, "until": time.time() + certs.DAYS * 86400, **certs.prints(der)}
        disk.write_json(info, now)
    return {"cert": cert, "key": key, "own": True, "file": cer, **now}


def _look(cert: str) -> dict:
    """A company certificate's names and last day."""
    try:
        d = ssl._ssl._test_decode_cert(cert)
        alt = d.get("subjectAltName") or ()
        return {"names": [v.lower() for k, v in alt if k == "DNS"], "ips": [v for k, v in alt if k == "IP Address"],
                "until": ssl.cert_time_to_seconds(d["notAfter"])}
    except Exception as exc:
        raise Problem(f"{cert} cannot be read as a certificate (PEM): {exc}")


# ------------------------------------------------------------------ the daily copy
def backup(to: str = "", everything: bool = False, keep: int = 0) -> str:
    """A zip of what cannot be made again: the engineers' answers, the model, what LENS learned, the team's list (everything:
    the cases and their logs too). -> its path. keep: how many of the earlier ones stay."""
    folder = to or os.path.join(store.ROOT, "_backup")
    os.makedirs(folder, exist_ok=True)
    name = os.path.join(folder, f"LENS-{'all' if everything else 'learned'}-{datetime.now():%Y%m%d-%H%M%S}.zip")
    skip = {"_backup", "_new", "_log", "_demo_logs"}
    with zipfile.ZipFile(name + ".part", "w", zipfile.ZIP_DEFLATED, allowZip64=True) as z:
        for top in sorted(os.listdir(store.ROOT)):
            if top in skip or not (everything or top in ("_ai", "_auth")):
                continue
            for d, _, files in os.walk(os.path.join(store.ROOT, top)):
                for f in files:
                    p = os.path.join(d, f)
                    if f.endswith((".tmp", ".part", ".words")) or top == "_auth" and f != "team.json" or top == "_ai" and f.startswith("log"):
                        continue             # never the certificate's key or a session; the AI's log is large and can be spared
                    try:
                        z.write(p, os.path.relpath(p, store.ROOT))
                    except OSError:      # changed or gone in this moment: it is in tomorrow's
                        pass
    disk.replace(name + ".part", name)
    old = sorted(n for n in os.listdir(folder) if re.fullmatch(r"LENS-learned-\d{8}-\d{6}\.zip", n))
    for n in old[:-keep] if keep else []:
        os.remove(os.path.join(folder, n))
    return name


def daily(to: str = "") -> str:
    """The copy of today, when there is none yet: in cases/_backup, and in `to`. -> its path, or "" when there was nothing to do."""
    folder, today = os.path.join(store.ROOT, "_backup"), f"LENS-learned-{datetime.now():%Y%m%d}"
    if not os.path.isdir(os.path.join(store.ROOT, "_ai")) or any(n.startswith(today) for n in (os.listdir(folder) if os.path.isdir(folder) else [])):
        return ""
    made = backup(keep=KEEP_DAYS)
    return backup(to, keep=KEEP_DAYS) if to else made


def daily_for_one() -> None:
    """The same in LENS for one person, for as long as it runs."""
    while True:
        try:
            daily(config()["backup_to"])
        except Exception as exc:
            print(f"  Today's copy of the answers and the model could not be made: {exc}", flush=True)
        time.sleep(3600)


class Keeper:
    """What LENS looks after by itself while it serves: a copy every day, uploads nobody analysed, the CodeMate proxy."""

    def __init__(self, cfg: dict, app):
        self.cfg, self.app, self._stop = cfg, app, threading.Event()
        self._thread = threading.Thread(target=self._loop, daemon=True, name="lens-keeper")
        self._thread.start()

    def close(self) -> None:
        self._stop.set()

    def _loop(self) -> None:
        down = 0
        while True:
            for job in (self.copy, self.sweep):
                try:
                    job()
                except Exception as exc:
                    self.app.log(f"{job.__name__}: {exc.__class__.__name__}: {exc}")
            if self.cfg["start_proxy"] and self.app.proxy_wanted:
                down = self.proxy(down)
            if self._stop.wait(60):
                return

    def copy(self) -> None:
        """Once a day, and at the first start."""
        made = daily(self.cfg["backup_to"])
        if made:
            self.app.log(f"daily copy: {made}")

    def sweep(self, older_s: float = 86400) -> None:
        """Logs that were uploaded and never analysed (the page was closed) go after a day."""
        d = work.new_dir()
        busy = {t.job["into"] for t in list(self.app.analyses._tasks.values()) if not t.ended}
        for n in os.listdir(d) if os.path.isdir(d) else []:
            p = os.path.join(d, n)
            if p not in busy and time.time() - os.path.getmtime(p) > older_s:
                shutil.rmtree(p, ignore_errors=True)

    def proxy(self, down: int) -> int:
        """Started when it does not answer: at once the first time, then after 2, 4, 8 ... minutes, an hour at most."""
        s = ai.settings()
        if ai.backend_in_use(s) != "proxy":
            return 0
        p = ai._proxy(s)
        if proxy.ping(p["port"], proxy.key_of(p["folder"])[0], True)["up"]:
            if down:
                self.app.log("the CodeMate proxy answers")
            return 0
        if down in (0, 2, 6, 14, 30) or down >= 60 and down % 60 == 0:
            try:
                self.app.log(f"the CodeMate proxy does not answer: starting it. {ai.start_proxy()['message']}")
            except Exception as exc:
                self.app.log(f"the CodeMate proxy could not be started: {exc}")
        return down + 1


# ------------------------------------------------------------------ is it there?
def health(port: int, host: str = "127.0.0.1", timeout: float = 5) -> dict:
    """What answers on this port: {"up", "lens", "cert" (its certificate, DER), "error"}."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE      # (compared below with the file, which says more)
    c = http.client.HTTPSConnection(host, port, timeout=timeout, context=ctx)
    try:
        c.request("GET", "/api/health", headers={"Host": f"{host}:{port}"})
        r = c.getresponse()
        got = json.loads(r.read() or b"{}")
        return {"up": True, "lens": bool(got.get("ok")), "version": got.get("version"), "cert": c.sock.getpeercert(True) if c.sock else None, "error": ""}
    except ConnectionRefusedError:
        return {"up": False, "lens": False, "error": "nothing answers"}
    except Exception as exc:
        return {"up": isinstance(exc, ssl.SSLError), "lens": False, "error": f"{exc.__class__.__name__}: {exc}"}
    finally:
        c.close()


def lock(name: str = "team") -> disk.Only:
    """Two LENS must not write to one cases folder: a team's holds the lock "team", one person's (serve) the lock "one"."""
    return disk.Only(os.path.join(store.ROOT, "_auth", f"{name}.lock"))


def running() -> bool:
    """A LENS serves a team from this cases folder now."""
    if not os.path.isdir(store.ROOT):
        return False
    it = lock()
    if it.take():
        it.drop()
        return False
    return True


def _asks() -> str:
    """The file by which `setup` asks LENS to end: without a window there is no Ctrl+C."""
    return os.path.join(store.ROOT, "_auth", "stop")


def stop(wait_s: float = 30) -> bool:
    """The LENS that serves from this folder ends, wherever it runs. -> False: it did not in this time."""
    until = time.monotonic() + wait_s
    while running():
        if time.monotonic() > until:
            _gone(_asks())
            return False
        with open(_asks(), "w", encoding="ascii"):
            pass
        time.sleep(0.5)
    _gone(_asks())
    return True


def _gone(path: str) -> None:
    try:
        os.remove(path)
    except OSError:
        pass


def _until_asked(httpd) -> None:
    while not os.path.exists(_asks()):
        time.sleep(0.5)
    _gone(_asks())
    httpd.app.log("LENS was asked to stop")
    httpd.shutdown()


# ------------------------------------------------------------------ without a window
def background_log() -> str:
    return os.path.join(store.ROOT, "_log", "background.log")


def last_words(size: int = 1500) -> str:
    try:
        with open(background_log(), "rb") as fh:
            fh.seek(max(0, os.path.getsize(background_log()) - size))
            return fh.read().decode("utf-8", "replace").strip()
    except OSError:
        return "(nothing)"


def _no_window() -> None:
    """Started in the background there is no window to print to (pythonw): it goes to a file, or nobody would ever know why
    LENS did not start."""
    if sys.stdout is not None and sys.stderr is not None:
        return
    p = background_log()
    os.makedirs(os.path.dirname(p), exist_ok=True)
    fh = open(p, "w" if os.path.isfile(p) and os.path.getsize(p) > 1 << 20 else "a", encoding="utf-8", errors="replace", buffering=1)
    sys.stdout, sys.stderr = sys.stdout or fh, sys.stderr or fh
    print(f"\n{datetime.now():%Y-%m-%d %H:%M:%S}")


def _awake(on: bool) -> None:
    """While LENS serves, Windows does not send this PC to sleep by itself. (A person still can, and the screen goes dark and
    locks as always.)"""
    if os.name == "nt":
        import ctypes
        ctypes.windll.kernel32.SetThreadExecutionState(ctypes.c_uint(0x80000001 if on else 0x80000000))


def for_the_team(cfg: dict, cert: dict) -> str:
    """The folder to hand to each colleague once: the certificate LENS shows, a script by which their Windows trusts it, and LENS's
    address as an icon for the desktop. -> its path"""
    folder = os.path.join(HERE, "host", "for-the-team")
    cer, icon = os.path.join(folder, "LENS-certificate.cer"), os.path.join(folder, "LENS.url")
    os.makedirs(folder, exist_ok=True)
    if cert["own"]:
        shutil.copyfile(cert["file"], cer)
    else:
        _gone(cer)                    # their PCs trust the company's already
    with open(icon, "w", encoding="utf-8", newline="") as fh:
        fh.write(f"[InternetShortcut]\r\nURL={links(cfg)[0]}/\r\n")
    return folder


# ------------------------------------------------------------------ the commands
def _ask(text: str) -> str:
    try:
        return input(text).strip()
    except EOFError:
        return ""


def first_start(cfg: dict, admin: str = "", interactive: bool = True, firewall: bool = True) -> dict:
    """What only the PC's owner can say: who looks after LENS. And, once, whether LENS starts the proxy, and lets the others in."""
    if admin:
        team.add(admin, True, "the first start")
    if not team.admins():
        if not interactive:
            raise Problem("Nobody may sign in yet. Name the first admin: python run_lens.py team add <SECDS username> --admin")
        print("\n  First start. LENS lets in only people on its team list, and Samsung Jira checks their password.\n")
        while not team.admins():
            who = _ask("  Your SECDS username (you become the admin and add the others in the app): ")
            if not who:
                raise Problem("Nobody may sign in yet: start again and give a username")
            try:
                team.add(who, True, "the first start")
            except ValueError as exc:
                print(f"  {exc}")
    if not os.path.isfile(CONFIG):
        if interactive:
            cfg["start_proxy"] = _ask("  Start the CodeMate proxy together with LENS (by its own start.ps1)? [Y/n]: ").lower() not in ("n", "no")
        save_config(cfg)
        if interactive and firewall and os.name == "nt":
            from . import pc
            pc.at_the_first_start(cfg["port"])
    return cfg


def open_server(cfg: dict, address: str = "0.0.0.0", console: bool = False):
    """The server, bound and ready to serve_forever; .app has the lines and the log. Raises Problem."""
    from . import teamserver
    cert = certificate(cfg)
    try:
        tls = teamserver.context(cert["cert"], cert["key"])
    except (ssl.SSLError, OSError) as exc:
        raise Problem(f"The certificate and its key do not work together: {exc}")
    app = teamserver.App(names() + _split(cfg)[0] + cert["names"], cfg["analyses_at_once"], cfg["largest_upload_gb"], console)
    app.links, app.fingerprint = links(cfg), certs.in_groups(cert["sha1"]) if cert["own"] else ""
    ai.line.at_once = cfg["questions_at_once"]
    try:
        return teamserver.TeamServer((address, cfg["port"]), app, tls)
    except OSError as exc:
        app.close()
        what = health(cfg["port"])
        raise Problem(f"Port {cfg['port']} cannot be opened ({exc})." + (" LENS for one person runs there: close it first (Ctrl+C in its window)."
                      if _plain_lens(cfg["port"]) else " A LENS for the team answers there already." if what["lens"] else
                      " Another program uses it: close that, or give LENS another port in lens_host.json."))


def _plain_lens(port: int) -> bool:
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
    try:
        c.request("GET", "/api/health")
        return bool(json.loads(c.getresponse().read()).get("ok"))
    except Exception:
        return False
    finally:
        c.close()


def host(admin: str = "", open_browser: bool = True) -> None:
    """Serve until Ctrl+C, or until `setup` asks LENS to stop."""
    from . import teamserver
    _no_window()
    cfg = config()
    os.makedirs(store.ROOT, exist_ok=True)
    mine, alone = lock(), lock("one")
    if not mine.take():
        if not health(cfg["port"])["lens"]:
            raise Problem(f"Another LENS holds this folder and does not answer on port {cfg['port']}: it starts or ends just now. Try again in a minute")
        print(f"\n  LENS runs already, for everybody: {links(cfg)[0]}\n")
        if open_browser:
            webbrowser.open(f"https://localhost:{cfg['port']}/")
        return
    try:
        if not alone.take():
            raise Problem("LENS for one person runs on this PC: close it first (Ctrl+C in its window), then start this one again")
        inter = bool(sys.stdin and sys.stdin.isatty())
        cfg = first_start(cfg, admin, inter)
        _gone(_asks())
        window = sys.stdout.isatty()
        httpd = open_server(cfg, console=window)
        seal.warm()
        for job in (_ready, lambda: _until_asked(httpd)):
            threading.Thread(target=job, daemon=True).start()
        keeper = Keeper(cfg, httpd.app)
        _awake(True)
        print(f"\n  LENS {__version__} serves the team. Open it in Edge or Chrome, on this PC and on theirs:\n")
        for link in links(cfg):
            print(f"      {link}")
        print(f"\n  On the list: {', '.join(x['user'] + (' (admin)' if x.get('admin') else '') for x in team.people())}")
        try:
            print(f"  For a colleague's PC, once: {for_the_team(cfg, certificate(cfg))}")
        except OSError as exc:
            print(f"  The folder for the colleagues' PCs could not be written: {exc}")
        if httpd.app.fingerprint:
            print(f"  Its certificate's fingerprint: {httpd.app.fingerprint}")
        print(data.lines() + "  Is something missing? python run_lens.py host --check" + (
              "\n  Keep this window open; Ctrl+C stops LENS for everybody." if window else "") + "\n", flush=True)
        httpd.app.log(f"LENS {__version__} serves on port {cfg['port']}: {', '.join(links(cfg))}")
        if open_browser:
            threading.Timer(0.8, lambda: webbrowser.open(f"https://localhost:{cfg['port']}/")).start()
        before, sys.stderr = sys.stderr, teamserver.Errors(httpd.app.log)
        try:
            httpd.serve_forever()
        except KeyboardInterrupt:
            print("\n  stopped")
        finally:
            sys.stderr = before
            _awake(False)
            httpd.app.log("LENS stopped")
            keeper.close()
            httpd.server_close()
            httpd.app.close()
    finally:
        alone.drop()
        mine.drop()


def _ready() -> None:
    """The model in memory before the first request needs it."""
    try:
        decision.ensure_model()
    except Exception:
        traceback.print_exc()


def check(cfg: Optional[dict] = None, jira: bool = True) -> List[Tuple[Optional[bool], str, str]]:
    """Is everything there that the team needs? [(True good, False not, None: to know, what, how it stands)]."""
    from . import pc
    cfg = cfg or config()
    out: List[Tuple[Optional[bool], str, str]] = []
    v = sys.version_info
    out.append((v >= (3, 9), "Python", f"{v.major}.{v.minor}.{v.micro}" + ("" if v >= (3, 9) else ": LENS needs 3.9 or later")))
    ok, how = pc.folder()
    out.append((ok, "LENS's folder", how))
    if not data.same(data.now(), HERE):
        ok, how = pc.folder(data.now())
        out.append((ok, "Cases, answers, the model", how))
    h = health(cfg["port"])
    one = _plain_lens(cfg["port"]) if not h["lens"] else False
    out.append((h["lens"], "LENS for the team", f"answers on port {cfg['port']}, version {h['version']}" if h["lens"] else
                "not running: python run_lens.py host" + (f" (on port {cfg['port']} there is a LENS for one person: close it first)" if one else
                                                         f" (another program is on port {cfg['port']})" if h["up"] else "")))
    ips = addresses()
    out.append((bool(ips), "Address", ", ".join(ips) + f" · name {socket.gethostname()}" if ips else "this PC is on no network"))
    if h["lens"]:
        far = [a for a in ips if not health(cfg["port"], a, 3)["lens"]]
        out.append((not far, "Reached by its address", "yes, from this PC itself" if not far else f"not by {', '.join(far)}"))
    if pc.WINDOWS:
        nets, blocks = pc.look()
        there = pc.port_open(cfg["port"])
        out.append((there and not blocks, "Windows' firewall", (f"lets the other PCs in on TCP port {cfg['port']}" if there else
                    "no rule for LENS: host\\setup.cmd, number 1") + (". A rule that blocks this Python stops them all the same: host\\setup.cmd, number 1"
                    if blocks else "") + (f". {pc.PUBLIC}" if nets and set(nets) <= {"Public"} else "")))
        bg = pc.background()
        out.append((True if bg == "on" else None, "In the background", "from every log on of this Windows user" if bg == "on" else
                    "stopped: host\\setup.cmd, number 2, starts it again" if bg else
                    "not set: LENS runs while its window is open (host\\setup.cmd, number 2)"))
    try:
        c = certificate(cfg)
        days = int((c["until"] - time.time()) / 86400)
        miss = [a for a in ips if a not in c["ips"]]
        out.append((days > 0, "Certificate", ("LENS's own" if c["own"] else "the company's") + f", {days} days left, for {', '.join(c['names'] + c['ips'])}"
                    + (f". Not for {', '.join(miss)}: people who open that address are warned. python run_lens.py host --new-certificate makes one that is"
                       if miss and c["own"] else "")))
        if h.get("cert") and c["own"]:
            same = certs.prints(h["cert"])["sha1"] == c["sha1"]
            out.append((same, "Its fingerprint", certs.in_groups(c["sha1"]) if same else "LENS shows an older one: start it again"))
    except Problem as exc:
        out.append((False, "Certificate", str(exc)))
    ppl = team.people()
    out.append((bool(team.admins()), "Team list", ", ".join(x["user"] + (" (admin)" if x.get("admin") else "") for x in ppl) or
                "empty: python run_lens.py team add <SECDS username> --admin"))
    if jira:
        try:
            steps: list = []
            version = auth.server_info(steps)
            out.append((True, "Samsung Jira", f"{auth.host()} answers" + (f": {version}" if version else "")))
        except Exception as exc:
            out.append((False, "Samsung Jira", f"nobody can sign in: {exc}"))
    ok, why = ai.ready()
    out.append((ok or None, "AI (CodeMate)", "ready" if ok else f"{why}. LENS works without it, with no AI answers"))
    free = shutil.disk_usage(store.ROOT if os.path.isdir(store.ROOT) else HERE).free / (1 << 30)
    out.append((free > 20, "Free disk space", f"{free:.0f} GB" + ("" if free > 20 else ": little, for logs that are kept with each case")))
    folder = os.path.join(store.ROOT, "_backup")
    zips = sorted(n for n in (os.listdir(folder) if os.path.isdir(folder) else []) if n.endswith(".zip"))
    out.append((bool(zips) or None, "Daily copy", f"{zips[-1]} in {folder}" + (f", and in {cfg['backup_to']}" if cfg["backup_to"] else
                ". On another disk too: \"backup_to\" in lens_host.json") if zips else "the first one is made when LENS serves"))
    return out


def show_check() -> bool:
    """check() on the screen: host --check, and number 5 of setup's menu. -> True: nothing is missing."""
    print()
    rows = check()
    for ok, what, how in rows:
        print(f"  {'[ok]' if ok else '[--]' if ok is None else '[no]'} {what}: {how}")
    print("\n  People open: " + "  or  ".join(links(config())) + "\n")
    return all(ok is not False for ok, _, _ in rows)
