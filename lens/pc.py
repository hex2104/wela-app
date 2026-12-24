"""What LENS may change on the Windows PC that runs it for a team (host/setup.cmd, python run_lens.py setup). Each only when it is
asked for, and the same menu takes it back:

  the other PCs    one rule in Windows' firewall, "LENS-team": TCP on LENS's port, from networks Windows calls a domain or a
                   private one, never from a public one
  the background   one task in the Task Scheduler, "LENS-team": LENS starts when this Windows user logs on (CodeMate's sign-in
                   is that user's), without a window, and again within a minute should it stop

Windows lets only an administrator change these, so it asks for that each time. Who is none gets the lines for the IT team. The menu
itself, its check, and stopping a LENS that runs in a window need no rights.
"""
from __future__ import annotations

import os
import re
import subprocess
import sys
import tempfile
import time
from typing import List, Optional, Tuple
from xml.sax.saxutils import escape

from . import data, host, team, work

HERE = work.HERE
NAME = "LENS-team"                    # the rule's and the task's
WINDOWS = os.name == "nt"
START_S = 60                          # LENS in the background answers within this time, or something is wrong


class NotDone(host.Problem):
    """Windows refused: what it said."""


# ------------------------------------------------------------------ Windows' own programs
def _run(tool: str, *args: str, **env: str) -> Tuple[int, str]:
    """-> (exit code, what it said). Only the exit code is read where Windows' own language would matter."""
    exe = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", *tool.split("/"))
    try:
        r = subprocess.run([exe, *args], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=90,
                           creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0), env={**os.environ, **env})
    except (OSError, subprocess.TimeoutExpired) as exc:
        return 1, str(exc)
    return r.returncode, r.stdout.decode("oem" if WINDOWS else "utf-8", "replace").strip()


def _must(tool: str, *args: str) -> None:
    code, said = _run(tool, *args)
    if code:
        raise NotDone(f"Windows refused: {said or f'code {code}'}\n  ({command(tool, *args)})")


def command(tool: str, *args: str) -> str:
    """The same as one would type it."""
    return subprocess.list2cmdline([tool.split("/")[-1].replace(".exe", ""), *args])


def _powershell(script: str, **env: str) -> str:
    return _run("WindowsPowerShell/v1.0/powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script, **env)[1]


# ------------------------------------------------------------------ the firewall
def rule(port: int) -> Tuple[str, ...]:
    return ("netsh.exe", "advfirewall", "firewall", "add", "rule", "name=" + NAME, "dir=in", "action=allow", "protocol=TCP",
            f"localport={port}", "profile=domain,private")


def port_open(port: int) -> bool:
    """The rule is there, and for this port."""
    code, said = _run("netsh.exe", "advfirewall", "firewall", "show", "rule", "name=" + NAME)
    return not code and bool(re.search(rf"(?<!\d){port}(?!\d)", said))


def close_port() -> None:
    _run("netsh.exe", "advfirewall", "firewall", "delete", "rule", "name=" + NAME)      # (code 1: there was none)


def open_port(port: int) -> None:
    close_port()                      # one for an earlier port
    _must(*rule(port))


# A program Windows once asked about, and the answer was No or Cancel (or came from somebody who is no administrator), has a rule
# that blocks it - and that one counts more than any that lets it in. $b: those of LENS's Python, found one by one, so that finding
# none can never mean all.
_BLOCKING = ("$b = @(foreach ($f in @(Get-NetFirewallApplicationFilter -Program ($env:LENS_PYTHON -split '\\|') -ErrorAction "
             "SilentlyContinue)) { $f | Get-NetFirewallRule | Where-Object { $_.Direction -eq 'Inbound' -and $_.Action -eq 'Block' "
             "-and $_.Enabled -eq 'True' } }); ")


def _pythons() -> str:
    """The files Windows knows this Python by, with a window and without."""
    exe = sys.executable
    if WINDOWS:                       # in a virtual environment another file does the work than the one that was started
        import ctypes
        buf = ctypes.create_unicode_buffer(32768)
        if ctypes.windll.kernel32.GetModuleFileNameW(None, buf, len(buf)):
            exe = buf.value
    d = os.path.dirname(exe)
    return "|".join(p for p in dict.fromkeys([exe, os.path.join(d, "python.exe"), os.path.join(d, "pythonw.exe")]) if os.path.isfile(p))


def look() -> Tuple[List[str], List[str]]:
    """-> (what Windows calls the networks this PC is on, the rules that block LENS's Python)."""
    said = _powershell("Get-NetConnectionProfile | ForEach-Object { 'network ' + $_.NetworkCategory }; " + _BLOCKING +
                       "foreach ($r in $b) { 'block ' + $r.Name }", LENS_PYTHON=_pythons()).splitlines()
    return ([x[8:].strip() for x in said if x.startswith("network ")], [x[6:].strip() for x in said if x.startswith("block ")])


def unblock() -> None:
    _powershell(_BLOCKING + "foreach ($r in $b) { Remove-NetFirewallRule -Name $r.Name }", LENS_PYTHON=_pythons())


PUBLIC = ("Windows calls this PC's network a public one, and there the rule does not count. If it is the company's network, set it to "
          "Private: Settings > Network & internet > Properties of the connection.")


# ------------------------------------------------------------------ the background
def user() -> str:
    """This Windows user, as "SID|name": the SID also fits a name in Hangul, and stays when a name changes."""
    m = re.search(r'"([^"]+)","(S-1-[\d-]+)"', _run("whoami.exe", "/user", "/fo", "csv", "/nh")[1])
    if m:
        return f"{m.group(2)}|{m.group(1)}"
    name = "\\".join(x for x in (os.environ.get("USERDOMAIN"), os.environ.get("USERNAME")) if x)
    return f"{name}|{name}"


def _data(always: bool = False) -> List[str]:
    """Which data LENS works with, for a LENS started from here: where it is not this Windows user's usual place (always: said in any
    case, to a process that can be another user's)."""
    return ["--data", data.now()] if always or not data.same(data.now(), data.usual()) else []


def task_xml(who: str, now: Optional[float] = None) -> str:
    """The task: at this user's log on, and every minute if LENS does not run (while it does, Windows leaves it alone). No time
    limit (PT0S), on battery too, and at the priority of a program somebody uses (5; a task's own is lower)."""
    exe = re.sub(r"(?i)python(\.exe)$", r"pythonw\1", sys.executable)
    if not os.path.isfile(exe):
        exe = sys.executable
    args = subprocess.list2cmdline([os.path.join(HERE, "run_lens.py"), *_data(), "host", "--no-browser"])
    at = time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(now))
    who = escape(who.split("|")[0])
    return f"""<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>LENS for the team. Made by host\\setup.cmd, which also takes it back.</Description>
  </RegistrationInfo>
  <Triggers>
    <LogonTrigger>
      <UserId>{who}</UserId>
    </LogonTrigger>
    <TimeTrigger>
      <StartBoundary>{at}</StartBoundary>
      <Repetition>
        <Interval>PT1M</Interval>
      </Repetition>
    </TimeTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <UserId>{who}</UserId>
      <LogonType>InteractiveToken</LogonType>
      <RunLevel>LeastPrivilege</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Priority>5</Priority>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>{escape(exe)}</Command>
      <Arguments>{escape(args)}</Arguments>
      <WorkingDirectory>{escape(HERE)}</WorkingDirectory>
    </Exec>
  </Actions>
</Task>
"""


def background() -> str:
    """"": no task. "on", or "off": it is there, and LENS was stopped."""
    code, said = _run("schtasks.exe", "/Query", "/TN", NAME, "/XML")
    return "" if code else "off" if re.search(r"<Enabled>\s*false", said.split("<Settings>")[-1]) else "on"


def run_in_background(who: str) -> None:
    """The task, made anew and started. Raises NotDone when LENS does not answer after START_S."""
    if not host.stop():
        raise NotDone("The LENS that runs now does not end: close its window (Ctrl+C), then try again")
    fd, path = tempfile.mkstemp(".xml", "lens-")
    try:
        with os.fdopen(fd, "w", encoding="utf-16") as fh:
            fh.write(task_xml(who))
        _must("schtasks.exe", "/Create", "/TN", NAME, "/XML", path, "/F")
    finally:
        os.remove(path)
    _must("schtasks.exe", "/Run", "/TN", NAME)
    port, until = host.config()["port"], time.monotonic() + START_S
    while not host.health(port, timeout=3)["lens"]:
        if time.monotonic() > until:
            raise NotDone(f"LENS did not start. The last it said ({host.background_log()}):\n\n{host.last_words()}")
        time.sleep(0.5)


def stop() -> bool:
    """LENS ends, and does not start by itself until it is run again."""
    if background() == "on":
        _must("schtasks.exe", "/Change", "/TN", NAME, "/DISABLE")
    return host.stop()


def no_background() -> None:
    if background():
        _must("schtasks.exe", "/Delete", "/TN", NAME, "/F")


# ------------------------------------------------------------------ the folder LENS is in
def folder(place: str = "") -> Tuple[Optional[bool], str]:
    """Is it a good place for LENS, or for its data (place)? (as host.check tells things)"""
    here, move = place or HERE, "Another place: python run_lens.py --data <folder>" if place else "Move LENS out of it"
    inside = lambda root: root and os.path.normcase(here + os.sep).startswith(os.path.normcase(root).rstrip("\\/") + os.sep)      # noqa: E731
    if any(inside(os.environ.get(k)) for k in ("OneDrive", "OneDriveCommercial", "OneDriveConsumer")):
        return False, f"{here} is in OneDrive: it would go to the cloud, and files are held open while they do. {move}"
    if WINDOWS:
        import ctypes
        if here.startswith("\\\\") or ctypes.windll.kernel32.GetDriveTypeW(os.path.splitdrive(here)[0] + "\\") == 4:
            return False, f"{here} is on a network drive: LENS needs this PC's own disk"
        if len(here) > 100:
            return None, f"{here} is a long path, and Windows has a limit of 260 characters: a short one is safer"
    return True, here


# ------------------------------------------------------------------ the menu
def is_admin() -> bool:
    import ctypes
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except (AttributeError, OSError):
        return False


def _as_admin(*args: str) -> bool:
    """This program once more, in a window with an administrator's rights: Windows asks the person. False: No."""
    import ctypes
    return ctypes.windll.shell32.ShellExecuteW(None, "runas", sys.executable, subprocess.list2cmdline(
        [os.path.join(HERE, "run_lens.py"), *_data(True), "setup", *[a for a in args if a]]), HERE, 1) > 32


def for_it(port: int, who: str) -> str:
    """What to ask the IT team for, when this Windows user may not change it."""
    return (f"  Windows did not give LENS an administrator's rights. What to ask your IT team for, on this PC:\n\n"
            f"    Incoming connections from the company's network to TCP port {port}. As a command:\n"
            f"      {command(*rule(port))}\n\n"
            f"    Optional: LENS from every log on of {who.split('|')[-1]}, by host\\setup.cmd, number 2.\n"
            f"    Without it LENS runs while the window of host\\start-lens.cmd is open. To open that at every log on, put a shortcut\n"
            f"    to it into your Startup folder (Windows + R, shell:startup).\n")


def _yes(text: str, usual: bool = True) -> bool:
    """usual: what Enter alone means."""
    said = host._ask(f"  {text} [{'Y/n' if usual else 'y/N'}]: ").lower()
    return said in ("y", "yes") or usual and said not in ("n", "no")


def _open(cfg: dict, who: str) -> None:
    open_port(cfg["port"])
    nets, blocks = look()
    if blocks:
        print("\n  Windows also has a rule that blocks this Python (its own question was once answered with No), and with it nobody\n"
              "  reaches LENS:")
        for x in blocks:
            print(f"      {x}")
        if _yes("Take it away?", False):
            unblock()
            blocks = look()[1]
    print(f"\n  Done: Windows lets the other PCs in. They open {host.links(cfg)[0]}")
    if blocks:
        print("  Not yet, though: the rule that blocks Python is still there (Windows Defender Firewall > Inbound Rules).")
    if nets and set(nets) <= {"Public"}:
        print(f"  {PUBLIC}")
    print("  They still cannot? Then the company's own rules decide: ask your IT team for the port.\n")


def _background(cfg: dict, who: str) -> None:
    print("\n  Starting ...")
    run_in_background(who)
    print(f"\n  Done: LENS runs in the background. {host.links(cfg)[0]}\n"
          f"  It starts again when {who.split('|')[-1]} logs on. Lock this PC rather than signing out: LENS ends with the sign-out.\n")


def _stop(cfg: dict, who: str) -> None:
    print("\n  LENS is stopped, and stays so until you start it.\n" if stop() else
          "\n  LENS does not end. Close its window, or restart this PC.\n")


def _undo(cfg: dict, who: str) -> None:
    stop()
    no_background()
    close_port()
    print("\n  Done: the firewall's rule and the start in the background are gone from this PC. The cases stay.\n")


CHANGES = {"open": _open, "background": _background, "stop": _stop, "undo": _undo}


def _change(do: str, cfg: dict, who: str) -> None:
    """One of them: here, or in a window that Windows opens with an administrator's rights."""
    if is_admin() or do == "stop" and background() != "on":
        return CHANGES[do](cfg, who)
    print("\n  Windows asks for your permission now; the rest is in the window that opens then.\n", flush=True)
    if not _as_admin(do, "--for", who):
        raise host.Problem("\n" + for_it(cfg["port"], who))
    host._ask("  Press Enter here when that window is closed. ")


def _menu(cfg: dict, who: str) -> None:
    while True:
        bg = background()
        print(f"\n  LENS for the team, on this PC\n\n"
              f"   1  Let the other PCs in         {'done' if port_open(cfg['port']) else 'not yet':<9}  Windows' firewall: TCP port {cfg['port']}, from the company's network\n"
              f"   2  Run LENS in the background   {'done' if bg == 'on' else 'stopped' if bg else 'not yet':<9}  from every log on of {who.split('|')[-1]}, without a window\n"
              f"   3  Stop LENS                    {'it runs' if host.running() else 'stopped':<9}  before an update, or to run it in a window\n"
              f"   4  Take back 1 and 2\n"
              f"   5  Check everything                        the address, the firewall, the certificate, Jira, the AI, the disk\n")
        n = host._ask("  A number, or Enter to leave: ")
        if not n:
            return
        try:
            if n == "5":
                host.show_check()
            elif n in ("1", "2", "3", "4"):
                _change(list(CHANGES)[int(n) - 1], cfg, who)
        except host.Problem as exc:
            print(f"\n  {exc}\n")


def setup(do: str = "", who: str = "") -> None:
    """The menu; do: one entry of it (open, background, stop, undo). who: set when Windows has given its permission."""
    if not WINDOWS:
        raise host.Problem("This is for Windows. Here: allow TCP port "
                           f"{host.config()['port']} in the firewall, and let the system start python run_lens.py host")
    asked, who = bool(who), who or user()
    cfg = host.config() if team.admins() else host.first_start(host.config(), firewall=False)
    if not do:
        return _menu(cfg, who)
    if not asked:
        return _change(do, cfg, who)
    if not is_admin():                # (never asked for a second time)
        raise host.Problem("\n" + for_it(cfg["port"], who))
    try:
        CHANGES[do](cfg, who)
    except host.Problem as exc:
        print(f"\n  {exc}\n")
    host._ask("  Enter closes this window. ")


def at_the_first_start(port: int) -> None:
    """The other PCs are let in before LENS opens its port. Else Windows asks by itself, and a No there blocks LENS until somebody
    takes that rule away again."""
    if port_open(port) or not _yes(f"Let the other PCs in? Windows asks for your permission (its firewall, TCP port {port})."):
        return
    try:
        setup("open")
    except host.Problem as exc:
        print(f"{exc}\n  LENS starts now all the same, for this PC.\n")
