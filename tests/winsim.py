"""A simulated Windows PC, for tests: it goes through random stops, starts and sleeps, writes the events Windows logs for
each, and remembers what really happened - so every verdict LENS gives can be compared with the truth.

Which events belong to which stop follows Microsoft's documentation and public samples (README, "Where the rules come
from"), not LENS's code. It is a simulation: it shows that the rules do what they are meant to on thousands of mixed
cases; it does not prove that every real PC logs this way.
"""
from __future__ import annotations

import os
import random
import struct
import sys
from datetime import datetime, timedelta, timezone
from xml.sax.saxutils import escape

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from lens.models import Event  # noqa: E402

KG, KP, KB = "Microsoft-Windows-Kernel-General", "Microsoft-Windows-Kernel-Power", "Microsoft-Windows-Kernel-Boot"
EL, PT, WL = "EventLog", "Microsoft-Windows-Power-Troubleshooter", "Microsoft-Windows-Winlogon"
WER, SCM = "Microsoft-Windows-WER-SystemErrorReporting", "Service Control Manager"
STP = "Microsoft-Windows-Storage-Storport/Operational"
WORDS = {"en": ("restart", "power off"), "ko": ("다시 시작", "전원 끄기"), "de": ("Neustart", "Ausschalten")}
# what can happen, and how often
STOPS = {"shutdown": 18, "restart": 18, "fast": 22, "crash": 7, "power": 7, "button": 5, "hang": 4, "hang_button": 3,
         "sleep_power": 4, "standby_power": 3, "hibernate_failed": 3, "fast_failed": 3, "sleep_button": 3}
HARD = {"crash", "power", "button", "hang", "hang_button", "sleep_power", "standby_power", "hibernate_failed", "sleep_button"}


def utc(ts: float) -> datetime:
    return datetime.fromtimestamp(ts, timezone.utc)


def filetime(ts: float) -> int:
    """A time as event 41 gives the last press of the power button: a Windows FILETIME."""
    return int((ts + 11644473600) * 1e7)


def z(ts: float) -> str:
    return utc(ts).strftime("%Y-%m-%dT%H:%M:%S.%f") + "0Z"


class PC:
    def __init__(self, seed: int = 1, start: str = "2026-01-05T08:00:00", lang: str = "en", tz_h: float = 5.5, miss: float = 0.0,
                 stops: dict = None, no_27: float = 0.0, busy_s: float = 900):
        """miss: how likely any one event is never logged. no_27: how likely a Fast Startup boot logs no Kernel-Boot 27, as
        reported for Windows 11. busy_s: seconds between two events of normal activity, about."""
        self.r = random.Random(seed)
        self.t = datetime.fromisoformat(start).replace(tzinfo=timezone.utc).timestamp()
        self.words, self.tz, self.miss, self.no_27, self.busy = WORDS[lang], tz_h * 3600, miss, no_27, busy_s
        self.stops = stops or STOPS
        self.events, self.truth, self.sleeps = [], [], []
        self.up_since = self.t           # when the kernel started: runs on through a Fast Startup
        self.noon = None

    # ---- writing
    def log(self, dt, prov, eid, level=4, chan="System", **data):
        if self.miss and prov != SCM and self.r.random() < self.miss:
            return
        self.events.append(Event(time=utc(self.t + dt), channel=chan, provider=prov, eid=eid, rid=None, level=level,
                                 computer="SIM-PC", data={k: str(v) for k, v in data.items()}))

    def heartbeat(self, off: float) -> str:
        """6008's binary data: the last full minute Windows was running, in local time and in UTC."""
        t = off - (off - self.up_since) % 60
        return b"".join(struct.pack("<8H", d.year, d.month, d.isoweekday() % 7, d.day, d.hour, d.minute, d.second, d.microsecond // 1000)
                        for d in (utc(t + self.tz), utc(t))).hex().upper() + "60090000" "3C000000" "01000000" "60090000"

    # ---- starting
    def boot(self, unclean=None, off=None, good=True, failed=None):
        """A full start. unclean: 41's fields, when the session before it did not end cleanly."""
        r, slow = self.r, 1 if self.r.random() < 0.9 else r"slow"
        late = r.uniform(8, 40) if slow == 1 else r.uniform(120, 700)     # a slow boot: the event log starts minutes later
        self.up_since = self.t
        self.log(0, KG, 12, StartTime=z(self.t))
        self.log(0.3, KB, 27, BootType=0, LoadOptions="")
        self.log(0.4, KB, 20, LastShutdownGood=str(good).lower(), LastBootGood="true")
        if failed:
            self.log(0.5, KB, failed, level=2, FailureStatus=0xC00000D4 if failed == 29 else 0xC0000411)
        self.log(late, EL, 6009, param1="10.00.", param2="26100", param3="", param4="Multiprocessor Free")
        self.log(late, EL, 6005)
        self.log(late + 0.1, EL, 6013, param1="", param2="", param3="", param4="", param5=round(late), param6="60", param7="")
        if unclean is not None:
            f = {"BugcheckCode": 0, "BugcheckParameter1": "0x0", "SleepInProgress": 0, "PowerButtonTimestamp": 0, "BootAppStatus": 0,
                 "ConnectedStandbyInProgress": "false", "BugcheckInfoFromEFI": "false", "LongPowerButtonPressDetected": "false", **unclean}
            self.log(4, KP, 41, level=1, **f)
            last = utc(off - (off - self.up_since) % 60 + self.tz)
            self.log(late + 0.2, EL, 6008, level=2, param1=last.strftime("%H:%M:%S"), param2=last.strftime("%Y-%m-%d"),
                     param3="", param4="", param5="1", Binary=self.hb)
        self.t += late + 5

    def fast_start(self):
        """A start from Fast Startup: Windows' core resumes, so 12, 6005 and 6009 are not logged. Which of 107 and 27 comes
        first is not documented: about half of these starts have it one way, half the other."""
        def resumed(dt):
            self.log(dt, KP, 107, TargetState=6, EffectiveState=5)

        def boot_type(dt):
            if self.r.random() >= self.no_27:
                self.log(dt, KB, 27, BootType=1, LoadOptions="")
        first, then = (resumed, boot_type) if len(self.truth) % 2 else (boot_type, resumed)
        first(0)
        then(0.4)
        self.log(1, KG, 1, NewTime=z(self.t + 1), OldTime=z(self.t - 2), Reason=2, ProcessName="")
        self.log(14, PT, 1, SleepTime=z(self.off), WakeTime=z(self.t), TargetState=6, EffectiveState=5, WakeSourceText="")
        self.t += 20

    # ---- running
    def run(self, hours: float):
        end = self.t + hours * 3600
        while self.t < end:
            step = self.r.expovariate(1 / self.busy) + 1
            if self.t + step >= end:
                break
            self.t += step
            self.log(0, SCM, 7036, param1="Background Intelligent Transfer Service", param2="running")
            if self.r.random() < 0.2:
                self.log(0.5, "Microsoft-Windows-StorPort", 505, chan=STP, Port=0, Opcode=42)
            day = int((self.t + self.tz) // 86400)
            if (self.t + self.tz) % 86400 > 43200 and self.noon != day:      # once a day: how long Windows has been up
                self.noon = day
                self.log(1, EL, 6013, param1="", param2="", param3="", param4="", param5=round(self.t + 1 - self.up_since),
                         param6="60", param7="")
        self.t = end

    def sleep(self, kind: str, hours: float):
        """Away and back: S3 sleep, hibernate, Modern Standby, or Modern Standby that turns into hibernate."""
        start = self.t
        if kind in ("modern_standby", "standby_hibernate"):
            self.log(0, KP, 506, Reason=15)
            if kind == "standby_hibernate":
                self.log(hours * 1200, KP, 42, TargetState=5, EffectiveState=5, Reason=6)
        else:
            self.log(0, KP, 42, TargetState=5 if kind == "hibernate" else 4, EffectiveState=5 if kind == "hibernate" else 4, Reason=7)
        self.t += hours * 3600
        if kind == "modern_standby":
            self.log(0, KP, 507, Reason=1)
        else:
            target = 4 if kind == "sleep" else 5
            if target == 5:
                self.log(0, KB, 27, BootType=2, LoadOptions="")
            self.log(0.5, KP, 107, TargetState=target, EffectiveState=target)
            self.log(12, PT, 1, SleepTime=z(start), WakeTime=z(self.t), TargetState=target, EffectiveState=target,
                     WakeSourceText="Power Button")
        self.sleeps.append({"kind": "hibernate" if kind == "standby_hibernate" else kind, "start": start, "end": self.t})
        self.t += 15

    # ---- stopping
    def ask(self, kind: str):
        restart, off = self.words
        self.log(0, "User32", 1074, param1="C:\\Windows\\explorer.exe (SIM-PC)", param2="SIM-PC", param3="Other (Unplanned)",
                 param4="0x0", param5=restart if kind == "restart" else off, param6="", param7="SIM\\user")
        self.log(3, WL, 7002, TSId=1)

    def stop(self, kind: str):
        """An orderly full stop, all the way down."""
        self.ask(kind)
        self.log(8, KP, 109, ShutdownActionType=5 if kind == "restart" else 6, ShutdownEventCode=0, ShutdownReason=5)
        self.log(9, EL, 6006)
        self.log(11, KG, 13, StopTime=z(self.t + 11))
        self.t += 12

    def go(self, what: str):
        """One power cycle: how it went off, for how long, and the start after it."""
        r, truth = self.r, {"what": what, "type": "hard" if what in HARD else "restart" if what == "restart" else "shutdown"}
        off_h = r.choice([r.uniform(0.02, 0.1), r.uniform(0.5, 14)])
        fields, good, failed, began = None, True, None, None
        if what in ("shutdown", "restart"):
            self.stop(what)
            if what == "restart":
                off_h = r.uniform(12, 90) / 3600
        elif what in ("fast", "fast_failed"):
            press = filetime(self.t - 1) if r.random() < 0.4 else 0       # some shut down with the power button
            self.ask("shutdown")
            self.log(6, KP, 42, TargetState=6, EffectiveState=5, Reason=5)
            self.t += 7
            if what == "fast_failed":      # 41 as real PCs log it then (test_accuracy.REAL_41)
                fields, good, failed = {"SleepInProgress": 6, "BootAppStatus": 0xC00000D4, "PowerButtonTimestamp": press}, False, 29
        else:
            fields, good = {}, False
            if what == "crash":
                truth["code"] = r.choice([0x7A, 0x9F, 0xEF, 0x133, 0x1A, 0x3B])
                fields = {"BugcheckCode": truth["code"]}
                off_h = r.uniform(20, 200) / 3600
            if what in ("hang", "hang_button"):
                kind = truth["asked"] = r.choice(["shutdown", "restart"])
                self.ask(kind)
                if r.random() < 0.5:
                    self.log(8, KP, 109, ShutdownActionType=5 if kind == "restart" else 6, ShutdownEventCode=0, ShutdownReason=5)
                self.t += r.uniform(10, 500)
            elif what in ("sleep_power", "sleep_button", "standby_power"):
                if r.random() < 0.4:       # sent to sleep with the power button: a press that switched nothing off
                    fields["PowerButtonTimestamp"] = filetime(self.t - 1)
                self.log(0, KP, *((506,) if what == "standby_power" else (42,)),
                         **({"Reason": 15} if what == "standby_power" else {"TargetState": 4, "EffectiveState": 4, "Reason": 7}))
                fields.update({"ConnectedStandbyInProgress": "true"} if what == "standby_power" else {"SleepInProgress": 4})
            elif what == "hibernate_failed":
                self.log(0, KP, 42, TargetState=5, EffectiveState=5, Reason=7)
                fields["SleepInProgress"], failed = 5, 16
            elif what == "button" and r.random() < 0.4:
                began = self.t             # held while Windows was running: it takes the press as a request first
                self.ask("shutdown")
                self.t += r.uniform(4, 10)
            elif what in ("crash", "power", "button"):
                self.t += r.choice([r.uniform(1, 50), r.uniform(1800, 9000)])      # it can sit idle, logging nothing, before that
                if what == "power" and r.random() < 0.3:      # the button was pressed long before: Windows ran on
                    fields["PowerButtonTimestamp"] = filetime(self.t - r.uniform(300, 1500))
            if "button" in what:           # held down; not every PC notices that it was a long press
                at = began - 0.5 if began else self.t + (off_h * 3600 - 20 if what == "sleep_button" else 0)
                fields.update(PowerButtonTimestamp=filetime(at),
                              LongPowerButtonPressDetected=r.choice(["true", "false"]))
        # with every event logged, only these leave a question: a Fast Startup that failed, a press not known to be a long one
        truth["plain"] = what != "fast_failed" and not ("button" in what and fields["LongPowerButtonPressDetected"] == "false")
        self.off = truth["off"] = self.t
        self.hb = self.heartbeat(self.t)
        self.t += off_h * 3600
        truth["on"] = self.t
        if what == "fast":
            self.fast_start()
        else:
            self.boot(fields, self.off, good, failed)
        if what == "crash":        # the report comes once the dump is saved, sometimes long after the boot
            wait = r.choice([r.uniform(20, 200), r.uniform(1000, 2400)])
            self.log(wait, WER, 1001, level=2, param1=f"0x{truth['code']:08x} (0x1, 0x2, 0x3, 0x4)", param2="C:\\Windows\\MEMORY.DMP")
            self.late_report = self.t + wait
            self.t += wait + 5
        self.truth.append(truth)

    def live(self, cycles: int):
        """Sessions with sleeps in them, each ended by one of the stops."""
        self.boot()
        kinds, weights = list(self.stops), list(self.stops.values())
        for _ in range(cycles):
            for _ in range(self.r.choice([0, 0, 1, 2])):
                self.run(self.r.uniform(0.3, 3))
                self.sleep(self.r.choice(["sleep", "hibernate", "modern_standby", "standby_hibernate"]), self.r.uniform(0.2, 9))
            self.run(self.r.uniform(0.7, 5))
            self.go(self.r.choices(kinds, weights)[0])
        self.run(1)
        return self

    # ---- as logs
    def numbered(self) -> list:
        """The events with record IDs, per log, in the order they were written."""
        n = {}
        for e in self.events:
            n[e.channel] = e.rid = n.get(e.channel, 1000) + 1
        return self.events

    def lose(self, share: float) -> list:
        """Some stretches of the System log are gone, with their record IDs, as when a log is damaged."""
        out, skip = [], 0
        for e in self.numbered():
            if skip == 0 and e.channel == "System" and self.r.random() < share:
                skip = self.r.randint(3, 25)
            if skip and e.channel == "System":
                skip -= 1
                continue
            out.append(e)
        return out


def xml(events, path: str, messages: bool = False) -> None:
    """These events as an exported XML log."""
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("<Events>\n")
        for e in events:
            data = "".join(f"<Data>{escape(v)}</Data>" if k.startswith("param") else f"<Binary>{v}</Binary>" if k == "Binary"
                           else f'<Data Name="{k}">{escape(v)}</Data>' for k, v in e.data.items())
            said = f"<RenderingInfo><Message>{escape(e.provider)} says {e.eid}</Message></RenderingInfo>" if messages else ""
            fh.write(f'<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Name="{e.provider}"/>'
                     f"<EventID>{e.eid}</EventID><Level>{e.level}</Level><TimeCreated SystemTime=\"{z(e.ts)}\"/>"
                     f"<EventRecordID>{e.rid}</EventRecordID><Channel>{e.channel}</Channel><Computer>{e.computer}</Computer></System>"
                     f"<EventData>{data}</EventData>{said}</Event>\n")
        fh.write("</Events>\n")
