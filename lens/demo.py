"""Synthetic demo logs (wevtutil-style XML) covering the tricky cases.

Every scenario below is something LENS has to get right; the expected verdict
is listed so tests can check it. Times are UTC. All data is fictitious.
"""
from __future__ import annotations

import os
import re
import struct
from datetime import datetime, timedelta, timezone
from xml.sax.saxutils import escape

NS = "http://schemas.microsoft.com/win/2004/08/events/event"
HOST = "DEMO-LAPTOP-01"
SYS = "System"
APP = "Application"
STP = "Microsoft-Windows-Storage-Storport/Operational"
PART = "Microsoft-Windows-Partition/Diagnostic"

# (id, expected type, expected subtype contains)  - used by tests
EXPECTED_TRANSITIONS = [
    ("T1", "unknown", "Previous session not in log"),
    ("T2", "shutdown", "Full shutdown"),
    ("T3", "restart", "Restart"),
    ("T4", "shutdown", "Fast Startup"),
    ("T5", "hard", "Power loss"),
    ("T6", "shutdown", "Full shutdown"),          # 6006 missing, still clean
    ("T7", "hard", "Crash"),
    ("T8", "hard", "long-press"),
    ("T9", "hard", "Did not wake from sleep"),
    ("T10", "unknown", "not logged"),            # nothing logged: no stop events, no 41/6008
    ("T11", "unknown", "Log gap"),
    ("T12", "shutdown", "Full shutdown"),
    ("T13", "restart", "Restart"),                # no 1074: read from the kernel's event 109, and said so
    ("T14", "shutdown", "next start failed"),     # 41 and 6008 after a normal shutdown: the Fast Startup failed, not the PC
    ("T15", "hard", "Power loss"),                # while an update was installing
    ("T16", "restart", "Restart"),                # lsass.exe crashed, Windows restarted
    ("T17", "hard", "Power loss"),                # after a memory leak: RADAR_PRE_LEAK_64, then low on memory (2004)
]
# (id, expected software trigger, expected strength) - used by tests
EXPECTED_TRIGGERS = [
    ("T2", "user", "confirmed"),
    ("T3", "update", "confirmed"),
    ("T7", "crash", "possible"),
    ("T8", "hang", "possible"),
    ("T10", "unknown", "unknown"),
    ("T11", "unknown", "unknown"),
    ("T13", "installer", "likely"),
    ("T15", "update_running", "possible"),
    ("T16", "critical", "confirmed"),
    ("T17", "memory", "possible"),
]
SSD = {"Model": "SAMSUNG MZVL21T0HDEMO-00B00", "SerialNumber": "DEMO-SN-0001", "Revision": "FW1.0-DEMO"}
# how Storport names the same drive: SCSI-style vendor / 16-character product ID, serial in another format
SSD_STORPORT = {"MiniportName": "stornvme", "VendorId": "NVMe", "ProductId": "SAMSUNG MZVL21T0",
                "ProductRevision": "FW1.0-DE", "SerialNumber": "DEMO_SN_0001."}
USB = {"Model": "WDC WD10SPZX-DEMO", "SerialNumber": "DEMO-USB-0002", "Revision": "01.01A01"}
APP_ERR = ("AppName", "AppVersion", "AppTimeStamp", "ModuleName", "ModuleVersion", "ModuleTimeStamp", "ExceptionCode",
           "FaultingOffset", "ProcessId", "ProcessCreationTime", "AppPath", "ModulePath", "IntegratorReportId")


def _disk(dev: str) -> str:
    m = re.search(r"Harddisk(\d+)", dev)
    return m.group(1) if m else "0"


# what Event Viewer's General tab says, as its "Save as XML" export carries it (RenderingInfo); events not listed have
# none, like a provider whose messages Windows could not load. d is the event's data: a dict, a list of unnamed values, or
# UserData as it is written
def _low_memory(d: str) -> str:
    held = re.findall(r"<Name>([^<]+)</Name><ID>(\d+)</ID>.*?<CommitCharge>(\d+)</CommitCharge>", d)
    said = [f"{name} ({pid}) consumed {n} bytes" for name, pid, n in held]
    return ("Windows successfully diagnosed a low virtual memory condition. The following programs consumed the most virtual memory: "
            f"{', '.join(said[:-1])}, and {said[-1]}.")


MESSAGES = {
    ("Microsoft-Windows-Resource-Exhaustion-Detector", 2004): _low_memory,
    ("Microsoft-Windows-Kernel-General", 12): lambda d: f"The operating system started at system time {d['StartTime']}.",
    ("Microsoft-Windows-Kernel-General", 13): lambda d: f"The operating system is shutting down at system time {d['StopTime']}.",
    ("Microsoft-Windows-Kernel-General", 1): lambda d: (f"The system time has changed to {d['NewTime']} from {d['OldTime']}."
                                                        "\n\nChange Reason: An application or system component changed the time."),
    ("Microsoft-Windows-Kernel-Boot", 27): lambda d: f"The boot type was 0x{int(d['BootType']):x}.",
    ("Microsoft-Windows-Kernel-Boot", 29): lambda d: f"Windows failed fast startup with error status 0x{int(d['FailureStatus']):X}.",
    ("EventLog", 6005): lambda d: "The Event log service was started.",
    ("EventLog", 6006): lambda d: "The Event log service was stopped.",
    ("EventLog", 6008): lambda d: f"The previous system shutdown at {d[0]} on {d[1]} was unexpected.",
    ("EventLog", 6009): lambda d: f"Microsoft (R) Windows (R) {d[0]} {d[1]}  {d[3]}.",
    ("EventLog", 6013): lambda d: f"The system uptime is {d[4]} seconds.",
    ("Microsoft-Windows-Winlogon", 7002): lambda d: "User Logoff Notification for Customer Experience Improvement Program",
    ("User32", 1074): lambda d: (f"The process {d['param1']} has initiated the {d['param5']} of computer {d['param2']} on behalf "
                                 f"of user {d['param7']} for the following reason: {d['param3']}\n Reason Code: {d['param4']}\n"
                                 f" Shutdown Type: {d['param5']}\n Comment: {d['param6']}"),
    ("Microsoft-Windows-Kernel-Power", 109): lambda d: "The kernel power manager has initiated a shutdown transition.\n\nShutdown Reason: Kernel API",
    ("Microsoft-Windows-Kernel-Power", 41): lambda d: ("The system has rebooted without cleanly shutting down first. This error could be "
                                                       "caused if the system stopped responding, crashed, or lost power unexpectedly."),
    ("Microsoft-Windows-Kernel-Power", 42): lambda d: "The system is entering sleep.\n\nSleep Reason: Application API",
    ("Microsoft-Windows-Kernel-Power", 107): lambda d: "The system has resumed from sleep.",
    ("Microsoft-Windows-Power-Troubleshooter", 1): lambda d: (f"The system has returned from a low power state.\n\nSleep Time: {d['SleepTime']}"
                                                              f"\nWake Time: {d['WakeTime']}\n\nWake Source: {d['WakeSourceText']}"),
    ("Service Control Manager", 7036): lambda d: f"The {d['param1']} service entered the {d['param2']} state.",
    ("Microsoft-Windows-Security-SPP", 16384): lambda d: (f"Successfully scheduled Software Protection service for re-start at "
                                                         f"{d['param1']}. Reason: {d['param2']}."),
    ("disk", 153): lambda d: (f"The IO operation at logical block address {d[1]} for Disk {_disk(d[0])} (PDO name: \\Device\\0000003{_disk(d[0])}) "
                              "was retried."),
    ("stornvme", 129): lambda d: f"Reset to device, {d[0]}, was issued.",
    ("Microsoft-Windows-Ntfs", 98): lambda d: f"Volume {d['DriveName']} ({d['DeviceName']}) is healthy.  No action is needed.",
    ("Microsoft-Windows-Ntfs", 50): lambda d: (f"{{Delayed Write Failed}} Windows was unable to save all the data for the file {d['DriveName']}. "
                                               "The data has been lost. This error may be caused by a failure of your computer hardware or "
                                               "network connection. Please try to save this file elsewhere."),
    ("Microsoft-Windows-WHEA-Logger", 17): lambda d: ("A corrected hardware error has occurred.\n\nComponent: PCI Express Endpoint\n"
                                                      f"Error Source: Advanced Error Reporting (PCI Express)\n\nPrimary Device Name:{d['PrimaryDeviceName']}"),
    ("Microsoft-Windows-WER-SystemErrorReporting", 1001): lambda d: (f"The computer has rebooted from a bugcheck.  The bugcheck was: {d['param1']}. "
                                                                    f"A dump was saved in: {d['param2']}. Report Id: {d['param3']}."),
    ("Windows Error Reporting", 1001): lambda d: (f"Fault bucket {d[0]}, type {d[1]}\nEvent Name: {d[2]}\nResponse: {d[3]}\nCab Id: {d[4]}\n\n"
                                                  f"Problem signature:\nP1: {d[5]}\nP2: {d[6]}\nP3: {d[7]}\nP4: {d[8]}\nP5: {d[9]}"),
    ("Application Error", 1000): lambda d: (f"Faulting application name: {d['AppName']}, version: {d['AppVersion']}, time stamp: {d['AppTimeStamp']}\n"
                                            f"Faulting module name: {d['ModuleName']}, version: {d['ModuleVersion']}, time stamp: {d['ModuleTimeStamp']}\n"
                                            f"Exception code: {d['ExceptionCode']}\nFault offset: {d['FaultingOffset']}\nFaulting process id: {d['ProcessId']}\n"
                                            f"Faulting application path: {d['AppPath']}\nFaulting module path: {d['ModulePath']}\nReport Id: {d['IntegratorReportId']}"),
    ("Application Hang", 1002): lambda d: (f"The program {d[0]} version {d[1]} stopped interacting with Windows and was closed. To see if more "
                                           "information about the problem is available, check the problem history in the Security and Maintenance "
                                           "control panel."),
    ("Microsoft-Windows-WindowsUpdateClient", 43): lambda d: f"Installation Started: Windows has started installing the following update: {d['updateTitle']}",
    ("Microsoft-Windows-WindowsUpdateClient", 19): lambda d: f"Installation Successful: Windows successfully installed the following update: {d['updateTitle']}",
    ("Microsoft-Windows-WindowsUpdateClient", 21): lambda d: ("Restart Required: To complete the installation of the following updates, the computer "
                                                              "must be restarted. Until the computer has been restarted, Windows cannot search for or "
                                                              f"download new updates:  - {d['updateTitle']}"),
    ("MsiInstaller", 11707): lambda d: d[0],
    ("MsiInstaller", 1038): lambda d: (f"Windows Installer requires a system restart. Product Name: {d[0]}. Product Version: {d[1]}. Product Language: "
                                       f"{d[2]}. Manufacturer: {d[3]}. Type of System Restart: {d[4]}. Reason for Restart: {d[5]}."),
    ("MsiInstaller", 1005): lambda d: f"The Windows Installer initiated a system restart to complete or continue the configuration of '{d[0]}'.",
}


def _t(day: int, hhmm: str, sec: int = 0) -> datetime:
    h, m = map(int, hhmm.split(":"))
    return datetime(2026, 9, 1, tzinfo=timezone.utc) + timedelta(days=day - 1, hours=h, minutes=m, seconds=sec)


def _ts(t: datetime) -> str:
    return t.strftime("%Y-%m-%dT%H:%M:%S.") + f"{t.microsecond:06d}0Z"


def _filetime(t: datetime) -> int:
    """41's PowerButtonTimestamp: a Windows FILETIME."""
    return int((t.timestamp() + 11644473600) * 10_000_000)


def _last_alive(utc: datetime, local: datetime) -> str:
    """6008's binary data: when Windows was last known running, in local time and in UTC, as Windows SYSTEMTIMEs."""
    return b"".join(struct.pack("<8H", d.year, d.month, d.isoweekday() % 7, d.day, d.hour, d.minute, d.second, 0)
                    for d in (local, utc)).hex().upper()


class Log:
    def __init__(self):
        self.ev = []                       # (time, seq, channel, provider, id, level, data, qualifiers)
        self.skips = []
        self.rid = {SYS: 5000, APP: 12000, STP: 300, PART: 40}

    def add(self, t, prov, eid, level=4, data=None, chan=SYS, qualifiers=None, binary=""):
        self.ev.append((t, len(self.ev), chan, prov, eid, level, data, qualifiers, binary))

    @staticmethod
    def _xml(t, rid, chan, prov, eid, level, data, qualifiers, binary):
        box = "UserData" if isinstance(data, str) else "EventData"
        if isinstance(data, str):                 # UserData, as written
            body = data
        elif isinstance(data, dict):
            body = "".join(f'<Data Name="{k}">{escape(str(v))}</Data>' for k, v in data.items())
        elif isinstance(data, list):
            body = "".join(f"<Data>{escape(str(v))}</Data>" for v in data)
        else:
            body = ""
        body += f"<Binary>{binary}</Binary>" if binary else ""
        q = f' Qualifiers="{qualifiers}"' if qualifiers is not None else ""
        msg = MESSAGES.get((prov, eid))
        msg = f'<RenderingInfo Culture="en-US"><Message>{escape(msg(data))}</Message></RenderingInfo>' if msg else ""
        return (f'<Event xmlns="{NS}"><System><Provider Name="{prov}"/>'
                f"<EventID{q}>{eid}</EventID><Version>0</Version><Level>{level}</Level>"
                f'<Task>0</Task><Opcode>0</Opcode><Keywords>0x8000000000000000</Keywords>'
                f'<TimeCreated SystemTime="{_ts(t)}"/><EventRecordID>{rid}</EventRecordID>'
                f'<Correlation/><Execution ProcessID="4" ThreadID="8"/><Channel>{chan}</Channel>'
                f"<Computer>{HOST}</Computer><Security/></System><{box}>{body}</{box}>{msg}</Event>")

    def skip(self, chan, n, at):
        """Drop n record IDs just before time `at` (simulates lost records)."""
        self.skips.append((chan, n, at))

    # --- building blocks --------------------------------------------------
    def boot(self, t, boot_type=0, app=True, inventory=True):
        self.add(t, "Microsoft-Windows-Kernel-General", 12, data={"StartTime": _ts(t - timedelta(seconds=8))})
        self.add(t + timedelta(seconds=1), "Microsoft-Windows-Kernel-Boot", 27, data={"BootType": boot_type, "LoadOptions": ""})
        self.add(t + timedelta(seconds=14), "EventLog", 6009, data=["10.00.", "22631", "", "Multiprocessor Free", "0"], qualifiers=32768)
        self.add(t + timedelta(seconds=14), "EventLog", 6005, data=[], qualifiers=32768)
        self.add(t + timedelta(seconds=15), "EventLog", 6013, data=["", "", "", "", "15", "60", "India Standard Time"], qualifiers=32768)
        # NTFS checks the system volume as it mounts: logged as Information, the drive's normal activity
        self.add(t + timedelta(seconds=5), "Microsoft-Windows-Ntfs", 98, data={"DriveName": "C:", "DeviceName": "\\Device\\HarddiskVolume3"})
        if inventory:
            self.inventory(t + timedelta(seconds=3))

    def fast_stop(self, t_off):
        """Shut down with Fast Startup on: Windows signs out and saves its core to the hibernation file (Kernel-Power 42 with
        target state 6) instead of stopping, so 13 and 6006 are not logged."""
        self.add(t_off - timedelta(seconds=18), "User32", 1074, qualifiers=32768, data={
            "param1": "C:\\Windows\\System32\\RuntimeBroker.exe (DEMO-LAPTOP-01)", "param2": HOST, "param3": "Other (Unplanned)",
            "param4": "0x0", "param5": "power off", "param6": "", "param7": "DEMO\\engineer"})
        self.add(t_off - timedelta(seconds=16), "Microsoft-Windows-Winlogon", 7002, data={"TSId": "1", "UserSid": "S-1-5-21-DEMO"})
        self.add(t_off - timedelta(seconds=6), "Microsoft-Windows-Kernel-Power", 42, data={"TargetState": "6", "EffectiveState": "5",
                                                                                          "Reason": "5", "Flags": "0"})

    def fast_startup(self, t_off, t_on):
        """The same, and started again from there: no 12 and no 6005."""
        self.fast_stop(t_off)
        self.add(t_on, "Microsoft-Windows-Kernel-Power", 107, data={"TargetState": "6", "EffectiveState": "5"})
        self.add(t_on + timedelta(seconds=1), "Microsoft-Windows-Kernel-Boot", 27, data={"BootType": 1, "LoadOptions": ""})
        self.add(t_on + timedelta(seconds=12), "Microsoft-Windows-Power-Troubleshooter", 1, data={
            "SleepTime": _ts(t_off), "WakeTime": _ts(t_on), "TargetState": "6", "EffectiveState": "5",
            "WakeSourceType": "0", "WakeSourceText": ""})
        self.inventory(t_on + timedelta(seconds=3))

    def inventory(self, t, disk=0, drive=SSD, bus=17, parent="PCI\\VEN_144D&DEV_DEMO&SUBSYS_DEMO&REV_00\\4&DEMO&0&00E8"):
        self.add(t, "Microsoft-Windows-Partition", 1006, chan=PART, data={
            "DiskNumber": disk, "Manufacturer": "NVMe" if bus == 17 else "", **drive, "BusType": bus,
            "Capacity": "1024209543168" if bus == 17 else "1000204886016", "ParentId": parent})

    def clean_stop(self, t, kind="power off", with_6006=True, with_1074=True, reason="Other (Unplanned)", code="0x0",
                   process="C:\\Windows\\System32\\RuntimeBroker.exe (DEMO-LAPTOP-01)", comment="", user="DEMO\\engineer"):
        self.add(t - timedelta(seconds=20), "Microsoft-Windows-Winlogon", 7002, data={"TSId": "1", "UserSid": "S-1-5-21-DEMO"})
        if with_1074:
            self.add(t - timedelta(seconds=18), "User32", 1074, qualifiers=32768, data={
                "param1": process, "param2": HOST, "param3": reason, "param4": code,
                "param5": kind, "param6": comment, "param7": user})
        self.add(t - timedelta(seconds=4), "Microsoft-Windows-Kernel-Power", 109, data={
            "ShutdownActionType": "5" if kind == "restart" else "6", "ShutdownEventCode": "0", "ShutdownReason": "1"})
        self.add(t - timedelta(seconds=2), "Microsoft-Windows-Kernel-General", 13, data={"StopTime": _ts(t)})
        if with_6006:
            self.add(t, "EventLog", 6006, data=[], qualifiers=32768)

    def k41(self, t, bugcheck=0, held=None, sleep=0, boot_app=0):
        """held: when the power button was held down. sleep: the state Windows was going to (4 sleep, 6 Fast Startup).
        boot_app: why the next start could not go on from the saved state."""
        self.add(t, "Microsoft-Windows-Kernel-Power", 41, level=1, data={
            "BugcheckCode": bugcheck, "BugcheckParameter1": "0x0", "BugcheckParameter2": "0x0",
            "BugcheckParameter3": "0x0", "BugcheckParameter4": "0x0", "SleepInProgress": sleep,
            "PowerButtonTimestamp": _filetime(held) if held else 0, "BootAppStatus": boot_app, "Checkpoint": 16 if boot_app else 0,
            "ConnectedStandbyInProgress": "false", "SystemSleepTransitionsToOn": "0",
            "LongPowerButtonPressDetected": "true" if held else "false"})

    def e6008(self, t, prev):
        local = prev + timedelta(hours=5, minutes=30)      # the demo PC is in India
        self.add(t, "EventLog", 6008, level=2, qualifiers=32768, binary=_last_alive(prev, local),
                 data=[local.strftime("%H:%M:%S"), local.strftime("%d-%m-%Y"), "", "", "1234", "", ""])

    def sleep(self, t_sleep, t_wake, enter=True, resume=True, report=True, target=4, wake="Power Button"):
        if enter:
            self.add(t_sleep, "Microsoft-Windows-Kernel-Power", 42, data={"TargetState": target, "EffectiveState": target,
                                                                         "Reason": "7", "Flags": "0"})
        if resume:
            self.add(t_wake, "Microsoft-Windows-Kernel-Power", 107, data={})
        if report:
            self.add(t_wake + timedelta(seconds=12), "Microsoft-Windows-Power-Troubleshooter", 1, data={
                "SleepTime": _ts(t_sleep), "WakeTime": _ts(t_wake), "TargetState": target,
                "WakeSourceType": "5", "WakeSourceText": wake})

    def filler(self, t0, t1, every_min=20):
        t = t0 + timedelta(minutes=3)
        n = 0
        while t < t1 - timedelta(minutes=1):
            self.add(t, "Service Control Manager", 7036, qualifiers=16384,
                     data={"param1": "Background Intelligent Transfer Service", "param2": "running"})
            if n % 3 == 0 and t.day >= 2:
                self.add(t + timedelta(seconds=30), "Microsoft-Windows-Security-SPP", 16384, chan=APP,
                         data={"param1": "2026-09-30T00:00:00Z", "param2": "RulesEngine"})
            if t >= _t(3, "00:00") and n % 3 == 1:
                self.add(t + timedelta(seconds=5), "Microsoft-Windows-StorPort", 505, chan=STP,
                         data={"Port": "0", "Bus": "0", "Target": "0", "LUN": "0", "ClassDeviceGuid": "{DEMO}", **SSD_STORPORT})
            t += timedelta(minutes=every_min)
            n += 1

    def drive_trouble(self, t, resets=2, retries=5, storport_warn=3):
        for i in range(retries):
            self.add(t + timedelta(seconds=4 * i), "disk", 153, level=3, qualifiers=32772,
                     data=["\\Device\\Harddisk0\\DR0", "0x1A2B3C00", "0", "", "", ""])
        for i in range(resets):
            self.add(t + timedelta(seconds=10 + 15 * i), "stornvme", 129, level=3, qualifiers=32772,
                     data=["\\Device\\RaidPort0", ""])
        if t >= _t(3, "00:00"):
            for i in range(storport_warn):
                self.add(t + timedelta(seconds=2 + 9 * i), "Microsoft-Windows-StorPort", 549, level=3, chan=STP,
                         data={"Port": "0", "Bus": "0", "Target": "0", "LUN": "0", "Opcode": "42", **SSD_STORPORT})

    def miniport(self, t, eid, said, level=4):
        """Storport's "The miniport logged an event": what happened is in the driver's description."""
        self.add(t, "Microsoft-Windows-StorPort", eid, level=level, chan=STP, data={
            "MiniportName": "stornvme", "MiniportEventId": "17", "MiniportEventDescription": said, "PortNumber": "0",
            "AdapterGuid": "{DEMO}", "BootDevice": "true", "Parameter1Name": "Opcode", "Parameter1Value": "42"})

    def app(self, t, prov, eid, level=4, data=None):
        self.add(t, prov, eid, level=level, chan=APP, data=data)

    def app_crash(self, t, exe, code="0xc0000005", module="ntdll.dll"):
        vals = [exe, "10.0.22621.1", "0x0", module, "10.0.22621.1", "0x0", code, "0x000000000002f1a4", "0x1d2c",
                "0x01db0000demo", f"C:\\Windows\\System32\\{exe}", f"C:\\Windows\\SYSTEM32\\{module}", "demo-report-id"]
        self.app(t, "Application Error", 1000, level=2, data=dict(zip(APP_ERR, vals)))

    def low_memory(self, t, used_gb, limit_gb, holders):
        """Event 2004 as Windows writes it: UserData, with the commit charge and the processes that hold the most."""
        def b(gb):
            return int(gb * 2 ** 30)
        procs = "".join(f"<Process_{i}><Name>{name}</Name><ID>{4000 + i}</ID><CreationTime>{_ts(t - timedelta(hours=2))}</CreationTime>"
                        f"<CommitCharge>{b(gb)}</CommitCharge><HandleCount>900</HandleCount><Version>1.0.0.0</Version><TypeInfo>0</TypeInfo>"
                        f"</Process_{i}>" for i, (name, gb) in enumerate(holders, 1))
        tags = "".join(f"<Tag_{i}><Name>{n}</Name><PoolUsed>{b(0.05)}</PoolUsed></Tag_{i}>" for i, n in enumerate(("MmSt", "Ntff"), 1))
        self.add(t, "Microsoft-Windows-Resource-Exhaustion-Detector", 2004, level=3, data=(
            '<MemoryExhaustionInfo xmlns="http://www.microsoft.com/Windows/Resource/Exhaustion/Detector/Events"><SystemInfo>'
            f"<SystemCommitLimit>{b(limit_gb)}</SystemCommitLimit><SystemCommitCharge>{b(used_gb)}</SystemCommitCharge>"
            f"<ProcessCommitCharge>{b(sum(g for _, g in holders))}</ProcessCommitCharge><PagedPoolUsage>{b(0.4)}</PagedPoolUsage>"
            f"<PhysicalMemorySize>{b(31.7)}</PhysicalMemorySize><PhysicalMemoryUsage>{b(31.4)}</PhysicalMemoryUsage>"
            f"<NonPagedPoolUsage>{b(0.5)}</NonPagedPoolUsage><Processes>212</Processes></SystemInfo><ProcessInfo>{procs}</ProcessInfo>"
            f"<PagedPoolInfo>{tags}</PagedPoolInfo><NonPagedPoolInfo>{tags}</NonPagedPoolInfo></MemoryExhaustionInfo>"))

    def windows_update(self, t, kind, title):
        eid = {"start": 43, "done": 19, "restart": 21}[kind]
        self.add(t, "Microsoft-Windows-WindowsUpdateClient", eid, data={
            "updateTitle": title, "updateGuid": "{DEMO}", "updateRevisionNumber": "1", "serviceGuid": "{DEMO}"})

    def write(self, folder):
        os.makedirs(folder, exist_ok=True)
        files = {SYS: "System.xml", APP: "Application.xml", STP: "Storport-Operational.xml", PART: "Partition-Diagnostic.xml"}
        for chan, name in files.items():
            rows = sorted((e for e in self.ev if e[2] == chan), key=lambda e: (e[0], e[1]))
            pending = sorted((x for x in self.skips if x[0] == chan), key=lambda x: x[2])
            rid = self.rid[chan]
            with open(os.path.join(folder, name), "w", encoding="utf-8") as fh:
                fh.write("<Events>\n")
                for e in rows:
                    while pending and pending[0][2] <= e[0]:
                        rid += pending.pop(0)[1]
                    rid += 1
                    fh.write(self._xml(e[0], rid, *e[2:]) + "\n")
                fh.write("</Events>\n")
        return [os.path.join(folder, n) for n in files.values()]


def build(folder: str) -> list:
    L = Log()
    # Log starts with a boot (previous session not recorded)                 -> T1 unknown
    L.boot(_t(1, "09:00"))
    L.filler(_t(1, "09:00"), _t(1, "18:30"))
    L.add(_t(1, "12:00"), "EventLog", 6013, qualifiers=32768, data=["", "", "", "", "10800", "60", "India Standard Time"])
    L.clean_stop(_t(1, "18:30"))                                            # -> T2 full shutdown
    L.boot(_t(2, "08:55"))
    L.filler(_t(2, "08:55"), _t(2, "12:30"))
    L.miniport(_t(2, "10:30"), 567, "Power state changed (demo)")
    L.sleep(_t(2, "12:30"), _t(2, "13:15"))                                 # S: full evidence
    L.filler(_t(2, "13:15"), _t(2, "17:00"))
    kb = "2026-09 Cumulative Update for Windows 11 (KB5099001) DEMO"
    L.windows_update(_t(2, "16:46"), "start", kb)
    L.windows_update(_t(2, "16:52"), "done", kb)
    L.windows_update(_t(2, "16:53"), "restart", kb)
    L.clean_stop(_t(2, "17:00"), kind="restart", reason="Operating System: Upgrade (Planned)", code="0x80020003",
                 process="C:\\Windows\\servicing\\TrustedInstaller.exe (DEMO-LAPTOP-01)", user="NT AUTHORITY\\SYSTEM")
    L.boot(_t(2, "17:01", 25))                                              # -> T3 restart
    L.filler(_t(2, "17:01"), _t(2, "20:00"))
    L.fast_startup(_t(2, "20:00"), _t(3, "09:00"))                          # -> T4 Fast Startup
    L.filler(_t(3, "09:00"), _t(3, "11:41"), every_min=15)
    L.drive_trouble(_t(3, "11:41", 30))
    L.add(_t(3, "11:42", 12), "Service Control Manager", 7036, qualifiers=16384, data={"param1": "Windows Update", "param2": "running"})
    L.boot(_t(3, "11:44"))                                                  # -> T5 hard, power loss
    L.k41(_t(3, "11:44", 20))
    L.e6008(_t(3, "11:44", 16), _t(3, "11:42", 12))
    L.add(_t(3, "11:45"), "Microsoft-Windows-StorPort", 549, level=3, chan=STP, data={"Port": "0", "Opcode": "42"})
    L.filler(_t(3, "11:44"), _t(3, "14:10"))
    L.sleep(_t(3, "14:10"), _t(3, "15:00"), enter=False, wake="Lid")        # S: 42 missing
    L.filler(_t(3, "15:00"), _t(3, "19:00"))
    L.clean_stop(_t(3, "19:00"), with_6006=False)                           # -> T6 clean, 6006 missing
    L.boot(_t(4, "08:30"))
    L.filler(_t(4, "08:30"), _t(4, "10:15"))
    for i in range(4):
        L.add(_t(4, "10:14", 10 + 8 * i), "Microsoft-Windows-WHEA-Logger", 17, level=3, data={
            "ErrorSource": "4", "PrimaryDeviceName": "PCI\\VEN_DEMO&DEV_0001", "SecondaryDeviceName": ""})
    L.app_crash(_t(4, "10:14", 50), "demo.exe")
    L.boot(_t(4, "10:17"))                                                  # -> T7 crash
    L.k41(_t(4, "10:17", 20), bugcheck=159)
    L.e6008(_t(4, "10:17", 16), _t(4, "10:15"))
    L.add(_t(4, "10:19"), "Microsoft-Windows-WER-SystemErrorReporting", 1001, level=2, qualifiers=16384, data={
        "param1": "0x0000009f (0x0000000000000003, 0xffffdemo, 0xffffdemo, 0xffffdemo)",
        "param2": "C:\\Windows\\MEMORY.DMP", "param3": "DEMO"})
    L.app(_t(4, "10:19", 30), "Windows Error Reporting", 1001, data=[
        "0", "5", "BlueScreen", "Not available", "0", "9f", "3", "ffffdemo", "ffffdemo", "ffffdemo"])
    L.filler(_t(4, "10:17"), _t(4, "12:58"))
    L.drive_trouble(_t(4, "12:58"), resets=3, retries=2)
    L.miniport(_t(4, "12:58", 25), 527, "Command timed out (demo)", level=3)   # the storage driver's own words
    L.app(_t(4, "12:58", 30), "Application Hang", 1002, level=2, data=["explorer.exe", "10.0.22621.1", "demo", "0"])
    L.app(_t(4, "12:58", 35), "Application Hang", 1002, level=2, data=["demo-editor.exe", "1.0", "demo", "0"])
    L.boot(_t(4, "13:03"))                                                  # -> T8 long-press
    L.k41(_t(4, "13:03", 20), held=_t(4, "12:59", 5))
    L.e6008(_t(4, "13:03", 16), _t(4, "12:59"))
    L.filler(_t(4, "13:03"), _t(4, "16:00"))
    # a USB drive (another vendor) is plugged in: its errors must not be pinned on the internal drive
    L.inventory(_t(4, "15:00"), disk=1, drive=USB, bus=7, parent="USBSTOR\\DISK&VEN_WD&PROD_DEMO\\DEMO-USB")
    L.add(_t(4, "15:59", 30), "disk", 153, level=3, qualifiers=32772,
          data=["\\Device\\Harddisk1\\DR1", "0x0", "0", "", "", ""])
    L.add(_t(4, "15:59", 40), "Microsoft-Windows-Ntfs", 50, level=2, data={"DriveName": "E:", "DeviceName": "\\Device\\HarddiskVolume9"})
    L.sleep(_t(4, "16:00"), _t(4, "16:40"), enter=False, resume=False, wake="Keyboard")  # S: only PT-1
    L.filler(_t(4, "16:40"), _t(4, "22:00"))
    L.sleep(_t(4, "22:00"), None, resume=False, report=False)               # never resumed
    L.boot(_t(5, "09:00"))                                                  # -> T9 power lost in sleep
    L.k41(_t(5, "09:00", 20), sleep=4)
    L.e6008(_t(5, "09:00", 16), _t(4, "22:00"))
    L.filler(_t(5, "09:00"), _t(5, "12:00"))
    L.boot(_t(5, "12:20"))                                                  # -> T10 silent end: how it ended is not logged
    L.filler(_t(5, "12:20"), _t(5, "17:00"))
    L.skip(SYS, 37, at=_t(5, "17:24"))                                                         # records lost
    L.boot(_t(5, "17:25"))                                                  # -> T11 log gap
    L.filler(_t(5, "17:25"), _t(5, "21:00"))
    L.clean_stop(_t(5, "21:00"))
    L.boot(_t(6, "08:40"))                                                  # -> T12 full shutdown
    L.filler(_t(6, "08:40"), _t(6, "10:00"))
    L.sleep(_t(6, "10:00"), _t(6, "11:00"), resume=False, target=5, wake="Power Button")  # hibernate
    L.add(_t(6, "11:00", 2), "Microsoft-Windows-Kernel-Boot", 27, data={"BootType": 2, "LoadOptions": ""})
    L.filler(_t(6, "11:00"), _t(6, "18:00"))
    L.add(_t(6, "12:00"), "Microsoft-Windows-Kernel-General", 1, data={
        "NewTime": _ts(_t(6, "10:00")), "OldTime": _ts(_t(6, "12:00")), "Reason": "2",
        "ProcessName": "C:\\Windows\\System32\\rundll32.exe"})
    L.app(_t(6, "17:58"), "MsiInstaller", 11707, data=["Product: DEMO Tools -- Installation completed successfully.", "", ""])
    L.app(_t(6, "17:58", 1), "MsiInstaller", 1038, data=["DEMO Tools", "1.0", "1033", "DEMO Corp", "1", "1"])
    L.app(_t(6, "17:59"), "MsiInstaller", 1005, data=["DEMO Tools", "1.0", "1033", "DEMO Corp"])
    L.clean_stop(_t(6, "18:00"), kind="restart", with_1074=False)
    L.boot(_t(6, "18:01"))                                                  # -> T13 restart, no request logged
    L.filler(_t(6, "18:01"), _t(6, "18:30"))
    L.fast_stop(_t(6, "18:30"))
    L.boot(_t(7, "09:00"))                                                  # -> T14 normal shutdown, its Fast Startup failed
    L.add(_t(7, "09:00", 1), "Microsoft-Windows-Kernel-Boot", 29, level=2, data={"FailureStatus": 0xC00000D4, "FailureMsgId": 0})
    L.k41(_t(7, "09:00", 20), sleep=6, boot_app=0xC00000D4)
    L.e6008(_t(7, "09:00", 16), _t(6, "18:29"))
    L.filler(_t(7, "09:00"), _t(7, "10:06"))
    L.windows_update(_t(7, "10:06"), "start", "2026-09 Cumulative Update for Windows 11 (KB5099002) DEMO")
    L.boot(_t(7, "10:25"))                                                  # -> T15 power lost mid-update
    L.k41(_t(7, "10:25", 20))
    L.e6008(_t(7, "10:25", 16), _t(7, "10:06"))
    L.filler(_t(7, "10:25"), _t(7, "11:00"))
    L.app_crash(_t(7, "11:00"), "lsass.exe")
    L.clean_stop(_t(7, "11:00", 20), kind="restart", reason="No title for this reason could be found", code="0x50006",
                 process="C:\\Windows\\system32\\wininit.exe (DEMO-LAPTOP-01)", user="NT AUTHORITY\\SYSTEM",
                 comment="The system process 'C:\\WINDOWS\\system32\\lsass.exe' terminated unexpectedly with status "
                         "code -1073741819.  The system will now shut down and restart.")
    L.boot(_t(7, "11:01"))                                                  # -> T16 restart after lsass crash
    L.filler(_t(7, "11:01"), _t(7, "14:40"))
    L.app(_t(7, "14:05"), "Windows Error Reporting", 1001, data=[           # Windows' leak detection, logged as Information
        "", "0", "RADAR_PRE_LEAK_64", "Not available", "0", "demo-editor.exe", "1.0.0.0", "10.0.22631.2.0.0", *[""] * 10, "0", "demo-report-id",
        "0", ""])
    L.low_memory(_t(7, "14:31"), 33.6, 34.3, [("demo-editor.exe", 27.9), ("explorer.exe", 0.6), ("dwm.exe", 0.4)])
    L.app(_t(7, "14:39", 30), "Application Hang", 1002, level=2, data=["demo-editor.exe", "1.0", "demo", "0"])
    L.boot(_t(7, "14:46"))                                                  # -> T17 hard shutdown after a memory leak
    L.k41(_t(7, "14:46", 20))
    L.e6008(_t(7, "14:46", 16), _t(7, "14:40"))
    L.filler(_t(7, "14:46"), _t(7, "15:30"))
    return L.write(folder)


if __name__ == "__main__":
    import sys
    out = sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(os.path.dirname(__file__)), "demo_logs")
    for f in build(out):
        print(f)
