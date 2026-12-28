"""Event catalogue and tunable settings.

Everything the engine "knows" about Windows events lives here, so rules can be
reviewed and tuned by the team without touching the engine logic. Any key can
be overridden by a `lens_config.json` file in LENS-data (same shape; a `wela_config.json` from before
the rename to LENS is still read).
"""
from __future__ import annotations

import copy
import json
import os

from . import bugchecks

DEFAULTS = {
    # ---- power signals: name -> list of [provider, event id] -----------------
    "signals": {
        "BOOT_OS_START":     [["Microsoft-Windows-Kernel-General", 12]],
        "BOOT_LOG_START":    [["EventLog", 6005]],
        "BOOT_OS_VERSION":   [["EventLog", 6009]],
        "BOOT_TYPE":         [["Microsoft-Windows-Kernel-Boot", 27]],
        "SHUTDOWN_REQUEST":  [["User32", 1074]],
        "OS_STOP":           [["Microsoft-Windows-Kernel-General", 13]],
        "LOG_STOP":          [["EventLog", 6006]],
        "KP_SHUTDOWN_INIT":  [["Microsoft-Windows-Kernel-Power", 109]],
        "USER_LOGOFF":       [["Microsoft-Windows-Winlogon", 7002]],
        "KP_UNEXPECTED":     [["Microsoft-Windows-Kernel-Power", 41]],
        "UNEXPECTED_PREV":   [["EventLog", 6008]],
        "BUGCHECK":          [["Microsoft-Windows-WER-SystemErrorReporting", 1001],
                              ["BugCheck", 1001]],
        "SLEEP_ENTER":       [["Microsoft-Windows-Kernel-Power", 42]],
        "SLEEP_RESUME":      [["Microsoft-Windows-Kernel-Power", 107]],
        "SLEEP_REPORT":      [["Microsoft-Windows-Power-Troubleshooter", 1]],
        "MS_ENTER":          [["Microsoft-Windows-Kernel-Power", 506]],
        "MS_EXIT":           [["Microsoft-Windows-Kernel-Power", 507]],
        "UPTIME":            [["EventLog", 6013]],
        "TIME_CHANGE":       [["Microsoft-Windows-Kernel-General", 1]],
        "LOG_CLEARED":       [["Microsoft-Windows-Eventlog", 104],
                              ["Microsoft-Windows-Eventlog", 1102]],
        "BOOT_STATUS":       [["Microsoft-Windows-Kernel-Boot", 20]],
        "FAST_FAILED":       [["Microsoft-Windows-Kernel-Boot", 29]],
        "HIB_FAILED":        [["Microsoft-Windows-Kernel-Boot", 16]],
        # FAST_STOP, FAST_RESUME and FAST_REPORT are Kernel-Power 42, 107 and Power-Troubleshooter 1 whose target state
        # is 6 (shutdown): a Fast Startup shutdown and the start after it, not a sleep (engine.py, _power_tag)
    },
    "signal_labels": {
        "BOOT_OS_START": "OS started (Kernel-General 12)",
        "BOOT_LOG_START": "Event log started (6005)",
        "BOOT_OS_VERSION": "OS version at boot (6009)",
        "BOOT_TYPE": "Boot type (Kernel-Boot 27)",
        "SHUTDOWN_REQUEST": "Shutdown requested (User32 1074)",
        "OS_STOP": "OS stopped (Kernel-General 13)",
        "LOG_STOP": "Event log stopped (6006)",
        "KP_SHUTDOWN_INIT": "Kernel shutdown initiated (Kernel-Power 109)",
        "USER_LOGOFF": "User logoff (Winlogon 7002)",
        "KP_UNEXPECTED": "Unclean shutdown reported (Kernel-Power 41)",
        "UNEXPECTED_PREV": "Previous shutdown unexpected (6008)",
        "BUGCHECK": "Bugcheck / crash (1001)",
        "SLEEP_ENTER": "Entering sleep (Kernel-Power 42)",
        "SLEEP_RESUME": "Resumed from sleep (Kernel-Power 107)",
        "SLEEP_REPORT": "Sleep/wake report (Power-Troubleshooter 1)",
        "MS_ENTER": "Modern Standby enter (Kernel-Power 506)",
        "MS_EXIT": "Modern Standby exit (Kernel-Power 507)",
        "UPTIME": "Uptime heartbeat (6013)",
        "TIME_CHANGE": "System time changed (Kernel-General 1)",
        "LOG_CLEARED": "Log cleared (104/1102)",
        "BOOT_STATUS": "Last shutdown status (Kernel-Boot 20)",
        "FAST_STOP": "Fast Startup shutdown (Kernel-Power 42)",
        "FAST_RESUME": "Started from Fast Startup (Kernel-Power 107)",
        "FAST_REPORT": "Fast Startup report (Power-Troubleshooter 1)",
        "FAST_FAILED": "Fast Startup failed (Kernel-Boot 29)",
        "HIB_FAILED": "Resume from hibernate failed (Kernel-Boot 16)",
    },

    # ---- confidence: every verdict starts at 100% and loses these points, each with its reason written beside the score
    # (lens/confidence.py has the words). Everything Windows should log is there and nothing contradicts it = 100%
    "confidence": {
        # an orderly stop
        "no_13": 10,                  # 13 or 6006 is missing, the other one was logged
        "no_6006": 10,
        "no_stop_events_ok": 15,      # both are missing, but the next boot says the shutdown completed (Kernel-Boot 20)
        "status_bad": 30,             # they were logged, but Kernel-Boot 20 says the shutdown did not complete
        "only_6008": 20,              # they were logged, but the next boot has a 6008 (and no 41)
        "fast_not_logged": 10,        # a Fast Startup boot, with nothing logged at the shutdown itself
        "fast_not_resumed": 10,       # a Fast Startup shutdown, and the next boot started from scratch
        "no_42_fast": 10,             # the same, and only the next start (41 or Kernel-Boot 29) shows that it was one
        "press_or_hold": 10,          # the button was pressed at the start of a shutdown or sleep: to ask for it, or a hold
        "back_at_once": 20,           # ... and the PC was starting again within a minute
        # restart or shutdown?
        "kind_109_learned": 5,        # from 109, which matched the requests (1074) of this same log
        "kind_109_assumed": 15,       # from 109, with nothing in the log to check it against
        "kind_gap_clear": 30,         # not logged, counted by the time it was off: back within a minute, or off over an hour
        "kind_gap": 15,               # the same, in between: both fit, and it is named as either
        "kind_conflict": 15,          # the request and 109 disagree
        "restart_then_fast": 20,      # a restart was asked for, but the next start was a Fast Startup
        "restart_late": 10,           # a restart was asked for, but the PC came back much later
        # a hard shutdown
        "only_41": 10,                # only 41 reports it, not 6008 as well
        "no_41": 20,                  # 41 is missing, which says how it went off (a crash, the power button, asleep)
        "no_dump": 10,                # Windows could not save crash dumps: a crash would leave no code in event 41
        "crash_no_code": 10,          # it failed to write the dump of a crash (volmgr 161), and 41 has no code: which crash is open
        "no_41_crash": 10,            # ... but the crash report (1001) does
        "only_1001": 20,              # only the crash report shows it
        "only_status": 40,            # only Kernel-Boot 20 says so
        "press_not_long": 10,         # 41 has the time of a button press, and says that it was no long one
        "stopped_first": 15,          # 13 and 6006 were both logged before it
        "status_good": 25,            # Kernel-Boot 20 says the shutdown completed
        "fast_conflict": 25,          # the next start was a Fast Startup, which only follows a completed shutdown
        # any of them
        "log_gap": 20,                # records are missing from the System log around it
        "log_gap_hard": 25,           # the same, when Windows reports the hard shutdown itself: how it went off is less sure
        "system_ends_early": 20,      # the System log does not reach the end of the session
        "boot_not_logged": 10,        # the start itself was not logged: only what comes right after one shows it
        "uptime_differs": 20,         # Windows' uptime counter (6013) says there was no start here
        # sleep
        "sleep_entry_missing": 10,    # its start was not logged, but the wake report gives the time
        "sleep_start_unknown": 40,    # its start was not logged at all
        "wake_missing": 10,           # its wake was not logged, but the wake report gives the time
        "wake_guessed": 30,           # neither was logged: the PC was simply logging again later
        "never_woke": 20,             # no wake at all: the next thing logged is a fresh start
        "wake_before_next": 30,       # no wake before the next sleep, or before the shutdown that followed
        "clock_moved": 20,            # the times don't fit: the clock was changed meanwhile
    },
    "weights": {
        # "what triggered it?" (software) - same 0..1 scale, capped at 1.0
        "software": {
            "initiator": 0.70,          # 1074 names the process that asked for the shutdown / restart
            "reason_agrees": 0.15,      # its reason code points the same way as the process
            "supporting_events": 0.15,  # e.g. Windows Update / installer events before it
            "restart_logged": 0.60,     # no 1074, but an installer / update / service logged that it restarts the PC
            "restart_pending": 0.35,    # no 1074, but an update or install was waiting for a restart
            "critical_crash": 0.50,     # a system process (csrss, lsass, ...) crashed before a hard shutdown
            "critical_bugcheck": 0.20,  # ... and the crash code is the one Windows uses for that
            "work_in_progress": 0.40,   # an update / install was still running when it went down
            "memory": 0.45,             # the PC had run low on memory (event 2004)
            "leak": 0.30,               # Windows had reported a memory leak in an app (RADAR)
            "hang": 0.35,               # apps or services hung right before a hang / forced power-off
            "driver": 0.30,             # display driver stopped responding before it
            "kernel": 0.30,             # Windows had written a dump of a problem in its kernel, and gone on
            "battery": 0.60,            # Windows logged a critically low battery, or that it was too hot, before it
                                        # went off
            "crash": 0.25,              # an ordinary app crashed before it
            "drive_conflict": 0.15,     # drive also had problems: the software events may only be a symptom
        },
    },

    # ---- storage events: [provider (case-insensitive), event id or "*", label, state, (label when logged as information)]
    # state precedence: missing > reset > error > slow > warning > info. An event ID Windows also logs as Information for
    # normal activity has a fifth item: logged at that level it is the drive's normal activity, not a problem.
    "storage_events": [
        ["disk", 7, "Bad block", "error"],
        ["disk", 11, "Controller error", "error"],
        ["disk", 51, "Paging I/O error", "error"],
        ["disk", 52, "Predicted failure (SMART)", "error"],
        ["disk", 153, "I/O retried", "slow"],
        ["disk", 154, "I/O failed (hardware error)", "error"],
        ["disk", 157, "Disk surprise removed", "missing"],
        ["disk", 158, "Duplicate disk ID", "info"],      # two disks with the same identifiers: Microsoft says that it has no impact
        ["disk", "*", "disk", "auto"],
        ["Microsoft-Windows-Disk", "*", "Microsoft-Windows-Disk", "auto"],
        ["Microsoft-Windows-DiskDiagnostic", 1, "Predicted failure (SMART)", "error"],
        ["stornvme", 11, "NVMe controller error", "error"],
        ["stornvme", 129, "Reset to device", "reset"],
        ["storahci", 129, "Reset to device", "reset"],
        ["iaStorAC", 129, "Reset to device (Intel RST)", "reset"],
        ["iaStorA", 129, "Reset to device (Intel RST)", "reset"],
        ["iaStorVD", 129, "Reset to device (Intel VMD)", "reset"],
        ["Microsoft-Windows-Ntfs", 55, "File system corruption", "error"],
        ["Ntfs", 55, "File system corruption", "error"],
        ["Microsoft-Windows-Ntfs", 98, "Volume needs repair", "error", "Volume checked - healthy"],
        ["Microsoft-Windows-Ntfs", 140, "Failed to flush log", "error"],
        ["Microsoft-Windows-Ntfs", 50, "Delayed write failed", "error"],
        ["Microsoft-Windows-WHEA-Logger", 17, "Corrected PCIe error", "warning"],
        ["Microsoft-Windows-WHEA-Logger", 18, "Fatal hardware error", "error"],
        ["Microsoft-Windows-WHEA-Logger", 19, "Corrected hardware error", "warning"],
        ["Microsoft-Windows-WHEA-Logger", 47, "Corrected memory error", "warning"],
        ["Microsoft-Windows-WHEA-Logger", 1, "WHEA hardware error", "error"],
        ["Microsoft-Windows-WHEA-Logger", 16, "Fatal PCIe error", "error"],
        ["Microsoft-Windows-WHEA-Logger", 46, "Fatal memory error", "error"],
        ["Microsoft-Windows-WHEA-Logger", 48, "Fatal memory error", "error"],
        ["Microsoft-Windows-WHEA-Logger", 49, "Corrected memory error", "warning"],
        # its other numbers: Windows' text is "A fatal hardware error has occurred." or "A corrected hardware error has occurred."
        *(["Microsoft-Windows-WHEA-Logger", eid, "Fatal hardware error", "error"] for eid in (20, 22, 24, 26, 29, 40, 42, 44)),
        *(["Microsoft-Windows-WHEA-Logger", eid, "Corrected hardware error", "warning"] for eid in (2, 21, 23, 25, 27, 28, 41, 43, 45)),
        ["Microsoft-Windows-Partition", 1006, "Disk inventory", "info"],
        ["Microsoft-Windows-StorPort", "*", "Storport event", "auto"],
    ],
    # any other provider whose name contains one of these is treated as storage, at every level: its Information
    # events are the drive's normal activity. Not "disk": Windows' Virtual Disk Service and others have it in their name too
    "storage_provider_hints": ["stornvme", "storahci", "storport", "nvme", "iastor"],
    # a driver that none of these names is a storage driver all the same where its warning or error is about a storage port: Windows
    # puts the device first in a driver's own entry ("Reset to device, \Device\RaidPort0, was issued."). AMD's rcraid and amdsata and
    # Intel's iaVROC log that way. Named here by Windows' general codes for such entries; any other ID goes by its number and its level
    "storage_driver_events": [[7, "Bad block", "error"], [9, "Device did not respond", "error"], [11, "Controller error", "error"],
                              [15, "Device not ready", "auto"], [129, "Reset to device", "reset"]],
    # ... but not these: they drive USB drives, network drives and virtual disks, never the PC's own SSD
    "storage_driver_others": ["uaspstor", "usbstor", "iscsiprt", "vhdmp", "storvsc", "spaceport"],
    # providers that describe the platform (CPU / PCIe / memory) rather than the drive itself:
    # on their own they are hardware errors before it, never drive errors
    "platform_provider_hints": ["whea"],
    # further crash (bugcheck) codes to hold against the drive: {"0x154": "why"}. The ones whose page at Microsoft names the
    # disk or the storage driver are in lens/codes.py
    "storage_bugchecks": {},

    # Windows' own names for the crash codes (lens/bugchecks.py)
    "bugcheck_names": {f"0x{code:X}": name for code, name in bugchecks.NAMES.items()},

    # ---- which drive an event belongs to -------------------------------------
    # Vendor rules, first match wins:
    #   names   - regex searched in every value of the event (case-insensitive)
    #   pci     - PCI vendor IDs, matched as VEN_xxxx in device paths (e.g. WHEA PrimaryDeviceName)
    #   models  - regex on model / product fields only (part numbers without the vendor name)
    # Intel and AMD have no PCI ID here on purpose: their IDs also name the CPU's own PCIe root ports.
    "drive_vendors": [
        ["Samsung", {"names": [r"\bsamsung\b"], "pci": ["144D"], "models": [r"(?<![A-Za-z0-9])MZ[-_]?[0-9A-Z]{6,}"]}],
        ["Western Digital", {"names": [r"\bwdc\b", r"\bwestern digital\b", r"\bsandisk\b", r"\bwd[_ ](black|blue|green|red)\b"],
                             "pci": ["15B7", "1B96"], "models": []}],
        ["SK hynix", {"names": [r"\bsk ?hynix\b", r"\bhynix\b"], "pci": ["1C5C"], "models": [r"(?<![A-Za-z0-9])HF[SM][0-9]{3}"]}],
        ["Kioxia / Toshiba", {"names": [r"\bkioxia\b", r"\btoshiba\b"], "pci": ["1E0F", "1179"], "models": []}],
        ["Micron / Crucial", {"names": [r"\bmicron\b", r"\bcrucial\b"], "pci": ["1344"],
                              "models": [r"(?<![A-Za-z0-9])MTFD[A-Z0-9]{4,}"]}],
        ["Intel / Solidigm", {"names": [r"\bintel\b", r"\bsolidigm\b"], "pci": ["025E"], "models": []}],
        ["Seagate", {"names": [r"\bseagate\b"], "pci": ["1BB1"], "models": []}],
        ["Kingston", {"names": [r"\bkingston\b"], "pci": ["2646"], "models": []}],
        ["Phison", {"names": [r"\bphison\b"], "pci": ["1987"], "models": []}],
        ["Silicon Motion", {"names": [r"\bsilicon motion\b"], "pci": ["126F"], "models": []}],
        ["ADATA", {"names": [r"\badata\b"], "pci": ["1CC1"], "models": []}],
        ["Lite-On / SSSTC", {"names": [r"\blite-?on\b", r"\bssstc\b"], "pci": ["14A4"], "models": []}],
    ],
    # events on this vendor's drives are highlighted everywhere
    "highlight_vendor": "Samsung",

    # ---- software / application events: [provider, event id, label, group, kind]
    # group: app / update / install / service / system
    # kind:  crash, hang, report, done, start, end, fail, restart (waiting for a restart),
    #        reboot (restarts the PC itself), driver, memory, power, battery, heat, slowio (a slow read or write)
    # The engine refines some rows from their data: Windows Error Reporting 1001 by its event name (BlueScreen, APPCRASH,
    # AppHangB1, LiveKernelEvent, RADAR_PRE_LEAK_64 ...), a crash of a critical_processes entry, one because the app's own
    # file could not be read (0xC0000006), and 7031 whose recovery action is "Restart the computer".
    "software_events": [
        ["Application Error", 1000, "Application crashed", "app", "crash"],
        ["Application Error", 1005, "App closed: its file could not be read", "app", "inpage"],
        ["Application Hang", 1002, "Application hung", "app", "hang"],
        [".NET Runtime", 1026, ".NET application crashed", "app", "crash"],
        ["Windows Error Reporting", 1001, "Error report", "app", "report"],
        ["Microsoft-Windows-WindowsUpdateClient", 19, "Update installed", "update", "done"],
        ["Microsoft-Windows-WindowsUpdateClient", 20, "Update failed to install", "update", "fail"],
        ["Microsoft-Windows-WindowsUpdateClient", 21, "Update needs a restart", "update", "restart"],
        ["Microsoft-Windows-WindowsUpdateClient", 22, "Update restart scheduled", "update", "reboot"],
        ["Microsoft-Windows-WindowsUpdateClient", 43, "Update installation started", "update", "start"],
        ["Microsoft-Windows-Servicing", 2, "Windows package installed", "update", "done"],
        ["Microsoft-Windows-Servicing", 4, "Windows package needs a restart", "update", "restart"],
        ["MsiInstaller", 1033, "Software installed", "install", "done"],
        ["MsiInstaller", 1034, "Software removed", "install", "done"],
        ["MsiInstaller", 1035, "Software reconfigured", "install", "done"],
        ["MsiInstaller", 1036, "Software update installed", "install", "done"],
        ["MsiInstaller", 1037, "Software update removed", "install", "done"],
        ["MsiInstaller", 11707, "Installation completed", "install", "done"],
        ["MsiInstaller", 11724, "Removal completed", "install", "done"],
        ["MsiInstaller", 11708, "Installation failed", "install", "fail"],
        ["MsiInstaller", 1038, "Installer needs a restart", "install", "restart"],
        ["MsiInstaller", 1005, "Installer restarted the PC", "install", "reboot"],
        ["MsiInstaller", 1040, "Installer transaction started", "install", "start"],
        ["MsiInstaller", 1042, "Installer transaction ended", "install", "end"],
        ["Service Control Manager", 7031, "Service crashed", "service", "crash"],
        ["Service Control Manager", 7034, "Service crashed", "service", "crash"],
        ["Service Control Manager", 7023, "Service stopped with an error", "service", "crash"],
        ["Service Control Manager", 7024, "Service stopped with an error", "service", "crash"],
        ["Service Control Manager", 7043, "Service held up shutdown", "service", "hang"],
        ["Service Control Manager", 7022, "Service hung on start", "service", "hang"],
        ["Service Control Manager", 7011, "Service timed out", "service", "hang"],
        ["Display", 4101, "Display driver stopped responding", "system", "driver"],
        ["Microsoft-Windows-Resource-Exhaustion-Detector", 2004, "Low on memory", "system", "memory"],
        ["Srv", 2019, "Kernel memory ran out", "system", "memory"],
        ["Srv", 2020, "Kernel memory ran out", "system", "memory"],
        ["ESENT", 507, "Slow disk", "system", "slowio"],
        ["ESENT", 508, "Slow disk", "system", "slowio"],
        ["ESENT", 509, "Slow disk", "system", "slowio"],
        ["ESENT", 510, "Slow disk", "system", "slowio"],
        ["ESENT", 533, "Slow disk", "system", "slowio"],
        ["Microsoft-Windows-Kernel-Power", 105, "Power source changed", "system", "power"],
        ["Microsoft-Windows-Kernel-Power", 524, "Battery critically low", "system", "battery"],
        ["Microsoft-Windows-Kernel-Power", 86, "Shut down: too hot", "system", "heat"],
        ["Microsoft-Windows-Kernel-Power", 88, "Hibernated: too hot", "system", "heat"],
        ["Microsoft-Windows-Kernel-Power", 142, "Reset by the hardware watchdog", "system", "watchdog"],
    ],
    # a crash of one of these makes Windows crash (0xEF / 0xF4) or restart
    "critical_processes": ["csrss.exe", "wininit.exe", "winlogon.exe", "lsass.exe", "smss.exe", "services.exe"],
    "critical_bugchecks": ["0xEF", "0xF4"],
    # who asked for a shutdown / restart: substring of the 1074 process path (lower-case) -> category.
    # First match wins, so specific entries come before generic ones ("setuphost" before "setup").
    "shutdown_initiators": [
        ["trustedinstaller.exe", "update"], ["tiworker.exe", "update"], ["mousocoreworker.exe", "update"],
        ["usoclient.exe", "update"], ["wuauclt.exe", "update"], ["musnotification", "update"],
        ["setuphost.exe", "update"], ["sihclient.exe", "update"], ["windows10upgrade", "update"],
        ["updateassistant", "update"], ["\\$windows.~bt\\", "update"],
        ["\\dell\\", "vendor"], ["dcu-cli", "vendor"], ["supportassist", "vendor"], ["\\lenovo\\", "vendor"],
        ["thininstaller", "vendor"], ["\\hp\\", "vendor"], ["hpsa", "vendor"], ["magician", "vendor"],
        ["firmware", "vendor"], ["bios", "vendor"],
        ["ccmexec.exe", "management"], ["ccmrestart", "management"], ["omadmclient.exe", "management"],
        ["deviceenroller.exe", "management"], ["intunemanagementextension", "management"],
        ["agentexecutor.exe", "management"], ["gpscript.exe", "management"], ["wmiprvse.exe", "management"],
        ["msiexec.exe", "installer"], ["setup", "installer"], ["install", "installer"], ["uninst", "installer"],
        ["shutdown.exe", "script"], ["powershell.exe", "script"], ["pwsh.exe", "script"], ["cmd.exe", "script"],
        ["wscript.exe", "script"], ["cscript.exe", "script"],
        ["services.exe", "service"],
        ["wininit.exe", "system"], ["lsass.exe", "system"], ["csrss.exe", "system"],
        ["explorer.exe", "user"], ["runtimebroker.exe", "user"], ["startmenuexperiencehost.exe", "user"],
        ["shellexperiencehost.exe", "user"], ["shellhost.exe", "user"], ["winlogon.exe", "user"],
        ["logonui.exe", "user"],
    ],
    # whose account a shutdown request ran under (1074 "on behalf of"): Windows' own accounts, in several languages -
    # matched on the whole name, on the part after "\", or on a domain ending in "\". None of them is a person;
    # any other account is a user account (whether it is an administrator is not in these logs)
    "windows_accounts": {
        "system": ["system", "système", "sistema", "systeem", "s-1-5-18"],
        "service": ["local service", "network service", "lokaler dienst", "netzwerkdienst", "service local",
                    "service réseau", "servicio local", "servicio de red", "s-1-5-19", "s-1-5-20",
                    "nt service\\", "iis apppool\\", "window manager\\", "font driver host\\"],
    },

    # ---- timing / thresholds (seconds) ---------------------------------------
    "settings": {
        "boot_cluster_s": 180,        # (no longer used alone: see boot_cluster_max_s)
        "boot_cluster_max_s": 1800,   # boot markers one after another, with no stop / sleep between, up to this
                                      # long after the first = one boot (a slow boot's 6005 can come minutes later)
        "boot_window_s": 900,         # look for 41/6008/1001 this long after boot
        "tail_window_s": 1800,        # look for stop signals this long before last event
        "restart_gap_s": 60,          # nothing says restart or shutdown: back within this = a restart ...
        "shutdown_gap_s": 3600,       # ... off for at least this = a shutdown; in between it is said to be either
        "long_restart_gap_s": 1800,   # 1074 says restart but gap longer -> flag
        "drive_window_s": 60,         # drive window before power-off / sleep and after boot / wake
        "stuck_io_s": 10,             # a request that took the drive this long was stuck: Storport's summaries count them (LENS's own limit)
        "days_before": 7,             # what the drive logged in the days before a failure, and what was installed before the first one,
                                      # is read this far back (LENS's own choice)
        "software_window_s": 900,     # "what triggered it?" reads app / update / service events this long before
        "software_after_s": 600,      # power-off / sleep, and this long after boot / wake
        "software_list_max": 100,     # app / update events stored per list (power cycle before -> this one -> the
                                      # one after), nearest first; the UI loads the rest on request
        "running_lookback_s": 3600,   # an update / install started this recently and never finished = still running
        "pt1_merge_s": 300,           # Power-Troubleshooter 1 merges into a nearby resume
        "unexplained_gap_s": 7200,    # quiet gap inside a session worth flagging
        "time_change_flag_s": 300,    # clock jump bigger than this is flagged
        "review_threshold": 0.85,     # below this (or with a warning) a power cycle is read first by the AI; not shown
        "stale_request_s": 600,       # a request (1074) with nothing of a shutdown after it while the PC runs on this
                                      # long was cancelled or blocked: it did not end the session
        "button_hold_s": 30,          # the power button is held this long at most until the PC is off (4-10 s on most):
                                      # when Windows logs anything later than that, the press did not switch it off
        "back_at_once_s": 60,         # started again this soon after the button was pressed: somebody switched it off
        "uptime_tolerance_s": 180,    # how far a boot may lie from where Windows' uptime counter (6013) puts it
        "compare_window_s": 300,      # Timeline > Compare counts the events this long before power-off and after boot
    },

    # localised words found in 1074 "shutdown type" (param5)
    "restart_words": ["restart", "reboot", "neustart", "neu starten", "redémarr", "redemarr",
                      "reinici", "riavvi", "herstart", "reinicia", "再起動", "重新启动", "重新啟動",
                      "다시 시작", "перезагруз"],
    "poweroff_words": ["power off", "poweroff", "shutdown", "shut down", "herunterfahren",
                       "ausschalten", "arrêt", "arret", "apagar", "apagado", "spegni", "uitschakelen",
                       "シャットダウン", "关机", "關機", "종료", "전원 끄기", "выключ", "завершение"],
    # Kernel-Power 109's ShutdownActionType is read when the request (1074) does not say restart or shutdown. Microsoft
    # does not document its values for 109; they follow Windows' own POWER_ACTION list (5 restart, 6 power off). LENS
    # checks that against the stops of the same log that say it in words; True: taken as certain, without that check
    "trust_109_action": False,
    "expected_channels": {
        "System": "system",
        "Application": "application",
        "Storport": "storport",
    },
}


FOLDER = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))      # where lens_config.json is looked for (lens/data.py)


def load_config(path: str | None = None, learned: bool = True) -> dict:
    """The catalogue, with lens_config.json's changes and - unless learned=False - the event types the AI learned."""
    cfg = copy.deepcopy(DEFAULTS)
    if path is None:
        names = ("lens_config.json", "wela_config.json")   # the second: its name before the rename to LENS
        path = next((os.path.join(FOLDER, n) for n in names if os.path.isfile(os.path.join(FOLDER, n))), None)
    if path and os.path.isfile(path):
        with open(path, "r", encoding="utf-8") as fh:
            user = json.load(fh)
        _merge(cfg, user)
    if learned:
        _add_learned(cfg)
    return cfg


def learned_path() -> str:
    """Event types the AI learned (lens/decision.py): cases/_ai/learned.json."""
    from . import store   # store reads this module: imported when used
    return os.path.join(store.ROOT, "_ai", "learned.json")


# a learned event type's category -> its group among the app / update / service events
LEARNED_GROUPS = {"app": "app", "update": "update", "service": "service", "driver": "system"}


def _add_learned(cfg: dict) -> None:
    """The event types the AI learned, unless an engineer rejected them, added where the rules have nothing for them:
      * always a meaning - the References tab, the ID pop-up and the name of the event in lists;
      * those that count (lens/learning.py: the logs of several PCs back what the AI says, or an engineer does): a drive
        event (from a provider the drive rules do not already read), counted at most as a warning, or an app / update /
        service event, listed and counted but never a trigger on its own.
    Only the times Windows logged it as a warning or an error count (engine.py), and its weight in a verdict comes from
    the ML model, which learns it from engineers' answers."""
    try:
        with open(learned_path(), "r", encoding="utf-8") as fh:
            rows = json.load(fh)
    except (OSError, ValueError):
        return
    from . import reference   # imports nothing of LENS's own
    titled = reference.titles(cfg)
    storage = {(str(p).lower(), str(e)) for p, e, *_ in cfg["storage_events"]}
    wild = {str(p).lower() for p, e, *_ in cfg["storage_events"] if e == "*"}
    hints = [h.lower() for h in cfg["storage_provider_hints"]]
    soft = {(str(p).lower(), int(e)) for p, e, *_ in cfg["software_events"]}
    cfg["learned"] = []
    for r in rows if isinstance(rows, list) else []:
        if not isinstance(r, dict) or r.get("status") == "rejected":
            continue
        try:
            prov, eid = str(r["provider"]), int(r["eid"])
        except (KeyError, TypeError, ValueError):
            continue
        p, title = prov.lower(), str(r.get("title") or f"{prov} {eid}")[:60]
        cfg["learned"].append([prov, eid])
        if (p, eid) not in titled:
            cfg.setdefault("references", []).append([r.get("log") or "s", prov, eid, title, str(r.get("meaning") or "")])
            cfg.setdefault("learned_refs", []).append([p, eid])
        # explained by an earlier LENS, which counted them on the AI's word alone: only those an engineer put back
        backed = r.get("backed") or r.get("reviewed")
        if r.get("status") != "active" or not backed or r.get("severity") not in ("warning", "error", "critical"):
            continue
        if r.get("drive_related") or r.get("category") == "storage":
            if (p, str(eid)) not in storage and p not in wild and not any(h in p for h in hints) and r.get("log") != "p":
                cfg["storage_events"].append([prov, eid, title, "learned"])
        elif r.get("category") in LEARNED_GROUPS and (p, eid) not in soft:
            cfg["software_events"].append([prov, eid, title, LEARNED_GROUPS[r["category"]], "learned"])


def _merge(base: dict, over: dict) -> None:
    for k, v in over.items():
        if isinstance(v, dict) and isinstance(base.get(k), dict):
            _merge(base[k], v)
        else:
            base[k] = v


def crash_code(code: int) -> str:
    """"0x9F DRIVER_POWER_STATE_FAILURE", or the number alone when it has no name here."""
    name = DEFAULTS["bugcheck_names"].get(f"0x{code:X}")
    return f"0x{code:X}" + (f" {name}" if name else "")
