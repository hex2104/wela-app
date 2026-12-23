"""Why a power cycle's confidence is what it is.

Every verdict starts at 100% and loses points only for a reason that is written beside the score, so the points always add
up to it: 100% means everything Windows logs for this kind of stop is there and nothing contradicts it. How many points
each reason takes is in the catalogue ("confidence"), to be tuned without touching this file; the words are here.

It says how complete and consistent the evidence is. It is a fixed rule, not a probability: the same log always gets the
same score, and two power cycles with the same evidence get the same one.
"""
from __future__ import annotations

import re
from typing import Dict, List, Tuple

FLOOR = 10      # a verdict that was reached at all keeps this much; one that can't be decided has 0

# reason -> (short, for the table; the sentence, for the panel and the reports)
WORDS: Dict[str, Tuple[str, str]] = {
    # ---- an orderly stop
    "no_13": ("Event 13 missing",
              "Event 13 (Windows stopped) is missing. The event log still closed normally (6006)."),
    "no_6006": ("Event 6006 missing",
                "Event 6006 (event log closed) is missing. Windows still logged that it stopped (13)."),
    "no_stop_events": ("End not logged",
                       "Only {seen} shows that it was shutting down. Both stop events (13 and 6006) are missing, and the next boot says "
                       "neither that the shutdown completed (Kernel-Boot 20) nor that it did not (41, 6008): whether it finished is not "
                       "in the log."),
    "no_stop_events_ok": ("13 and 6006 missing",
                          "Both stop events are missing (13 and 6006), but the next boot says the shutdown completed "
                          "(Kernel-Boot 20)."),
    "status_bad": ("Next boot disagrees",
                   "The stop events are there, but the next boot says the last shutdown did not complete (Kernel-Boot 20)."),
    "only_6008": ("6008 after a full stop",
                  "Windows logged a full stop (13 and 6006) and no 41, yet the next boot also logged 6008 (unexpected shutdown)."),
    "fast_not_logged": ("Shutdown itself not logged",
                        "The next start was a Fast Startup, which only follows a completed shutdown, but nothing was logged "
                        "at the shutdown itself."),
    "fast_not_resumed": ("Fast Startup not used",
                         "The next boot did not confirm it: it started Windows from scratch, not from the saved state{why}. So a power "
                         "cut in the last seconds of the shutdown can't be ruled out."),
    "no_42_fast": ("Event 42 missing",
                   "Event 42 (Windows' core saved for Fast Startup) is missing. {seen}"),
    "press_or_hold": ("Pressed or held?",
                      "The power button was pressed just as the {what} began (41). A press asks for that, and holding it switches the PC off: "
                      "this Windows does not log which it was."),
    "back_at_once": ("Back at once",
                     "The PC was starting again {gap} after its last sign of life. One that hung on the way down and was switched off "
                     "looks the same."),
    # ---- restart or shutdown?
    "kind_109_learned": ("No request (1074)",
                         "No request (1074) says restart or shutdown. The kernel's event 109 does, and it matched the request "
                         "in {n} other stops of this log that have both."),
    "kind_109_assumed": ("Type read from 109",
                         "No request (1074) says restart or shutdown. It is read from the kernel's event 109 (action {action}). "
                         "Microsoft does not document that value, so this is an assumption."),
    "kind_gap_clear": ("Restart or not: not logged",
                       "It stopped normally, but nothing logged says restart or shutdown{word}. The PC was back after {gap}, so it is "
                       "counted as {kind}: an assumption."),
    "kind_gap": ("Restart or not: not logged",
                 "It stopped normally, but nothing logged says restart or shutdown{word}. The PC was back after {gap}, which fits "
                 "both. It is counted as a shutdown."),
    "kind_conflict": ("1074 and 109 disagree",
                      "The request (1074) says {said}, but the kernel's event 109 says {other}. The request is taken."),
    "restart_then_fast": ("Asked to restart",
                          "A restart was asked for, but the next start was a Fast Startup, which only follows a shutdown."),
    "restart_gap": ("Records missing",
                    "A restart was asked for, but Windows only started again {gap} later, and {n} records are missing in between: another "
                    "power cycle can lie in there, so how the PC went off last is not in the log."),
    "restart_late": ("Came back late",
                     "A restart was asked for, but Windows only started again {gap} later, far longer than a restart takes."),
    # ---- a hard shutdown
    "only_41": ("Event 6008 missing",
                "Only event 41 reports it. Event 6008, which normally comes with it, is missing."),
    "no_41": ("Event 41 missing",
              "Event 41 is missing. It would say whether Windows crashed, the power button was held, or the PC was asleep, so "
              "that is not in the log."),
    "no_dump": ("No crash dump set up",
                "Windows could not save a crash dump ({seen}), so a crash would have left no code in event 41: whether it crashed is not "
                "in the log."),
    "crash_no_code": ("Crash code not saved",
                      "Windows failed to write a crash dump (volmgr 161), and it only writes one when it crashes. Event 41 has no code, so "
                      "which crash it was is not in the log."),
    "no_41_crash": ("Event 41 missing",
                    "Event 41, which normally reports a crash too, is missing. The crash code comes from the crash report (1001)."),
    "only_1001": ("41 and 6008 missing",
                  "Only the crash report (1001) shows it. Events 41 and 6008, which normally come with it, are missing."),
    "only_status": ("41 and 6008 missing",
                    "Only the next boot's own status shows it (Kernel-Boot 20). Events 41 and 6008 are missing."),
    "nothing_logged": ("Nothing was logged",
                       "Nothing was logged on either side: no stop events before it, and no 41 or 6008 after it, which Windows logs after "
                       "every unclean end. How the PC went off is not in the log."),
    "slept_then_nothing": ("Nothing was logged",
                           "The PC went to sleep, and the next thing in the log is a fresh start, with no wake, no stop events and no 41 "
                           "or 6008. How it went off is not in the log."),
    "only_6008_gap": ("Records missing",
                      "Only 6008 (unexpected shutdown) reports it, and {n} records are missing around this start. Event 41 is not there: it "
                      "would say whether the PC went off hard or only its next Fast Startup failed, which logs a 6008 too."),
    "stopped_gap": ("Records missing",
                    "Windows logged a complete stop, and the next start logged a 41 (unclean shutdown). {n} records are missing around it, so "
                    "that 41 can be about a later stop which is not in the log."),
    "no_41_down": ("Event 41 is missing",
                   "{seen}, and event 41 is missing at the next start. It would say whether the PC went off before Windows had finished, or "
                   "the shutdown was complete and only its next Fast Startup failed."),
    "press_gap": ("Records missing",
                  "The power button was pressed (41), but nothing says that it was held down, and {n} records are missing right before this "
                  "start. Whether the button switched the PC off or it had been shut down is not in the log."),
    "press_not_long": ("Pressed, no hold recorded",
                       "Event 41 gives the time the power button was pressed, but does not confirm that it was held down "
                       "(LongPowerButtonPressDetected is false)."),
    "stopped_first": ("Windows had stopped first",
                      "Windows had already logged a full stop (13 and 6006), so it went wrong at the very last step of powering off."),
    "status_good": ("Next boot disagrees",
                    "The next boot says the last shutdown completed (Kernel-Boot 20), which does not fit."),
    "fast_conflict": ("Fast Startup followed",
                      "The next start was a Fast Startup (Kernel-Boot 27), which only follows a completed shutdown. That does not fit."),
    "fast_unfinished": ("Fast Startup unclear",
                        "It was shutting down with Fast Startup ({seen}). Whether that finished, or the next start could not use it, "
                        "is not in the log."),
    "fast_cut": ("Shut down or switched off?",
                 "It was shutting down with Fast Startup ({seen}), and the power button was pressed only {gap} before the PC started again. "
                 "Whether it was shut down and started again at once, or hung and was switched off, is not in the log."),
    # ---- any of them
    "log_gap": ("Records missing", "{n} records are missing from the System log around this time, so what they said is not known."),
    "log_gap_hard": ("Records missing", "{n} records are missing from the System log around this time, so what they said is not known."),
    "system_ends_early": ("System log incomplete", "The System log does not reach the end of this session."),
    "boot_not_logged": ("Boot not logged",
                        "The start itself is not in the log. It is known only because {seen}."),
    "uptime_differs": ("Uptime counter disagrees",
                       "Windows' own uptime counter (6013) says the PC had already been running for {up}, which does not "
                       "fit a start here."),
    # ---- sleep
    "sleep_entry_missing": ("Sleep start not logged",
                            "The start of this sleep was not logged. Its time comes from Windows' wake report (Power-Troubleshooter 1)."),
    "sleep_start_unknown": ("Sleep start not logged",
                            "The start of this sleep was not logged, so how long it lasted is unknown."),
    "wake_missing": ("Wake not logged",
                     "The wake itself was not logged. Its time comes from Windows' wake report (Power-Troubleshooter 1)."),
    "wake_guessed": ("Wake not logged",
                     "No wake was logged. The PC was logging again after {gap}, so that is taken as the wake."),
    "never_woke": ("Never woke", "No wake was logged. The next thing in the log is a fresh start."),
    "wake_before_next": ("Wake not logged", "No wake was logged before the {next}."),
    "clock_moved": ("Clock changed", "Its start and end don't fit together: the clock was changed in between."),
    # ---- can't be decided
    "log_starts": ("Log starts here", "The log starts at this boot, so how the PC went off before it is not recorded."),
    "gap_hides_it": ("Records missing",
                     "{n} records are missing from the System log exactly here, and nothing else says how the PC went off."),
    "system_missing": ("System log incomplete",
                       "The System log does not cover the end of this session, and nothing else says how the PC went off."),
    "only_logoff": ("Only a logoff logged",
                    "Only a user logoff was logged: no stop events before it, no 41 or 6008 after it."),
    "status_says_good": ("No stop events",
                         "No stop events were logged, but the next boot says the shutdown completed (Kernel-Boot 20). The two "
                         "don't fit together."),
}


class Score:
    """One verdict's points: off() takes them for a reason, undecided() leaves none."""

    def __init__(self, cfg: dict):
        self.points = cfg.get("confidence") or {}
        self.why: List[dict] = []

    @property
    def total(self) -> int:
        return 100 - sum(w["points"] for w in self.why)

    def _add(self, key: str, points: int, v: dict) -> None:
        short, text = WORDS[key]
        self.why.append({"key": key, "points": points, "short": short.format(**v), "text": text.format(**v)})

    def off(self, key: str, **v) -> None:
        """Take this reason's points, never below FLOOR: what is shown always adds up to the score."""
        take = min(int(self.points.get(key, 0)), self.total - FLOOR)
        if take > 0:
            self._add(key, take, v)

    def undecided(self, key: str, **v) -> None:
        """No verdict could be reached: no confidence, and the reason."""
        self.why.clear()
        self._add(key, 100, v)

    def result(self, ok: str) -> dict:
        """What a power cycle carries. ok: what the log does show, said first - all there is to say at 100%, where the table
        names the events of that sentence: "All logged: 1074, 109, 6006, 13"."""
        why = sorted(self.why, key=lambda w: -w["points"])
        more = f" (+{len(why) - 1})" if len(why) > 1 else ""
        ids = ", ".join(re.findall(r"\b\d{1,4}\b", ok))
        return {"confidence": round(self.total / 100, 2), "confidence_ok": ok, "confidence_why": why,
                "confidence_short": why[0]["short"] + more if why else f"All logged: {ids}"}


def explain(it: dict) -> str:
    """The whole reason in one text, for reports and the AI: "90%. Shown by: ... -10: Event 6006 ... is missing." """
    why = it.get("confidence_why")
    if why is None:      # a case analysed before every score had its reasons
        return ""
    ok = it.get("confidence_ok") or ""
    if it.get("type") == "unknown":
        return " ".join(w["text"] for w in why)
    return " ".join([ok] + [f"-{w['points']}: {w['text']}" for w in why]).strip()


def percent(it: dict) -> str:
    """"90%", or a dash when no verdict could be reached."""
    return "—" if it.get("type") == "unknown" else f"{round((it.get('confidence') or 0) * 100)}%"
