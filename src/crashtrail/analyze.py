"""Turn events into incidents: blue screens, power losses, planned restarts and more."""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from .bugchecks import BugCheck, lookup
from .events import Event

KERNEL_POWER = "Microsoft-Windows-Kernel-Power"
KERNEL_GENERAL = "Microsoft-Windows-Kernel-General"
EVENTLOG = "EventLog"
USER32 = "User32"
WER_SYSTEM = "Microsoft-Windows-WER-SystemErrorReporting"
BUGCHECK_SOURCE = "BugCheck"
WHEA = "Microsoft-Windows-WHEA-Logger"
DISPLAY = "Display"

FATAL_WHEA = {1, 18}
CORRECTED_WHEA = {17, 19, 47}

# How far apart events about the same restart can be. The crash report (1001)
# and the hardware error record (WHEA 18) are written after the next boot,
# usually within a few minutes of Kernel-Power 41.
SAME_RESTART = timedelta(minutes=15)

UPDATE_PROCESSES = (
    "trustedinstaller.exe",
    "mousocoreworker.exe",
    "usoclient.exe",
    "wuauclt.exe",
    "musnotification",
)
_STOP = re.compile(r"0x([0-9a-fA-F]+)\s*(?:\(([^)]*)\))?")

KINDS = {
    "blue-screen": "Blue screen",
    "power-loss": "Sudden power loss or hard freeze",
    "power-button": "Power button held",
    "sleep-failure": "Failed during sleep or wake",
    "unexpected-shutdown": "Unexpected shutdown",
    "hardware-error": "Fatal hardware error",
    "planned": "Planned restart or shutdown",
    "display-reset": "Display driver reset",
}
UNEXPECTED = (
    "blue-screen",
    "power-loss",
    "power-button",
    "sleep-failure",
    "unexpected-shutdown",
    "hardware-error",
)


@dataclass
class Incident:
    kind: str
    time: datetime
    title: str
    detail: str
    bugcheck: BugCheck | None = None
    parameters: tuple[str, ...] = ()
    dump: str = ""
    evidence: list[Event] = field(default_factory=list)

    @property
    def unexpected(self) -> bool:
        return self.kind in UNEXPECTED


@dataclass
class Analysis:
    events: list[Event]
    incidents: list[Incident]
    boots: int
    corrected_hardware_errors: Counter[int]
    start: datetime | None
    end: datetime | None

    @property
    def unexpected(self) -> list[Incident]:
        return [i for i in self.incidents if i.unexpected]

    @property
    def display_resets(self) -> list[Incident]:
        return [i for i in self.incidents if i.kind == "display-reset"]


def _is(event: Event, provider: str, *ids: int) -> bool:
    return event.provider == provider and event.event_id in ids


def _is_bugcheck_report(event: Event) -> bool:
    return event.event_id == 1001 and event.provider in (WER_SYSTEM, BUGCHECK_SOURCE)


def parse_stop(text: str) -> tuple[int, tuple[str, ...]] | None:
    """Read ``0x00000124 (0x0, 0xffff..., 0x..., 0x...)`` from a crash report."""
    match = _STOP.search(text)
    if not match:
        return None
    params = []
    for part in (match[2] or "").split(","):
        part = part.strip()
        try:
            params.append(f"0x{int(part, 16):X}")
        except ValueError:
            if part:
                params.append(part)
    return int(match[1], 16), tuple(params)


def _near(a: datetime, b: datetime) -> bool:
    return abs(a - b) <= SAME_RESTART


def _same_computer(restart: Incident, event: Event) -> bool:
    return restart.evidence[0].computer.casefold() == event.computer.casefold()


def _restart_incident(event: Event) -> Incident:
    code = event.number("BugcheckCode") or 0
    if code:
        check = lookup(code)
        params = tuple(
            f"0x{value:X}"
            for name in (
                "BugcheckParameter1",
                "BugcheckParameter2",
                "BugcheckParameter3",
                "BugcheckParameter4",
            )
            if (value := event.number(name)) is not None
        )
        return Incident(
            "blue-screen",
            event.time,
            f"Blue screen: {check.name} ({check.hex})",
            check.meaning,
            bugcheck=check,
            parameters=params,
            evidence=[event],
        )
    if (event.number("PowerButtonTimestamp") or 0) != 0:
        return Incident(
            "power-button",
            event.time,
            KINDS["power-button"],
            "The power button was held to force the PC off. Usually this means the PC had frozen.",
            evidence=[event],
        )
    if (event.number("SleepInProgress") or 0) != 0:
        return Incident(
            "sleep-failure",
            event.time,
            KINDS["sleep-failure"],
            "The PC stopped while going to sleep or waking up, and no crash was recorded. "
            "Often a driver, BIOS or power setting problem with sleep.",
            evidence=[event],
        )
    return Incident(
        "power-loss",
        event.time,
        KINDS["power-loss"],
        "Windows restarted without shutting down and no crash was recorded. The PC lost power or "
        "froze and was reset. Common causes: a power cut, the power supply, overheating protection, "
        "or an unstable overclock or undervolt.",
        evidence=[event],
    )


def _program(process: str) -> str:
    """``C:\\WINDOWS\\Explorer.EXE (PC-NAME)`` -> ``Explorer.EXE``."""
    path = process.split(" (")[0].strip()
    return re.split(r"[\\/]", path)[-1] if path else ""


def _planned(event: Event) -> Incident:
    process = event.get("param1")
    program = _program(process)
    reason = event.get("param3")
    action = (event.get("param5") or "restart").lower()
    comment = event.get("param6")
    account = event.get("param7")
    if any(p in process.lower() for p in UPDATE_PROCESSES):
        who = "Windows Update"
    elif program.lower() == "explorer.exe":
        who = "the user, from the Start menu"
    else:
        who = program or "an unknown program"
    detail = f"Requested by {process or 'an unknown process'}"
    if account:
        detail += f" for {account}"
    if reason:
        detail += f". Reason: {reason}"
    if comment:
        detail += f". Comment: {comment}"
    return Incident("planned", event.time, f"Planned {action} by {who}", detail + ".", evidence=[event])


def analyze(events: Iterable[Event]) -> Analysis:
    ordered = sorted(events, key=lambda e: (e.time, e.record))
    incidents: list[Incident] = []
    corrected: Counter[int] = Counter()
    restarts: list[Incident] = []

    for event in ordered:
        if _is(event, KERNEL_POWER, 41):
            incident = _restart_incident(event)
            restarts.append(incident)
            incidents.append(incident)
        elif _is(event, USER32, 1074):
            incidents.append(_planned(event))
        elif _is(event, DISPLAY, 4101):
            driver = event.get("0") or "the display driver"
            incidents.append(
                Incident(
                    "display-reset",
                    event.time,
                    f"Display driver reset ({driver})",
                    f"{driver} stopped responding and Windows restarted it. The screen goes black "
                    "for a moment and games may crash. Often the graphics driver, an unstable GPU "
                    "overclock, or GPU heat or power.",
                    evidence=[event],
                )
            )
        elif event.provider == WHEA and event.event_id in CORRECTED_WHEA:
            corrected[event.event_id] += 1

    # Both events mark a start of Windows; count one kind so boots are not doubled.
    boots = sum(1 for e in ordered if _is(e, EVENTLOG, 6005)) or sum(
        1 for e in ordered if _is(e, KERNEL_GENERAL, 12)
    )

    # Crash reports (1001) add the stop code and dump file to the restart they
    # belong to, or stand alone when Kernel-Power 41 is missing.
    for event in ordered:
        if not _is_bugcheck_report(event):
            continue
        parsed = parse_stop(event.get("param1") or event.get("0"))
        if parsed is None:
            continue
        code, params = parsed
        check = lookup(code)
        dump = event.get("param2") or event.get("1")
        match = max(
            (
                r
                for r in restarts
                if _same_computer(r, event) and r.time <= event.time and _near(r.time, event.time)
            ),
            key=lambda r: (r.time, r.evidence[0].record),
            default=None,
        )
        if match is None:
            incident = Incident(
                "blue-screen",
                event.time,
                f"Blue screen: {check.name} ({check.hex})",
                check.meaning,
                bugcheck=check,
                parameters=params,
                dump=dump,
                evidence=[event],
            )
            incidents.append(incident)
            restarts.append(incident)
            continue
        if match.kind != "blue-screen" or match.bugcheck is None:
            match.kind = "blue-screen"
            match.title = f"Blue screen: {check.name} ({check.hex})"
            match.detail = check.meaning
            match.bugcheck = check
        match.parameters = match.parameters or params
        match.dump = match.dump or dump
        match.evidence.append(event)

    for event in ordered:
        if event.provider == WHEA and event.event_id in FATAL_WHEA:
            match = min(
                (r for r in restarts if _same_computer(r, event) and _near(r.time, event.time)),
                key=lambda r: (abs(r.time - event.time), r.time > event.time),
                default=None,
            )
            note = "The hardware also recorded a fatal error for this restart (WHEA-Logger event {})."
            if match is not None:
                match.evidence.append(event)
                match.detail += " " + note.format(event.event_id)
                continue
            incidents.append(
                Incident(
                    "hardware-error",
                    event.time,
                    KINDS["hardware-error"],
                    "The CPU, memory or a PCIe device reported an error it could not correct. Often "
                    "unstable overclocks or undervolts, heat, or failing hardware.",
                    evidence=[event],
                )
            )

    for event in ordered:
        if not _is(event, EVENTLOG, 6008):
            continue
        if any(_same_computer(r, event) and _near(r.time, event.time) for r in restarts):
            continue
        incidents.append(
            Incident(
                "unexpected-shutdown",
                event.time,
                KINDS["unexpected-shutdown"],
                "Windows recorded that the previous shutdown was unexpected, with no further details.",
                evidence=[event],
            )
        )

    incidents.sort(key=lambda i: i.time)
    return Analysis(
        events=ordered,
        incidents=incidents,
        boots=boots,
        corrected_hardware_errors=corrected,
        start=ordered[0].time if ordered else None,
        end=ordered[-1].time if ordered else None,
    )


def since(events: Iterable[Event], start: datetime) -> list[Event]:
    return [e for e in events if e.time >= start]
