"""Render an analysis as text, Markdown or JSON."""

from __future__ import annotations

import json
from collections import Counter
from datetime import datetime, tzinfo

from . import __version__
from .analyze import Analysis, Incident
from .redact import Redactor

WHEA_NAMES = {17: "PCIe", 19: "machine check", 47: "memory"}


def _time(when: datetime, zone: tzinfo | None) -> str:
    local = when.astimezone(zone)
    return local.strftime("%Y-%m-%d %H:%M:%S %Z").strip()


def _count(n: int, word: str) -> str:
    return f"{n} {word}" + ("" if n == 1 else "s")


def headline(analysis: Analysis) -> str:
    unexpected = analysis.unexpected
    if not analysis.events:
        return "No events found."
    if not unexpected:
        return "No unexpected restarts or crashes."
    kinds = Counter(i.kind for i in unexpected)
    parts = []
    if kinds["blue-screen"]:
        parts.append(_count(kinds["blue-screen"], "blue screen"))
    others = len(unexpected) - kinds["blue-screen"]
    if others:
        parts.append(f"{others} without a crash report")
    return f"{_count(len(unexpected), 'unexpected restart')}: " + ", ".join(parts) + "."


def summary_lines(analysis: Analysis, zone: tzinfo | None) -> list[str]:
    lines = []
    if analysis.start and analysis.end:
        lines.append(
            f"Events from {_time(analysis.start, zone)} to {_time(analysis.end, zone)}, "
            f"{_count(analysis.boots, 'boot')} recorded."
        )
    codes = Counter(i.bugcheck.name for i in analysis.unexpected if i.bugcheck is not None)
    for name, n in codes.most_common():
        lines.append(f"Stop code {name}: {_count(n, 'time')}.")
    if analysis.display_resets:
        drivers = Counter(i.evidence[0].get("0") or "display driver" for i in analysis.display_resets)
        listed = ", ".join(f"{d} x{n}" for d, n in drivers.most_common())
        lines.append(f"{_count(len(analysis.display_resets), 'display driver reset')} ({listed}).")
    if analysis.corrected_hardware_errors:
        total = sum(analysis.corrected_hardware_errors.values())
        listed = ", ".join(
            f"{WHEA_NAMES.get(i, f'event {i}')} x{n}"
            for i, n in sorted(analysis.corrected_hardware_errors.items())
        )
        lines.append(
            f"{_count(total, 'corrected hardware error')} ({listed}). Windows fixed these, but many of "
            "them can point to an unstable overclock or failing part."
        )
    return lines


def _evidence(incident: Incident) -> str:
    return "; ".join(
        f"{event.provider} {event.event_id}" + (f" (record {event.record})" if event.record > 0 else "")
        for event in incident.evidence
    )


def _incident_lines(
    incident: Incident, redact: Redactor, zone: tzinfo | None, *, show_evidence: bool
) -> list[str]:
    lines = [f"{_time(incident.time, zone)}  {redact(incident.title)}", f"    {redact(incident.detail)}"]
    if incident.parameters:
        lines.append(f"    Parameters: {', '.join(incident.parameters)}")
    if incident.dump:
        lines.append(f"    Crash dump: {redact(incident.dump)}")
    if show_evidence and incident.evidence:
        lines.append(f"    Evidence: {_evidence(incident)}.")
    return lines


def _shown(analysis: Analysis, include_planned: bool) -> list[Incident]:
    # Display resets are summarised above; listing each one would drown the restarts.
    return [
        i
        for i in analysis.incidents
        if i.kind != "display-reset" and (include_planned or i.kind != "planned")
    ]


def text_report(
    analysis: Analysis,
    redact: Redactor,
    zone: tzinfo | None,
    include_planned: bool = True,
    *,
    show_evidence: bool = False,
) -> str:
    lines = [headline(analysis), *summary_lines(analysis, zone)]
    shown = _shown(analysis, include_planned)
    if shown:
        lines.append("")
        for incident in reversed(shown):
            lines.extend(_incident_lines(incident, redact, zone, show_evidence=show_evidence))
    return "\n".join(lines) + "\n"


def _cell(text: str) -> str:
    """Escape text for a Markdown table cell, keeping Windows paths readable."""
    return text.replace("\\", "\\\\").replace("|", "\\|").replace("<", "&lt;")


def markdown_report(
    analysis: Analysis,
    redact: Redactor,
    zone: tzinfo | None,
    include_planned: bool = True,
    *,
    show_evidence: bool = False,
) -> str:
    lines = [f"**CrashTrail: {headline(analysis)}**", ""]
    lines += [f"- {_cell(line)}" for line in summary_lines(analysis, zone)]
    shown = _shown(analysis, include_planned)
    if shown:
        lines += ["", "| When | What happened | Details |", "|---|---|---|"]
        for incident in reversed(shown):
            detail = redact(incident.detail)
            if incident.parameters:
                detail += f" Parameters: {', '.join(incident.parameters)}."
            if show_evidence and incident.evidence:
                detail += f" Evidence: {_evidence(incident)}."
            cells = [_time(incident.time, zone), redact(incident.title), detail]
            lines.append("| " + " | ".join(_cell(c) for c in cells) + " |")
    lines += ["", f"<sub>Made with CrashTrail {__version__} from the Windows event log.</sub>"]
    return "\n".join(lines) + "\n"


def json_report(analysis: Analysis, redact: Redactor, include_planned: bool = True) -> str:
    data = {
        "tool": "crashtrail",
        "version": __version__,
        "summary": headline(analysis),
        "start": analysis.start.isoformat() if analysis.start else None,
        "end": analysis.end.isoformat() if analysis.end else None,
        "boots": analysis.boots,
        "unexpected_restarts": len(analysis.unexpected),
        "display_driver_resets": len(analysis.display_resets),
        "corrected_hardware_errors": {
            str(k): v for k, v in sorted(analysis.corrected_hardware_errors.items())
        },
        "incidents": [
            {
                "kind": i.kind,
                "time": i.time.isoformat(),
                "title": redact(i.title),
                "detail": redact(i.detail),
                "stop_code": i.bugcheck.hex if i.bugcheck else None,
                "stop_name": i.bugcheck.name if i.bugcheck else None,
                "parameters": list(i.parameters),
                "dump": redact(i.dump) or None,
                "events": [
                    {"provider": e.provider, "id": e.event_id, "record": e.record} for e in i.evidence
                ],
            }
            for i in analysis.incidents
            if include_planned or i.kind != "planned"
        ],
    }
    return json.dumps(data, indent=2, ensure_ascii=False) + "\n"
