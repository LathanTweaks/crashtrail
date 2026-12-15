"""Read Windows events from XML.

Two shapes are accepted, and may be mixed:

- the output of ``wevtutil qe System /f:xml``, which is a run of ``<Event>``
  elements with no root element, and
- an Event Viewer export ("Save Selected Events" as XML), which wraps the
  events in an ``<Events>`` element.

Only the parts this tool needs are kept. Nothing in the XML is executed or
fetched: entity declarations are refused, so a crafted file cannot make the
parser read other files or expand into gigabytes.
"""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

MAX_BYTES = 200 * 1024 * 1024
NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"
_FRACTION = re.compile(r"\.(\d+)")


class EventError(ValueError):
    """The input is not Windows event XML that can be read."""


@dataclass(frozen=True)
class Event:
    provider: str
    event_id: int
    time: datetime
    """When the event was logged, in UTC."""
    record: int = 0
    computer: str = ""
    data: dict[str, str] = field(default_factory=dict)
    """Named ``<Data>`` values. Unnamed values are keyed ``"0"``, ``"1"``, ..."""

    def get(self, name: str, default: str = "") -> str:
        return self.data.get(name, default)

    def number(self, name: str) -> int | None:
        text = self.get(name).strip()
        if not text:
            return None
        try:
            return int(text, 16) if text.lower().startswith("0x") else int(text)
        except ValueError:
            return None


def parse_time(text: str) -> datetime:
    """Parse ``SystemTime``, which has up to 7 fraction digits and a ``Z``."""
    text = text.strip().replace("Z", "+00:00")
    text = _FRACTION.sub(lambda m: "." + m[1][:6].ljust(6, "0"), text, count=1)
    when = datetime.fromisoformat(text)
    if when.tzinfo is None:
        when = when.replace(tzinfo=timezone.utc)
    return when.astimezone(timezone.utc)


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _child(element: ET.Element, name: str) -> ET.Element | None:
    for child in element:
        if _local(child.tag) == name:
            return child
    return None


def _event(element: ET.Element) -> Event | None:
    system = _child(element, "System")
    if system is None:
        return None
    provider = _child(system, "Provider")
    event_id = _child(system, "EventID")
    created = _child(system, "TimeCreated")
    if provider is None or event_id is None or created is None:
        return None
    try:
        number = int((event_id.text or "").strip())
        when = parse_time(created.get("SystemTime", ""))
    except ValueError:
        return None
    record = _child(system, "EventRecordID")
    computer = _child(system, "Computer")
    data: dict[str, str] = {}
    for section in ("EventData", "UserData"):
        holder = _child(element, section)
        if holder is None:
            continue
        values = list(holder) if section == "EventData" else [v for c in holder for v in c]
        for index, item in enumerate(values):
            key = item.get("Name") or (_local(item.tag) if section == "UserData" else str(index))
            data[key] = (item.text or "").strip()
    try:
        record_number = int((record.text or "0").strip()) if record is not None else 0
    except ValueError:
        record_number = 0
    return Event(
        provider=provider.get("Name", ""),
        event_id=number,
        time=when,
        record=record_number,
        computer=(computer.text or "").strip() if computer is not None else "",
        data=data,
    )


def parse_xml(text: str) -> list[Event]:
    """Parse event XML and return the events oldest first."""
    if "<!DOCTYPE" in text or "<!ENTITY" in text:
        raise EventError("the file declares a DTD or entities, which event logs never do")
    body = re.sub(r"^\s*<\?xml[^>]*\?>", "", text.lstrip("﻿"))
    try:
        root = ET.fromstring(f"<CrashTrailRoot>{body}</CrashTrailRoot>")
    except ET.ParseError as exc:
        raise EventError(f"not valid event XML ({exc})") from None
    elements = [e for e in root.iter() if _local(e.tag) == "Event"]
    if not elements:
        raise EventError("no <Event> elements found; export the System log as XML")
    events = [ev for ev in (_event(e) for e in elements) if ev is not None]
    events.sort(key=lambda e: (e.time, e.record))
    return events


def decode(raw: bytes) -> str:
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        return raw.decode("utf-16")
    return raw.decode("utf-8-sig", errors="replace")


def read(path: str | Path) -> list[Event]:
    p = Path(path)
    if p.stat().st_size > MAX_BYTES:
        raise EventError(f"{p} is larger than {MAX_BYTES // (1024 * 1024)} MB")
    raw = p.read_bytes()
    if raw.startswith(b"ElfFile"):
        raise EventError(
            f"{p} is a binary .evtx file. On Windows, convert it first: "
            f'wevtutil qe "{p}" /lf:true /f:xml > events.xml'
        )
    return parse_xml(decode(raw))
