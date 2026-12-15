from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

from crashtrail.events import Event

FIXTURES = Path(__file__).parent / "fixtures"
T0 = datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc)


def ev(provider: str, event_id: int, minutes: float = 0, computer: str = "PC-1", **data: str) -> Event:
    return Event(provider, event_id, T0 + timedelta(minutes=minutes), 0, computer, dict(data))


def xml_event(
    provider: str, event_id: int, when: str = "2026-12-01T12:00:00.1234567Z", data: str = ""
) -> str:
    return (
        '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System>'
        f'<Provider Name="{provider}"/><EventID Qualifiers="32768">{event_id}</EventID>'
        f'<TimeCreated SystemTime="{when}"/><EventRecordID>7</EventRecordID>'
        f"<Computer>PC-1</Computer></System><EventData>{data}</EventData></Event>"
    )
