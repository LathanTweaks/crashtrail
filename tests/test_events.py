from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

import pytest
from helpers import FIXTURES, xml_event

from crashtrail import events
from crashtrail.events import EventError, parse_time, parse_xml


def test_parse_time_handles_seven_fraction_digits() -> None:
    assert parse_time("2026-12-01T12:00:00.1234567Z") == datetime(
        2026, 12, 1, 12, 0, 0, 123456, tzinfo=timezone.utc
    )
    assert parse_time("2026-12-01T12:00:00Z") == datetime(2026, 12, 1, 12, tzinfo=timezone.utc)
    assert parse_time("2026-12-01T13:00:00.5+01:00") == datetime(
        2026, 12, 1, 12, 0, 0, 500000, tzinfo=timezone.utc
    )


def test_named_unnamed_and_user_data() -> None:
    text = (
        xml_event("Kernel-Power", 41, data='<Data Name="BugcheckCode">292</Data>')
        + xml_event("Display", 4101, data="<Data>nvlddmkm</Data><Data></Data>")
        + xml_event("X", 1).replace(
            "<EventData></EventData>", "<UserData><Thing><Value>5</Value></Thing></UserData>"
        )
    )
    first, second, third = parse_xml(text)
    assert first.number("BugcheckCode") == 292
    assert first.event_id == 41 and first.computer == "PC-1" and first.record == 7
    assert second.get("0") == "nvlddmkm"
    assert third.get("Value") == "5"


def test_number_reads_hex_and_rejects_text() -> None:
    (event,) = parse_xml(xml_event("P", 1, data='<Data Name="a">0x1F</Data><Data Name="b">soon</Data>'))
    assert event.number("a") == 31
    assert event.number("b") is None
    assert event.number("missing") is None


def test_events_are_sorted_oldest_first() -> None:
    text = xml_event("P", 2, "2026-12-02T00:00:00Z") + xml_event("P", 1, "2026-12-01T00:00:00Z")
    assert [e.event_id for e in parse_xml(text)] == [1, 2]


def test_event_viewer_export_with_declaration_and_bom() -> None:
    text = (
        '﻿<?xml version="1.0" encoding="utf-8" standalone="yes"?>\n<Events>' + xml_event("P", 1) + "</Events>"
    )
    assert len(parse_xml(text)) == 1


def test_events_missing_parts_are_skipped() -> None:
    broken = xml_event("P", 1).replace("<EventID", "<Nope").replace("</EventID>", "</Nope>")
    assert len(parse_xml(broken + xml_event("P", 2))) == 1


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("<not-closed>", "not valid event XML"),
        ("<Events></Events>", "no <Event> elements"),
        ('<!DOCTYPE x [<!ENTITY a "b">]><Events/>', "DTD"),
    ],
)
def test_rejects_bad_input(text: str, message: str) -> None:
    with pytest.raises(EventError, match=message):
        parse_xml(text)


def test_read_utf16_file(tmp_path: Path) -> None:
    path = tmp_path / "e.xml"
    path.write_bytes(xml_event("P", 1).encode("utf-16"))
    assert len(events.read(path)) == 1


def test_read_explains_evtx_files(tmp_path: Path) -> None:
    path = tmp_path / "System.evtx"
    path.write_bytes(b"ElfFile\x00" + b"\x00" * 100)
    with pytest.raises(EventError, match="wevtutil qe"):
        events.read(path)


def test_read_refuses_huge_files(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "e.xml"
    path.write_text(xml_event("P", 1))
    monkeypatch.setattr(events, "MAX_BYTES", 10)
    with pytest.raises(EventError, match="larger than"):
        events.read(path)


def test_fixtures_parse() -> None:
    assert len(events.read(FIXTURES / "gaming-pc.xml")) == 28
    assert len(events.read(FIXTURES / "wevtutil-output.xml")) == 4
