from __future__ import annotations

from helpers import FIXTURES, T0, ev

from crashtrail import events
from crashtrail.analyze import (
    DISPLAY,
    EVENTLOG,
    KERNEL_GENERAL,
    KERNEL_POWER,
    USER32,
    WER_SYSTEM,
    WHEA,
    analyze,
    parse_stop,
    since,
)
from crashtrail.bugchecks import BUGCHECKS, lookup


def kinds(analysis: object) -> list[str]:
    return [i.kind for i in analysis.incidents]  # type: ignore[attr-defined]


def test_bugcheck_table() -> None:
    assert lookup(0x124).name == "WHEA_UNCORRECTABLE_ERROR"
    assert lookup(0x124).hex == "0x124"
    assert lookup(0xC000021A).name == "STATUS_SYSTEM_PROCESS_TERMINATED"
    assert lookup(0x12345).name == "UNKNOWN_BUGCHECK"
    assert all(check.meaning.endswith(".") for check in BUGCHECKS.values())


def test_parse_stop() -> None:
    assert parse_stop("0x0000009f (0x0000000000000003, 0xffffa00f, 0x0, 0x0)") == (
        0x9F,
        ("0x3", "0xFFFFA00F", "0x0", "0x0"),
    )
    assert parse_stop("0x00000133") == (0x133, ())
    assert parse_stop("no code") is None


def test_kernel_power_41_with_stop_code() -> None:
    (incident,) = analyze([ev(KERNEL_POWER, 41, BugcheckCode="209", BugcheckParameter1="0x28")]).incidents
    assert incident.kind == "blue-screen"
    assert incident.title == "Blue screen: DRIVER_IRQL_NOT_LESS_OR_EQUAL (0xD1)"
    assert incident.parameters == ("0x28",)


def test_kernel_power_41_without_stop_code() -> None:
    assert kinds(analyze([ev(KERNEL_POWER, 41, BugcheckCode="0")])) == ["power-loss"]
    assert kinds(analyze([ev(KERNEL_POWER, 41, BugcheckCode="0", PowerButtonTimestamp="1339")])) == [
        "power-button"
    ]
    assert kinds(analyze([ev(KERNEL_POWER, 41, BugcheckCode="0", SleepInProgress="4")])) == ["sleep-failure"]


def test_crash_report_completes_the_restart() -> None:
    analysis = analyze(
        [
            ev(KERNEL_POWER, 41, 0, BugcheckCode="0"),
            ev(
                WER_SYSTEM,
                1001,
                2,
                param1="0x00000124 (0x0, 0x1, 0x2, 0x3)",
                param2="C:\\WINDOWS\\MEMORY.DMP",
            ),
        ]
    )
    (incident,) = analysis.incidents
    assert incident.kind == "blue-screen"
    assert incident.bugcheck is not None and incident.bugcheck.code == 0x124
    assert incident.dump == "C:\\WINDOWS\\MEMORY.DMP"
    assert incident.parameters == ("0x0", "0x1", "0x2", "0x3")
    assert len(incident.evidence) == 2


def test_crash_report_joins_the_most_recent_restart_on_the_same_computer() -> None:
    analysis = analyze(
        [
            ev(KERNEL_POWER, 41, 0, BugcheckCode="0"),
            ev(KERNEL_POWER, 41, 5, BugcheckCode="0"),
            ev(KERNEL_POWER, 41, 6, computer="PC-2", BugcheckCode="0"),
            ev(WER_SYSTEM, 1001, 7, computer="pc-1", param1="0x00000124", param2="MEMORY.DMP"),
        ]
    )
    first, crash, other = analysis.incidents
    assert [first.kind, crash.kind, other.kind] == ["power-loss", "blue-screen", "power-loss"]
    assert crash.dump == "MEMORY.DMP"


def test_fatal_hardware_error_joins_the_closest_restart_on_the_same_computer() -> None:
    analysis = analyze(
        [
            ev(KERNEL_POWER, 41, 0, BugcheckCode="0"),
            ev(KERNEL_POWER, 41, 5, BugcheckCode="0"),
            ev(KERNEL_POWER, 41, 6, computer="PC-2", BugcheckCode="0"),
            ev(WHEA, 18, 7, computer="pc-1"),
        ]
    )
    assert [[e.event_id for e in i.evidence] for i in analysis.incidents] == [[41], [41, 18], [41]]


def test_events_on_other_computers_are_not_suppressed_or_paired() -> None:
    analysis = analyze(
        [
            ev(KERNEL_POWER, 41, 0, BugcheckCode="0"),
            ev(EVENTLOG, 6008, 1, computer="PC-2"),
            ev(WER_SYSTEM, 1001, 2, computer="PC-3", param1="0x00000124"),
            ev(WHEA, 18, 3, computer="PC-4"),
        ]
    )
    assert kinds(analysis) == ["power-loss", "unexpected-shutdown", "blue-screen", "hardware-error"]


def test_crash_report_on_its_own_and_far_from_a_restart() -> None:
    analysis = analyze(
        [
            ev(KERNEL_POWER, 41, 0, BugcheckCode="0"),
            ev("BugCheck", 1001, 120, param1="0x0000003b (0x1)"),
        ]
    )
    assert kinds(analysis) == ["power-loss", "blue-screen"]


def test_unreadable_crash_report_is_ignored() -> None:
    assert analyze([ev(WER_SYSTEM, 1001, param1="nothing here")]).incidents == []


def test_fatal_whea_joins_the_restart_or_stands_alone() -> None:
    joined = analyze([ev(KERNEL_POWER, 41, 0, BugcheckCode="292"), ev(WHEA, 18, 1)])
    assert kinds(joined) == ["blue-screen"]
    assert "WHEA-Logger event 18" in joined.incidents[0].detail
    alone = analyze([ev(WHEA, 18, 0)])
    assert kinds(alone) == ["hardware-error"]


def test_6008_only_when_not_explained_by_41() -> None:
    assert kinds(analyze([ev(KERNEL_POWER, 41, 0, BugcheckCode="0"), ev(EVENTLOG, 6008, 1)])) == [
        "power-loss"
    ]
    assert kinds(analyze([ev(EVENTLOG, 6008, 0)])) == ["unexpected-shutdown"]


def test_planned_restarts() -> None:
    update = ev(USER32, 1074, param1="C:\\WINDOWS\\system32\\MoUsoCoreWorker.exe (PC-1)", param5="restart")
    user = ev(
        USER32, 1074, 5, param1="C:\\WINDOWS\\Explorer.EXE (PC-1)", param5="power off", param7="PC-1\\sam"
    )
    other = ev(
        USER32, 1074, 10, param1="C:\\Tools\\updater.exe (PC-1)", param3="Application: Installation (Planned)"
    )
    titles = [i.title for i in analyze([update, user, other]).incidents]
    assert titles == [
        "Planned restart by Windows Update",
        "Planned power off by the user, from the Start menu",
        "Planned restart by updater.exe",
    ]
    assert not analyze([update]).unexpected


def test_display_resets_and_corrected_errors() -> None:
    analysis = analyze(
        [
            ev(DISPLAY, 4101, 0, **{"0": "amdkmdag"}),
            ev(DISPLAY, 4101, 1),
            ev(WHEA, 19, 2),
            ev(WHEA, 47, 3),
            ev(WHEA, 19, 4),
        ]
    )
    assert [i.title for i in analysis.display_resets] == [
        "Display driver reset (amdkmdag)",
        "Display driver reset (the display driver)",
    ]
    assert analysis.corrected_hardware_errors == {19: 2, 47: 1}
    assert analysis.unexpected == []


def test_boots_count_one_kind_of_start_event() -> None:
    both = [
        ev(EVENTLOG, 6005, 0),
        ev(KERNEL_GENERAL, 12, 0),
        ev(EVENTLOG, 6005, 60),
        ev(KERNEL_GENERAL, 12, 60),
    ]
    assert analyze(both).boots == 2
    assert analyze([ev(KERNEL_GENERAL, 12, 0)]).boots == 1


def test_events_from_other_providers_are_ignored() -> None:
    assert analyze([ev("Someone-Else", 41, BugcheckCode="292"), ev("Other", 4101)]).incidents == []


def test_empty() -> None:
    analysis = analyze([])
    assert analysis.incidents == [] and analysis.start is None and analysis.boots == 0


def test_since() -> None:
    from datetime import timedelta

    found = [ev(EVENTLOG, 6005, 0), ev(EVENTLOG, 6005, 600)]
    assert len(since(found, T0 + timedelta(minutes=1))) == 1


def test_gaming_pc_fixture() -> None:
    analysis = analyze(events.read(FIXTURES / "gaming-pc.xml"))
    assert [i.kind for i in analysis.unexpected] == [
        "blue-screen",
        "power-loss",
        "power-button",
        "blue-screen",
    ]
    assert analysis.boots == 7
    assert len(analysis.display_resets) == 3
    assert analysis.corrected_hardware_errors == {19: 2}
    whea = analysis.unexpected[0]
    assert whea.dump.endswith("112426-8546-01.dmp")
    assert len(whea.evidence) == 3


def test_wevtutil_fixture() -> None:
    analysis = analyze(events.read(FIXTURES / "wevtutil-output.xml"))
    (crash,) = analysis.unexpected
    assert crash.bugcheck is not None and crash.bugcheck.name == "DPC_WATCHDOG_VIOLATION"
    assert crash.dump == "C:\\WINDOWS\\MEMORY.DMP"
