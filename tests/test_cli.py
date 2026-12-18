from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest
from helpers import FIXTURES, ev

from crashtrail import __version__, live
from crashtrail.cli import main
from crashtrail.redact import Redactor

GAMING = str(FIXTURES / "gaming-pc.xml")


def run(capsys: pytest.CaptureFixture[str], *args: str) -> tuple[int, str]:
    code = main([*args])
    return code, capsys.readouterr().out


def test_text_report(capsys: pytest.CaptureFixture[str]) -> None:
    code, out = run(capsys, "--utc", GAMING)
    assert code == 0
    assert out.startswith("4 unexpected restarts: 2 blue screens, 2 without a crash report.\n")
    assert "3 display driver resets (nvlddmkm x3)." in out
    assert "2026-11-24 19:00:00 UTC  Blue screen: WHEA_UNCORRECTABLE_ERROR (0x124)" in out
    assert "Crash dump: C:\\WINDOWS\\Minidump\\112426-8546-01.dmp" in out
    # Newest first.
    assert out.index("DRIVER_IRQL") < out.index("WHEA_UNCORRECTABLE_ERROR (0x124)\n")


def test_names_are_redacted_by_default(capsys: pytest.CaptureFixture[str]) -> None:
    _, out = run(capsys, "--utc", GAMING)
    assert "DESKTOP-EXAMPLE" not in out and "alex" not in out
    assert "for [computer]\\[user]" in out
    _, out = run(capsys, "--utc", "--no-redact", GAMING)
    assert "DESKTOP-EXAMPLE\\alex" in out


def test_no_planned(capsys: pytest.CaptureFixture[str]) -> None:
    _, out = run(capsys, "--utc", "--no-planned", GAMING)
    assert "Planned" not in out


def test_markdown(capsys: pytest.CaptureFixture[str]) -> None:
    _, out = run(capsys, "--utc", "--markdown", GAMING)
    assert out.startswith("**CrashTrail: 4 unexpected restarts")
    assert "| 2026-12-08 22:00:00 UTC | Power button held |" in out
    # Backslashes are doubled so Markdown keeps Windows paths and placeholders intact.
    assert "C:\\\\WINDOWS\\\\Explorer.EXE ([computer]) for [computer]\\\\[user]" in out
    assert "DESKTOP-EXAMPLE" not in out


@pytest.mark.parametrize("fmt", [(), ("--markdown",)])
def test_evidence_is_opt_in(capsys: pytest.CaptureFixture[str], fmt: tuple[str, ...]) -> None:
    expected_event = "Microsoft-Windows-WHEA-Logger 18 (record 1011)"
    code, default = run(capsys, *fmt, "--utc", GAMING)
    assert code == 0 and "Evidence:" not in default
    code, annotated = run(capsys, *fmt, "--utc", "--evidence", GAMING)
    assert code == 0 and "Evidence:" in annotated
    assert expected_event in annotated
    assert "DESKTOP-EXAMPLE" not in annotated
    if fmt == ("--markdown",):
        whea_row = next(line for line in annotated.splitlines() if line.startswith("| 2026-11-24"))
        assert expected_event in whea_row


def test_json(capsys: pytest.CaptureFixture[str]) -> None:
    _, out = run(capsys, "--json", GAMING)
    data = json.loads(out)
    assert data["tool"] == "crashtrail" and data["version"] == __version__
    assert data["unexpected_restarts"] == 4
    assert data["display_driver_resets"] == 3
    assert data["corrected_hardware_errors"] == {"19": 2}
    blue = next(i for i in data["incidents"] if i["stop_code"] == "0x124")
    assert blue["stop_name"] == "WHEA_UNCORRECTABLE_ERROR"
    assert {"provider": "Microsoft-Windows-WHEA-Logger", "id": 18, "record": 1011} in blue["events"]
    assert "DESKTOP-EXAMPLE" not in out


def test_days_filters_from_the_newest_event(capsys: pytest.CaptureFixture[str]) -> None:
    _, out = run(capsys, "--utc", "--days", "3", GAMING)
    assert out.startswith("2 unexpected restarts: 1 blue screen, 1 without a crash report.")
    assert "WHEA_UNCORRECTABLE" not in out


def test_several_files_are_combined(capsys: pytest.CaptureFixture[str]) -> None:
    _, out = run(capsys, "--utc", GAMING, str(FIXTURES / "wevtutil-output.xml"))
    assert out.startswith("5 unexpected restarts: 3 blue screens")


def test_fail_on_crash(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["--fail-on-crash", GAMING]) == 1
    capsys.readouterr()


def test_quiet_log(capsys: pytest.CaptureFixture[str], tmp_path: Path) -> None:
    from helpers import xml_event

    path = tmp_path / "quiet.xml"
    path.write_text(xml_event("EventLog", 6005), encoding="utf-8")
    code, out = run(capsys, "--fail-on-crash", str(path))
    assert code == 0
    assert out.startswith("No unexpected restarts or crashes.")


def test_errors_exit_2(capsys: pytest.CaptureFixture[str], tmp_path: Path) -> None:
    assert main([str(tmp_path / "missing.xml")]) == 2
    assert main(["--days", "0", GAMING]) == 2
    bad = tmp_path / "bad.xml"
    bad.write_text("<x>")
    assert main([str(bad)]) == 2
    assert "not valid event XML" in capsys.readouterr().err


@pytest.mark.skipif(sys.platform == "win32", reason="checks the message shown on other systems")
def test_live_needs_windows(capsys: pytest.CaptureFixture[str]) -> None:
    assert main([]) == 2
    assert "only works on Windows" in capsys.readouterr().err


@pytest.mark.skipif(sys.platform != "win32", reason="reads the real System log")
def test_live_reads_the_system_log(capsys: pytest.CaptureFixture[str]) -> None:
    code = main(["--days", "7", "--json"])
    assert code == 0
    data = json.loads(capsys.readouterr().out)
    assert data["tool"] == "crashtrail"


def test_live_query_is_read_only_and_bounded() -> None:
    command = live.command(7)
    assert command[:3] == ["wevtutil", "qe", "System"]
    assert "timediff(@SystemTime) <= 604800000" in command[3]
    assert "EventID=41" in command[3] and "EventID=1001" in command[3]
    assert not any(word in " ".join(command) for word in ("cl ", "clear-log", "sl ", "set-log", "/e:"))


def test_redactor() -> None:
    events = [
        ev("User32", 1074, computer="Gamer-PC.home.lan", param7="GAMER-PC\\Jordan"),
        ev("User32", 1074, param7="NT AUTHORITY\\SYSTEM"),
    ]
    redact = Redactor(events)
    assert redact("Gamer-PC.home.lan and gamer-pc") == "[computer] and [computer]"
    assert redact("C:\\Users\\Jordan\\AppData\\x.exe") == "C:\\Users\\[user]\\AppData\\x.exe"
    assert redact("C:\\Users\\Public\\x") == "C:\\Users\\Public\\x"
    assert redact("NT AUTHORITY\\SYSTEM") == "NT AUTHORITY\\SYSTEM"
    assert redact("Jordanian") == "Jordanian"
    assert Redactor(events, enabled=False)("Jordan") == "Jordan"


def test_module_entry_point() -> None:
    result = subprocess.run(
        [sys.executable, "-m", "crashtrail", "--version"], capture_output=True, text=True, check=True
    )
    assert result.stdout.strip() == f"crashtrail {__version__}"


def test_generated_fixtures_are_up_to_date(tmp_path: Path) -> None:
    script = tmp_path / "generate.py"
    script.write_text((FIXTURES / "generate.py").read_text(encoding="utf-8"), encoding="utf-8")
    subprocess.run([sys.executable, str(script)], check=True, cwd=tmp_path)
    for name in ("gaming-pc.xml", "wevtutil-output.xml"):
        assert (tmp_path / name).read_bytes() == (FIXTURES / name).read_bytes(), name


def _fake_windows(monkeypatch: pytest.MonkeyPatch, stdout: str, returncode: int = 0) -> list[list[str]]:
    calls: list[list[str]] = []

    def fake_run(args: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        calls.append(args)
        return subprocess.CompletedProcess(args, returncode, stdout, "access denied" if returncode else "")

    monkeypatch.setattr(live.sys, "platform", "win32")
    monkeypatch.setattr(live.shutil, "which", lambda name: "C:\\Windows\\System32\\wevtutil.exe")
    monkeypatch.setattr(live.subprocess, "run", fake_run)
    return calls


def test_live_mode_with_wevtutil_output(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    calls = _fake_windows(monkeypatch, (FIXTURES / "wevtutil-output.xml").read_text(encoding="utf-8"))
    code, out = run(capsys, "--utc")
    assert code == 0
    assert out.startswith("1 unexpected restart: 1 blue screen.")
    assert calls[0][0].endswith("wevtutil.exe")
    assert "timediff(@SystemTime) <= 2592000000" in calls[0][3]  # 30 days by default


def test_live_mode_with_no_events(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _fake_windows(monkeypatch, "\r\n")
    _, out = run(capsys)
    assert out.startswith("No events found.")


def test_live_mode_reports_wevtutil_errors(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _fake_windows(monkeypatch, "", returncode=5)
    assert main([]) == 2
    assert "wevtutil failed: access denied" in capsys.readouterr().err
