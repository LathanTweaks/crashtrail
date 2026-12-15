"""Read this PC's System log with wevtutil (Windows only, read-only)."""

from __future__ import annotations

import shutil
import subprocess
import sys

from .events import Event, EventError, parse_xml

EVENT_IDS = (1, 12, 17, 18, 19, 41, 47, 1001, 1074, 4101, 6005, 6008)


def query(days: int) -> str:
    """The XPath query for the events CrashTrail uses, from the last ``days`` days."""
    ids = " or ".join(f"EventID={i}" for i in EVENT_IDS)
    milliseconds = days * 86_400_000
    return f"*[System[({ids}) and TimeCreated[timediff(@SystemTime) <= {milliseconds}]]]"


def command(days: int) -> list[str]:
    return ["wevtutil", "qe", "System", f"/q:{query(days)}", "/f:xml", "/c:5000"]


def read_system_log(days: int) -> list[Event]:
    if sys.platform != "win32":
        raise EventError(
            "reading this PC's event log only works on Windows; pass an exported XML file instead"
        )
    exe = shutil.which("wevtutil")
    if exe is None:
        raise EventError("wevtutil was not found")
    result = subprocess.run(
        [exe, *command(days)[1:]],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
        timeout=120,
    )
    if result.returncode != 0:
        raise EventError(f"wevtutil failed: {result.stderr.strip() or result.returncode}")
    if not result.stdout.strip():
        return []
    return parse_xml(result.stdout)
