"""Write the synthetic event logs used by the tests and the README.

The events follow the Windows event XML schema and the event data that
Windows writes for each event ID. Every value is made up by this script; none
come from a real PC. The computer is called DESKTOP-EXAMPLE and the user alex.

Run from the repository root:  python tests/fixtures/generate.py
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path
from xml.sax.saxutils import escape, quoteattr

HERE = Path(__file__).parent
NS = "http://schemas.microsoft.com/win/2004/08/events/event"
COMPUTER = "DESKTOP-EXAMPLE"
START = datetime(2026, 11, 20, 18, 0, tzinfo=timezone.utc)

PROVIDERS = {
    "Microsoft-Windows-Kernel-Power": ' Guid="{331c3b3a-2005-44c2-ac5e-77220c37d6b4}"',
    "Microsoft-Windows-Kernel-General": ' Guid="{a68ca8b7-004f-d7b6-a698-07e2de0f1f5d}"',
    "Microsoft-Windows-WHEA-Logger": ' Guid="{c26c4f3c-3f66-4e99-8f8a-39405cfed220}"',
    "Microsoft-Windows-WER-SystemErrorReporting": ' Guid="{abce23e7-de45-4366-8631-84fa6c525952}" EventSourceName="BugCheck"',
    "EventLog": "",
    "User32": ' Guid="{b0aa8734-56f7-41cc-b2f4-de228e98b946}" EventSourceName="User32"',
    "Display": "",
}


class Log:
    def __init__(self) -> None:
        self.parts: list[str] = []
        self.record = 1000

    def add(self, provider: str, event_id: int, when: datetime, data: list[tuple[str | None, str]]) -> None:
        self.record += 1
        stamp = when.strftime("%Y-%m-%dT%H:%M:%S.%f") + "0Z"
        items = "".join(
            f"<Data Name={quoteattr(name)}>{escape(value)}</Data>"
            if name
            else f"<Data>{escape(value)}</Data>"
            for name, value in data
        )
        self.parts.append(
            f'<Event xmlns="{NS}"><System><Provider Name="{provider}"{PROVIDERS[provider]}/>'
            f"<EventID>{event_id}</EventID><Version>0</Version><Level>2</Level><Task>0</Task>"
            f"<Opcode>0</Opcode><Keywords>0x80000000000000</Keywords>"
            f'<TimeCreated SystemTime="{stamp}"/><EventRecordID>{self.record}</EventRecordID>'
            f'<Correlation/><Execution ProcessID="4" ThreadID="8"/><Channel>System</Channel>'
            f'<Computer>{COMPUTER}</Computer><Security UserID="S-1-5-18"/></System>'
            f"<EventData>{items}</EventData></Event>"
        )

    def boot(self, when: datetime) -> None:
        self.add("EventLog", 6005, when, [(None, "")])
        self.add(
            "Microsoft-Windows-Kernel-General",
            12,
            when - timedelta(seconds=20),
            [("MajorVersion", "10"), ("MinorVersion", "0"), ("BuildVersion", "26100")],
        )

    def kernel_power_41(
        self,
        when: datetime,
        code: int = 0,
        button: int = 0,
        sleep: int = 0,
        params: tuple[int, ...] = (0, 0, 0, 0),
    ) -> None:
        data: list[tuple[str | None, str]] = [("BugcheckCode", str(code))]
        data += [(f"BugcheckParameter{i}", f"0x{p:x}") for i, p in enumerate(params, start=1)]
        data += [
            ("SleepInProgress", str(sleep)),
            ("PowerButtonTimestamp", str(button)),
            ("BootAppStatus", "0"),
            ("Checkpoint", "0"),
            ("ConnectedStandbyInProgress", "false"),
            ("SystemSleepTransitionsToOn", "0"),
            ("CsEntryScenarioInstanceId", "0"),
            ("BugcheckInfoFromEFI", "false"),
            ("CheckpointStatus", "0"),
        ]
        self.add("Microsoft-Windows-Kernel-Power", 41, when, data)

    def write(self, name: str, wrapped: bool) -> None:
        body = "\r\n".join(self.parts)
        if wrapped:
            text = f'<?xml version="1.0" encoding="utf-8" standalone="yes"?>\r\n<Events>\r\n{body}\r\n</Events>\r\n'
        else:
            text = body + "\r\n"
        (HERE / name).write_bytes(text.encode("utf-8"))


def gaming_pc() -> None:
    """Three weeks of a gaming PC with an unstable overclock and a weak power supply."""
    log = Log()
    t = START
    log.boot(t)
    for day in range(3):
        log.add("Display", 4101, t + timedelta(days=day, hours=2), [(None, "nvlddmkm"), (None, "")])
    log.add(
        "Microsoft-Windows-WHEA-Logger",
        19,
        t + timedelta(days=1, hours=3),
        [("ErrorSource", "1"), ("ApicId", "6")],
    )
    log.add(
        "Microsoft-Windows-WHEA-Logger",
        19,
        t + timedelta(days=2, hours=3),
        [("ErrorSource", "1"), ("ApicId", "6")],
    )

    # Blue screen: WHEA_UNCORRECTABLE_ERROR, with the crash report and the hardware record.
    crash = t + timedelta(days=4, hours=1)
    log.boot(crash)
    log.kernel_power_41(crash, code=292, params=(0, 0xFFFFB50D1E5A4028, 0xBE000000, 0x800400))
    log.add(
        "Microsoft-Windows-WHEA-Logger",
        18,
        crash + timedelta(seconds=40),
        [("ErrorSource", "3"), ("ApicId", "6"), ("MCABank", "5")],
    )
    log.add(
        "Microsoft-Windows-WER-SystemErrorReporting",
        1001,
        crash + timedelta(minutes=2),
        [
            (
                "param1",
                "0x00000124 (0x0000000000000000, 0xffffb50d1e5a4028, 0x00000000be000000, 0x0000000000800400)",
            ),
            ("param2", "C:\\WINDOWS\\Minidump\\112426-8546-01.dmp"),
            ("param3", "8c2b6e1a-0000-0000-0000-000000000000"),
        ],
    )

    # Planned restart by Windows Update.
    update = t + timedelta(days=7, hours=3)
    log.add(
        "User32",
        1074,
        update,
        [
            ("param1", f"C:\\WINDOWS\\servicing\\TrustedInstaller.exe ({COMPUTER})"),
            ("param2", COMPUTER),
            ("param3", "Operating System: Upgrade (Planned)"),
            ("param4", "0x80020003"),
            ("param5", "restart"),
            ("param6", ""),
            ("param7", "NT AUTHORITY\\SYSTEM"),
        ],
    )
    log.boot(update + timedelta(minutes=2))

    # Sudden power loss during a game: no stop code.
    loss = t + timedelta(days=11, hours=2)
    log.boot(loss)
    log.kernel_power_41(loss)
    log.add(
        "EventLog",
        6008,
        loss + timedelta(seconds=5),
        [(None, "8:12:40 PM"), (None, "12/1/2026"), (None, ""), (None, "")],
    )

    # Restart by the user from the Start menu.
    user = t + timedelta(days=14)
    log.add(
        "User32",
        1074,
        user,
        [
            ("param1", f"C:\\WINDOWS\\Explorer.EXE ({COMPUTER})"),
            ("param2", COMPUTER),
            ("param3", "Other (Unplanned)"),
            ("param4", "0x0"),
            ("param5", "restart"),
            ("param6", ""),
            ("param7", f"{COMPUTER}\\alex"),
        ],
    )
    log.boot(user + timedelta(minutes=1))

    # Frozen PC, forced off with the power button.
    frozen = t + timedelta(days=18, hours=4)
    log.boot(frozen)
    log.kernel_power_41(frozen, button=133790123456789)

    # Another blue screen, a driver this time.
    driver = t + timedelta(days=20, hours=5)
    log.boot(driver)
    log.kernel_power_41(driver, code=209, params=(0x28, 0x2, 0x0, 0xFFFFF8012A3B4C5D))
    log.write("gaming-pc.xml", wrapped=True)


def wevtutil_output() -> None:
    """wevtutil output: events with no root element, and a crash report on its own."""
    log = Log()
    t = START + timedelta(days=22)
    log.boot(t)
    log.add(
        "Microsoft-Windows-WER-SystemErrorReporting",
        1001,
        t + timedelta(minutes=1),
        [
            (
                "param1",
                "0x00000133 (0x0000000000000001, 0x0000000000001e00, 0xfffff8057bcfb320, 0x0000000000000000)",
            ),
            ("param2", "C:\\WINDOWS\\MEMORY.DMP"),
            ("param3", "5f1c0000-0000-0000-0000-000000000000"),
        ],
    )
    log.add("Microsoft-Windows-WHEA-Logger", 47, t + timedelta(hours=3), [("ErrorSource", "1")])
    log.write("wevtutil-output.xml", wrapped=False)


if __name__ == "__main__":
    gaming_pc()
    wevtutil_output()
