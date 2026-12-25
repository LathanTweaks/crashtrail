# CrashTrail

[![CI](https://github.com/LathanTweaks/crashtrail/actions/workflows/ci.yml/badge.svg)](https://github.com/LathanTweaks/crashtrail/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

**Why did my PC restart? CrashTrail reads the Windows event log and tells you:
every blue screen with its stop code in plain English, every sudden power loss,
forced power-off and planned restart, with names removed so you can post the
report on a forum.**

The answer to "why did my PC crash" is usually already in Event Viewer, spread
across several logs with names like Kernel-Power 41 and WHEA-Logger 18.
CrashTrail joins the events that belong to the same restart and explains them.

```text
$ crashtrail --utc tests/fixtures/gaming-pc.xml
4 unexpected restarts: 2 blue screens, 2 without a crash report.
Events from 2026-11-20 17:59:40 UTC to 2026-12-10 23:00:00 UTC, 7 boots recorded.
Stop code WHEA_UNCORRECTABLE_ERROR: 1 time.
Stop code DRIVER_IRQL_NOT_LESS_OR_EQUAL: 1 time.
3 display driver resets (nvlddmkm x3).
2 corrected hardware errors (machine check x2). Windows fixed these, but many of them can point to an unstable overclock or failing part.

2026-12-10 23:00:00 UTC  Blue screen: DRIVER_IRQL_NOT_LESS_OR_EQUAL (0xD1)
    A driver touched memory it was not allowed to. The crash dump usually names the driver.
    Parameters: 0x28, 0x2, 0x0, 0xFFFFF8012A3B4C5D
2026-12-08 22:00:00 UTC  Power button held
    The power button was held to force the PC off. Usually this means the PC had frozen.
2026-12-04 18:00:00 UTC  Planned restart by the user, from the Start menu
    Requested by C:\WINDOWS\Explorer.EXE ([computer]) for [computer]\[user]. Reason: Other (Unplanned).
2026-12-01 20:00:00 UTC  Sudden power loss or hard freeze
    Windows restarted without shutting down and no crash was recorded. The PC lost power or froze and was reset. Common causes: a power cut, the power supply, overheating protection, or an unstable overclock or undervolt.
2026-11-27 21:00:00 UTC  Planned restart by Windows Update
    Requested by C:\WINDOWS\servicing\TrustedInstaller.exe ([computer]) for NT AUTHORITY\SYSTEM. Reason: Operating System: Upgrade (Planned).
2026-11-24 19:00:00 UTC  Blue screen: WHEA_UNCORRECTABLE_ERROR (0x124)
    The hardware reported an error it could not correct. Often unstable CPU or RAM overclocks or undervolts, heat, or failing hardware. The hardware also recorded a fatal error for this restart (WHEA-Logger event 18).
    Parameters: 0x0, 0xFFFFB50D1E5A4028, 0xBE000000, 0x800400
    Crash dump: C:\WINDOWS\Minidump\112426-8546-01.dmp
```

That output comes from [`tests/fixtures/gaming-pc.xml`](tests/fixtures/gaming-pc.xml),
a made-up log written by [`generate.py`](tests/fixtures/generate.py).

## What it finds

- **Blue screens**, with the stop code name, what it usually means, its
  parameters and the crash dump file.
- **Sudden power loss or hard freezes**: Windows restarted and no crash was recorded.
- **Forced power-offs** (power button held) and **failures during sleep or wake**.
- **Fatal hardware errors** (WHEA), joined to the restart they caused.
- **Planned restarts**: Windows Update, the Start menu, or another program, with the reason.
- **Display driver resets** and **corrected hardware errors**, counted in the summary.

The events and how they are combined are listed in [docs/events.md](docs/events.md).

## Desktop app (no terminal for daily use)

On Windows, install Python 3.10+ with Tcl/Tk support, then use GitHub’s **Code → Download ZIP** button, extract it and double-click `CrashTrail.pyw`. The app runs directly from the extracted folder; it needs no account, internet connection or extra Python packages. If Windows asks how to open it, choose Python's windowed launcher (`pythonw.exe`).

If you installed the package, launch `crashtrail-gui` (the Windows `crashtrail-gui.exe` launcher in your Python Scripts or pipx bin directory can also be opened from File Explorer and given a desktop shortcut). On Linux, install your distribution's Tk support (often `python3-tk`).

Choose **Open event logs** for one or more exported XML logs or **Scan this PC** on Windows. Use the time range and planned restart options for your next scan; the timeline includes event evidence. The scan runs in the background; the window stays responsive. Copy the report or save it as text, Markdown or JSON. Computer and user names are redacted in the GUI, just as with the default CLI. No report is uploaded. The original command-line interface remains available for scripts.

## Install

CrashTrail needs Python 3.10 or newer and has no dependencies.

```bash
pipx install git+https://github.com/LathanTweaks/crashtrail
```

## Use

On the PC that crashed (Windows):

```bash
crashtrail                    # the last 30 days of this PC's System log
crashtrail --days 90          # further back
crashtrail --markdown         # a table to paste into a forum, Reddit or Discord
crashtrail --json             # for scripts
```

This runs `wevtutil qe System` with a read-only query and changes nothing.

On any system, with a log exported from Event Viewer (**Windows Logs →
System → Save All Events As…**, type **XML**) or saved with
`wevtutil qe System /f:xml > system.xml`:

```bash
crashtrail system.xml
```

Binary `.evtx` files are not read directly. On Windows, convert one with
`wevtutil qe System.evtx /lf:true /f:xml > system.xml`.

### Verify a finding

Add `--evidence` when a helper needs to see which System log records support
each incident. For example, try this from a checkout:

```bash
crashtrail --utc --evidence tests/fixtures/gaming-pc.xml
```

The WHEA crash lists `Microsoft-Windows-WHEA-Logger 18 (record 1011)`
alongside the other events from that reboot. The provider and event ID identify
the event type; the record number identifies that specific entry in the source
log. In Event Viewer, open an event’s **Details → XML View** to match its
`EventRecordID`. Record numbers are local to each source log. The example
above uses a synthetic fixture, not a personal log.

This also works with `--markdown`. JSON already includes the same evidence
in each incident’s `events` array.

### Options

| Option | Effect |
|---|---|
| `--days N` | Only the last N days (for files: before the newest event) |
| `--evidence` | Include source event providers, IDs and record numbers in text and Markdown |
| `--no-planned` | Leave out planned restarts and shutdowns |
| `--utc` | Show times in UTC instead of local time |
| `--no-redact` | Show computer and user names |
| `--fail-on-crash` | Exit with code 1 when there was an unexpected restart |

Exit codes: 0 done, 1 unexpected restart found (with `--fail-on-crash`),
2 a file or the log could not be read.

## Privacy

By default the computer name, the account that asked for a restart, and the
user folder in paths (`C:\Users\name\...`) are replaced by `[computer]` and
`[user]`. Crash dump paths and driver names are kept, because helpers need
them. CrashTrail never sends anything anywhere. Read the report before you post it.

## Limits

- Only the System log is read. App crashes and `LiveKernelEvent` reports in
  the Application log are not covered yet ([roadmap](ROADMAP.md)).
- The stop code meanings name common causes. The crash dump, opened in WinDbg,
  is the only way to see which driver or part actually failed.
- Windows only writes what it can. After a hard power loss there is often no
  more evidence than "Windows restarted unexpectedly".
- CrashTrail reads event IDs and data fields, not the message text, so the
  language of Windows should not matter. This has not been tested yet.

## What has been tested

| Area | Status |
|---|---|
| Parser, analysis, redaction and CLI: 49 tests on Python 3.10–3.13, Linux and Windows | VERIFIED in CI |
| Event XML in both shapes (Event Viewer export, wevtutil output), UTF-8 and UTF-16 | VERIFIED with made-up events built from the Windows event schema |
| Live mode with a simulated `wevtutil` | VERIFIED |
| Live mode against a real System log | VERIFIED in CI on GitHub's Windows runner (`test_live_reads_the_system_log`) |
| Logs exported from a real PC that crashed | UNVERIFIED |
| macOS | UNVERIFIED (not in CI) |

If CrashTrail misreads your log, please open an issue with the `--json`
output (names are already removed).

## Related projects

Small tools with the same goal exist, for example
[wtf-restarted](https://github.com/djdarcy/wtf-restarted) and
[whyreboot](https://github.com/angch/whyreboot). CrashTrail focuses on reports
that are safe to share, on exported logs that can be read on any system, and on
joining the events of one restart into one explanation. NirSoft's
BlueScreenView reads crash dumps, which CrashTrail does not.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Security problems: [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE)
