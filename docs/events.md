# Events CrashTrail reads

CrashTrail reads these events from the Windows **System** log. Everything else
is ignored. Events are matched by provider and event ID, because the same ID
means different things for different providers.

| Provider | Event ID | What it means | How CrashTrail uses it |
|---|---|---|---|
| Microsoft-Windows-Kernel-Power | 41 | Windows started after it was not shut down cleanly | One unexpected restart. `BugcheckCode` other than 0 means a blue screen; `PowerButtonTimestamp` means the power button was held; `SleepInProgress` means it happened during sleep or wake; otherwise a sudden power loss or hard freeze |
| Microsoft-Windows-WER-SystemErrorReporting (source BugCheck) | 1001 | "The computer has rebooted from a bugcheck" | Adds the stop code, its parameters and the dump file to the latest restart on the same computer logged within 15 minutes before it, or is a blue screen on its own |
| Microsoft-Windows-WHEA-Logger | 18 | Fatal hardware error | Joined to the closest restart on the same computer within 15 minutes, or reported on its own |
| Microsoft-Windows-WHEA-Logger | 1 | Fatal hardware error (older Windows) | Same as 18 |
| Microsoft-Windows-WHEA-Logger | 17, 19, 47 | Corrected hardware error (PCIe, machine check, memory) | Counted in the summary |
| EventLog | 6008 | "The previous system shutdown was unexpected" | An unexpected shutdown, unless a restart on the same computer is within 15 minutes |
| EventLog | 6005 | The event log service started (once per boot) | Counts boots |
| Microsoft-Windows-Kernel-General | 12 | The operating system started | Counts boots when 6005 is missing |
| User32 | 1074 | A program or user asked for a restart or shutdown | A planned restart, with the program, account, reason and comment |
| Display | 4101 | "Display driver stopped responding and has successfully recovered" | Counted per driver in the summary |

## Stop codes

Stop code names and meanings are in
[`src/crashtrail/bugchecks.py`](../src/crashtrail/bugchecks.py). Names follow
Microsoft's [bug check code reference](https://learn.microsoft.com/windows-hardware/drivers/debugger/bug-check-code-reference2).
The meanings name the usual first suspects. They are not a diagnosis: only the
crash dump, opened in WinDbg, can show what actually failed.

## Reading this PC's log

With no files, CrashTrail runs this read-only query (shown for 30 days):

```text
wevtutil qe System /q:"*[System[(EventID=1 or EventID=12 or ... or EventID=6008) and TimeCreated[timediff(@SystemTime) <= 2592000000]]]" /f:xml /c:5000
```

It does not clear, change or export the log.
