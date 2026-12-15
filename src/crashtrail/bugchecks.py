"""Names and plain-English meanings of common Windows stop codes.

Names follow Microsoft's bug check code reference
(https://learn.microsoft.com/windows-hardware/drivers/debugger/bug-check-code-reference2).
The "often" notes are the usual first suspects, not a diagnosis: a crash
dump read with WinDbg is the only way to know for sure.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class BugCheck:
    code: int
    name: str
    meaning: str

    @property
    def hex(self) -> str:
        return f"0x{self.code:X}"


_TABLE: tuple[tuple[int, str, str], ...] = (
    (
        0x0A,
        "IRQL_NOT_LESS_OR_EQUAL",
        "A driver or kernel code touched memory it was not allowed to. Often a faulty driver or unstable RAM.",
    ),
    (0x19, "BAD_POOL_HEADER", "Kernel memory bookkeeping was damaged. Often a faulty driver."),
    (
        0x1A,
        "MEMORY_MANAGEMENT",
        "Windows found damaged memory structures. Often unstable or faulty RAM, or memory overclock (XMP/EXPO) settings.",
    ),
    (
        0x1E,
        "KMODE_EXCEPTION_NOT_HANDLED",
        "Kernel code hit an error it could not handle. Often a faulty driver.",
    ),
    (0x24, "NTFS_FILE_SYSTEM", "The NTFS file system driver failed. Often disk errors or a failing drive."),
    (
        0x3B,
        "SYSTEM_SERVICE_EXCEPTION",
        "An error happened while switching into kernel code. Often a faulty driver.",
    ),
    (
        0x50,
        "PAGE_FAULT_IN_NONPAGED_AREA",
        "Kernel code read memory that does not exist. Often a faulty driver or unstable RAM.",
    ),
    (
        0x7A,
        "KERNEL_DATA_INPAGE_ERROR",
        "Kernel data could not be read back from the page file. Often a failing drive, cable or RAM.",
    ),
    (
        0x7B,
        "INACCESSIBLE_BOOT_DEVICE",
        "Windows lost access to the drive it boots from. Often a storage driver or BIOS storage mode change.",
    ),
    (
        0x7E,
        "SYSTEM_THREAD_EXCEPTION_NOT_HANDLED",
        "A system thread hit an error it could not handle. Often a faulty driver.",
    ),
    (
        0x7F,
        "UNEXPECTED_KERNEL_MODE_TRAP",
        "The CPU raised a trap the kernel did not expect. Often hardware faults or unstable overclocks.",
    ),
    (
        0x9C,
        "MACHINE_CHECK_EXCEPTION",
        "The CPU reported a fatal hardware error. Often unstable overclocks, heat or failing hardware.",
    ),
    (
        0x9F,
        "DRIVER_POWER_STATE_FAILURE",
        "A driver did not respond while the PC was changing power state (sleep, wake, shutdown).",
    ),
    (
        0xA0,
        "INTERNAL_POWER_ERROR",
        "The power manager hit a fatal error. Often sleep or hibernation problems.",
    ),
    (
        0xBE,
        "ATTEMPTED_WRITE_TO_READONLY_MEMORY",
        "A driver tried to write to read-only memory. Often a faulty driver.",
    ),
    (0xC2, "BAD_POOL_CALLER", "A driver misused kernel memory. Often a faulty driver."),
    (
        0xC4,
        "DRIVER_VERIFIER_DETECTED_VIOLATION",
        "Driver Verifier caught a driver breaking the rules. Only happens with Driver Verifier turned on.",
    ),
    (0xC5, "DRIVER_CORRUPTED_EXPOOL", "A driver damaged kernel memory. Often a faulty driver."),
    (
        0xD1,
        "DRIVER_IRQL_NOT_LESS_OR_EQUAL",
        "A driver touched memory it was not allowed to. The crash dump usually names the driver.",
    ),
    (
        0xE2,
        "MANUALLY_INITIATED_CRASH",
        "Someone forced this crash on purpose, for example with a keyboard shortcut set up for debugging.",
    ),
    (
        0xEA,
        "THREAD_STUCK_IN_DEVICE_DRIVER",
        "A device driver, usually the graphics driver, was stuck waiting for the hardware.",
    ),
    (
        0xED,
        "UNMOUNTABLE_BOOT_VOLUME",
        "Windows could not mount the boot drive. Often file system damage or a failing drive.",
    ),
    (
        0xEF,
        "CRITICAL_PROCESS_DIED",
        "A process Windows cannot run without stopped. Often damaged system files, a failing drive, or software that ended a system process.",
    ),
    (
        0xF4,
        "CRITICAL_OBJECT_TERMINATION",
        "A process or thread Windows needs ended. Often a failing drive or damaged system files.",
    ),
    (
        0xF7,
        "DRIVER_OVERRAN_STACK_BUFFER",
        "A driver overflowed a buffer on its stack. Often a faulty driver.",
    ),
    (
        0xFC,
        "ATTEMPTED_EXECUTE_OF_NOEXECUTE_MEMORY",
        "Kernel code tried to run memory marked as data. Often a faulty driver.",
    ),
    (
        0x101,
        "CLOCK_WATCHDOG_TIMEOUT",
        "A CPU core stopped responding. Often unstable CPU overclocks or undervolts, or BIOS issues.",
    ),
    (
        0x109,
        "CRITICAL_STRUCTURE_CORRUPTION",
        "Windows found core kernel code or data changed. Often a faulty driver, failing RAM, or cheat or debugging software.",
    ),
    (
        0x10E,
        "VIDEO_MEMORY_MANAGEMENT_INTERNAL",
        "The graphics memory manager hit a fatal error. Often the graphics driver.",
    ),
    (
        0x113,
        "VIDEO_DXGKRNL_FATAL_ERROR",
        "The DirectX graphics kernel hit a fatal error. Often the graphics driver.",
    ),
    (
        0x116,
        "VIDEO_TDR_FAILURE",
        "The graphics driver stopped responding and could not be reset. Often the graphics driver, an unstable GPU overclock, or GPU heat or power.",
    ),
    (0x117, "VIDEO_TDR_TIMEOUT_DETECTED", "The graphics driver stopped responding."),
    (
        0x119,
        "VIDEO_SCHEDULER_INTERNAL_ERROR",
        "The graphics scheduler found a fatal problem. Often the graphics driver.",
    ),
    (
        0x124,
        "WHEA_UNCORRECTABLE_ERROR",
        "The hardware reported an error it could not correct. Often unstable CPU or RAM overclocks or undervolts, heat, or failing hardware.",
    ),
    (
        0x12B,
        "FAULTY_HARDWARE_CORRUPTED_PAGE",
        "Windows found memory changed by faulty hardware. Often failing RAM.",
    ),
    (
        0x133,
        "DPC_WATCHDOG_VIOLATION",
        "A driver took too long to finish urgent work. Often storage, network or graphics drivers, or SSD firmware.",
    ),
    (
        0x139,
        "KERNEL_SECURITY_CHECK_FAILURE",
        "Kernel code found damaged data in a security-sensitive structure. Often a faulty driver or unstable RAM.",
    ),
    (0x13A, "KERNEL_MODE_HEAP_CORRUPTION", "Kernel heap memory was damaged. Often a faulty driver."),
    (0x144, "BUGCODE_USB3_DRIVER", "The USB 3 driver hit a fatal error. Often a USB device or its driver."),
    (
        0x154,
        "UNEXPECTED_STORE_EXCEPTION",
        "The memory compression store hit an error. Often a failing drive or unstable RAM.",
    ),
    (
        0x1C8,
        "MANUALLY_INITIATED_POWER_BUTTON_HOLD",
        "The power button was held down while Windows was running, and Windows recorded it as a crash.",
    ),
    (
        0xC000021A,
        "STATUS_SYSTEM_PROCESS_TERMINATED",
        "A core Windows process stopped. Often damaged system files or a bad update.",
    ),
    (0xDEADDEAD, "MANUALLY_INITIATED_CRASH1", "Someone forced this crash on purpose, for debugging."),
)

BUGCHECKS: dict[int, BugCheck] = {code: BugCheck(code, name, meaning) for code, name, meaning in _TABLE}


def lookup(code: int) -> BugCheck:
    known = BUGCHECKS.get(code)
    if known:
        return known
    return BugCheck(
        code,
        "UNKNOWN_BUGCHECK",
        "CrashTrail does not know this stop code; search Microsoft's bug check reference for it.",
    )
