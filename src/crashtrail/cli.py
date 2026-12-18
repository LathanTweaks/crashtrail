"""Command line interface."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from datetime import datetime, timedelta, timezone, tzinfo

from . import __version__, events, live
from .analyze import analyze, since
from .redact import Redactor
from .report import json_report, markdown_report, text_report

EXIT_OK, EXIT_FOUND, EXIT_ERROR = 0, 1, 2


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="crashtrail",
        description="Explain why a Windows PC restarted, crashed or shut down, from its event log. "
        "With no files, reads this PC's System log (Windows only, read-only).",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("files", nargs="*", help="event logs exported as XML (Event Viewer or wevtutil)")
    fmt = parser.add_mutually_exclusive_group()
    fmt.add_argument("--json", action="store_true", help="print JSON")
    fmt.add_argument("--markdown", action="store_true", help="print Markdown, ready to paste in a forum")
    parser.add_argument(
        "--days",
        type=int,
        metavar="N",
        help="only look at the last N days (default: 30 for this PC's log, everything for files)",
    )
    parser.add_argument(
        "--evidence",
        action="store_true",
        help="show source event providers, IDs and record numbers in text and Markdown (always in JSON)",
    )
    parser.add_argument("--no-planned", action="store_true", help="leave out planned restarts and shutdowns")
    parser.add_argument("--utc", action="store_true", help="show times in UTC instead of local time")
    parser.add_argument(
        "--no-redact",
        action="store_true",
        help="show computer and user names (they are replaced by placeholders by default)",
    )
    parser.add_argument(
        "--fail-on-crash",
        action="store_true",
        help="exit with code 1 when there was at least one unexpected restart",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    if args.days is not None and args.days < 1:
        sys.stderr.write("crashtrail: error: --days must be 1 or more\n")
        return EXIT_ERROR
    try:
        if args.files:
            found = [e for path in args.files for e in events.read(path)]
            if args.days is not None:
                newest = max((e.time for e in found), default=datetime.now(timezone.utc))
                found = since(found, newest - timedelta(days=args.days))
        else:
            found = live.read_system_log(args.days or 30)
    except (OSError, ValueError, TimeoutError) as exc:
        sys.stderr.write(f"crashtrail: error: {exc}\n")
        return EXIT_ERROR

    analysis = analyze(found)
    redact = Redactor(analysis.events, enabled=not args.no_redact)
    zone: tzinfo | None = timezone.utc if args.utc else None
    include_planned = not args.no_planned
    if args.json:
        sys.stdout.write(json_report(analysis, redact, include_planned))
    elif args.markdown:
        sys.stdout.write(
            markdown_report(analysis, redact, zone, include_planned, show_evidence=args.evidence)
        )
    else:
        sys.stdout.write(text_report(analysis, redact, zone, include_planned, show_evidence=args.evidence))
    return EXIT_FOUND if args.fail_on_crash and analysis.unexpected else EXIT_OK


if __name__ == "__main__":
    raise SystemExit(main())
