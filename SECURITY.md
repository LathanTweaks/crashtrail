# Security policy

## Supported versions

Only the latest release receives fixes.

## Reporting a vulnerability

Please report security problems privately through GitHub:
**Security → Report a vulnerability** on this repository
(private vulnerability reporting). Do not open a public issue.

You should get a first reply within 7 days. Once a fix is released, the report
is credited in the changelog unless you ask otherwise.

## What counts as a security bug

CrashTrail reads files that people share on forums, and its reports are meant
to be posted in public, so these are treated as security bugs:

- a crafted file that makes CrashTrail read other files, fetch anything, or
  hang or use huge amounts of memory (files over 200 MB are refused, and XML
  with a DTD or entities is rejected),
- names that the redaction promises to remove appearing in a default report,
- anything that makes CrashTrail change the event log or the system.

## Design

- Files are parsed with Python's standard XML parser after refusing DTDs.
- On Windows, CrashTrail runs one read-only `wevtutil qe` query. A test checks
  that the command never clears, configures or exports a log.
- No network access and no runtime dependencies.
