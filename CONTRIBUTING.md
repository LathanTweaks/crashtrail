# Contributing to CrashTrail

Thanks for helping. The most useful contributions are:

1. **Logs CrashTrail misreads.** Open an issue with the `--json` output, which
   already has names removed, and what you expected.
2. **Events it should understand**, with a link to Microsoft's documentation
   or an example of the event's XML (remove names first).
3. **Clearer explanations** of stop codes.

## Set up

```bash
git clone https://github.com/LathanTweaks/crashtrail
cd crashtrail
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -e . pytest ruff mypy
```

## Before you open a pull request

```bash
ruff check .
ruff format --check .
mypy
pytest
```

All of these run in CI, with the tests on Linux, Windows and macOS. On
Windows, one test reads the real System log.

## Guidelines

- Explain results in plain English for someone who is not an IT
  professional. Say "often" for usual causes; never claim a diagnosis the
  event log cannot support.
- New event IDs go in `src/crashtrail/live.py` and `docs/events.md` (a test
  checks they match), with tests.
- Test logs in `tests/fixtures/` are made up by `tests/fixtures/generate.py`.
  Change the script, run it from the repository root, and commit both. A test
  checks that they match. Never commit an event log from a real PC unless it
  is yours and every name is removed.

## Releases

Maintainers bump `__version__` in `src/crashtrail/__init__.py`, move the
changelog entries under the new version, and push a `vX.Y.Z` tag. The release
workflow builds the package and creates the GitHub release.
