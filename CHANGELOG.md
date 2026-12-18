# Changelog

All notable changes to this project are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- Optional `--evidence` in text and Markdown reports shows the source event
  provider, event ID and record number for each listed incident.

### Fixed

- Pair crash evidence with the relevant nearby restart, and keep evidence from
  different computers separate when reading multiple logs.

## [0.1.0] - 2026-12-15

### Added

- `crashtrail` reads this PC's System log (Windows, read-only, through
  `wevtutil`) or event logs exported as XML, on any system.
- Explains blue screens (with the stop code name, meaning, parameters and
  dump file), sudden power loss or hard freezes, forced power-offs, failures
  during sleep or wake, fatal hardware errors, unexpected shutdowns and
  planned restarts. Events about the same restart are joined.
- Counts display driver resets and corrected hardware errors.
- Computer and user names are replaced by placeholders unless `--no-redact`.
- Text, Markdown and JSON output; `--days`, `--no-planned`, `--utc` and
  `--fail-on-crash`.

[Unreleased]: https://github.com/LathanTweaks/crashtrail/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/LathanTweaks/crashtrail/releases/tag/v0.1.0
