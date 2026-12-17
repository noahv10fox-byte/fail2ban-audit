# Changelog

All notable changes to this project are documented in this file.

## [0.1.0] - 2026-12-17

### Added

- Parse fail2ban INI-style jail configuration with sections, key/value assignments, comments and malformed lines.
- Detect open `ignoreip` allowlists, dummy ban actions, short ban and find times, permissive retry counts, DNS lookups, polling backends and invalid values.
- Severity levels with `--min-severity` filtering and `--fail-on-findings` for CI use.
- Text and JSON reports.
- CLI entry point `fail2ban-audit`.

[0.1.0]: https://github.com/noahv10fox-byte/fail2ban-audit/releases/tag/v0.1.0
