# Changelog

## Unreleased

- Report every supported backlog marker on a scanned line instead of silently skipping markers after the first. This also fixes `--check` missing security-relevant work later on the same line.

## 1.0.0

- Added installable `guildmas-digest` CLI and Python module.
- Added naughty-or-nice classification with fixed, privacy-safe reasons.
- Added Markdown and JSON reports with trigger metadata and scan notes.
- Added `.guildmas.toml` exclusions and `--check` quality-gate mode.
- Added read-only pull request, approved review, manual, and weekly automation.
- Added regression tests for privacy, classification, links, bounds, and failures.
