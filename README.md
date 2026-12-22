# Guildmas TODO Digest

A privacy-safe Factory Automation that turns pull requests and weekly schedules into festive **naughty-or-nice repository digests**.

## What it does

- Finds tracked `TODO`, `FIXME`, `HACK`, and `XXX` markers, including multiple markers on the same line.
- Separates security/failure-risk work (**Naughty**) from routine or owner-tagged work (**Nice**).
- Produces Markdown and JSON reports with file/line locations and fixed classification reasons.
- Runs on non-draft pull requests, approved reviews, manual dispatch, and every Monday at 12:00 UTC.
- Uploads report artifacts and publishes the Markdown digest to the GitHub Actions job summary.

It never publishes source excerpts or owner identities. Classification happens in memory, then only bounded metadata is written to the report.

## Install and run

Requires Python 3.11 or newer. There are no runtime dependencies.

```bash
python -m pip install .
guildmas-digest --root /path/to/repo --output-dir reports
```

Or run directly:

```bash
python -m guildmas_digest --root . --output-dir reports
```

Use `--check` to return exit code 1 when Naughty items exist, suitable for an optional quality gate.

## Configuration

Create `.guildmas.toml` in the target repository to add exclusions:

```toml
exclude = ["vendor/**", "generated/**"]
```

Generated directories, dependencies, virtual environments, and local agent memory are excluded by default.

## Automation

The workflow is [`.github/workflows/digest.yml`](.github/workflows/digest.yml). It has `contents: read` only, pins Actions to immutable commits, does not persist checkout credentials, and cannot publish comments or modify repository contents.

It checks out the trusted default-branch scanner separately from the target pull request, so PR changes cannot replace the code being executed. Pull request runs do not execute repository tests or install repository code.

## Safety model

- Standard library only, with no network calls in the scanner.
- Fixed Git argument lists and no shell execution.
- Only tracked UTF-8 text files up to 1 MB are read.
- Absolute paths, traversal, symlinks, hardlinks, excluded directories, and invalid files are skipped.
- Scanning stops at 5,000 files or 200 findings.
- Reports contain no source excerpts, owner identities, credentials, or local memory.
- No secrets, publisher workflow, third-party services, or debug artifact uploads.

See [SECURITY.md](SECURITY.md) for details and residual risks.

## Guildmas submission

On every non-draft pull request and weekly schedule, this Factory Automation builds a redacted holiday naughty-or-nice digest with downloadable Markdown and JSON reports.

- Repository: https://github.com/escaleraalcielo/guildmas-todo-digest
- Runs: https://github.com/escaleraalcielo/guildmas-todo-digest/actions

Share with `#Guildmas`, `@FactoryDevs`, and `@factory`.

## GitHub Actions is disabled

As of 2026-12-22, these workflows are disabled to stay within the free Actions tier, with no paid usage:

- `.github/workflows/digest.yml`

No checks, scheduled jobs, deployments or releases run from them. Run tests and builds locally, and don't wait for CI.
The workflow files are unchanged. To turn them back on:

```sh
gh workflow enable digest.yml -R escaleraalcielo/guildmas-todo-digest
```
