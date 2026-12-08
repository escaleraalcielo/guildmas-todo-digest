"""Privacy-safe festive TODO digests for Git repositories."""

from __future__ import annotations

import argparse
import fnmatch
import json
import os
import re
import subprocess
import sys
import tempfile
import tomllib
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

MAX_FILES = 5_000
MAX_ITEMS = 200
MAX_FILE_BYTES = 1_000_000
TEXT_SUFFIXES = frozenset(
    {
        ".py",
        ".pyi",
        ".js",
        ".jsx",
        ".ts",
        ".tsx",
        ".mjs",
        ".cjs",
        ".go",
        ".rs",
        ".java",
        ".kt",
        ".rb",
        ".php",
        ".cs",
        ".c",
        ".h",
        ".cpp",
        ".hpp",
        ".swift",
        ".sh",
        ".bash",
        ".ps1",
        ".sql",
        ".html",
        ".css",
        ".scss",
        ".md",
        ".mdx",
        ".txt",
        ".rst",
        ".yaml",
        ".yml",
        ".toml",
        ".ini",
        ".cfg",
        ".json",
        ".xml",
        ".graphql",
        ".proto",
    }
)
DEFAULT_EXCLUDES = (
    ".git",
    ".venv",
    "venv",
    "node_modules",
    "dist",
    "build",
    "target",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    ".agent-memory",
    ".factory",
    "coverage",
    "htmlcov",
    "reports",
)
MARKER = re.compile(
    r"\b(?P<kind>TODO|FIXME|HACK|XXX)\b(?:\s*\((?P<owner>[^)]{1,40})\))?"
    r"\s*:?\s*(?P<text>[^\r\n]*?)(?=\s*[;,]?\s*\b(?:TODO|FIXME|HACK|XXX)\b|[\r\n]|$)",
    re.IGNORECASE,
)
SECRET = re.compile(
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----|\b(?:gh[pousr]_[A-Za-z0-9]{20,}|"
    r"github_pat_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{10,})"
)
HIGH_RISK = re.compile(
    r"\b(?:security|secret|credential|cve|vulnerab\w*|auth\w*|password|"
    r"api[_-]?key|token|breach|exploit)\b",
    re.IGNORECASE,
)
FAILURE_RISK = re.compile(
    r"\b(?:bug|broken|crash|fails?|failure|leak|data[ _-]?loss|regression)\b",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class Finding:
    path: str
    line: int
    kind: str
    list_name: str
    priority: str
    reasons: tuple[str, ...]

    def as_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "line": self.line,
            "kind": self.kind,
            "list": self.list_name,
            "priority": self.priority,
            "reasons": list(self.reasons),
        }


def git(root: Path, *args: str) -> str:
    """Run a fixed, read-only Git query without a shell."""
    return subprocess.run(
        ["git", "-C", str(root), *args],
        check=True,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="strict",
        timeout=30,
    ).stdout


def classify(kind: str, note: str, owner: str | None) -> tuple[str, str, tuple[str, ...]]:
    """Classify using transient text; neither notes nor owners are published."""
    reasons: list[str] = []
    text = f"{note} {owner or ''}"
    if SECRET.search(text):
        reasons.append("credential-shaped content")
    if HIGH_RISK.search(text):
        reasons.append("security or authentication risk")
    if FAILURE_RISK.search(text):
        reasons.append("failure or data-loss risk")
    if reasons:
        return "Naughty", "High", tuple(reasons)
    if owner:
        return "Nice", "Medium", ("owner-tagged work",)
    return "Nice", "Low", ("routine maintenance",)


def load_config(root: Path) -> tuple[list[str], bool]:
    """Load optional bounded local exclusions without importing project code."""
    config = root / ".guildmas.toml"
    try:
        stat = config.lstat()
    except FileNotFoundError:
        return [], False
    except OSError:
        return [], True
    try:
        if config.is_symlink() or stat.st_nlink > 1 or stat.st_size > 64 * 1024:
            return [], True
        if not config.resolve(strict=True).is_relative_to(root):
            return [], True
        data = tomllib.loads(config.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, tomllib.TOMLDecodeError):
        return [], True
    patterns = data.get("exclude", [])
    if not isinstance(patterns, list) or not all(
        isinstance(pattern, str) and 0 < len(pattern) <= 200 for pattern in patterns
    ):
        return [], True
    safe_patterns = [pattern for pattern in patterns if pattern and not Path(pattern).is_absolute()]
    return safe_patterns[:100], False


def scan_repository(root: Path) -> tuple[list[Finding], list[str], bool]:
    """Scan only tracked text files, rejecting links and enforcing hard bounds."""
    root = root.resolve()
    findings: list[Finding] = []
    warnings: list[str] = []
    extra, config_invalid = load_config(root)
    if config_invalid:
        warnings.append("Invalid or unsafe .guildmas.toml; using default exclusions.")
    scanned = 0
    truncated = False
    for relative in git(root, "ls-files", "-z").split("\0"):
        if not relative or scanned >= MAX_FILES or len(findings) >= MAX_ITEMS:
            truncated = scanned >= MAX_FILES or len(findings) >= MAX_ITEMS
            break
        rel = Path(relative)
        parts = rel.parts
        if rel.is_absolute() or ".." in parts or rel.suffix.lower() not in TEXT_SUFFIXES:
            continue
        if any(part in DEFAULT_EXCLUDES for part in parts):
            continue
        if any(fnmatch.fnmatch(rel.as_posix(), pattern) for pattern in extra):
            continue
        path = root / rel
        try:
            if path.is_symlink() or not path.resolve(strict=True).is_relative_to(root):
                continue
            stat = path.lstat()
            if stat.st_size > MAX_FILE_BYTES or stat.st_nlink > 1:
                continue
            text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeError):
            continue
        scanned += 1
        for number, line in enumerate(text.splitlines(), 1):
            for match in MARKER.finditer(line):
                list_name, priority, reasons = classify(
                    match.group("kind").upper(), match.group("text"), match.group("owner")
                )
                findings.append(
                    Finding(
                        rel.as_posix(),
                        number,
                        match.group("kind").upper(),
                        list_name,
                        priority,
                        reasons,
                    )
                )
                if len(findings) >= MAX_ITEMS:
                    truncated = True
                    break
            if len(findings) >= MAX_ITEMS:
                break
    findings.sort(
        key=lambda f: (f.list_name, -{"High": 3, "Medium": 2, "Low": 1}[f.priority], f.path, f.line)
    )
    return findings, warnings, truncated


def event_context(event_path: str | None) -> dict[str, str]:
    """Extract allow-listed GitHub trigger metadata."""
    if not event_path:
        return {}
    try:
        payload = json.loads(Path(event_path).read_text(encoding="utf-8"))
        if not isinstance(payload, dict):
            return {}
        pr = payload.get("pull_request", {})
        repo = payload.get("repository", {})
        result: dict[str, str] = {}
        number = payload.get("number", pr.get("number") if isinstance(pr, dict) else None)
        if isinstance(number, int):
            result["number"] = str(number)
        action = payload.get("action")
        if isinstance(action, str) and re.fullmatch(r"[a-z_]{1,40}", action):
            result["action"] = action
        review = payload.get("review", {})
        if isinstance(review, dict) and isinstance(review.get("state"), str):
            state = review["state"]
            if state in {"approved", "changes_requested", "commented", "dismissed"}:
                result["review_state"] = state
        for source, key, pattern in (
            (pr, "title", r"[^\r\n]{1,160}"),
            (pr, "html_url", r"https://github\.com/[\w.-]+/[\w.-]+/pull/\d+"),
            (repo, "full_name", r"[\w.-]+/[\w.-]+"),
        ):
            value = source.get(key) if isinstance(source, dict) else None
            if isinstance(value, str) and re.fullmatch(pattern, value):
                result[key] = value
        return result
    except (OSError, ValueError, TypeError):
        return {}


def render(
    findings: list[Finding], trigger: dict[str, str], warnings: list[str], truncated: bool
) -> tuple[str, str]:
    generated = datetime.now(UTC).isoformat(timespec="seconds")
    nice = sum(f.list_name == "Nice" for f in findings)
    naughty = len(findings) - nice
    report = {
        "schema_version": 1,
        "generated_at": generated,
        "trigger": trigger,
        "summary": {
            "total": len(findings),
            "nice": nice,
            "naughty": naughty,
            "truncated": truncated,
        },
        "items": [f.as_dict() for f in findings],
        "warnings": warnings,
        "privacy": {"source_excerpts": False, "owners": False},
    }
    lines = [
        "# Guildmas TODO Digest",
        "",
        f"Generated: `{generated}`",
        "",
        "A festive, privacy-safe inventory of tracked TODO, FIXME, HACK, and XXX markers.",
        "No source excerpts or owner identities are published.",
        "",
        f"- Nice: **{nice}**",
        f"- Naughty: **{naughty}**",
        f"- Total: **{len(findings)}**",
    ]
    if trigger.get("html_url"):
        title = trigger.get("title", "Pull request").replace("[", "(").replace("]", ")")
        title = re.sub(r"[*_`\\|]", "", title)
        lines += ["", f"Trigger: [{title}]({trigger['html_url']})"]
    if truncated:
        lines += ["", "Report truncated at the configured scan limit."]
    for name in ("Naughty", "Nice"):
        lines += ["", f"## {name} list", ""]
        selected = [f for f in findings if f.list_name == name]
        if not selected:
            lines.append("Nothing here. A very tidy workshop.")
            continue
        lines += ["| Priority | Kind | Location | Reason |", "| --- | --- | --- | --- |"]
        lines += [
            f"| {f.priority} | {f.kind} | `{f.path}:{f.line}` | {', '.join(f.reasons)} |"
            for f in selected
        ]
        lines += ["", "Only fixed classification reasons are shown; source text is omitted."]
    if warnings:
        lines += ["", "## Scan notes", ""] + [f"- {warning}" for warning in warnings]
    lines += ["", "This is a playful inventory, not a judgment of contributors.", ""]
    return "\n".join(lines), json.dumps(report, indent=2) + "\n"


def atomic_write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(content)
        os.replace(temporary, path)
    finally:
        Path(temporary).unlink(missing_ok=True)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path.cwd())
    parser.add_argument("--output-dir", type=Path, default=Path("reports"))
    parser.add_argument("--event-path", default=os.environ.get("GITHUB_EVENT_PATH"))
    parser.add_argument("--check", action="store_true", help="Fail when naughty items exist")
    args = parser.parse_args(argv)
    root = args.root.resolve()
    try:
        findings, warnings, truncated = scan_repository(root)
    except (OSError, subprocess.SubprocessError):
        print("error: root must be an accessible Git repository", file=sys.stderr)
        return 2
    markdown, raw = render(findings, event_context(args.event_path), warnings, truncated)
    atomic_write(args.output_dir / "guildmas-todo-digest.md", markdown)
    atomic_write(args.output_dir / "guildmas-todo-digest.json", raw)
    print(f"Wrote {len(findings)} findings to {args.output_dir}")
    return 1 if args.check and any(f.list_name == "Naughty" for f in findings) else 0


if __name__ == "__main__":
    raise SystemExit(main())
