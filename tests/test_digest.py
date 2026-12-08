from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path

import pytest

from guildmas_digest import Finding, classify, event_context, main, render, scan_repository


def repo(tmp_path: Path) -> Path:
    subprocess.run(["git", "init", "-q"], cwd=tmp_path, check=True)
    subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=tmp_path, check=True)
    subprocess.run(["git", "config", "user.name", "Test"], cwd=tmp_path, check=True)
    return tmp_path


def track(root: Path, name: str, content: str | bytes) -> None:
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(content, bytes):
        path.write_bytes(content)
    else:
        path.write_text(content, encoding="utf-8")
    subprocess.run(["git", "add", "--", name], cwd=root, check=True)


def test_classification_never_returns_note_or_owner() -> None:
    name, priority, reasons = classify("TODO", "rotate api_key=private-value", "alice")
    assert (name, priority) == ("Naughty", "High")
    assert "private-value" not in json.dumps(reasons)
    assert "alice" not in json.dumps(reasons)


@pytest.mark.parametrize(
    "note", ["fix authentication bug", "repair credential leak", "TODO: prevent data loss"]
)
def test_high_risk_notes_are_naughty(note: str) -> None:
    assert classify("TODO", note, None)[:2] == ("Naughty", "High")


def test_owner_tagged_work_is_nice_but_identity_is_not_emitted(tmp_path: Path) -> None:
    root = repo(tmp_path)
    track(root, "README.md", "# TODO(alice): wrap gift\n")
    findings, warnings, truncated = scan_repository(root)
    assert warnings == [] and not truncated
    assert findings[0].list_name == "Nice"
    markdown, raw = render(findings, {}, [], False)
    assert "alice" not in markdown + raw
    assert "wrap gift" not in markdown + raw


@pytest.mark.parametrize(
    "line, expected",
    [
        ("# TODO: routine; FIXME: security bug", [("TODO", "Nice"), ("FIXME", "Naughty")]),
        ("# TODO: routine, FIXME: security bug", [("TODO", "Nice"), ("FIXME", "Naughty")]),
        ("# TODO: routine FIXME: security bug", [("TODO", "Nice"), ("FIXME", "Naughty")]),
        ("# TODO: routine; fixme: security bug", [("TODO", "Nice"), ("FIXME", "Naughty")]),
        (
            "# TODO: routine; HACK: crash; XXX: wrap gift",
            [("TODO", "Nice"), ("HACK", "Naughty"), ("XXX", "Nice")],
        ),
        ("# TODO: routine; not a marker", [("TODO", "Nice")]),
        ("# TODO: FIXME: security bug", [("TODO", "Nice"), ("FIXME", "Naughty")]),
        ("# TODO; FIXME: security bug", [("TODO", "Nice"), ("FIXME", "Naughty")]),
        ("# TODO: FIXME", [("TODO", "Nice"), ("FIXME", "Nice")]),
        ("# TODO: routine; TODO: security bug", [("TODO", "Nice"), ("TODO", "Naughty")]),
    ],
)
def test_multiple_marker_formats_and_classification(
    tmp_path: Path, line: str, expected: list[tuple[str, str]]
) -> None:
    root = repo(tmp_path)
    track(root, "app.py", line + "\n")
    findings, warnings, truncated = scan_repository(root)
    assert warnings == [] and not truncated
    matches = [(item.kind, item.list_name) for item in findings]
    assert sorted(matches) == sorted(expected)


def test_duplicate_markers_on_one_line_are_counted(tmp_path: Path) -> None:
    root = repo(tmp_path)
    track(root, "app.py", "# TODO: routine; TODO: security bug\n")
    findings, _, truncated = scan_repository(root)
    assert not truncated
    assert [(item.kind, item.line, item.list_name) for item in findings] == [
        ("TODO", 1, "Naughty"),
        ("TODO", 1, "Nice"),
    ]


def test_multiple_markers_on_one_line_are_all_reported(tmp_path: Path) -> None:
    root = repo(tmp_path)
    track(root, "app.py", "# TODO: routine maintenance; FIXME: authentication bug\n")
    findings, warnings, truncated = scan_repository(root)
    assert warnings == [] and not truncated
    assert [(item.kind, item.line, item.list_name) for item in findings] == [
        ("FIXME", 1, "Naughty"),
        ("TODO", 1, "Nice"),
    ]


def test_multiple_markers_never_expose_source_or_owner(tmp_path: Path) -> None:
    root = repo(tmp_path)
    track(
        root,
        "app.py",
        "# TODO(alice): routine maintenance; HACK(bob): rotate api_key=private-value\n",
    )
    findings, _, _ = scan_repository(root)
    assert {item.kind for item in findings} == {"TODO", "HACK"}
    markdown, raw = render(findings, {}, [], False)
    for private in ("alice", "bob", "routine maintenance", "private-value"):
        assert private not in markdown + raw


def test_multiple_markers_share_the_item_limit(tmp_path: Path) -> None:
    root = repo(tmp_path)
    track(root, "app.py", "# TODO: routine; FIXME: security bug\n" * 100)
    findings, _, truncated = scan_repository(root)
    assert len(findings) == 200
    assert truncated is True


def test_report_counts_and_json_schema(tmp_path: Path) -> None:
    root = repo(tmp_path)
    track(root, "app.py", "# TODO: routine\n# FIXME: security bug\n")
    findings, _, _ = scan_repository(root)
    markdown, raw = render(findings, {}, [], False)
    report = json.loads(raw)
    assert report["summary"] == {"total": 2, "nice": 1, "naughty": 1, "truncated": False}
    assert report["privacy"] == {"source_excerpts": False, "owners": False}
    assert "## Naughty list" in markdown and "## Nice list" in markdown


def test_untracked_excluded_and_non_text_files_are_ignored(tmp_path: Path) -> None:
    root = repo(tmp_path)
    track(root, ".agent-memory/private.md", "# TODO: private\n")
    track(root, "asset.bin", "# TODO: binary\n")
    (root / "scratch.py").write_text("# TODO: untracked\n", encoding="utf-8")
    assert scan_repository(root)[0] == []


def test_symlink_and_hardlink_are_skipped(tmp_path: Path) -> None:
    root = repo(tmp_path)
    outside = tmp_path.parent / f"{tmp_path.name}-outside.md"
    outside.write_text("# TODO: outside\n", encoding="utf-8")
    track(root, "source.md", "# TODO: source\n")
    try:
        (root / "link.md").symlink_to(outside)
        os.link(root / "source.md", root / "hard.md")
    except OSError:
        return
    subprocess.run(["git", "add", "link.md", "hard.md"], cwd=root, check=True)
    assert scan_repository(root)[0] == []


def test_oversized_and_invalid_utf8_are_skipped(tmp_path: Path) -> None:
    root = repo(tmp_path)
    track(root, "large.md", "# TODO\n" + "x" * 1_000_001)
    track(root, "invalid.md", b"\xff# TODO\n")
    assert scan_repository(root)[0] == []


def test_item_limit_and_truncation(tmp_path: Path) -> None:
    root = repo(tmp_path)
    track(root, "many.md", "# TODO: routine\n" * 250)
    findings, _, truncated = scan_repository(root)
    assert len(findings) == 200
    assert truncated is True


def test_invalid_config_falls_back_safely(tmp_path: Path) -> None:
    root = repo(tmp_path)
    (root / ".guildmas.toml").write_text("not = [valid", encoding="utf-8")
    track(root, "README.md", "# TODO: routine\n")
    findings, warnings, _ = scan_repository(root)
    assert len(findings) == 1
    assert "Invalid or unsafe" in warnings[0]


def test_exclude_globs(tmp_path: Path) -> None:
    root = repo(tmp_path)
    (root / ".guildmas.toml").write_text('exclude = ["vendor/**"]\n', encoding="utf-8")
    track(root, "vendor/generated.md", "# TODO: generated\n")
    track(root, "README.md", "# TODO: included\n")
    assert [f.path for f in scan_repository(root)[0]] == ["README.md"]


def test_trigger_metadata_allowlist(tmp_path: Path) -> None:
    event = tmp_path / "event.json"
    event.write_text(
        json.dumps(
            {
                "number": 7,
                "action": "opened",
                "review": {"state": "approved", "body": "private-review-text"},
                "pull_request": {
                    "title": "Gift [x]|_*`\\",
                    "html_url": "https://github.com/o/r/pull/7",
                    "body": "private",
                },
                "repository": {"full_name": "o/r"},
                "sender": {"login": "private-user"},
            }
        ),
        encoding="utf-8",
    )
    trigger = event_context(str(event))
    assert trigger["number"] == "7"
    assert trigger["action"] == "opened"
    assert trigger["review_state"] == "approved"
    findings = [Finding("README.md", 1, "TODO", "Nice", "Low", ("routine maintenance",))]
    markdown, raw = render(findings, trigger, [], False)
    assert "private" not in raw and "private" not in markdown
    assert "Trigger: [Gift (x)|_*`\\]" not in markdown
    assert "Trigger: [Gift (x)](https://github.com/o/r/pull/7)" in markdown


def test_config_symlink_is_rejected(tmp_path: Path) -> None:
    root = repo(tmp_path)
    outside = tmp_path.parent / f"{tmp_path.name}-config.toml"
    outside.write_text('exclude = ["**"]\n', encoding="utf-8")
    config = root / ".guildmas.toml"
    try:
        config.symlink_to(outside)
    except OSError:
        pass
    if not config.is_symlink():
        return
    track(root, "README.md", "# TODO: routine\n")
    subprocess.run(["git", "add", "--", ".guildmas.toml"], cwd=root, check=True)
    findings, warnings, _ = scan_repository(root)
    assert len(findings) == 1
    assert "Invalid or unsafe" in warnings[0]


def test_cli_check_fails_only_for_naughty_items(tmp_path: Path) -> None:
    root = repo(tmp_path)
    track(root, "README.md", "# TODO: routine\n")
    output = tmp_path / "out"
    assert main(["--root", str(root), "--output-dir", str(output), "--check"]) == 0
    track(root, "app.py", "# FIXME: security bug\n")
    assert main(["--root", str(root), "--output-dir", str(output), "--check"]) == 1
    assert (output / "guildmas-todo-digest.json").is_file()


def test_cli_check_detects_naughty_marker_after_nice_marker(tmp_path: Path) -> None:
    root = repo(tmp_path)
    track(root, "app.py", "# TODO: routine maintenance; FIXME: authentication bug\n")
    output = tmp_path / "out"
    assert main(["--root", str(root), "--output-dir", str(output), "--check"]) == 1
    report = json.loads((output / "guildmas-todo-digest.json").read_text(encoding="utf-8"))
    assert report["summary"] == {"total": 2, "nice": 1, "naughty": 1, "truncated": False}


def test_cli_rejects_non_repository(tmp_path: Path) -> None:
    assert main(["--root", str(tmp_path), "--output-dir", str(tmp_path / "out")]) == 2
