# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""Static checks on the GitHub workflows, read as plain text (no YAML parser)."""

from __future__ import annotations

from pathlib import Path

REVIEW = Path(__file__).resolve().parents[1] / ".github" / "workflows" / "claude-review.yml"


def _review_text() -> str:
    return REVIEW.read_text(encoding="utf-8")


def test_review_concurrency_group_includes_the_label() -> None:
    lines = _review_text().splitlines()
    group = [line for line in lines if line.strip().startswith("group:")]
    assert len(group) == 1
    assert "github.event.label.name" in group[0]


def test_review_allows_no_bash_gh() -> None:
    text = _review_text()
    assert "Bash(gh" not in text
    assert "gh pr comment" not in text


def test_review_publishes_through_the_action_tracking_comment() -> None:
    lines = [line.strip() for line in _review_text().splitlines()]
    assert "track_progress: true" in lines
    assert "use_sticky_comment: true" in lines


CI = Path(__file__).resolve().parents[1] / ".github" / "workflows" / "ci.yml"


def _ci_installs() -> list[str]:
    lines = [line.strip() for line in CI.read_text(encoding="utf-8").splitlines()]
    return [line.removeprefix("- run:").strip() for line in lines if "pip install" in line]


def test_ci_installs_nothing_without_hashes() -> None:
    installs = _ci_installs()
    assert installs, "no pip install found in ci.yml"
    for command in installs:
        assert "--upgrade" not in command, command
        locked = "--require-hashes" in command and "-r requirements-gate.txt" in command
        project = command == "pip install --no-deps --no-build-isolation -e ."
        assert locked or project, command


def test_ci_installs_the_project_without_build_isolation_in_both_jobs() -> None:
    installs = _ci_installs()
    assert installs.count("pip install --no-deps --no-build-isolation -e .") == 2
    assert installs.count("pip install --require-hashes --no-deps -r requirements-gate.txt") == 2
