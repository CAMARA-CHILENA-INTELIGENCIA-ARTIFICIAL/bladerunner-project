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
