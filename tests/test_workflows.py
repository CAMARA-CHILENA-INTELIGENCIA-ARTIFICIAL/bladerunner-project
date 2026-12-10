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


WORKFLOWS = Path(__file__).resolve().parents[1] / ".github" / "workflows"
# Workflows whose checkout fetches the CCHIA submodule (vendor/), and those that must not: the
# review job holds secrets, and the spike workflow only reads its own pins.
WITH_SUBMODULES = frozenset({"ci.yml", "security.yml", "codeql.yml", "release.yml"})
WITHOUT_SUBMODULES = frozenset({"claude-review.yml", "spike.yml"})


def _checkout_steps(path: Path) -> list[list[str]]:
    """The lines of every ``actions/checkout`` step, its ``with:`` block included."""
    lines = path.read_text(encoding="utf-8").splitlines()
    steps = []
    for index, line in enumerate(lines):
        if "uses: actions/checkout@" not in line:
            continue
        indent = len(line) - len(line.lstrip())
        block = [line.strip()]
        for following in lines[index + 1 :]:
            stripped = following.strip()
            if not stripped:
                continue
            if len(following) - len(following.lstrip()) <= indent:
                break
            block.append(stripped)
        steps.append(block)
    return steps


def test_every_workflow_is_classified_for_submodules() -> None:
    names = {path.name for path in WORKFLOWS.glob("*.yml")}
    assert names == WITH_SUBMODULES | WITHOUT_SUBMODULES


def test_checkouts_fetch_submodules_without_persisting_credentials() -> None:
    for name in sorted(WITH_SUBMODULES):
        steps = _checkout_steps(WORKFLOWS / name)
        assert steps, name
        for step in steps:
            assert "submodules: true" in step, name
            assert "persist-credentials: false" in step, name


def test_review_and_spike_never_fetch_submodules() -> None:
    for name in sorted(WITHOUT_SUBMODULES):
        assert "submodules" not in (WORKFLOWS / name).read_text(encoding="utf-8"), name


CODEQL_CONFIG = WORKFLOWS.parent / "codeql" / "codeql-config.yml"


def test_codeql_ignores_the_vendored_submodule() -> None:
    assert CODEQL_CONFIG.is_file()
    lines = [line.strip() for line in CODEQL_CONFIG.read_text(encoding="utf-8").splitlines()]
    assert "paths-ignore:" in lines
    assert "- vendor/**" in lines
    workflow = (WORKFLOWS / "codeql.yml").read_text(encoding="utf-8")
    assert "config-file: ./.github/codeql/codeql-config.yml" in workflow
