# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""Static checks on the GitHub workflows, read as plain text (no YAML parser)."""

from __future__ import annotations

import json
import re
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


def test_ci_installs_the_project_without_build_isolation_in_every_job() -> None:
    installs = _ci_installs()
    assert installs.count("pip install --no-deps --no-build-isolation -e .") == 3
    assert installs.count("pip install --require-hashes --no-deps -r requirements-gate.txt") == 3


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


PINS = WORKFLOWS.parents[1] / "spikes" / "containment" / "pins.json"


def _job(path: Path, name: str) -> list[str]:
    """The lines of one job of a workflow, from ``  <name>:`` to the next job."""
    lines = path.read_text(encoding="utf-8").splitlines()
    start = lines.index(f"  {name}:")
    end = next(
        (i for i in range(start + 1, len(lines)) if re.match(r"^  [A-Za-z0-9_-]+:\s*$", lines[i])),
        len(lines),
    )
    return lines[start:end]


def test_ci_has_an_integration_job_on_kind_bladerunner() -> None:
    """C22: the integration job brings up kind-bladerunner with the same script as the
    workstation and runs the marked tests through the gate's judge, so all skipped or none
    collected fails the job as it fails the gate."""
    job = [line.strip() for line in _job(CI, "integration")]
    assert "runs-on: ubuntu-latest" in job
    assert "run: bash deploy/kind/up.sh" in job
    assert "run: python scripts/verify.py --integration-only" in job
    assert not [line for line in job if "pytest" in line and line.startswith("run:")]
    assert "if: always()" in job and "run: bash deploy/kind/down.sh" in job
    assert not [line for line in job if line.startswith("permissions:")]
    # the two rows of kind tests and the two demos at their limits, and a quarter of an hour for
    # the cluster, the tools and the end
    (minutes,) = [int(line.split()[1]) for line in job if line.startswith("timeout-minutes:")]
    verify = (CI.parents[2] / "scripts" / "verify.py").read_text(encoding="utf-8")
    rows = re.findall(
        r"^(?:INTEGRATION|ENGINE_DEATH|CLUSTER_DEMO|ARENA_DEMO)_TIMEOUT_S = (\d+)$",
        verify,
        re.MULTILINE,
    )
    assert len(rows) == 4 and minutes * 60 >= sum(map(int, rows)) + 900


def test_the_integration_job_installs_kind_and_kubectl_by_their_pinned_sha256() -> None:
    downloads = json.loads(PINS.read_text(encoding="utf-8"))["downloads"]
    text = "\n".join(_job(CI, "integration"))
    for key in ("kind-linux-amd64", "kubectl-linux-amd64"):
        entry = downloads[key]
        assert entry["url"] in text, key
        assert entry["sha256"].removeprefix("sha256:") in text, key
    assert text.count("sha256sum -c -") == 2


def test_every_action_in_ci_is_pinned_by_commit_and_permissions_stay_read_only() -> None:
    text = CI.read_text(encoding="utf-8")
    uses = re.findall(r"uses:\s*(\S+)", text)
    assert uses
    for ref in uses:
        assert re.fullmatch(r"[\w.-]+/[\w.-]+@[0-9a-f]{40}", ref), ref
    assert re.search(r"^permissions:\n  contents: read\n", text, re.MULTILINE)
    assert text.count("permissions:") == 1
