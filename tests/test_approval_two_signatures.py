# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The procedure of docs/operators.md, "Rung 4: two signatures", run through the real CLI."""

from __future__ import annotations

from pathlib import Path

from typer.testing import CliRunner

from bladerunner import cli
from bladerunner.hunt.proposals import ApprovalRequest
from tests.approval_bench import Bench
from tests.hunt_fakes import verify_approval

runner = CliRunner()


def approve(request: Path, key: Path, evidence: Path, *more: str) -> None:
    result = runner.invoke(
        cli.app,
        ["approve", str(request), "--key", str(key), "--evidence", str(evidence), "--yes", *more],
    )
    assert result.exit_code == 0, result.output


def test_two_approvals_of_one_request_satisfy_a_rung_four(
    tmp_path: Path, approval_keys: dict[str, Path]
) -> None:
    bench = Bench(tmp_path, approval_keys, rung=4)
    request = tmp_path / "request.json"
    request.write_bytes(bench.request(bench.payload(), "carol@security").payload)
    second = tmp_path / "second.sig"
    approve(request, approval_keys["carol@security"], bench.folder)
    approve(request, approval_keys["dave@security"], bench.folder, "--out", str(second))
    signatures = (
        (tmp_path / "request.json.sig").read_bytes(),
        second.read_bytes(),
    )
    verified = verify_approval(
        bench.verifier, ApprovalRequest(request.read_bytes(), signatures), bench.session
    )
    assert verified.principals == ("carol@security", "dave@security")
    [accepted] = bench.events("approval_accepted")
    assert accepted["two_person"] == "satisfied"
