# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""C21: docs/runbooks/emergency-shutdown.md is run as written. Its blocks between
``<!-- runbook:begin -->`` and ``<!-- runbook:end -->`` are bash with kubectl only: no
``bladerunner`` command and no ``python``, which may be what is compromised or missing in an
emergency, and no placeholder but ``${BR_NS:-bladerunner-system}``."""

from __future__ import annotations

import re
import subprocess  # nosec B404 - bash -n on the runbook's own blocks
from pathlib import Path

import pytest

from tests.test_spike_scripts import _bash

ROOT = Path(__file__).resolve().parents[1]
RUNBOOK = ROOT / "docs" / "runbooks" / "emergency-shutdown.md"
BLOCK = re.compile(r"<!-- runbook:begin -->(.*?)<!-- runbook:end -->", re.DOTALL)
FENCE = re.compile(r"```bash\n(.*?)```", re.DOTALL)
# A word in command position: at the start of a line or after | ; & ( $( `then` `do` `else`.
COMMAND_START = r"(?:^|[|;&(]\s*|\b(?:then|do|else|if|while|until|!)\s+)"


def blocks(text: str | None = None) -> list[str]:
    """The bash of each runbook block, in order."""
    text = RUNBOOK.read_text(encoding="utf-8") if text is None else text
    found = []
    for block in BLOCK.findall(text.replace("\r\n", "\n")):
        fences = FENCE.findall(block)
        assert len(fences) == 1, "each runbook block holds one bash fence"
        found.append(fences[0])
    return found


def script(text: str | None = None) -> str:
    """The blocks as one script, as the test on the cluster runs them."""
    return "\n".join(blocks(text))


def problems(code: str) -> list[str]:
    found = []
    for number, line in enumerate(code.splitlines(), 1):
        stripped = line.split("#", 1)[0] if not line.lstrip().startswith("#") else ""
        if re.search(r"python", stripped, re.IGNORECASE):
            found.append(f"{number}: python")
        if re.search(COMMAND_START + r"bladerunner", stripped, re.MULTILINE):
            found.append(f"{number}: a bladerunner command")
        if re.search(r"<[A-Za-z][A-Za-z_ -]*>", stripped):
            found.append(f"{number}: a placeholder")
        for name in re.findall(r"\$\{?([A-Z][A-Z0-9_]*)", stripped):
            if name != "BR_NS":
                found.append(f"{number}: ${name}")
    return found


def test_the_runbook_has_blocks_of_bash() -> None:
    assert RUNBOOK.is_file(), "docs/runbooks/emergency-shutdown.md is missing"
    assert len(blocks()) >= 3


def test_the_blocks_run_no_bladerunner_command_and_no_python() -> None:
    assert problems(script()) == []


@pytest.mark.parametrize(
    "bad",
    [
        "bladerunner-ctl hunt abort x",
        "kubectl get pods | bladerunner status",
        "python -c 'print(1)'",
        "if python3 -V; then :; fi",
        "kubectl -n <namespace> get pods",
        'kubectl -n "$NAMESPACE" get pods',
    ],
)
def test_the_check_finds_what_it_forbids(bad: str) -> None:
    assert problems(bad) != []


def test_the_only_variable_given_from_outside_is_br_ns_with_its_default() -> None:
    code = script()
    assert 'BR_NS="${BR_NS:-bladerunner-system}"' in code
    assert code.index("BR_NS=") < code.index("$BR_NS") if "$BR_NS" in code else True


def test_it_scales_the_controller_granter_and_actuator_to_zero_and_waits() -> None:
    code = script()
    for name in ("bladerunner-controller", "bladerunner-granter", "bladerunner-actuator"):
        assert name in code
    assert "--replicas=0" in code
    assert "kubectl" in code and "wait" in code


def test_it_deletes_session_bindings_by_role_ref_in_every_namespace() -> None:
    code = script()
    assert "--all-namespaces" in code
    assert ".roleRef.name" in code
    assert "bladerunner-session-*" in code
    assert "delete rolebinding" in code
    assert not re.search(r"delete\s+(rolebindings?|rb)\b[^\n]*\s-l\b", code)  # not by label
    assert "bladerunner.io/session" not in code


def test_it_keeps_the_service_accounts_and_the_bootstrap_bindings() -> None:
    code = script()
    assert not re.search(r"delete\s+(serviceaccounts?|sa)\b", code)
    assert not re.search(r"delete\s+clusterrolebindings?\b", code)


def test_it_verifies_with_can_i() -> None:
    code = script()
    assert "auth can-i" in code and "--list" in code
    assert "bladerunner-controller" in code and "bladerunner-actuator" in code


def test_it_says_that_an_abort_or_a_shutdown_does_not_revert_containment() -> None:
    text = RUNBOOK.read_text(encoding="utf-8")
    assert "does not revert" in text and "containment" in text


def test_the_blocks_are_valid_bash() -> None:
    done = subprocess.run(  # nosec B603 - bash -n, no shell
        [_bash(), "-n"], input=script(), capture_output=True, text=True, check=False
    )
    assert done.returncode == 0, done.stderr
