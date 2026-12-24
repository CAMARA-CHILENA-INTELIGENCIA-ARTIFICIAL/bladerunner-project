# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""Step 5 of the emergency-shutdown runbook lists every hold that stays (M1-D correction 1, items
5.1 and 5.2): Flux's ``reconcile: disabled`` and the ``bladerunner.io/pin-*`` records, before the
paused Deployments, and an HPA pinned in either direction, with both of its values."""

from __future__ import annotations

from pathlib import Path

from tests.test_runbook import _answering, _clean, _run_fake, script

DEPLOYS = '*"get deployments.apps --all-namespaces"*"annotations"*'
HPAS = '*"get horizontalpodautoscalers.autoscaling --all-namespaces"*'


def _left(tmp_path: Path, fake: str) -> str:
    done, _ = _run_fake(tmp_path, fake)
    return done.stdout[done.stdout.index("in the order to undo it") :]


def test_the_flux_hold_and_the_pin_records_are_listed_before_the_paused_deployments(
    tmp_path: Path,
) -> None:
    left = _left(tmp_path, _clean())
    flux = (
        "left in place: Flux hold on deployments.apps web in agents "
        "(kustomize.toolkit.fluxcd.io/reconcile: disabled); to undo, once its pins are undone: "
        "kubectl -n agents annotate deployments.apps web kustomize.toolkit.fluxcd.io/reconcile-"
    )
    record = (
        "left in place: pin record bladerunner.io/pin-hs-0123456789abcdef on deployments.apps web"
        " in agents; to undo, once the value it records is restored: kubectl -n agents annotate"
        " deployments.apps web bladerunner.io/pin-hs-0123456789abcdef-"
    )
    hpa_record = "pin record bladerunner.io/pin-hs-0123456789abcdef on "
    assert flux in left and record in left
    assert hpa_record + "horizontalpodautoscalers.autoscaling web-hpa in agents" in left
    assert left.index(flux) < left.index("paused Deployment web")
    assert "deployment.kubernetes.io/revision" not in left


def test_an_hpa_pinned_in_either_direction_is_listed_with_both_values(tmp_path: Path) -> None:
    fake = _answering(
        _clean(),
        {
            f'{HPAS}"annotations"*': "exit 0",
            HPAS: 'echo "agents up-hpa Disabled Max"; echo "agents down-hpa - Disabled"; '
            'echo "agents free-hpa Max Min"; exit 0',
        },
    )
    left = _left(tmp_path, fake)
    assert "pinned HPA up-hpa in agents (scaleUp: Disabled, scaleDown: Max)" in left
    assert "pinned HPA down-hpa in agents (scaleUp: -, scaleDown: Disabled)" in left
    assert "free-hpa" not in left


def test_a_failed_listing_of_the_holds_leaves_the_run_not_complete(tmp_path: Path) -> None:
    fake = _answering(_clean(), {DEPLOYS: 'echo "error: forbidden" >&2; exit 1'})
    done, _ = _run_fake(tmp_path, fake)
    assert "could not list the annotations of the deployments.apps: error: forbidden" in (
        done.stderr
    )
    assert "NOT complete" in done.stderr and done.returncode != 0


def test_only_the_word_disabled_of_an_annotation_value_is_printed() -> None:
    """An annotation's value is the tenant's text: a newline in it would forge a row."""
    code = script()
    assert '(eq $v "disabled")' in code
    assert "{{$v}}" not in code
