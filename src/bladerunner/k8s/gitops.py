# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The annotation that keeps a Flux Kustomization from undoing a pin (ADR-016 item 8).

``kustomize.toolkit.fluxcd.io/reconcile: disabled`` freezes the whole object: Flux applies no new
image and no deletion to it, and its Kustomization still reports Ready. So it is written only with
a pin, in the pin's own patch, and only on an object that carries both labels Flux puts on what it
applies and that the contain grant declared before any action. Those labels are a hint, not proof: without them there is ``no_sign_of_flux``, never "not
managed". Nothing was measured for Helm, Argo CD or another controller: their objects are not
annotated, and holding them is a person's step.

Pure: it reads objects and makes the operations of a patch; ``k8s.pins`` sends them."""

from __future__ import annotations

from typing import Any, Final

RECONCILE: Final = "kustomize.toolkit.fluxcd.io/reconcile"
DISABLED: Final = "disabled"
FLUX_LABELS: Final = (
    "kustomize.toolkit.fluxcd.io/name",
    "kustomize.toolkit.fluxcd.io/namespace",
)
RECONCILE_PATH: Final = "/metadata/annotations/kustomize.toolkit.fluxcd.io~1reconcile"
# What a grant says of each object a suspension would pin, before any action.
OBJECT_HELD: Final = "gitops_object_held"
NO_SIGN: Final = "no_sign_of_flux"
# What a pin says of the annotation, after ``deployment_`` or ``hpa_``.
HELD: Final = "gitops_held"  # ours: the release removes it
ALREADY_HELD: Final = "gitops_already_held"  # it was there: kept, and not removed
# It was there, beside the record of another session's pin: that session's, for all we know.
OTHER_SESSION: Final = "gitops_held_by_another_session"  # kept, and not removed
# With another value, kept, or not written, for want of the labels or of the grant's word.
NOT_HELD: Final = "gitops_not_held"  # Flux may undo the pin


def _member(found: object, key: str) -> dict[str, Any]:
    metadata = found.get("metadata") if type(found) is dict else None
    value = metadata.get(key) if type(metadata) is dict else None
    return value if type(value) is dict else {}


def flux_managed(found: object) -> bool:
    """Whether ``found`` carries both labels of a Flux Kustomization, each with a value."""
    labels = _member(found, "labels")
    return all(type(labels.get(key)) is str and labels[key] != "" for key in FLUX_LABELS)


def annotation(found: object) -> object:
    """The value of the annotation on ``found``, or None when it has none."""
    return _member(found, "annotations").get(RECONCILE)


def hold_ops(found: object, *, declared: bool) -> list[dict[str, object]]:
    """The operations that add the annotation, after those that leave an annotations map; none
    for an object with no sign of Flux, one that has the annotation already, or one the grant did
    not say it would hold (``declared``): its labels came later."""
    if not declared or not flux_managed(found) or annotation(found) is not None:
        return []
    return [
        {"op": "test", "path": RECONCILE_PATH, "value": None},
        {"op": "add", "path": RECONCILE_PATH, "value": DISABLED},
    ]


def held_code(before: object, after: object, *, declared: bool, another: bool) -> str | None:
    """What a pin says of the annotation: the object as read, and as the patch answered it; None
    without a sign of Flux, then or when the grant ``declared`` it. ``another``: the object has the
    record of another session's pin."""
    if not declared and not flux_managed(before):
        return None
    if annotation(after) != DISABLED:
        return NOT_HELD
    if annotation(before) is None:
        return HELD
    return OTHER_SESSION if another else ALREADY_HELD


def release_ops() -> list[dict[str, object]]:
    """The operations that remove the annotation while it still has our value."""
    return [
        {"op": "test", "path": RECONCILE_PATH, "value": DISABLED},
        {"op": "remove", "path": RECONCILE_PATH},
    ]
