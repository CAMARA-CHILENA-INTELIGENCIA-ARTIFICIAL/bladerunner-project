# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The static target resolver used by the demo."""

from __future__ import annotations

import pytest

from bladerunner.approval.doubles import StaticTargetResolver
from bladerunner.hunt.proposals import TargetRef, TargetResolver

UID = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
KEY = ("prod", "shop", "Pod", "web-0")


def _target(name: str = "web-0", uid: str = UID) -> TargetRef:
    return TargetRef(cluster="prod", namespace="shop", kind="Pod", name=name, uid=uid)


def test_reports_the_known_uid_and_ignores_the_held_one() -> None:
    resolver: TargetResolver = StaticTargetResolver({KEY: UID})
    assert resolver.current_uid(_target(uid="01")) == UID


def test_missing_object_has_no_uid() -> None:
    assert StaticTargetResolver({KEY: UID}).current_uid(_target(name="other")) is None


def test_recreate_changes_the_uid() -> None:
    resolver = StaticTargetResolver({KEY: UID})
    resolver.recreate(_target())
    new = resolver.current_uid(_target())
    assert new is not None and new != UID


def test_recreate_of_a_missing_object_is_an_error() -> None:
    with pytest.raises(KeyError):
        StaticTargetResolver({}).recreate(_target())
