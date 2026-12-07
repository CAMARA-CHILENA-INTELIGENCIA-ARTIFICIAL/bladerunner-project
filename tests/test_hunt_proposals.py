# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The target resolver contract, exercised through the test double."""

from __future__ import annotations

import re

import pytest

from bladerunner.hunt.proposals import TargetRef, TargetResolver
from tests.hunt_fakes import FakeTargetResolver

UID = "11111111-2222-3333-4444-555555555555"


def _target(uid: str = UID, name: str = "web-0") -> TargetRef:
    return TargetRef(cluster="prod", namespace="shop", kind="Pod", name=name, uid=uid)


def _resolver() -> FakeTargetResolver:
    return FakeTargetResolver({("prod", "shop", "Pod", "web-0"): UID})


def test_known_target_reports_its_uid() -> None:
    resolver: TargetResolver = _resolver()
    assert resolver.current_uid(_target()) == UID


def test_lookup_ignores_the_uid_the_caller_holds() -> None:
    assert _resolver().current_uid(_target(uid="deadbeef")) == UID


def test_missing_object_has_no_uid() -> None:
    assert _resolver().current_uid(_target(name="web-1")) is None


def test_recreate_changes_the_uid() -> None:
    resolver = _resolver()
    resolver.recreate(_target())
    new = resolver.current_uid(_target())
    assert new is not None and new != UID
    assert re.fullmatch(r"[0-9a-f-]{1,64}", new)
    assert resolver.current_uid(_target(uid=new)) == new


def test_recreate_gives_a_fresh_uid_each_time() -> None:
    resolver = _resolver()
    resolver.recreate(_target())
    first = resolver.current_uid(_target())
    resolver.recreate(_target())
    assert resolver.current_uid(_target()) != first


def test_recreate_of_a_missing_object_is_an_error() -> None:
    with pytest.raises(KeyError):
        _resolver().recreate(_target(name="web-1"))


def test_the_double_does_not_alias_the_callers_dict() -> None:
    uids = {("prod", "shop", "Pod", "web-0"): UID}
    resolver = FakeTargetResolver(uids)
    uids.clear()
    assert resolver.current_uid(_target()) == UID
