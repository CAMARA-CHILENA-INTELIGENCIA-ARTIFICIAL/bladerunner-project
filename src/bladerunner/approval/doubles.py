# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""Doubles for the demo and the tests. They are not wired to any cluster."""

from __future__ import annotations

import uuid
from collections.abc import Mapping

from bladerunner.hunt.proposals import TargetRef


class StaticTargetResolver:
    """A test and demo double, NOT a Kubernetes resolver: it knows only the uids it was given.

    Keys are ``(cluster, namespace, kind, name)``. ``recreate`` simulates deleting and
    recreating an object, which gives it a new uid. The real resolver arrives with M1-C.
    """

    def __init__(self, uids: Mapping[tuple[str, str, str, str], str]) -> None:
        self._uids = dict(uids)

    @staticmethod
    def _key(target: TargetRef) -> tuple[str, str, str, str]:
        return (target.cluster, target.namespace, target.kind, target.name)

    def current_uid(self, target: TargetRef) -> str | None:
        return self._uids.get(self._key(target))

    def recreate(self, target: TargetRef) -> None:
        """Give an existing object a new uid. Raises ``KeyError`` if it does not exist."""
        key = self._key(target)
        if key not in self._uids:
            raise KeyError(key)
        self._uids[key] = str(uuid.uuid4())
