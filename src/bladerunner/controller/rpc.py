# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""Skeleton."""

from __future__ import annotations

from collections.abc import Mapping

from bladerunner.controller.wire import Handler
from bladerunner.hunt.proposals import TargetResolver


def resolve_target_handler(resolver: TargetResolver) -> Handler:
    def resolve(args: Mapping[str, object]) -> object:
        return {"uid": None}

    return resolve
