# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The engine's target resolver: a request to the controller (ADR-014 as amended, C10).

The engine container has no ServiceAccount token, so it never reads the cluster: it asks the
controller, which holds the token and the ``KubeTargetResolver``, with one ``resolve_target``
request per lookup over the controller's socket, within ``deadline_s``. Anything but a
well-formed answer in time (no controller, a silent or slow one, an answer that is not ``None``
or a uid) raises ``ResolverUnavailable``: the policy engine turns every resolver failure into a
``target_unresolved`` refusal, and it calls the resolver outside the session's lock.
"""

from __future__ import annotations

import logging
import socket
from collections.abc import Callable
from typing import Final

from pydantic import ValidationError

from bladerunner.controller.wire import RequestRefused, WireError, call
from bladerunner.hunt.proposals import TargetRef

logger = logging.getLogger(__name__)

RESOLVE_DEADLINE_S: Final = 2.0


class ResolverUnavailable(Exception):
    """The controller gave no usable answer in time."""


class RemoteTargetResolver:
    """A ``TargetResolver`` that asks the controller through ``connect``. See the module."""

    def __init__(
        self, connect: Callable[[], socket.socket], *, deadline_s: float = RESOLVE_DEADLINE_S
    ) -> None:
        if not deadline_s > 0:
            raise ValueError("deadline_s must be positive")
        self._connect = connect
        self._deadline_s = deadline_s

    def current_uid(self, target: TargetRef) -> str | None:
        """The uid the controller reports for ``target`` now, or None if it is gone."""
        query = target.model_dump(include={"cluster", "namespace", "kind", "name"})
        try:
            with self._connect() as conn:
                reply = call(conn, "resolve_target", query, deadline_s=self._deadline_s)
        except (WireError, RequestRefused, OSError) as exc:
            logger.warning("the controller did not resolve a target: %s", type(exc).__name__)
            raise ResolverUnavailable(type(exc).__name__) from None
        if type(reply) is not dict or set(reply) != {"uid"}:
            raise ResolverUnavailable("malformed answer")
        uid = reply["uid"]
        if uid is None:
            return None
        try:
            TargetRef.model_validate({**query, "uid": uid})
        except ValidationError:
            raise ResolverUnavailable("malformed uid") from None
        return str(uid)
