# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""What the controller answers the engine (ADR-014 as amended on 2026-12-10).

The controller holds the ServiceAccount token, so it resolves targets for the engine
(``resolve_target``: ``{cluster, namespace, kind, name}`` -> ``{"uid": <uid> | None}``). The
request is checked field by field, as any message on the socket; a malformed one is refused
``bad_request``, and a failure of the cluster lookup is ``unresolved``, never its text.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Final

from pydantic import ValidationError

from bladerunner.controller.wire import Handler, RequestRefused
from bladerunner.hunt.proposals import TargetRef, TargetResolver

_QUERY: Final = frozenset({"cluster", "namespace", "kind", "name"})
# Only to check the other fields: the resolver ignores a target's uid.
_ANY_UID: Final = "00000000-0000-0000-0000-000000000000"


def resolve_target_handler(resolver: TargetResolver) -> Handler:
    """The ``resolve_target`` handler over ``resolver``."""

    def resolve(args: Mapping[str, object]) -> object:
        if set(args) != _QUERY:
            raise RequestRefused("bad_request")
        try:
            target = TargetRef.model_validate({**args, "uid": _ANY_UID})
        except ValidationError:
            raise RequestRefused("bad_request") from None
        try:
            uid = resolver.current_uid(target)
        except Exception:  # noqa: BLE001 - the engine sees a code, never the API's text
            raise RequestRefused("unresolved") from None
        return {"uid": uid}

    return resolve
