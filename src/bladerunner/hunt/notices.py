# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The operator's notices in a session's evidence (D41). ``policy.notices`` says when and what.

``HuntSession`` inherits ``_Notices``. A notice is an ``operator_notice`` event: what it is
``about`` (``ABOUT``), what is left for a person ``todo`` (``TODO``, in that order) and what the
engine says of it. It repeats what other events of the evidence hold already, so it moves no state,
is no proof and never closes the session on its own: the TTL is not looked at here. (A disk that
takes no event closes the session, as at any other write.) The session keeps the last one
(``notice``), also past ``MAX_NOTICES``, when no more are written: the last written one says so
(``last_written``). A loss and a doubt that still stand are shown with whatever notice came after
them (``still_lost``, ``still_in_doubt``): none hides another. One that failed leaves an
``operator_notice_failed`` with its fixed code.

Whatever was named by somebody else than the engine goes as data (``as_data``), never as text of
the notice.
"""

from __future__ import annotations

import copy
import threading
from collections.abc import Callable, Mapping, Sequence
from typing import TYPE_CHECKING, Any, Final, cast

from bladerunner.hunt.lifecycle import State

if TYPE_CHECKING:
    from bladerunner.hunt.gate import EngineBinding

NOTICE: Final = "operator_notice"
NOTICE_FAILED: Final = "operator_notice_failed"
NOTICE_TYPES: Final = (NOTICE, NOTICE_FAILED)
MAX_NOTICES: Final = 256  # written, and as many failures: 2 MiB of the volume a session at most
MAX_NAMES: Final = 8
MAX_NAME: Final = 253  # as long as the name of a Kubernetes object

AUTHORIZED: Final = "authorized"
ENDED: Final = "ended"
SIGNATURE_NEEDED: Final = "signature_needed"
LOST: Final = "containment_lost"
IN_DOUBT: Final = "containment_in_doubt"
RELEASE_ENDED: Final = "release_ended"
SENSOR_LEFT: Final = "sensor_left"
TARGET_CHANGED: Final = "target_changed"
NOT_RUN: Final = "proposal_not_run"
DOUBTS_NOT_TOLD: Final = "doubts_not_told"
DETECTORS_FAILED: Final = "detectors_failed"
REPEAT_CAP: Final = "repeat_cap_reached"
ABOUT: Final = frozenset(
    {
        AUTHORIZED,
        ENDED,
        SIGNATURE_NEEDED,
        LOST,
        IN_DOUBT,
        RELEASE_ENDED,
        SENSOR_LEFT,
        TARGET_CHANGED,
        NOT_RUN,
        DOUBTS_NOT_TOLD,
        DETECTORS_FAILED,
        REPEAT_CAP,
    }
)

LOOK: Final = "look_at_the_pod"  # before anything else, whatever else there is to do
EARLIER_POLICIES: Final = "look_at_the_earlier_policies"
SIGN: Final = "sign_the_proposal"
RELEASE: Final = "release"  # only to end a release that a person signed already
ABORT_OR_WAIT: Final = "abort_or_wait_for_the_deadline"
CLOSE: Final = "close"
RELEASE_LATER: Final = "release_when_the_incident_is_over"
HUNT_AGAIN: Final = "hunt_again"
RUNBOOK: Final = "undo_by_the_runbook"  # only to end a release that a person signed already
RUNBOOK_LATER: Final = "undo_by_the_runbook_when_the_incident_is_over"
TODO: Final = (
    LOOK,
    EARLIER_POLICIES,
    SIGN,
    RELEASE,
    ABORT_OR_WAIT,
    CLOSE,
    RELEASE_LATER,
    HUNT_AGAIN,
    RUNBOOK,
    RUNBOOK_LATER,
)


def as_data(text: str) -> dict[str, object]:
    """A name that somebody else chose, marked and bounded as the normalizer does with a text."""
    kept = text[:MAX_NAME]
    return {
        "untrusted": True,
        "quoted": kept,
        "truncated": len(kept) < len(text),
        "length": len(text),
    }


class _Notices:
    """How the session keeps its operator's notices. Mixed into ``HuntSession``."""

    _notice: Mapping[str, object] | None = None
    _loss: Mapping[str, object] | None = None  # the last one told
    _doubt: Mapping[str, object] | None = None  # the last one told
    _in_doubt: frozenset[str] = frozenset()  # the parts that the last look could not verify
    _notices = 0
    _notices_failed = 0

    if TYPE_CHECKING:  # what the session defines
        _lock: threading.RLock

        def _current(self) -> State: ...
        def _in_place(self) -> list[dict[str, object]]: ...
        def _run(
            self, operation: Callable[[], Any], rejection: type[Exception], *, wait: bool = False
        ) -> Any: ...
        def _check_binding(self, binding: object, actor: str, step: str) -> None: ...
        def _write(self, source: str, type: str, payload: object) -> str: ...

    @property
    def notice(self) -> dict[str, object] | None:
        """The last notice, with the loss and the doubt that it would hide, if they still stand
        (``still_lost``, ``still_in_doubt``). A copy."""
        with self._lock:
            if self._notice is None:
                return None
            shown = copy.deepcopy(dict(self._notice))
            in_place = self._in_place()
            lost = any(entry.get("lost") for entry in in_place)
            for key, told, stands in (
                ("still_lost", self._loss, lost),
                ("still_in_doubt", self._doubt, in_place and self._in_doubt),
            ):
                if stands and told is not None and told is not self._notice:
                    shown[key] = copy.deepcopy(dict(told))
            return shown

    def engine_notice(
        self,
        binding: EngineBinding,
        about: str,
        says: Mapping[str, object],
        todo: Sequence[str],
        *,
        actor: str,
    ) -> None:
        """Write ``operator_notice``. ``ValueError`` or ``TypeError`` for a malformed one, with
        nothing written; ``TransitionRejected`` without the engine's binding and
        ``EvidenceError`` once the session is closed."""
        if about not in ABOUT or not set(todo) <= set(TODO):
            raise ValueError("unknown notice")
        _session._require_text("actor", actor)
        plain = cast("dict[str, object]", _session._plain_json(dict(says), "says"))
        payload = {
            **plain,
            "about": about,
            "todo": [step for step in TODO if step in todo],
            "actor": _session._recordable(actor),
        }

        def write() -> None:
            self._check_open(binding, actor)
            self._notice = payload
            if about == LOST:
                self._loss = payload
            elif about == IN_DOUBT:
                self._doubt = payload
            if self._notices < MAX_NOTICES:
                self._notices += 1
                last = {"last_written": True} if self._notices == MAX_NOTICES else {}
                self._write(_session._SESSION, NOTICE, {**payload, **last})

        self._run(write, _session.TransitionRejected)

    def engine_notice_failed(
        self, binding: EngineBinding, about: str, code: str, *, actor: str
    ) -> None:
        """Write ``operator_notice_failed``: the operator was not told, or not everywhere."""
        if about not in ABOUT or type(code) is not str or not _session._CODE.fullmatch(code):
            raise ValueError("unknown notice, or not a code")
        _session._require_text("actor", actor)
        payload = {"about": about, "code": code, "actor": _session._recordable(actor)}

        def write() -> None:
            self._check_open(binding, actor)
            if self._notices_failed < MAX_NOTICES:
                self._notices_failed += 1
                self._write(_session._SESSION, NOTICE_FAILED, payload)

        self._run(write, _session.TransitionRejected)

    def _check_open(self, binding: object, actor: str) -> None:
        self._check_binding(binding, actor, NOTICE)
        if self._current() is State.CLOSED:
            raise _session.EvidenceError("the session is closed")


# Last: the session module imports this one, and the methods above read its names when they run.
from bladerunner.hunt import session as _session
