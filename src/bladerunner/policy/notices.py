# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""When the operator is told, and what (D41). Mixed into ``PolicyEngine``.

Rungs 1 and 2 run with no signature, so somebody has to be told that they did. Each notice goes to
the engine's log, to the session's evidence and to ``hunt status`` (``hunt.notices``):

* an action was ``authorized``, just before its actuator is called, and how it ``ended``. An end
  that is not a containment that held is told too, with what is left to do;
* ``signature_needed``: the open proposal runs only if somebody signs it (the policy is done
  trying it, a signed release came before, a signed run did not start);
* ``containment_lost`` and ``containment_in_doubt``: what held and does not any more, and what
  cannot be verified now, an earlier policy of the namespace (``earlier_policy_present``) included;
* ``doubts_not_told``: there is no room for more changes of what cannot be verified
  (``watch.MAX_CHANGES``), so no later doubt of that containment is told, nor a loss that was told
  already and comes back; a new one is. Told again for each containment that follows;
* ``release_ended``: whole, ``partial`` or ``unknown``, with its steps;
* ``sensor_left``: a sensor stays in the pod with nobody reading it;
* ``detectors_failed``: the detectors may have missed something, so maybe nothing is proposed;
* ``repeat_cap_reached``: the sensor left out repeated uses in a released session, so an attack that
  goes on may have no event. Once for each release;
* ``target_changed`` and ``proposal_not_run``: an open proposal that no signature can run, because
  its pod is not there any more, or because the policy does not let it or there is no contain grant
  (it is asked for once, at the promotion, and an answer that came late is not used).

``release`` is asked for only after a release that was not whole. To release gives the network back
and wakes the agent, and a suspect can cause a loss or a doubt: the answer to those is to look.

Each thing in ``todo`` can be done in the state the session is in, and does what it says.

A notice is told after the fact is in the evidence, or instead of nothing. Its line of the log is
written by another thread (``log_lines``): an action never waits for the log. It decides nothing and
raises nothing: one that fails is ``operator_notice_failed``, or a line of the log if that cannot
be written either. What the cluster's tenants named is quoted as data.

Nothing here reaches outside the cluster: that channel is TASK-032 (``Operations(notice=...)``).
"""

from __future__ import annotations

import json
import logging
from collections.abc import Callable, Iterable, Mapping, Sequence
from typing import TYPE_CHECKING, Any, Final

from bladerunner.hunt import notices as said
from bladerunner.hunt.lifecycle import State
from bladerunner.log_lines import LINES
from bladerunner.policy.checker import EARLIER_POLICY, ContainmentCheck
from bladerunner.policy.grants import GRANTED
from bladerunner.policy.isolation import WIDE
from bladerunner.policy.watch import Loss

if TYPE_CHECKING:
    from bladerunner.hunt.gate import EngineBinding
    from bladerunner.hunt.session import HuntSession
    from bladerunner.policy.engine import _Entry
    from bladerunner.policy.grants import GrantSender
    from bladerunner.policy.isolation import IsolationChoice
    from bladerunner.policy.loader import Policy
    from bladerunner.policy.models import Decision

NOT_WRITTEN: Final = "not_written"
NOT_LOGGED: Final = "not_logged"
CHANNEL_FAILED: Final = "channel_failed"
HELD: Final = "held"
# What the controller may declare of a sensor that runs on in the pod (``controller.sensors``).
SENSOR_CODES: Final = frozenset({"sensor_left_attached", "sensor_unconfirmed"})
MAX_SENSORS_TOLD: Final = 16  # sensors and codes: a controller that lies cannot fill the notices
TARGET_CODES: Final = frozenset({"target_uid_mismatch", "target_not_found", "target_recreated"})
# Why a proposal is not run, signed or not, besides that its pod is not there (``TARGET_CODES``).
NO_RIGHT_CODES: Final = frozenset({"contain_not_granted", "contain_grant_unknown", "no_actuator"})

_Build = Callable[[], "tuple[Mapping[str, object], Sequence[str]]"]


class _Notices:
    """Mixed into ``PolicyEngine``. See the module. Nothing public here raises."""

    _sensors_told: frozenset[tuple[str, str]] = frozenset()
    _dead: frozenset[str] = frozenset()  # proposals that nothing runs

    if TYPE_CHECKING:  # what the engine defines
        _entries: dict[str, _Entry]
        _fixed: IsolationChoice | None
        _policy: Policy
        _grant_sender: GrantSender | None

        def _bound(self) -> tuple[HuntSession, EngineBinding]: ...

    def notify_action(
        self, moment: str, decision: Decision, action: Mapping[str, object] | None
    ) -> None:
        """An action was ``authorized`` (``action`` is None) or ``ended`` as ``action`` says."""

        def build() -> tuple[dict[str, object], list[str]]:
            proposal = self._entries[decision.decision_id].proposal
            says: dict[str, object] = {
                "proposal_id": decision.proposal_id,
                "decision_id": decision.decision_id,
                "requested": int(decision.requested),
                "signed": decision.requires_signature,
            }
            if action is None:
                return {**says, "action": proposal.action}, []
            held = action.get("verification") == HELD
            says |= {**action, "action": proposal.action, "contained": held}
            fixed, check = self._fixed, self._entries[decision.decision_id].check
            if fixed is not None and fixed.form != WIDE:
                says["replacement_not_covered"] = fixed.reason  # ADR-016 item 4
            code = action.get("code")
            if action.get("detail") in TARGET_CODES | NO_RIGHT_CODES:
                self._dead |= {decision.proposal_id}
            return {**says, **_earlier([code], check)}, self._todo(held=held, codes=[code])

        self._notify(moment, build)

    def notify_signature(self, proposal_id: str, reason: str) -> None:
        """``proposal_id`` is open and runs only with a signature, for ``reason``; or not even so."""
        says = {"proposal_id": proposal_id, "reason": reason}
        if reason in TARGET_CODES:
            self._dead |= {proposal_id}
            self._notify(said.TARGET_CHANGED, lambda: (says, [said.LOOK, said.HUNT_AGAIN]))
        elif reason in NO_RIGHT_CODES:
            self.notify_not_run(proposal_id, [reason])
        else:
            self._notify(said.SIGNATURE_NEEDED, lambda: (says, [said.LOOK, said.SIGN]))

    def notify_not_run(self, proposal_id: str, reasons: Sequence[str]) -> None:
        """``proposal_id`` is open and nothing runs it, signed or not, for ``reasons``."""
        self._dead |= {proposal_id}
        says = {"proposal_id": proposal_id, "reasons": list(reasons)}
        self._notify(said.NOT_RUN, lambda: (says, [said.LOOK, said.HUNT_AGAIN]))

    def notify_detectors(self, code: str) -> None:
        """The session's detectors failed, with ``code``. Whoever calls does it once per code."""
        self._notify(said.DETECTORS_FAILED, lambda: ({"code": code}, [said.LOOK]))

    def notify_repeat_cap(self, code: str) -> None:
        """The sensor's cap on repeated uses was reached in a released session. Whoever calls does it
        once for each release."""
        self._notify(said.REPEAT_CAP, lambda: ({"code": code}, [said.LOOK]))

    def notify_sensor(self, sensor: str, code: str) -> None:
        """The controller declared ``code`` of ``sensor``: told once for each sensor and each of
        ``SENSOR_CODES``, at most ``MAX_SENSORS_TOLD`` in all."""
        key, told = (sensor, code), self._sensors_told
        if code not in SENSOR_CODES or key in told or len(told) >= MAX_SENSORS_TOLD:
            return
        self._sensors_told |= {key}
        says = {"sensor": sensor, "code": code}
        self._notify(said.SENSOR_LEFT, lambda: (says, [said.LOOK]))

    def notice_failed(self, about: str, code: str) -> None:
        """Write that the notice did not reach whoever it was for, or say it in the log."""
        try:
            session, binding = self._bound()
            session.engine_notice_failed(binding, about, code, actor=_engine.ENGINE_ACTOR)
        except Exception as exc:  # noqa: BLE001 - a closed session, or no evidence to write in
            line = f"a notice ({about}) failed, and it is not written: {_name(exc)}"
            LINES.put(logging.ERROR, line)

    def _notify_loss(self, loss: Loss, check: ContainmentCheck) -> None:
        says = {
            "decision_id": loss.cited.decision_id,
            "action": loss.cited.action,
            "part": loss.part,
            "code": loss.code,
            "object": loss.object,
        }
        self._notify(said.LOST, lambda: (says, self._todo(held=False)))

    def _notify_doubt(
        self, decision_id: str, codes: Mapping[str, str], check: ContainmentCheck
    ) -> None:
        """``codes``: why each part cannot be verified."""

        def build() -> tuple[dict[str, object], list[str]]:
            says = {"decision_id": decision_id, "parts": sorted(codes), "codes": dict(codes)}
            why = list(codes.values())
            return {**says, **_earlier(why, check)}, self._todo(held=False, codes=why)

        self._notify(said.IN_DOUBT, build)

    def _notify_silence(self, decision_id: str, parts: frozenset[str]) -> None:
        """No later doubt is told; ``parts`` are in doubt now."""
        says = {"decision_id": decision_id, "parts": sorted(parts)}
        self._notify(said.DOUBTS_NOT_TOLD, lambda: (says, [said.LOOK]))

    def _notify_release(self, complete: bool) -> None:
        def build() -> tuple[dict[str, object], list[str]]:
            session, _ = self._bound()
            release = session.release or {}
            if complete and session.state is not State.PROPOSAL:
                return release, []
            todo = self._todo(held=False)
            if (
                not complete
                and session.state in (State.PROPOSAL, State.OBSERVING)
                and session.applied
            ):
                todo.append(said.RELEASE if self._has_right() else said.RUNBOOK)
            return release, todo

        self._notify(said.RELEASE_ENDED, build)

    def _todo(self, *, held: bool, codes: Iterable[object] = ()) -> list[str]:
        """What a person can do now, by where the session is: each is a way that it takes."""
        session, _ = self._bound()
        state = session.state
        if state is State.CLOSED:
            return [said.LOOK, said.RUNBOOK_LATER]
        if held and state is State.VERIFYING:
            return [said.CLOSE]
        right = self._has_right()
        if held:
            return [said.RELEASE_LATER] if right else [said.LOOK, said.RUNBOOK_LATER]
        todo = [said.LOOK]
        if EARLIER_POLICY in codes:
            todo.append(said.EARLIER_POLICIES)
        if state in (State.CONTAINING, State.VERIFYING):
            todo.append(said.ABORT_OR_WAIT)
        proposal = session.current_proposal
        if state is State.PROPOSAL and proposal is not None:
            if proposal.proposal_id in self._dead or not right:
                todo.append(said.HUNT_AGAIN)
            elif (
                session.automatic_stopped
                or session.automatic_over
                or proposal.rung in self._policy.signature_required_rungs
            ):  # otherwise the engine runs it
                todo.append(said.SIGN)
        return todo

    def _has_right(self) -> bool:
        """Whether the session holds contain, which a containment and a release need. It is not
        given again: without it only the runbook undoes, and only another hunt contains."""
        grants, (_, binding) = self._grant_sender, self._bound()
        return grants is None or grants.contain_answer(binding.session_id) == GRANTED

    def _notify(self, about: str, build: _Build) -> None:
        try:
            session, binding = self._bound()
            says, todo = build()
            todo = [step for step in said.TODO if step in todo]
            line = json.dumps({**says, "about": about, "todo": todo}, sort_keys=True)
            line = f"{binding.session_id}: operator notice: {line}"  # ASCII, one line
            logged = LINES.put(logging.WARNING, line)
            session.engine_notice(binding, about, says, todo, actor=_engine.ENGINE_ACTOR)
        except Exception as exc:  # noqa: BLE001 - whoever is told never stops what is told
            LINES.put(logging.ERROR, f"a notice ({about}) failed: {_name(exc)}")
            self.notice_failed(about, NOT_WRITTEN)
        else:
            if not logged:
                self.notice_failed(about, NOT_LOGGED)


def _earlier(codes: Iterable[object], check: ContainmentCheck | None) -> dict[str, Any]:
    """The policies evaluated before ours, if they are why nobody can say that it holds."""
    reading = None if check is None else check.reading
    if EARLIER_POLICY not in codes or reading is None:
        return {}
    names = [said.as_data(name) for name in reading.earlier_policies[: said.MAX_NAMES]]
    return {"earlier": reading.earlier, "earlier_policies": names}


def _name(exc: Exception) -> str:
    return type(exc).__name__


# Last: the engine module imports this one.
from bladerunner.policy import engine as _engine
