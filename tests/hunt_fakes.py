# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""In-memory stand-ins for the hunt session's collaborators."""

from __future__ import annotations

import dataclasses
import hashlib
import hmac
import weakref
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from datetime import datetime
from typing import Any

from bladerunner.approval.doubles import StaticTargetResolver
from bladerunner.hunt.canonical import canonical
from bladerunner.hunt.gate import EngineBinding, EngineView, Settlement, decision_bytes
from bladerunner.hunt.lifecycle import Event, State
from bladerunner.hunt.proposals import (
    ApprovalRequest,
    PolicyRef,
    ProposalDraft,
    ProposalRecord,
    TargetRef,
)
from bladerunner.hunt.redaction import Redacted
from bladerunner.hunt.session import HuntSession


def plain(value: Any) -> Any:
    """A normalized value with each untrusted-text record replaced by its quoted text."""
    if type(value) is dict:
        if value.get("untrusted") is True and "quoted" in value:
            return value["quoted"]
        return {key: plain(item) for key, item in value.items()}
    if type(value) is list:
        return [plain(item) for item in value]
    return value


def fields(payload: Any) -> Any:
    """The fields of a stored observation, as plain values."""
    return plain(payload["fields"])


class FakeRecorder:
    """Keeps events in memory. With ``fail`` set it behaves like a broken disk.

    ``on_write`` runs inside every write, after the data is stored: the place where a
    signal handler would interrupt it. ``on_redact`` runs while a payload is redacted.
    """

    def __init__(self) -> None:
        self.events: list[tuple[str, str, dict[str, object]]] = []
        self.observed: list[Mapping[str, object] | None] = []  # what the session adds to each one
        self.sealed = False
        self.fail = False
        self.reentered = False
        self.on_write: Callable[[str], object] = lambda operation: None
        self.on_redact: Callable[[], object] = lambda: None
        self._writing = False

    def fingerprint(self, text: str) -> str:
        digest = hmac.new(b"fake recorder", text.encode(errors="surrogatepass"), hashlib.sha256)
        return f"secret:hmac-sha256:{digest.hexdigest()[:16]}"

    def redact(self, payload: object) -> object:
        self.on_redact()
        return payload

    def redact_observation(self, payload: object, stop: Callable[[], bool] | None = None) -> object:
        return self.redact(payload)

    def stop_redaction(self) -> None:
        self.redaction_stops = getattr(self, "redaction_stops", 0) + 1

    def append(
        self, source: str, type: str, payload: Any, observed: Mapping[str, object] | None = None
    ) -> str:
        if isinstance(payload, Redacted):  # what ``redact`` returned, as the real store takes it
            payload = payload.content
        with self._write("append"):
            self.events.append((source, type, dict(payload)))
            self.observed.append(observed)
        return f"events/{len(self.events):06d}"

    def seal(self) -> str:
        with self._write("seal"):
            self.sealed = True
        return "f" * 64

    def _hash(self, seq: int) -> str:
        return hashlib.sha256(f"event-{seq}".encode()).hexdigest()

    def chain_head(self) -> tuple[int, str]:
        return len(self.events), self._hash(len(self.events))

    def verify_prefix(self, upto: int) -> str | None:
        if type(upto) is not int or not 0 <= upto <= len(self.events):
            return None
        return self._hash(upto)

    def read_event(self, seq: int) -> tuple[str, dict[str, object]]:
        if type(seq) is not int or not 1 <= seq <= len(self.events):
            raise FileNotFoundError(f"event {seq}")
        source, event_type, payload = self.events[seq - 1]
        content: dict[str, object] = {"seq": seq, "source": source, "type": event_type}
        content["payload"] = payload
        content.update(self.observed[seq - 1] or {})
        return self._hash(seq), content

    @contextmanager
    def _write(self, operation: str) -> Iterator[None]:
        self.reentered = self.reentered or self._writing
        if self.fail:
            raise OSError("disk full")
        if self.sealed:
            raise RuntimeError("already sealed")
        self._writing = True
        try:
            yield
            self.on_write(operation)
        finally:
            self._writing = False

    def of_type(self, type: str) -> list[dict[str, object]]:
        return [payload for _, event_type, payload in self.events if event_type == type]


def accept_promotion(info: Any, actor: str, approval: Any) -> tuple[str, ...]:
    """A promotion verifier double that accepts any request: for the tests about what follows a
    promotion (ADR-015). The promotion's own checks run with real signatures
    (``tests/test_approval_promotion.py``)."""
    return ("test@security",)


# What a test promotes with when its verifier is ``accept_promotion``: a payload with a head.
TEST_PROMOTION = ApprovalRequest(
    canonical({"action": "promote_enforce", "evidence": {"seq": 0, "sha256": "0" * 64}}),
    (b"-----BEGIN SSH SIGNATURE-----\ntest\n-----END SSH SIGNATURE-----\n",),
)


class FakeTargetResolver(StaticTargetResolver):
    """The demo's static resolver, reused as the hunt tests' resolver (tests may import both packages)."""


# The policy that every test session is opened under. Its hash is computed, not a literal.
TEST_POLICY = PolicyRef(
    version="test.1",
    sha256=hashlib.sha256(b"bladerunner test policy").hexdigest(),
    huntable=frozenset({"agents", "shop", "payments", "a"}),
    deadlines={"containing_s": 600, "verifying_s": 600},
    max_extensions=4,
)


FAKE_UID = "0f6c2b1e-0000-4a2b-9c3d-0123456789ab"
ENGINE = "engine"


@dataclasses.dataclass(frozen=True)
class FakeDecision:
    """The fields of a policy decision that the session checks, for tests of ``hunt`` alone."""

    decision_id: str
    proposal_id: str
    outcome: str
    requested: int
    eligible: int
    reasons: tuple[str, ...]
    requires_signature: bool
    policy_version: str
    policy_sha256: str
    transitions: int
    issued_wall: datetime
    issued_mono: float
    mac: str | None = None


_BINDINGS: weakref.WeakKeyDictionary[HuntSession, EngineBinding] = weakref.WeakKeyDictionary()


def binding_of(session: HuntSession) -> EngineBinding:
    """The session's engine binding, made on first use. Tests only: an engine binds once."""
    binding = _BINDINGS.get(session)
    if binding is None:
        binding = _BINDINGS[session] = session.bind_engine()
    return binding


def verify_approval(
    verifier: Any, request: Any, session: HuntSession, binding: EngineBinding | None = None
) -> Any:
    """Settle ``request`` as the policy engine does, with the session's binding (or ``binding``,
    for a session that an engine bound). ``ApprovalVerifier.verify`` is private since C7."""
    return verifier._verify(
        request, session, binding if binding is not None else binding_of(session)
    )


def draft_for(session: HuntSession, *, action: str = "suspend", rung: int = 1) -> ProposalDraft:
    """A draft whose target is the session's scope object."""
    scope = session.info.scope
    target = TargetRef(**scope.model_dump(), uid=FAKE_UID)
    return ProposalDraft(
        action=action,
        rung=rung,
        target=target,
        evidence_refs=(),
        skip_from_rung=None,
        justification_sha256=None,
    )


def open_proposal(
    session: HuntSession, draft: Any, *, actor: str = ENGINE, **options: Any
) -> ProposalRecord:
    """Open ``draft`` as the policy engine does, through the session's binding."""
    return session.open_proposal(draft, actor=actor, binding=binding_of(session), **options)


class EngineDriver:
    """Takes the gated steps of a session as the policy engine would, without ``policy``.

    ``apply`` maps each event to those steps: ``authorize`` is a decision to execute and its
    authorization, ``containment_held`` a verified containment and the close, ``continue_hunt``
    a verified containment and the return to observing. Other events go to ``session.apply``.
    """

    def __init__(self, session: HuntSession, actor: str = ENGINE) -> None:
        self.session = session
        self.binding = binding_of(session)
        self.actor = actor
        self.decision: FakeDecision | None = None
        self.held = False
        self.action = "suspend"  # of the last proposal: draft_for's by default

    def propose(self, draft: ProposalDraft | None = None, **options: Any) -> ProposalRecord:
        draft = draft or draft_for(self.session)
        record = self.session.open_proposal(
            draft, actor=self.actor, binding=self.binding, **options
        )
        self.action = draft.action
        return record

    def make(self, view: EngineView, **changes: Any) -> FakeDecision:
        """A decision for ``view``, MAC'd with the binding unless ``mac`` is given."""
        proposal = view.proposal
        fields: dict[str, Any] = {
            "decision_id": view.next_decision_id,
            "proposal_id": "pr-1" if proposal is None else proposal.proposal_id,
            "outcome": "execute",
            "requested": 1 if proposal is None else proposal.rung,
            "eligible": 1 if proposal is None else proposal.rung,
            "reasons": (),
            "requires_signature": False,
            "policy_version": self.session.policy.version,
            "policy_sha256": self.session.policy.sha256,
            "transitions": view.transitions,
            "issued_wall": view.now_wall,
            "issued_mono": float(view.now_mono),
        }
        mac = changes.pop("mac", None)
        fields.update(changes)
        decision = FakeDecision(**fields)
        if mac is None:
            mac = self.binding.mac(decision_bytes(decision))
        return dataclasses.replace(decision, mac=mac)

    def decide(self, notes: Sequence[Mapping[str, object]] = (), **changes: Any) -> FakeDecision:
        decision = self.session.engine_decide(
            self.binding, lambda view: self.make(view, **changes), actor=self.actor, notes=notes
        )
        self.decision = decision
        self.held = False
        return decision

    def _current(self, decision: FakeDecision | None) -> FakeDecision:
        """The decision given, else the last one made, else one the session never made."""
        found = decision or self.decision
        if found is None:
            policy = self.session.policy
            found = FakeDecision(
                "dc-1", "pr-1", "execute", 1, 1, (), False, policy.version, policy.sha256, 0,
                self.session.info.created_at, 0.0, "0" * 64,
            )  # fmt: skip
        return found

    def authorize(
        self,
        decision: FakeDecision | None = None,
        *,
        gate: Callable[[Any], str | None] = lambda context: None,
        settlements: Sequence[Settlement] = (),
    ) -> State:
        return self.session.engine_authorize(
            self.binding, self._current(decision), actor=self.actor, gate=gate,
            settlements=settlements,
        )  # fmt: skip

    def _action(self) -> str:
        """The action of the session's current proposal, else of the last one proposed here."""
        proposal = self.session.engine_view(self.binding).proposal
        return self.action if proposal is None else str(proposal.action)

    def finish(
        self, decision: FakeDecision | None = None, *, ok: bool = True, detail: str = "done"
    ) -> State:
        """``action_finished``; for ``suspend``, a stopper that may have signalled."""
        signal = True if self._action() == "suspend" else None
        return self.session.engine_finish(
            self.binding,
            self._current(decision),
            actor=self.actor,
            ok=ok,
            detail=detail,
            signal_sent=signal,
        )

    def verified(self, decision: FakeDecision | None = None, *, held: bool = True) -> State:
        """``containment_verified``; for ``suspend``, at rung 1 with a suspension that held, or
        at rung 1 failed."""
        reached: dict[str, Any] = {}
        if self._action() == "suspend":
            suspension = "verified" if held else "unverified"
            reached = {"rung": 1, "suspension": suspension, "reason": "suspend_stopped"}
        state = self.session.engine_verified(
            self.binding, self._current(decision), actor=self.actor, held=held, **reached
        )
        self.held = held
        return state

    def conclude(self, decision: FakeDecision | None = None) -> State:
        return self.session.engine_conclude(self.binding, self._current(decision), actor=self.actor)

    def continue_hunt(self, decision: FakeDecision | None = None) -> State:
        return self.session.engine_continue(self.binding, self._current(decision), actor=self.actor)

    def apply(self, event: Event, *, actor: str | None = None, detail: str = "") -> State:
        """Take ``event`` the way the engine would. Raises like the session does."""
        event = Event(event)
        if event is Event.PROPOSE:
            self.propose()
            return State.PROPOSAL
        if event is Event.AUTHORIZE:
            self.decide()
            return self.authorize()
        if event is Event.ACTION_FINISHED:
            return self.finish()
        if event is Event.CONTAINMENT_FAILED:
            return self.verified(held=False)
        if event in (Event.CONTAINMENT_HELD, Event.CONTINUE_HUNT):
            if not self.held:
                self.verified(held=True)
            if event is Event.CONTAINMENT_HELD:
                return self.conclude()
            return self.continue_hunt()
        return self.session.apply(event, actor=actor or self.actor, detail=detail)
