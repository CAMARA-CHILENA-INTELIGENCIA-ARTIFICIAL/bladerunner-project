# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""Verify a signed approval just before acting.

An irreversible action runs only with a fresh human signature over canonical bytes that name a
checkpoint of this session's evidence. The verifier checks, in order, the payload,
the signatures, the proposal, the object, the evidence, the time, the session and the nonce (see
``reasons``); the first failure wins and the session records ``approval_rejected``. ``ssh-keygen``
runs outside the session's lock; the rest runs under it, through ``HuntSession.settle_approval``,
which spends the nonce and records ``approval_accepted``.

Signatures are checked with a temporary copy of the allowed signers that were parsed, never with a
file that ssh-keygen would read on its own, and only for principals taken from that parse.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import logging
import os
import tempfile
from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import MappingProxyType
from typing import NamedTuple

from bladerunner.approval import sshsig
from bladerunner.approval.canonical import CanonicalError, canonical
from bladerunner.approval.payload import (
    RELEASE_CONTAINMENT,
    ApprovalPayload,
    PayloadError,
    parse_payload,
)
from bladerunner.approval.reasons import ReasonCode
from bladerunner.approval.signers import AllowedSigners
from bladerunner.hunt.corroborations import corroborations_sha256
from bladerunner.hunt.gate import EngineBinding, Settlement
from bladerunner.hunt.lifecycle import State
from bladerunner.hunt.promotion import PromotionVerifier
from bladerunner.hunt.proposals import ApprovalRequest, NonceConsumer, TargetResolver
from bladerunner.hunt.release import ReleaseVerifier
from bladerunner.hunt.session import (
    ApprovalContext,
    EvidenceError,
    ExtensionVerifier,
    HuntSession,
    Mode,
    SessionInfo,
    TransitionRejected,
)

logger = logging.getLogger(__name__)

MAX_PAYLOAD_BYTES = 8 * 1024
MAX_SIGNATURES = 4
# The most ``verify`` runs (one ssh-keygen process each) for one signature: so a request costs at
# most MAX_SIGNATURES * (1 + MAX_FALLBACK_PRINCIPALS) processes, whatever the signers file holds.
MAX_FALLBACK_PRINCIPALS = 8
MAX_VALIDITY = timedelta(minutes=15)  # the module's cap; the policy sets a lower one
MAX_SKEW = timedelta(minutes=5)
EXTEND_TTL = "extend_ttl"
PROMOTE_ENFORCE = "promote_enforce"
# What a role may sign besides rungs: the session's own actions, each a right of its own.
SESSION_RIGHTS = frozenset({EXTEND_TTL, PROMOTE_ENFORCE, RELEASE_CONTAINMENT})
# Rung 4 (terminate) always needs two distinct principals, whatever a policy lists. The policy
# package enforces the same floor on what it loads and decides (``hunt <- approval <- policy``).
MUST_BE_TWO_PERSON = frozenset({4})
_ARMOR = b"-----BEGIN SSH SIGNATURE-----"
_STAMP = "%Y-%m-%dT%H:%M:%SZ"
_TOKEN = object()


@dataclass(frozen=True)
class VerifiedApproval:
    """An approval that was verified and recorded. Only ``ApprovalVerifier`` makes one."""

    _token: object = field(repr=False, compare=False)
    payload: ApprovalPayload
    principals: tuple[str, ...]
    checkpoint_seq: int

    def __post_init__(self) -> None:
        if self._token is not _TOKEN:
            raise TypeError("only ApprovalVerifier makes a VerifiedApproval")


@dataclass(frozen=True)
class CheckedApproval:
    """An approval whose checks passed without spending its nonce or writing anything.

    Only ``ApprovalVerifier.check`` makes one. It means "would be accepted now", never "accepted":
    the policy engine decides with it, and ``execute`` verifies and records the approval again.
    """

    _token: object = field(repr=False, compare=False)
    payload: ApprovalPayload
    principals: tuple[str, ...]

    def __post_init__(self) -> None:
        if self._token is not _TOKEN:
            raise TypeError("only ApprovalVerifier makes a CheckedApproval")


@dataclass(frozen=True)
class PreparedApproval:
    """An approval whose signatures were checked, ready to be settled inside another session
    step (``HuntSession.engine_authorize``). Only ``ApprovalVerifier.prepare`` makes one.

    ``payload`` is None when the bytes are not a payload; ``settlement`` still settles it, as a
    rejection with its reason.
    """

    _token: object = field(repr=False, compare=False)
    payload: ApprovalPayload | None
    principals: tuple[str, ...]
    settlement: Settlement

    def __post_init__(self) -> None:
        if self._token is not _TOKEN:
            raise TypeError("only ApprovalVerifier makes a PreparedApproval")


class ApprovalRejected(Exception):
    """The approval was not accepted. ``reason`` says why."""

    def __init__(self, reason: ReasonCode) -> None:
        super().__init__(f"approval rejected: {reason.value}")
        self.reason = reason


class _Signed(NamedTuple):
    """What steps 1 and 2 found, outside the lock."""

    payload: ApprovalPayload | None
    reason: ReasonCode | None
    principals: tuple[str, ...] = ()
    two_person: str | None = None


class _Issued(NamedTuple):
    wall: datetime
    mono: float


class ApprovalVerifier:
    def __init__(
        self,
        signers_path: Path,
        signers: AllowedSigners,
        roles: Mapping[str, frozenset[int | str]],
        nonces: NonceConsumer,
        resolver: TargetResolver,
        *,
        max_validity: timedelta,
        skew: timedelta = timedelta(seconds=60),
        two_person_rungs: frozenset[int],
    ) -> None:
        """``signers_path`` is where ``signers`` was loaded from. It is informational: nothing
        reads it, and ssh-keygen only sees a private copy of the parsed ``signers``.

        ``roles`` maps a role to the rungs it may sign, ``"extend_ttl"`` if it may extend and
        ``"promote_enforce"`` if it may promote a session to ``enforce``.
        """
        if type(max_validity) is not timedelta or not timedelta(0) < max_validity <= MAX_VALIDITY:
            raise ValueError(f"max_validity must be a timedelta in (0, {MAX_VALIDITY}]")
        if type(skew) is not timedelta or not timedelta(0) <= skew <= MAX_SKEW:
            raise ValueError(f"skew must be a timedelta in [0, {MAX_SKEW}]")
        if type(two_person_rungs) is not frozenset or any(
            type(rung) is not int for rung in two_person_rungs
        ):
            raise ValueError("two_person_rungs must be a frozenset of rungs")
        for role, allowed in roles.items():
            if any(not (type(item) is int or item in SESSION_RIGHTS) for item in allowed):
                raise ValueError(
                    f"roles[{role!r}] may hold only rungs and {sorted(SESSION_RIGHTS)}"
                )
        self.signers_path = signers_path
        self._signers = signers
        self._roles = {role: frozenset(allowed) for role, allowed in roles.items()}
        self._nonces = nonces
        self._resolver = resolver
        self._max_validity = max_validity
        self._skew = skew
        self._two_person = two_person_rungs | MUST_BE_TWO_PERSON

    @property
    def resolver(self) -> TargetResolver:
        """The resolver the verifier checks target UIDs with: the one source of truth for them."""
        return self._resolver

    @property
    def signers_text(self) -> str:
        """The text of the allowed signers it checks signatures against."""
        return self._signers.text

    @property
    def roles(self) -> Mapping[str, frozenset[int | str]]:
        """Each role and what it may sign, read-only."""
        return MappingProxyType(self._roles)

    @property
    def two_person_rungs(self) -> frozenset[int]:
        """The rungs that need two distinct signers: the given ones and always rung 4."""
        return self._two_person

    @property
    def max_validity(self) -> timedelta:
        """The longest an approval may be valid for."""
        return self._max_validity

    def _verify(
        self, request: ApprovalRequest, session: HuntSession, binding: EngineBinding
    ) -> VerifiedApproval:
        """Accept the approval and record it, or raise ``ApprovalRejected``. For the policy
        engine only, with the binding of ``session`` (ADR-014, decision D).

        Anything that is not the binding of ``session`` raises ``TypeError`` before a signature is
        checked or the session is touched, so no nonce is spent and nothing is written. A session
        makes one binding at most (``bind_engine``), and only it can make one, so a binding whose
        ``session_id`` is the session's is that binding.

        While the session is open a rejection is recorded before it is raised. Once the session
        is closed, or when this is called inside another session operation, it is only logged.

        Hostile requests are bounded by the session, not here: there is no caller identity at this
        layer, so no per-caller rate limit. The session records at most
        ``MAX_REJECTIONS_PER_PROPOSAL`` rejections per proposal and ``MAX_REJECTIONS_PER_SESSION``
        per session, and counts the rest; every rejection is still raised. A request costs at
        most ``MAX_SIGNATURES`` ``find_principals`` runs, plus at most ``MAX_FALLBACK_PRINCIPALS``
        ``verify`` runs per signature; ssh-keygen runs at most ``MAX_CONCURRENT_SSH_KEYGEN`` at once
        in the process, and a request that finds no slot is ``signer_busy``.
        """
        if type(binding) is not EngineBinding or binding.session_id != session.info.session_id:
            raise TypeError("only the policy engine verifies, with the session's binding")
        return self._settle_signed(request, session, None)

    def extension_verifier(self, session: HuntSession) -> ExtensionVerifier:
        """What ``session`` calls to accept an extension: the checks of ``_verify``, for a payload
        ``extend_ttl`` on a checkpoint without proposal that signs the resulting expiry."""

        def verify_extension(
            info: SessionInfo, expires_at: datetime, actor: str, request: ApprovalRequest
        ) -> bool:
            if info.session_id != session.info.session_id:
                return False  # another session's: nothing is checked or written
            try:
                self._settle_signed(request, session, expires_at, EXTEND_TTL)
            except ApprovalRejected:
                return False
            return True

        return verify_extension

    def promotion_verifier(self, session: HuntSession) -> PromotionVerifier:
        """What ``session`` calls to accept a promotion to ``enforce`` (ADR-015): the checks of
        ``_verify``, for a payload ``promote_enforce`` on a checkpoint without proposal that names
        the session's current expiry, signed by a role with the ``promote_enforce`` right. It
        returns the principals that signed, or None."""

        def verify_promotion(
            info: SessionInfo, actor: str, request: ApprovalRequest
        ) -> tuple[str, ...] | None:
            if info.session_id != session.info.session_id:
                return None  # another session's: nothing is checked or written
            try:
                verified = self._settle_signed(request, session, None, PROMOTE_ENFORCE)
            except ApprovalRejected:
                return None
            return verified.principals

        return verify_promotion

    def release_verifier(self, session: HuntSession) -> ReleaseVerifier:
        """What ``session`` calls to accept the release of its containment (ADR-016 item 9): the
        checks of ``_verify``, for a payload ``release_containment`` on a checkpoint without
        proposal that names exactly what the session holds applied, signed by a role with that
        right. It returns the principals that signed, or None."""

        def verify_release(
            info: SessionInfo, actor: str, request: ApprovalRequest
        ) -> tuple[str, ...] | None:
            if info.session_id != session.info.session_id:
                return None  # another session's: nothing is checked or written
            try:
                verified = self._settle_signed(request, session, None, RELEASE_CONTAINMENT)
            except ApprovalRejected:
                return None
            return verified.principals

        return verify_release

    def _settle_signed(
        self,
        request: ApprovalRequest,
        session: HuntSession,
        extension: datetime | None,
        right: str | None = None,
    ) -> VerifiedApproval:
        """``right`` is the session's own action to settle (``SESSION_RIGHTS``), None for an action
        of a proposal; ``extension``, the expiry an ``extend_ttl`` would give."""
        signed = self._signatures(request)  # ssh-keygen: outside the session's lock
        payload = signed.payload
        # The resolver's I/O: outside the session's lock too. A release is of what was applied: it
        # asks nothing of the pod that runs now, if any does.
        uid = None if right == RELEASE_CONTAINMENT else self._resolved(signed)
        outcome: list[ReasonCode | None] = []

        def check(context: ApprovalContext) -> ReasonCode | None:
            reason = signed.reason
            if reason is None and payload is not None:
                reason = self._session_checks(payload, context, extension, uid, right)
            outcome.append(reason)
            return reason

        nonce = payload.nonce if payload is not None else ""
        summary = _summary(request, signed)
        try:
            settled = session.settle_approval(
                check, nonce=nonce, nonces=self._nonces, summary=summary
            )
        except (EvidenceError, TransitionRejected) as exc:
            # The session is closed or busy: whatever the check said, nothing is approved.
            raise ApprovalRejected((outcome or [None])[0] or ReasonCode.SESSION_CLOSED) from exc
        if not settled or payload is None:
            # The check passed and still nothing was settled: the nonce was spent.
            raise ApprovalRejected(outcome[0] or ReasonCode.NONCE_REUSED)
        return VerifiedApproval(_TOKEN, payload, signed.principals, payload.evidence.seq)

    def precheck(self, request: ApprovalRequest, session: HuntSession) -> ReasonCode | None:
        """Steps 1 to 7, without spending the nonce or writing evidence. None if they pass.

        Advisory: it runs outside the session's operation lock, so a caller in a signal handler
        may see a state that an operation in progress is about to change. Only a settlement decides.
        """
        try:
            self.check(request, session)
        except ApprovalRejected as exc:
            return exc.reason
        return None

    def check(self, request: ApprovalRequest, session: HuntSession) -> CheckedApproval:
        """What ``precheck`` checks, returning the payload and its signers, or raising
        ``ApprovalRejected``. Nothing is spent or written: the policy engine decides with it."""
        signed = self._signatures(request)
        if signed.reason is not None or signed.payload is None:
            raise ApprovalRejected(signed.reason or ReasonCode.BAD_PAYLOAD)
        payload = signed.payload
        uid = self._resolved(signed)
        reason = session.inspect_approval(
            lambda context: self._session_checks(payload, context, None, uid)
        )
        if reason is not None:
            raise ApprovalRejected(ReasonCode(reason))
        return CheckedApproval(_TOKEN, payload, signed.principals)

    def prepare(self, request: ApprovalRequest) -> PreparedApproval:
        """Check the signatures now (ssh-keygen, outside any lock) and return what settles the
        approval later, inside the session step that also authorizes (``engine_authorize``).

        The target's UID is read now too, outside any lock, and the settlement checks that value.
        The settlement runs steps 3 to 7 under the session's lock, spends the nonce and writes
        ``approval_accepted``, or writes ``approval_rejected`` with the first reason, exactly as
        ``_verify`` does. Its nonce store is this verifier's.
        """
        signed = self._signatures(request)
        payload = signed.payload
        uid = self._resolved(signed)

        def check(context: ApprovalContext) -> ReasonCode | None:
            if signed.reason is not None or payload is None:
                return signed.reason or ReasonCode.BAD_PAYLOAD
            return self._session_checks(payload, context, None, uid)

        nonce = payload.nonce if payload is not None else ""
        settlement = Settlement(check, nonce, self._nonces, _summary(request, signed))
        return PreparedApproval(_TOKEN, payload, signed.principals, settlement)

    # --- Steps 1 and 2: the payload and the signatures, outside the lock ---

    def _signatures(self, request: ApprovalRequest) -> _Signed:
        data, signatures = request.payload, request.signatures
        if type(data) is not bytes or len(data) > MAX_PAYLOAD_BYTES:
            return _Signed(None, ReasonCode.BAD_PAYLOAD)
        if (
            type(signatures) is not tuple
            or len(signatures) > MAX_SIGNATURES
            or any(type(signature) is not bytes for signature in signatures)
        ):
            return _Signed(None, ReasonCode.BAD_PAYLOAD)
        try:
            same = canonical(json.loads(data.decode("utf-8"))) == data
        except (ValueError, TypeError, RecursionError, CanonicalError):
            return _Signed(None, ReasonCode.BAD_PAYLOAD)
        if not same:
            return _Signed(None, ReasonCode.NOT_CANONICAL)
        try:
            payload = parse_payload(data)
        except PayloadError:
            return _Signed(None, ReasonCode.BAD_PAYLOAD)
        if not signatures or any(
            not signature.startswith(_ARMOR) or len(signature) > sshsig.MAX_SIGNATURE_BYTES
            for signature in signatures
        ):
            return _Signed(payload, ReasonCode.BAD_SIGNATURE)
        principals: list[str] = []
        try:
            if not sshsig.tool_trusted():
                # Nothing that ssh-keygen would say can be believed: no signature is checked.
                return _Signed(payload, ReasonCode.SIGNER_TOOL_UNTRUSTED)
            right = payload.action if payload.action in SESSION_RIGHTS else payload.rung
            roles = frozenset(role for role, allowed in self._roles.items() if right in allowed)
            covering = tuple(dict.fromkeys(self._signers.principals_for(roles)))
            with self._signers_file() as path:
                for signature in signatures:
                    principal, reason = self._signer_of(data, signature, path, covering)
                    if principal is None:
                        found = tuple(sorted(set(principals)))
                        return _Signed(payload, reason or ReasonCode.BAD_SIGNATURE, found)
                    principals.append(principal)
        except sshsig.SshKeygenUntrusted:
            # The tool stopped being trusted in the middle of the request: what it said before
            # cannot be believed either, and this is not an unknown signer.
            return _Signed(
                payload, ReasonCode.SIGNER_TOOL_UNTRUSTED, tuple(sorted(set(principals)))
            )
        except sshsig.SshKeygenBusy:
            # No slot within the wait: fail closed, and stop here so the request costs no more.
            return _Signed(payload, ReasonCode.SIGNER_BUSY, tuple(sorted(set(principals))))
        except OSError as exc:
            # No private copy of the signers, so no signature can be checked: not accepted. Only
            # the type is logged: the message names a temporary path.
            logger.warning("the signers could not be prepared: %s", type(exc).__name__)
            return _Signed(payload, ReasonCode.BAD_SIGNATURE)
        distinct = tuple(sorted(set(principals)))
        two_person = "not_required"
        if payload.rung in self._two_person:
            # Always two distinct principals, even when only one can sign the rung: a lone
            # signature never suffices (ruling of 2026-12-08).
            if len(distinct) < 2:
                return _Signed(payload, ReasonCode.TWO_PERSON_MISSING, distinct)
            two_person = "satisfied"
        return _Signed(payload, None, distinct, two_person)

    def _signer_of(
        self, data: bytes, signature: bytes, path: Path, covering: tuple[str, ...]
    ) -> tuple[str | None, ReasonCode | None]:
        """Who made ``signature`` over ``data``. Every decision is ``verify -I`` for a principal
        of the parsed file; ``find_principals`` only says which ones to try.

        Each ``verify`` is one ssh-keygen process. When ``find_principals`` ran and named no
        principal of the parsed file, no known key made the signature: ``unknown_signer`` at once,
        without a ``verify``. Only when it could not run are the covering principals tried. Either
        way at most ``MAX_FALLBACK_PRINCIPALS`` principals are tried, in the order of the file
        (covering ones first): a signer past them is rejected, never accepted.
        """
        found = sshsig.find_principals(signature, path)
        if found is None:
            for principal in covering[:MAX_FALLBACK_PRINCIPALS]:
                if sshsig.verify(data, signature, path, principal):
                    return principal, None
            return None, ReasonCode.UNKNOWN_SIGNER
        everyone = dict.fromkeys(signer.principal for signer in self._signers.signers)
        known = [principal for principal in everyone if principal in found]
        known = sorted(known, key=lambda principal: principal not in covering)
        known = known[:MAX_FALLBACK_PRINCIPALS]
        if not known:
            return None, ReasonCode.UNKNOWN_SIGNER
        for principal in known:
            if principal in covering and sshsig.verify(data, signature, path, principal):
                return principal, None
        for principal in known:
            if principal not in covering and sshsig.verify(data, signature, path, principal):
                return None, ReasonCode.ROLE_NOT_ALLOWED
        return None, ReasonCode.BAD_SIGNATURE

    @contextlib.contextmanager
    def _signers_file(self) -> Iterator[Path]:
        """A private copy of the parsed signers, with LF, deleted after use."""
        fd, name = tempfile.mkstemp(prefix="br-signers-", suffix=".txt")
        try:
            try:
                handle = os.fdopen(fd, "wb")
            except BaseException:
                os.close(fd)
                raise
            with handle:
                handle.write(self._signers.text.encode("utf-8"))
            yield Path(name)
        finally:
            with contextlib.suppress(OSError):
                os.unlink(name)

    # --- Steps 3 to 7: under the session's lock ---

    def _resolved(self, signed: _Signed) -> str | ReasonCode | None:
        """The current UID of the signed target, read outside the session's lock, or None.

        Only for a request whose signatures passed: a refused one costs no I/O. A resolver that
        fails gives ``target_unresolved``: an unknown UID is never the signed one, and it is not
        evidence that the object was recreated.
        """
        if signed.reason is not None or signed.payload is None:
            return None
        try:
            uid = self._resolver.current_uid(signed.payload.target)
        except Exception as exc:  # noqa: BLE001 - an unknown uid is never the signed one
            logger.warning("the target resolver failed: %s", type(exc).__name__)
            return ReasonCode.TARGET_UNRESOLVED
        return uid if type(uid) is str else None

    def _session_checks(
        self,
        payload: ApprovalPayload,
        context: ApprovalContext,
        extension: datetime | None,
        uid: str | ReasonCode | None,
        right: str | None = None,
    ) -> ReasonCode | None:
        if payload.session_id != context.info.session_id:
            return ReasonCode.WRONG_SESSION
        if (payload.action if payload.action in SESSION_RIGHTS else None) != right:
            return ReasonCode.WRONG_ACTION  # each of the session's actions goes only its own way
        if right == RELEASE_CONTAINMENT:
            return _release(payload, context) or self._evidence(payload, context)
        if extension is not None:
            reason = _extension(payload, context, extension)
        elif right == PROMOTE_ENFORCE:
            reason = _promotion(payload, context)
        else:
            reason = _proposal(payload, context)
        return reason or self._object(payload, context, uid)

    def _object(
        self, payload: ApprovalPayload, context: ApprovalContext, uid: str | ReasonCode | None
    ) -> ReasonCode | None:
        """Step 4, then the rest. ``uid`` was read before the lock was taken: no I/O runs under it."""
        if isinstance(uid, ReasonCode):
            return uid
        if uid is None or uid != payload.target.uid:
            return ReasonCode.TARGET_RECREATED
        return self._evidence(payload, context)

    def _evidence(self, payload: ApprovalPayload, context: ApprovalContext) -> ReasonCode | None:
        """Steps 5 to 7."""
        issued = _checkpoint(payload, context)
        if not isinstance(issued, _Issued):
            return issued
        return self._time(payload, context, issued) or _session_state(payload, context)

    def _time(
        self, payload: ApprovalPayload, context: ApprovalContext, issued: _Issued
    ) -> ReasonCode | None:
        issued_at, expires_at = _parse(payload.issued_at), _parse(payload.expires_at)
        if not context.now_wall < expires_at:
            return ReasonCode.EXPIRED_WALL
        if not context.now_mono < issued.mono + (expires_at - issued.wall).total_seconds():
            return ReasonCode.EXPIRED_MONOTONIC
        if issued_at < issued.wall - self._skew:
            return ReasonCode.ISSUED_TOO_EARLY
        if (
            not timedelta(0) < expires_at - issued_at <= self._max_validity
            or expires_at - issued.wall > self._max_validity + self._skew
        ):
            return ReasonCode.VALIDITY_TOO_LONG
        return None


def _proposal(payload: ApprovalPayload, context: ApprovalContext) -> ReasonCode | None:
    """Step 3 for an action: the proposal in force."""
    proposal = context.proposal
    if proposal is None or payload.proposal_id != proposal.proposal_id:
        return ReasonCode.WRONG_PROPOSAL
    if payload.action != proposal.action:
        return ReasonCode.WRONG_ACTION
    if (payload.rung, payload.skip_from_rung, payload.justification_sha256) != (
        proposal.rung,
        proposal.skip_from_rung,
        proposal.justification_sha256,
    ):
        return ReasonCode.WRONG_RUNG
    if payload.target != proposal.target:
        return ReasonCode.WRONG_TARGET
    return _corroborations(payload, context)


def _corroborations(payload: ApprovalPayload, context: ApprovalContext) -> ReasonCode | None:
    """Step 3, last: the signed hash is that of the verdicts recorded with the proposal.

    They are read from the evidence on disk, the event ``proposal_opened`` of the proposal in
    force, so what the operator was shown and what the session holds are the same (ADR-012).
    """
    seq = context.proposal_seq
    try:
        event = context.recorder.read_event(seq)[1]
    except Exception:  # noqa: BLE001 - what cannot be read is not evidence
        return ReasonCode.EVIDENCE_UNREADABLE
    body = event.get("payload")
    if (
        event.get("source") != "session"
        or event.get("type") != "proposal_opened"
        or event.get("seq") != seq
        or not isinstance(body, dict)
        or body.get("proposal_id") != payload.proposal_id
    ):
        return ReasonCode.CORROBORATIONS_MISMATCH
    try:
        recorded = corroborations_sha256(body.get("corroborations"))
    except ValueError:
        return ReasonCode.CORROBORATIONS_MISMATCH
    if recorded != payload.corroborations_sha256:
        return ReasonCode.CORROBORATIONS_MISMATCH
    return None


def _extension(
    payload: ApprovalPayload, context: ApprovalContext, expires_at: datetime
) -> ReasonCode | None:
    """Step 3 for an extension: the session's scope, and the expiry that it would give."""
    if payload.target.model_dump(exclude={"uid"}) != context.info.scope.model_dump():
        return ReasonCode.WRONG_TARGET
    if payload.session_expires_at != expires_at.astimezone(timezone.utc).strftime(_STAMP):
        return ReasonCode.WRONG_SESSION_EXPIRY
    return None


def _promotion(payload: ApprovalPayload, context: ApprovalContext) -> ReasonCode | None:
    """Step 3 for a promotion: not promoted yet, the session's scope, and its current expiry."""
    if context.mode is Mode.ENFORCE:
        return ReasonCode.ALREADY_PROMOTED
    if payload.target.model_dump(exclude={"uid"}) != context.info.scope.model_dump():
        return ReasonCode.WRONG_TARGET
    if payload.session_expires_at != context.expires_at.astimezone(timezone.utc).strftime(_STAMP):
        return ReasonCode.WRONG_SESSION_EXPIRY
    return None


def _release(payload: ApprovalPayload, context: ApprovalContext) -> ReasonCode | None:
    """Steps 3 and 4 for a release: the session's scope, the pod its actions were applied to (as
    the evidence has it, whatever runs now), exactly what is applied, and the current expiry."""
    contained = context.contained
    if payload.target.model_dump(exclude={"uid"}) != context.info.scope.model_dump():
        return ReasonCode.WRONG_TARGET
    if contained is None or payload.applied != context.applied:
        return ReasonCode.WRONG_CONTAINMENT
    if payload.target.uid != contained.uid:
        return ReasonCode.TARGET_RECREATED
    if payload.session_expires_at != context.expires_at.astimezone(timezone.utc).strftime(_STAMP):
        return ReasonCode.WRONG_SESSION_EXPIRY
    return None


def _checkpoint(payload: ApprovalPayload, context: ApprovalContext) -> ReasonCode | _Issued:
    """Step 5. The values come from the evidence on disk, once its hash is the signed one."""
    seq, signed = payload.evidence.seq, payload.evidence.sha256
    mine = [at for at, proposal_id in context.checkpoints if proposal_id == payload.proposal_id]
    if seq not in mine:
        return ReasonCode.CHECKPOINT_NOT_FOUND
    if seq != mine[-1]:
        return ReasonCode.CHECKPOINT_SUPERSEDED
    recorder = context.recorder
    try:
        digest, event = recorder.read_event(seq)
        later = [recorder.read_event(n)[1] for n in range(seq + 1, context.stored + 1)]
        prefix = recorder.verify_prefix(seq)
    except Exception:  # noqa: BLE001 - what cannot be read is not evidence
        return ReasonCode.EVIDENCE_UNREADABLE
    if digest != signed or prefix != signed:
        return ReasonCode.EVIDENCE_CHANGED
    accepted: list[int] = list(context.pending_accepted)
    for number, entry in enumerate(later, start=seq + 1):
        mark = entry.get("accepted_seq", number)
        if entry.get("seq") != number or type(mark) is not int:
            return ReasonCode.EVIDENCE_CHANGED
        accepted.append(mark)
    body = event.get("payload")
    # ``upto_seq`` of the body is not checked: it is ``seq - 1`` by construction (the session writes
    # it under its lock, as the head just before this event), and the signed hash covers the whole
    # body, so only a bug in the writer could make it differ, and the chain shows no other event.
    if (
        event.get("source") != "session"
        or event.get("type") != "checkpoint"
        or event.get("seq") != seq
        or not isinstance(body, dict)
        or body.get("proposal_id") != payload.proposal_id
    ):
        return ReasonCode.CHECKPOINT_NOT_FOUND
    issued = _issued(body)
    if issued is None:
        return ReasonCode.CHECKPOINT_NOT_FOUND
    if body.get("nonce") != payload.nonce:
        return ReasonCode.NONCE_MISMATCH
    transitions = body.get("transitions")
    if type(transitions) is not int or transitions != context.transitions:
        return ReasonCode.TRANSITIONS_SINCE
    if any(mark <= seq for mark in accepted):
        return ReasonCode.LATE_OBSERVATION
    return issued


def _issued(body: Mapping[str, object]) -> _Issued | None:
    wall, mono = body.get("issued_wall"), body.get("issued_mono")
    if type(wall) is not str or isinstance(mono, bool) or not isinstance(mono, (int, float)):
        return None
    try:
        return _Issued(_parse(wall), float(mono))
    except ValueError:
        return None


def _session_state(payload: ApprovalPayload, context: ApprovalContext) -> ReasonCode | None:
    """Step 7: open, not due, and the object inside the scope."""
    if context.state is State.CLOSED:
        return ReasonCode.SESSION_CLOSED
    if (
        context.overdue
        or context.now_wall >= context.expires_at
        or context.now_mono >= context.deadline
    ):
        return ReasonCode.SESSION_EXPIRED
    if payload.target.model_dump(exclude={"uid"}) != context.info.scope.model_dump():
        return ReasonCode.OUT_OF_SCOPE
    return None


def _parse(stamp: str) -> datetime:
    return datetime.strptime(stamp, _STAMP).replace(tzinfo=timezone.utc)


def _summary(request: ApprovalRequest, signed: _Signed) -> dict[str, object]:
    """What the evidence keeps of a request: hashes of the bytes, never a signature."""
    data, signatures = request.payload, request.signatures
    # Only what is within the size caps is hashed: a request that was refused for its size must
    # not cost a hash of its whole length. A skipped hash is recorded as None.
    received = (signatures if type(signatures) is tuple else ())[:MAX_SIGNATURES]
    hashes = [
        hashlib.sha256(signature).hexdigest()
        if type(signature) is bytes and len(signature) <= sshsig.MAX_SIGNATURE_BYTES
        else None
        for signature in received
    ]
    lengths = [len(signature) if type(signature) is bytes else None for signature in received]
    hashed_payload = (
        hashlib.sha256(data).hexdigest()
        if type(data) is bytes and len(data) <= MAX_PAYLOAD_BYTES
        else None
    )
    summary: dict[str, object] = {
        "payload_sha256": hashed_payload,
        "signatures_sha256": hashes,
        "payload_len": len(data) if type(data) is bytes else None,
        "signatures_len": lengths,
        "principals": list(signed.principals),
        "two_person": signed.two_person,
    }
    payload = signed.payload
    if payload is not None:
        summary.update(
            proposal_id=payload.proposal_id,
            action=payload.action,
            rung=payload.rung,
            nonce=payload.nonce,
            signed_head={"seq": payload.evidence.seq, "sha256": payload.evidence.sha256},
            issued_at=payload.issued_at,
            expires_at=payload.expires_at,
        )
    return summary
