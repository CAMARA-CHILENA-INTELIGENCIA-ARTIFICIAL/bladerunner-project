# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The detectors' verdicts in a session's evidence (TASK-026, ADR-012 amendment).

``HuntSession`` inherits ``_DetectorRecords``. A verdict is an event of the reserved source
``detectors``, type ``verdict``, whose fields are ``DetectorVerdict.to_dict()``, whole. Nobody else
writes that source: the normalizer and ``HuntSession.record`` refuse it, and ``record_verdict``
takes only the binding that ``bind_detectors`` gave, once, to the session's runner.

The session checks a verdict before it stores it: the head it read and every event it cites are on
disk with the hashes it names. The event is citable, as an observation is, and the session keeps
in memory which detector said what in it (``_verdicts``), so binding a proposal's verdict to it
never reads the disk. A session holds at most ``MAX_VERDICTS`` of them, and as many after each signed release, charged to no sensor.

As ``hunt.sensor_records``, it reads the names of the session module when it runs.
"""

from __future__ import annotations

import re
import threading
from collections.abc import Callable, Mapping
from types import MappingProxyType
from typing import TYPE_CHECKING, Any, Final, NoReturn

from bladerunner.hunt.lifecycle import State

if TYPE_CHECKING:
    from bladerunner.hunt.detectors.verdicts import DetectorVerdict
    from bladerunner.hunt.session import Recorder, SessionInfo

DETECTORS: Final = "detectors"
VERDICT: Final = "verdict"
_DETECTED: Final = "detected"
# What the session says of its detectors, under its own source.
DETECTOR_TYPES: Final = ("detectors_target", "detectors_failed", "detectors_capped")
# A verdict has at most 64 citations: 12 KiB of the volume at most, little over 1 MiB a session.
MAX_VERDICTS: Final = 96  # the runner's three bounds of 32, since the last signed release
MAX_FAILURES: Final = 8
_CODE = re.compile(r"[a-z][a-z0-9_]{0,62}", re.ASCII)
_TOKEN: Final = object()


class DetectorBinding:
    """The capability of a session's one detector runner. Only the session makes one."""

    __slots__ = ()

    def __init__(self, token: object) -> None:
        if token is not _TOKEN:
            raise TypeError("only a HuntSession makes a DetectorBinding")

    def __repr__(self) -> str:
        return "DetectorBinding(<opaque>)"

    def __copy__(self) -> NoReturn:
        raise TypeError("a DetectorBinding cannot be copied")

    def __deepcopy__(self, memo: object) -> NoReturn:
        raise TypeError("a DetectorBinding cannot be copied")

    def __reduce_ex__(self, protocol: object) -> NoReturn:
        raise TypeError("a DetectorBinding cannot be pickled")


class DetectorsAlreadyBound(PermissionError):
    """The session already gave its runner's capability."""


class NotTheRunner(PermissionError):
    """The binding is not this session's."""


class TooManyVerdicts(Exception):
    """The session holds ``MAX_VERDICTS`` verdicts of its detectors."""


class _DetectorRecords:
    """How the session records its detectors' verdicts. Mixed into ``HuntSession``."""

    _detectors: DetectorBinding | None = None
    # By citation, the detector and its outcome; replaced whole, never changed.
    _verdicts: Mapping[str, tuple[str, str]] = MappingProxyType({})
    _detector_failures = 0
    _failures_from = 0  # the release they are counted from

    if TYPE_CHECKING:  # what the session defines
        _lock: threading.RLock
        _info: SessionInfo
        _recorder: Recorder
        _citations: set[str]

        @property
        def released_at(self) -> int: ...
        def _current(self) -> State: ...
        def _run(
            self, operation: Callable[[], Any], rejection: type[Exception], *, wait: bool = False
        ) -> Any: ...
        def _apply_ttl(self) -> None: ...
        def _write(self, source: str, type: str, payload: object) -> str: ...

    def bind_detectors(self) -> DetectorBinding:
        """The capability to write this session's verdicts, once: a second call raises
        ``DetectorsAlreadyBound``."""
        with self._lock:
            if self._detectors is not None:
                raise DetectorsAlreadyBound("the session already has its detectors' runner")
            self._detectors = DetectorBinding(_TOKEN)
            return self._detectors

    def record_verdict(self, binding: DetectorBinding, verdict: DetectorVerdict) -> str:
        """Store ``verdict`` and return its citation.

        ``NotTheRunner`` without this session's binding, ``ValueError`` if it cites what is not
        stored, ``TooManyVerdicts`` past the session's bound and ``EvidenceError`` once the
        session is closed. Nothing is written then."""
        from bladerunner.hunt.detectors.verdicts import DetectorVerdict  # imports this package

        self._check_runner(binding)
        if type(verdict) is not DetectorVerdict:
            raise TypeError("verdict must be a DetectorVerdict")
        self._check_stored(verdict)
        fields = verdict.to_dict()
        event = {
            "v": 1,
            "source": DETECTORS,
            "type": VERDICT,
            "fields": fields,
            "signals": [],
            "limits_hit": [],
        }
        said = verdict.detector, verdict.outcome.value

        def store() -> str:
            self._apply_ttl()
            if self._current() is State.CLOSED:
                raise _session.EvidenceError("the session is closed")
            # Since the last release, as the runner's own bounds: each one takes a signature.
            since = sum(int(at.rpartition("/")[2]) > self.released_at for at in self._verdicts)
            if since >= MAX_VERDICTS:
                raise TooManyVerdicts(f"a session holds {MAX_VERDICTS} verdicts")
            citation = self._write(DETECTORS, VERDICT, event)
            self._citations.add(citation)
            self._verdicts = MappingProxyType({**self._verdicts, citation: said})
            return citation

        with self._lock:
            found: str = self._run(store, _session.EvidenceError)
            return found

    @property
    def detections(self) -> tuple[tuple[str, str], ...]:
        """The citation and the detector of each ``detected`` verdict, in their order."""
        return tuple((at, name) for at, (name, said) in self._verdicts.items() if said == _DETECTED)

    def detectors_head(self, binding: DetectorBinding) -> tuple[int, str]:
        """The number and hash of the last event stored: up to where the runner may read."""
        self._check_runner(binding)
        return self._recorder.chain_head()

    def record_detectors_target(
        self, binding: DetectorBinding, pod_uid: str, labels: Mapping[str, str] | None
    ) -> str:
        """Say which pod the detectors look at, and by which labels they choose its pattern."""
        known = None if labels is None else dict(labels)
        self._check_runner(binding)
        payload = {"pod_uid": pod_uid, "labels": known}
        return self._about_detectors(
            lambda: self._write(_session._SESSION, "detectors_target", payload)
        )

    def record_detectors_failed(self, binding: DetectorBinding, code: str) -> str | None:
        """Say that the detectors failed, with a fixed code. None past ``MAX_FAILURES``
        since the last signed release."""
        return self._record_code(binding, "detectors_failed", code)

    def record_detectors_capped(self, binding: DetectorBinding, code: str) -> str | None:
        """Say that a bound of the detectors was reached: nothing failed. Counted with them."""
        return self._record_code(binding, "detectors_capped", code)

    def _record_code(self, binding: DetectorBinding, kind: str, code: str) -> str | None:
        self._check_runner(binding)
        if type(code) is not str or _CODE.fullmatch(code) is None:
            raise ValueError("code must be a fixed code")
        if self.released_at > self._failures_from:  # as the verdicts: room again
            self._failures_from, self._detector_failures = self.released_at, 0
        if self._detector_failures >= MAX_FAILURES:
            return None
        self._detector_failures += 1
        return self._about_detectors(lambda: self._write(_session._SESSION, kind, {"code": code}))

    def _about_detectors(self, write: Callable[[], str]) -> str:
        def store() -> str:
            if self._current() is State.CLOSED:
                raise _session.EvidenceError("the session is closed")
            return write()

        with self._lock:
            found: str = self._run(store, _session.EvidenceError)
            return found

    def _check_runner(self, binding: object) -> None:
        if type(binding) is not DetectorBinding or binding is not self._detectors:
            raise NotTheRunner("only the runner of this session's detectors may do this")

    def _check_stored(self, verdict: DetectorVerdict) -> None:
        """The disk, without the lock: an event written is never changed by this process."""
        cited = [(ref.seq, ref.sha256) for ref in verdict.evidence_refs]
        for seq, digest in (*cited, (verdict.coverage.head_seq, verdict.coverage.head_sha256)):
            try:
                same = self._recorder.read_event(seq)[0] == digest
            except (OSError, ValueError):
                same = False
            if not same:
                raise ValueError("the verdict names an event that is not stored")


# Last: the session module imports this one, and the methods above read its names when they run.
from bladerunner.hunt import session as _session
