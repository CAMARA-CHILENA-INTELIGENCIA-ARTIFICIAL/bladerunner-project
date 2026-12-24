# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""A session runs CCHIA right after it opens and right before it seals."""

from __future__ import annotations

import json
import os
import shutil
import threading
import time
from collections.abc import Mapping
from datetime import timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from bladerunner import cchia
from bladerunner.hunt import evidence
from bladerunner.hunt.evidence import EvidenceStore, timeline, verify_evidence
from bladerunner.hunt.lifecycle import Event
from bladerunner.hunt.session import HuntSession, Recorder, SessionInfo
from tests.cchia_fakes import fake_config
from tests.hunt_fakes import TEST_POLICY
from tests.test_cchia_ingest import assessment, result
from tests.test_events_schema_cchia import CCHIA_SCHEMAS
from tests.test_hunt_evidence import SCOPE

ROOT = Path(__file__).resolve().parents[1]
SCHEMA = json.loads((CCHIA_SCHEMAS / "assessment.schema.json").read_text(encoding="utf-8"))


def open_session(root: Path, assessor: Any) -> HuntSession:
    return HuntSession(
        SCOPE,
        timedelta(hours=1),
        opened_by="ana",
        open_recorder=lambda info: EvidenceStore(root, info),
        policy=TEST_POLICY,
        assessor=assessor,
    )


def cchia_events(root: Path, session: HuntSession) -> list[tuple[str, dict[str, Any]]]:
    events = timeline(root / session.info.session_id, source="session")
    return [(e["type"], e["payload"]) for e in events if str(e["type"]).startswith("cchia_")]


def open_enforcing(root: Path, assessor: Any) -> HuntSession:
    """A session that can reach a normal close, the only close that runs the after-pass."""
    from tests.test_hunt_session import Mode

    return HuntSession(
        SCOPE,
        timedelta(hours=1),
        opened_by="ana",
        open_recorder=lambda info: EvidenceStore(root, info),
        policy=TEST_POLICY,
        mode=Mode.ENFORCE,
        assessor=assessor,
    )


def drive_to_a_normal_close(session: HuntSession) -> None:
    from tests.hunt_fakes import EngineDriver
    from tests.test_hunt_session import PATHS, State

    engine = EngineDriver(session, actor="ana")
    for event in PATHS[State.VERIFYING]:
        engine.apply(event, actor="ana")
    engine.verified(held=True)
    engine.conclude()
    assert session.state is State.CLOSED


def close_normally(root: Path, session: HuntSession) -> None:
    drive_to_a_normal_close(session)
    folder = root / session.info.session_id
    assert verify_evidence(folder, expected_manifest_sha256=session.manifest_sha256) == []


def close_and_verify(root: Path, session: HuntSession) -> None:
    session.apply(Event.ABORT, actor="ana")
    folder = root / session.info.session_id
    assert verify_evidence(folder, expected_manifest_sha256=session.manifest_sha256) == []


def test_a_failing_cchia_opens_records_unavailable_and_seals_intact(tmp_path: Path) -> None:
    assessor = cchia.CchiaAssessor(fake_config(tmp_path / "fake", "fail"), schema=SCHEMA)
    session = open_session(tmp_path / "ev", assessor)
    assert cchia_events(tmp_path / "ev", session) == [
        ("cchia_unavailable", {"phase": "before", "status": "no_evidence", "reason": "failed"})
    ]
    close_and_verify(tmp_path / "ev", session)
    types = [kind for kind, _ in cchia_events(tmp_path / "ev", session)]
    assert types == ["cchia_unavailable", "cchia_unavailable"]


def test_an_evaluated_run_is_recorded_before_and_after_and_sealed(tmp_path: Path) -> None:
    data = assessment(result("CCHIA-K8S-001", "FAIL"))
    config = fake_config(tmp_path / "fake", "assessment", assessment=data)
    session = open_enforcing(tmp_path / "ev", cchia.CchiaAssessor(config, schema=SCHEMA))
    close_normally(tmp_path / "ev", session)
    events = cchia_events(tmp_path / "ev", session)
    assert [(kind, p["phase"], p["status"]) for kind, p in events] == [
        ("cchia_assessment", "before", "evidence"),
        ("cchia_assessment", "after", "evidence"),
    ]
    folder = tmp_path / "ev" / session.info.session_id
    for phase in ("before", "after"):
        assert (folder / "cchia" / phase / "assessment.json").is_file()
    files = json.loads((folder / "manifest.json").read_text(encoding="utf-8"))["files"]
    assert "cchia/after/evidence/x.json" in files


def test_an_assessor_that_raises_is_unavailable_and_the_session_goes_on(tmp_path: Path) -> None:
    def broken(
        phase: str, info: SessionInfo, recorder: Recorder, **_: Any
    ) -> tuple[str, Mapping[str, object]]:
        raise RuntimeError("boom")

    session = open_session(tmp_path, broken)
    assert cchia_events(tmp_path, session) == [
        (
            "cchia_unavailable",
            {"phase": "before", "status": "no_evidence", "reason": "assessor_failed"},
        )
    ]
    session.record("process", "log", {"n": 1})
    close_and_verify(tmp_path, session)


def test_an_assessor_cannot_choose_another_event_type(tmp_path: Path) -> None:
    def forger(
        phase: str, info: SessionInfo, recorder: Recorder, **_: Any
    ) -> tuple[str, Mapping[str, object]]:
        return "transition", {"to": "closed"}

    session = open_session(tmp_path, forger)
    assert [kind for kind, _ in cchia_events(tmp_path, session)] == ["cchia_unavailable"]


def test_without_an_assessor_nothing_about_cchia_is_recorded(tmp_path: Path) -> None:
    session = open_session(tmp_path, None)
    close_and_verify(tmp_path, session)
    assert cchia_events(tmp_path, session) == []
    assert not (tmp_path / session.info.session_id / "cchia").exists()


@pytest.mark.parametrize("kind", ["cchia_assessment", "cchia_unavailable"])
def test_a_sensor_cannot_write_the_cchia_events(tmp_path: Path, kind: str) -> None:
    session = open_session(tmp_path, None)
    with pytest.raises(ValueError):
        session.record("process", kind, {})


def test_a_recorder_that_is_not_the_evidence_store_gives_no_evidence(tmp_path: Path) -> None:
    assessor = cchia.CchiaAssessor(fake_config(tmp_path, "env"), schema=SCHEMA)
    kind, payload = assessor("before", None, object())  # type: ignore[arg-type]
    assert (kind, payload["reason"]) == ("cchia_unavailable", "no_evidence_store")


@pytest.mark.e2e
def test_the_real_cchia_without_collectors_leaves_valid_before_and_after(tmp_path: Path) -> None:
    config = cchia.default_config(ROOT, deadline_s=300.0)
    if not config.python.is_file() or not config.entry.is_file():
        pytest.skip("the CCHIA venv (scripts/cchia_env.py) or the submodule is missing")
    session = open_enforcing(tmp_path, cchia.CchiaAssessor(config))
    close_normally(tmp_path, session)
    events = cchia_events(tmp_path, session)
    assert [(kind, p["phase"]) for kind, p in events] == [
        ("cchia_assessment", "before"),
        ("cchia_assessment", "after"),
    ]
    assert all(p["reason"] != "schema_invalid" for _, p in events)
    folder = tmp_path / session.info.session_id / "cchia"
    for phase in ("before", "after"):
        assert (folder / phase / "assessment.json").is_file()
    # CCHIA runs with -B: it never writes bytecode into the pinned skill folder, which the image
    # build and tests/test_cchia_vendor.py refuse to find anything extra in.
    assert not list(config.entry.parent.parent.rglob("*.pyc"))


def _store(root: Path) -> EvidenceStore:
    from tests.test_hunt_evidence import make_info

    return EvidenceStore(root, make_info())


def _never(config: Any, output: Path, namespace: str, **_: Any) -> Any:
    raise AssertionError("CCHIA must not run")


def test_a_phase_the_store_refuses_gives_no_evidence(tmp_path: Path) -> None:
    store = _store(tmp_path)
    store.seal()
    assessor = cchia.CchiaAssessor(fake_config(tmp_path, "env"), schema=SCHEMA, runner=_never)
    kind, payload = assessor("before", None, store)  # type: ignore[arg-type]
    assert (kind, payload["reason"]) == ("cchia_unavailable", "output_unavailable")


def test_a_run_that_never_started_gives_its_outcome(tmp_path: Path) -> None:
    def not_started(config: Any, output: Path, namespace: str, **_: Any) -> Any:
        return cchia.RunResult("not_started", None, output)

    assessor = cchia.CchiaAssessor(fake_config(tmp_path, "env"), schema=SCHEMA, runner=not_started)
    kind, payload = assessor("after", SimpleNamespace(scope=SCOPE), _store(tmp_path))  # type: ignore[arg-type]
    assert (kind, payload["reason"]) == ("cchia_unavailable", "not_started")


def test_an_output_the_evidence_refuses_gives_no_evidence(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(evidence, "_MAX_CCHIA_FILES", 0)
    data = assessment(result("CCHIA-K8S-001", "PASS"))
    config = fake_config(tmp_path / "fake", "assessment", assessment=data)
    assessor = cchia.CchiaAssessor(config, schema=SCHEMA)
    kind, payload = assessor("before", SimpleNamespace(scope=SCOPE), _store(tmp_path / "ev"))  # type: ignore[arg-type]
    assert (kind, payload["reason"]) == ("cchia_unavailable", "output_refused")


def test_the_default_config_points_at_the_venv_and_the_submodule() -> None:
    config = cchia.default_config(ROOT)
    assert config.entry == ROOT / cchia.SUBMODULE / "scripts" / "cchia.py"
    assert config.python.parent.parent == ROOT / ".cchia-venv"
    assert config.collectors == ()


# --- Fix round 1, I2: every output CCHIA leaves is sealed or removed ---


def _creates_then_raises(config: Any, output: Path, namespace: str, **_: Any) -> Any:
    output.mkdir()
    (output / "partial.json").write_text("{}", encoding="utf-8")
    raise PermissionError("cleanup of the working directory failed")


def test_a_runner_that_raises_after_creating_the_output_seals_intact(tmp_path: Path) -> None:
    config = fake_config(tmp_path / "fake", "env")
    assessor = cchia.CchiaAssessor(config, schema=SCHEMA, runner=_creates_then_raises)
    session = open_enforcing(tmp_path / "ev", assessor)
    close_normally(tmp_path / "ev", session)
    events = cchia_events(tmp_path / "ev", session)
    assert [(k, p["reason"]) for k, p in events] == [
        ("cchia_unavailable", "error"),
        ("cchia_unavailable", "error"),
    ]


def test_a_refused_output_is_removed_recorded_and_seals_intact(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(evidence, "_MAX_CCHIA_FILES", 0)
    data = assessment(result("CCHIA-K8S-001", "PASS"))
    config = fake_config(tmp_path / "fake", "assessment", assessment=data)
    session = open_enforcing(tmp_path / "ev", cchia.CchiaAssessor(config, schema=SCHEMA))
    close_normally(tmp_path / "ev", session)
    events = cchia_events(tmp_path / "ev", session)
    assert [(k, p["reason"], p["output_removed"]) for k, p in events] == [
        ("cchia_unavailable", "output_refused", True),
        ("cchia_unavailable", "output_refused", True),
    ]
    assert not (tmp_path / "ev" / session.info.session_id / "cchia" / "before").exists()


def test_an_output_with_a_link_is_removed_without_following_it(tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "keep.txt").write_text("kept", encoding="utf-8")

    def with_link(config: Any, output: Path, namespace: str, **_: Any) -> Any:
        output.mkdir()
        os.symlink(outside, output / "link", target_is_directory=True)
        return cchia.RunResult("completed", 0, output)

    probe = tmp_path / "probe"
    try:
        os.symlink(outside, probe, target_is_directory=True)
    except OSError:
        pytest.skip("this account cannot create symbolic links")
    config = fake_config(tmp_path / "fake", "env")
    session = open_enforcing(
        tmp_path / "ev", cchia.CchiaAssessor(config, schema=SCHEMA, runner=with_link)
    )
    close_normally(tmp_path / "ev", session)
    reasons = [p["reason"] for _, p in cchia_events(tmp_path / "ev", session)]
    assert reasons == ["output_refused", "output_refused"]
    assert (outside / "keep.txt").read_text(encoding="utf-8") == "kept"


def test_a_refused_output_that_cannot_be_removed_is_reported_and_not_intact(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(evidence, "_MAX_CCHIA_FILES", 0)

    def stuck(path: object, *args: object, **kwargs: object) -> None:
        """Removes nothing, as ``shutil.rmtree(ignore_errors=True)`` over files in use."""

    monkeypatch.setattr(shutil, "rmtree", stuck)
    data = assessment(result("CCHIA-K8S-001", "PASS"))
    config = fake_config(tmp_path / "fake", "assessment", assessment=data)
    session = open_enforcing(tmp_path / "ev", cchia.CchiaAssessor(config, schema=SCHEMA))
    drive_to_a_normal_close(session)
    folder = tmp_path / "ev" / session.info.session_id
    assert verify_evidence(folder, expected_manifest_sha256=session.manifest_sha256) != []
    events = cchia_events(tmp_path / "ev", session)
    assert [(p["reason"], p["output_removed"]) for _, p in events] == [
        ("output_refused", False),
        ("output_refused", False),
    ]


def _file_instead_of_output(config: Any, output: Path, namespace: str, **_: Any) -> Any:
    output.write_text("not a directory", encoding="utf-8")
    return cchia.RunResult("completed", 0, output)


def test_an_output_that_is_not_a_directory_is_removed(tmp_path: Path) -> None:
    config = fake_config(tmp_path / "fake", "env")
    assessor = cchia.CchiaAssessor(config, schema=SCHEMA, runner=_file_instead_of_output)
    session = open_enforcing(tmp_path / "ev", assessor)
    close_normally(tmp_path / "ev", session)
    events = cchia_events(tmp_path / "ev", session)
    assert [(p["reason"], p["output_removed"]) for _, p in events] == [
        ("output_refused", True),
        ("output_refused", True),
    ]


def test_an_output_that_cannot_be_unlinked_is_reported(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def stuck(path: object) -> None:
        raise PermissionError("in use")

    config = fake_config(tmp_path / "fake", "env")
    assessor = cchia.CchiaAssessor(config, schema=SCHEMA, runner=_file_instead_of_output)
    monkeypatch.setattr(cchia.os, "unlink", stuck)
    _, payload = assessor("before", SimpleNamespace(scope=SCOPE), _store(tmp_path / "ev"))  # type: ignore[arg-type]
    assert (payload["reason"], payload["output_removed"]) == ("output_refused", False)


def test_an_output_replaced_by_a_link_is_unlinked_not_followed(tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "keep.txt").write_text("kept", encoding="utf-8")

    def as_link(config: Any, output: Path, namespace: str, **_: Any) -> Any:
        os.symlink(outside, output, target_is_directory=True)
        return cchia.RunResult("completed", 0, output)

    try:
        os.symlink(outside, tmp_path / "probe", target_is_directory=True)
    except OSError:
        pytest.skip("this account cannot create symbolic links")
    assessor = cchia.CchiaAssessor(
        fake_config(tmp_path / "fake", "env"), schema=SCHEMA, runner=as_link
    )
    _, payload = assessor("before", SimpleNamespace(scope=SCOPE), _store(tmp_path / "ev"))  # type: ignore[arg-type]
    assert (payload["reason"], payload["output_removed"]) == ("output_refused", True)
    assert (outside / "keep.txt").read_text(encoding="utf-8") == "kept"


# --- Final-review wave: I-1 (abort and expiry never wait for CCHIA), N5 (schema loaded once) ---


class SpyAssessor:
    """Records the phases it was asked to run."""

    def __init__(self) -> None:
        self.phases: list[str] = []
        self.limits: list[dict[str, Any]] = []

    def __call__(
        self, phase: str, info: SessionInfo, recorder: Recorder, **limits: Any
    ) -> tuple[str, Mapping[str, object]]:
        self.phases.append(phase)
        self.limits.append(limits)
        return "cchia_unavailable", {"status": "no_evidence", "reason": "spy"}


def _closing_cchia(hunt: Any) -> dict[str, object]:
    return hunt.recorder.of_type("cchia_unavailable")[-1]  # type: ignore[no-any-return]


def test_an_abort_seals_without_running_the_after_pass() -> None:
    from tests.test_hunt_session import Hunt, State

    spy = SpyAssessor()
    hunt = Hunt(State.OBSERVING, assessor=spy)
    hunt.apply(Event.ABORT)
    assert spy.phases == ["before"]
    assert _closing_cchia(hunt) == {"phase": "after", "status": "no_evidence", "reason": "aborted"}
    assert hunt.session.manifest_sha256 is not None


def test_an_expired_ttl_seals_without_running_the_after_pass() -> None:
    from tests.test_hunt_session import TTL, Hunt, State

    spy = SpyAssessor()
    hunt = Hunt(State.OBSERVING, assessor=spy)
    hunt.clock.advance(TTL + timedelta(seconds=1))
    assert hunt.session.state is State.CLOSED
    assert spy.phases == ["before"]
    assert _closing_cchia(hunt) == {"phase": "after", "status": "no_evidence", "reason": "expired"}


def test_a_normal_close_still_runs_the_after_pass() -> None:
    from tests.test_hunt_session import Hunt, State

    spy = SpyAssessor()
    hunt = Hunt(State.VERIFYING, assessor=spy)
    hunt.engine.verified(held=True)
    hunt.engine.conclude()
    assert hunt.session.state is State.CLOSED
    assert spy.phases == ["before", "after"]


def test_an_abort_never_starts_the_cchia_runner(tmp_path: Path) -> None:
    calls: list[Path] = []

    def spy_runner(config: Any, output: Path, namespace: str, **_: Any) -> Any:
        calls.append(output)
        if len(calls) > 1:
            raise AssertionError("CCHIA ran on an abort")
        output.mkdir()
        return cchia.RunResult("failed", 1, output)

    config = fake_config(tmp_path / "fake", "env")
    session = open_session(
        tmp_path / "ev", cchia.CchiaAssessor(config, schema=SCHEMA, runner=spy_runner)
    )
    close_and_verify(tmp_path / "ev", session)
    assert len(calls) == 1
    assert [p["reason"] for _, p in cchia_events(tmp_path / "ev", session)] == ["failed", "aborted"]


def test_the_schema_is_loaded_once_before_any_run(tmp_path: Path) -> None:
    (tmp_path / "schemas").mkdir()  # the skill root is the parent of the fake's folder
    schema_file = tmp_path / "schemas" / "assessment.schema.json"
    schema_file.write_text(json.dumps(SCHEMA), encoding="utf-8")
    data = assessment(result("CCHIA-K8S-001", "PASS"))
    assessor = cchia.CchiaAssessor(fake_config(tmp_path / "fake", "assessment", assessment=data))
    schema_file.write_text(json.dumps({"type": "string"}), encoding="utf-8")  # changed after
    _, payload = assessor("before", SimpleNamespace(scope=SCOPE), _store(tmp_path / "ev"))  # type: ignore[arg-type]
    assert payload["status"] == "evidence"


def test_an_unusable_schema_is_refused_when_the_assessor_is_built(tmp_path: Path) -> None:
    config = fake_config(tmp_path / "fake", "env")  # its folder has no schemas/
    with pytest.raises(ValueError):
        cchia.CchiaAssessor(config)


# --- TASK-034 (ADR-017): a normal close for observe, and the passes in a deployed session ---


def test_an_observe_close_runs_the_after_pass() -> None:
    from tests.test_hunt_session import Hunt, Mode, State

    spy = SpyAssessor()
    hunt = Hunt(State.OBSERVING, assessor=spy, mode=Mode.OBSERVE)
    assert hunt.session.close(actor="alice") is State.CLOSED
    assert spy.phases == ["before", "after"]
    assert _closing_cchia(hunt) == {"phase": "after", "status": "no_evidence", "reason": "spy"}
    closing = hunt.recorder.of_type("transition")[-1]
    assert (closing["event"], closing["to"]) == ("close", "closed")
    assert hunt.session.manifest_sha256 is not None


def test_abort_and_ttl_still_record_no_after_pass() -> None:
    from tests.test_hunt_session import TTL, Hunt, Mode, State

    for end in ("abort", "ttl"):
        spy = SpyAssessor()
        hunt = Hunt(State.OBSERVING, assessor=spy, mode=Mode.OBSERVE)
        if end == "abort":
            hunt.apply(Event.ABORT)
        else:
            hunt.clock.advance(TTL + timedelta(seconds=1))
        assert hunt.session.state is State.CLOSED
        assert spy.phases == ["before"], end
        reason = "aborted" if end == "abort" else "expired"
        assert _closing_cchia(hunt) == {"phase": "after", "status": "no_evidence", "reason": reason}


def test_a_deferred_before_pass_runs_once_when_asked() -> None:
    from tests.test_hunt_session import Hunt, Mode, State

    spy = SpyAssessor()
    hunt = Hunt(State.TRIGGERED, assessor=spy, mode=Mode.OBSERVE, assess_before=False)
    assert spy.phases == []
    hunt.session.assess_before()
    hunt.session.assess_before()
    assert spy.phases == ["before"]
    assert [p["phase"] for p in hunt.recorder.of_type("cchia_unavailable")] == ["before"]


def test_a_before_pass_asked_for_after_an_abort_does_not_run() -> None:
    from tests.test_hunt_session import Hunt, Mode, State

    spy = SpyAssessor()
    hunt = Hunt(State.TRIGGERED, assessor=spy, mode=Mode.OBSERVE, assess_before=False)
    hunt.apply(Event.ABORT)
    hunt.session.assess_before()
    assert spy.phases == []
    # The before-pass that never ran is declared too, next to the after-pass.
    declared = [(p["phase"], p["reason"]) for p in hunt.recorder.of_type("cchia_unavailable")]
    assert declared == [("before", "aborted"), ("after", "aborted")]


def test_the_before_pass_is_bounded_by_the_remaining_ttl_too() -> None:
    from bladerunner.hunt.assessment import AFTER_PASS_MARGIN_S, AFTER_PASS_MIN_S
    from tests.test_hunt_session import TTL, Hunt, Mode, State

    spy = SpyAssessor()
    hunt = Hunt(State.TRIGGERED, assessor=spy, mode=Mode.OBSERVE, assess_before=False)
    hunt.clock.advance(TTL - timedelta(seconds=AFTER_PASS_MARGIN_S + AFTER_PASS_MIN_S - 1))
    hunt.session.assess_before()
    assert spy.phases == []
    declared = [(p["phase"], p["reason"]) for p in hunt.recorder.of_type("cchia_unavailable")]
    assert declared == [("before", "ttl_short")]


def test_the_after_pass_is_bounded_by_the_remaining_ttl() -> None:
    from bladerunner.hunt.assessment import AFTER_PASS_MARGIN_S
    from tests.test_hunt_session import TTL, Hunt, Mode, State

    spy = SpyAssessor()
    hunt = Hunt(State.OBSERVING, assessor=spy, mode=Mode.OBSERVE)
    hunt.clock.advance(TTL - timedelta(seconds=100))
    hunt.session.close(actor="alice")
    assert spy.phases == ["before", "after"]
    before, after = spy.limits
    assert before["deadline_s"] == pytest.approx(TTL.total_seconds() - AFTER_PASS_MARGIN_S)
    assert after["deadline_s"] == pytest.approx(100 - AFTER_PASS_MARGIN_S)
    assert all(limits["cancel"] is before["cancel"] for limits in spy.limits)


def test_the_monotonic_clock_bounds_the_after_pass_too() -> None:
    from bladerunner.hunt.assessment import AFTER_PASS_MARGIN_S
    from tests.test_hunt_session import TTL, Hunt, Mode, State

    spy = SpyAssessor()
    hunt = Hunt(State.OBSERVING, assessor=spy, mode=Mode.OBSERVE)
    hunt.clock.mono += (TTL - timedelta(seconds=60)).total_seconds()  # the wall clock stays
    hunt.session.close(actor="alice")
    assert spy.limits[-1]["deadline_s"] == pytest.approx(60 - AFTER_PASS_MARGIN_S)


def test_too_little_ttl_left_records_ttl_short() -> None:
    from bladerunner.hunt.assessment import AFTER_PASS_MARGIN_S, AFTER_PASS_MIN_S
    from tests.test_hunt_session import TTL, Hunt, Mode, State

    spy = SpyAssessor()
    hunt = Hunt(State.OBSERVING, assessor=spy, mode=Mode.OBSERVE)
    left = AFTER_PASS_MARGIN_S + AFTER_PASS_MIN_S - 1
    hunt.clock.advance(TTL - timedelta(seconds=left))
    assert hunt.session.close(actor="alice") is State.CLOSED
    assert spy.phases == ["before"]
    assert _closing_cchia(hunt) == {
        "phase": "after",
        "status": "no_evidence",
        "reason": "ttl_short",
    }
    assert hunt.session.manifest_sha256 is not None


class BlockingAssessor:
    """Blocks its after-pass until the session cancels it (or 10 s pass)."""

    def __init__(self) -> None:
        self.started = threading.Event()
        self.cancelled = False

    def __call__(
        self, phase: str, info: SessionInfo, recorder: Recorder, **limits: Any
    ) -> tuple[str, Mapping[str, object]]:
        if phase == "after":
            self.started.set()
            self.cancelled = limits["cancel"].wait(10)
            if self.cancelled:
                return "cchia_unavailable", {"status": "no_evidence", "reason": "cancelled"}
        return "cchia_unavailable", {"status": "no_evidence", "reason": "blocking"}


def _closing_in_a_thread(hunt: Any) -> threading.Thread:
    thread = threading.Thread(target=lambda: hunt.session.close(actor="alice"), daemon=True)
    thread.start()
    return thread


def test_an_abort_cancels_the_after_pass_and_does_not_wait() -> None:
    from tests.test_hunt_session import Hunt, Mode, State

    assessor = BlockingAssessor()
    hunt = Hunt(State.OBSERVING, assessor=assessor, mode=Mode.OBSERVE)
    closing = _closing_in_a_thread(hunt)
    assert assessor.started.wait(5)
    began = time.monotonic()
    assert hunt.session.apply(Event.ABORT, actor="bob") is State.CLOSED
    assert time.monotonic() - began < 1
    closing.join(5)
    assert not closing.is_alive() and assessor.cancelled
    assert _closing_cchia(hunt)["reason"] == "cancelled"
    last = hunt.recorder.of_type("transition")[-1]
    assert (last["event"], last["also_requested"][0]["event"]) == ("close", "abort")
    assert hunt.session.manifest_sha256 is not None


def test_calls_on_a_session_being_assessed_are_refused_at_once() -> None:
    from bladerunner.hunt.session import SessionBusy
    from tests.test_hunt_session import Hunt, Mode, State

    assessor = BlockingAssessor()
    hunt = Hunt(State.OBSERVING, assessor=assessor, mode=Mode.OBSERVE)
    closing = _closing_in_a_thread(hunt)
    try:
        assert assessor.started.wait(5)
        began = time.monotonic()
        with pytest.raises(SessionBusy, match="another operation is in progress"):
            hunt.session.record("process", "log", {"n": 1})
        assert hunt.session.state is State.OBSERVING  # read without waiting for the lock
        assert time.monotonic() - began < 1
    finally:
        hunt.session.apply(Event.ABORT, actor="bob")
        closing.join(5)


def test_the_assessor_runs_each_phase_with_the_shortest_deadline(tmp_path: Path) -> None:
    seen: list[tuple[float, object]] = []

    def capture(config: Any, output: Path, namespace: str, **options: Any) -> Any:
        seen.append((config.deadline_s, options.get("cancel")))
        output.mkdir()
        return cchia.RunResult("failed", 1, output)

    config = fake_config(tmp_path / "fake", "env", deadline_s=120.0)
    assessor = cchia.CchiaAssessor(
        config, schema=SCHEMA, runner=capture, deadlines={"before": 20.0, "after": 90.0}
    )
    cancel = threading.Event()
    info = SimpleNamespace(scope=SCOPE)
    assessor("before", info, _store(tmp_path / "a"), deadline_s=None, cancel=cancel)  # type: ignore[arg-type]
    assessor("after", info, _store(tmp_path / "b"), deadline_s=30.0, cancel=cancel)  # type: ignore[arg-type]
    assessor("after", info, _store(tmp_path / "c"))  # type: ignore[arg-type]
    assert seen == [(20.0, cancel), (30.0, cancel), (90.0, None)]


def test_a_cancelled_run_is_recorded_as_cancelled(tmp_path: Path) -> None:
    def cancelled(config: Any, output: Path, namespace: str, **_: Any) -> Any:
        output.mkdir()
        return cchia.RunResult("cancelled", None, output)

    assessor = cchia.CchiaAssessor(fake_config(tmp_path, "env"), schema=SCHEMA, runner=cancelled)
    kind, payload = assessor("after", SimpleNamespace(scope=SCOPE), _store(tmp_path / "ev"))  # type: ignore[arg-type]
    assert (kind, payload["reason"]) == ("cchia_unavailable", "cancelled")


# --- Fix round (Le-A reviews I1/I-1, I2/I-2): refused at once, and no window lost silently ---


def _entry_points(hunt: Any) -> dict[str, Any]:
    """Every public entry point of the session that takes its lock, with arguments that pass the
    checks made before the lock. ``decision`` was made before the pass began. The granter's
    answers are steps of an operation already accepted: they wait for the pass (fix round 2)."""
    from tests.hunt_fakes import draft_for
    from tests.test_hunt_session import REQUEST

    session, binding = hunt.session, hunt.engine.binding
    decision = hunt.decision
    return {
        "apply": lambda: session.apply(Event.SENSORS_READY, actor="bob"),
        "close": lambda: session.close(actor="bob"),
        "open_proposal": lambda: session.open_proposal(
            draft_for(session), actor="bob", binding=binding
        ),
        "checkpoint": lambda: session.checkpoint(actor="bob"),
        "promote": lambda: session.promote(actor="bob", approval=REQUEST),
        "refuse_promotion": lambda: session.refuse_promotion("bad_signature", "bob"),
        "extend_ttl": lambda: session.extend_ttl(
            timedelta(minutes=1), actor="bob", approval=REQUEST
        ),
        "engine_view": lambda: session.engine_view(binding),
        "engine_reject_draft": lambda: session.engine_reject_draft(
            binding, actor="bob", reason="no_rule", proposal=None
        ),
        "engine_decide": lambda: session.engine_decide(binding, lambda view: None, actor="bob"),
        "engine_authorize": lambda: session.engine_authorize(
            binding, decision, actor="bob", gate=lambda context: None
        ),
        "engine_finish": lambda: session.engine_finish(
            binding, decision, actor="bob", ok=True, detail="done"
        ),
        "engine_verified": lambda: session.engine_verified(
            binding, decision, actor="bob", held=True
        ),
        "engine_unverified": lambda: session.engine_unverified(binding, decision, actor="bob"),
        "engine_conclude": lambda: session.engine_conclude(binding, decision, actor="bob"),
        "engine_continue": lambda: session.engine_continue(binding, decision, actor="bob"),
        "bind_engine": session.bind_engine,
        "limit_counts": lambda: session.limit_counts("process"),
        "record": lambda: session.record("process", "log", {"n": 1}),
        "record_unavailable": lambda: session.record_unavailable("br-sensor-x", "gone"),
        "record_sensor_attached": lambda: session.record_sensor_attached("br-sensor-x", "agent"),
        "inspect_approval": lambda: session.inspect_approval(lambda context: None),
        "settle_approval": lambda: session.settle_approval(
            lambda context: None, nonce="n", nonces=lambda nonce: True, summary={}
        ),
        "assess_before": session.assess_before,
        "bind_promotion_verifier": lambda: session.bind_promotion_verifier(
            lambda info, actor, approval: None
        ),
    }


_HUNT_SHAPE = SimpleNamespace(
    session=SimpleNamespace(bind_engine=None, assess_before=None),
    engine=SimpleNamespace(binding=None),
    decision=None,
)
ENTRY_POINTS = sorted(
    ["apply", "close", "open_proposal", "checkpoint", "promote", "refuse_promotion"]
    + ["extend_ttl", "engine_view", "engine_reject_draft", "engine_decide", "engine_authorize"]
    + ["engine_finish", "engine_verified", "engine_unverified", "engine_conclude"]
    + ["engine_continue", "bind_engine", "limit_counts", "record", "record_unavailable"]
    + ["record_sensor_attached"]
    + ["inspect_approval", "settle_approval", "assess_before", "bind_promotion_verifier"]
)


@pytest.mark.parametrize("name", ENTRY_POINTS)
def test_every_entry_point_is_refused_at_once_during_an_assessment(name: str) -> None:
    assert sorted(_entry_points(_HUNT_SHAPE)) == ENTRY_POINTS
    from bladerunner.hunt.session import SessionBusy
    from tests.test_hunt_session import Hunt, Mode, State

    assessor = BlockingAssessor()
    hunt = Hunt(State.OBSERVING, assessor=assessor, mode=Mode.OBSERVE)
    hunt.decision = hunt.engine.make(hunt.session.engine_view(hunt.engine.binding))
    call = _entry_points(hunt)[name]
    closing = _closing_in_a_thread(hunt)
    try:
        assert assessor.started.wait(5)
        began = time.monotonic()
        with pytest.raises(SessionBusy):
            call()
        assert time.monotonic() - began < 0.5, name
    finally:
        hunt.session.apply(Event.ABORT, actor="bob")
        closing.join(5)
    assert not closing.is_alive()


def test_session_busy_is_no_definitive_rejection() -> None:
    """Fix round 2 (R-I2): a caller that takes a rejection as final never takes a busy one."""
    from bladerunner.hunt.promotion import PromotionRejected
    from bladerunner.hunt.session import (
        EvidenceError,
        ExtensionRejected,
        SessionBusy,
        TransitionRejected,
    )

    for rejection in (TransitionRejected, EvidenceError, ExtensionRejected, PromotionRejected):
        assert not issubclass(SessionBusy, rejection)


def test_a_call_waiting_for_the_lock_is_refused_once_an_assessment_starts() -> None:
    """The check is made again while waiting: a call that came just before the pass began does
    not wait for the whole pass (the read race of ``_assessing``)."""
    from bladerunner.hunt.session import SessionBusy
    from tests.test_hunt_session import Hunt, Mode, State

    assessor = BlockingAssessor()
    hunt = Hunt(State.OBSERVING, assessor=assessor, mode=Mode.OBSERVE)
    holding = threading.Event()
    waiting = threading.Event()

    def close_holding_the_lock() -> None:
        with hunt.session._lock:  # the close's thread has the lock before its pass begins
            holding.set()
            waiting.wait(5)
            time.sleep(0.2)  # the waiter is blocked on the lock by now
            hunt.session.close(actor="alice")

    closing = threading.Thread(target=close_holding_the_lock, daemon=True)
    closing.start()
    outcome: list[object] = []
    try:
        assert holding.wait(5)
        waiter = threading.Thread(
            target=lambda: outcome.append(_raised(lambda: hunt.session.checkpoint(actor="bob"))),
            daemon=True,
        )
        waiter.start()
        waiting.set()
        assert assessor.started.wait(5)
        waiter.join(1)
        assert not waiter.is_alive() and outcome and isinstance(outcome[0], SessionBusy)
    finally:
        hunt.session.apply(Event.ABORT, actor="bob")
        closing.join(5)
    assert not closing.is_alive()


def _raised(call: Any) -> object:
    try:
        return call()
    except Exception as exc:  # noqa: BLE001 - the test inspects it
        return exc


class FeedingAssessor(BlockingAssessor):
    """An after-pass during which the sensor keeps sending: each record is refused."""

    def __init__(self, session_of: Any) -> None:
        super().__init__()
        self.session_of = session_of
        self.refused: list[str] = []

    def __call__(
        self, phase: str, info: SessionInfo, recorder: Recorder, **limits: Any
    ) -> tuple[str, Mapping[str, object]]:
        if phase == "after":
            session = self.session_of()

            def feed() -> None:
                for call in (
                    lambda: session.record("process", "log", {"n": 1}),
                    lambda: session.record("process", "exec", {"n": 2}),
                    lambda: session.record("process", "log", {"n": 3}),
                    lambda: session.record_unavailable("br-sensor-x", "record_failed"),
                ):
                    self.refused.append(type(_raised(call)).__name__)

            thread = threading.Thread(target=feed)
            thread.start()
            thread.join(5)
        return "cchia_unavailable", {"status": "no_evidence", "reason": "fed"}


def test_records_refused_during_the_after_pass_are_a_declared_gap_in_the_sealed_evidence(
    tmp_path: Path,
) -> None:
    holder: list[HuntSession] = []
    assessor = FeedingAssessor(lambda: holder[0])
    session = open_session(tmp_path, assessor)
    holder.append(session)
    session.apply(Event.PREPARE, actor="ana")
    session.apply(Event.SENSORS_READY, actor="ana")
    session.close(actor="ana")
    assert assessor.refused == ["SessionBusy"] * 4
    folder = tmp_path / session.info.session_id
    assert verify_evidence(folder, expected_manifest_sha256=session.manifest_sha256) == []
    events = timeline(folder, source="session")
    types = [e["type"] for e in events]
    gap = next(e["payload"] for e in events if e["type"] == "observation_gap")
    assert gap["reason"] == "cchia_assessment" and gap["phase"] == "after"
    assert gap["refused"] == 4
    assert gap["kinds"] == {"process/log": 2, "process/exec": 1, "sensors/sensor_status": 1}
    assert gap["first_at"] <= gap["last_at"]
    assert gap["window"]["from"] <= gap["first_at"] and gap["last_at"] <= gap["window"]["to"]
    # Declared as soon as the pass ends: before its own event and the closing transition.
    after = [i for i, e in enumerate(events) if e["type"] == "cchia_unavailable"][-1]
    closing = [i for i, e in enumerate(events) if e["type"] == "transition"][-1]
    assert types.index("observation_gap") < after < closing


def test_a_pass_with_nothing_refused_declares_no_gap(tmp_path: Path) -> None:
    session = open_session(tmp_path, SpyAssessor())
    session.apply(Event.PREPARE, actor="ana")
    session.apply(Event.SENSORS_READY, actor="ana")
    session.close(actor="ana")
    types = [e["type"] for e in timeline(tmp_path / session.info.session_id, source="session")]
    assert "observation_gap" not in types


# --- Fix round (Le-A security m-2): over the byte limit or the quota, nothing is sealed ---


def test_an_output_too_large_is_removed_and_never_sealed_as_an_assessment(
    tmp_path: Path,
) -> None:
    data = assessment(result("CCHIA-K8S-001", "FAIL"))
    config = fake_config(
        tmp_path / "fake", "big_assessment", assessment=data, max_output_bytes=100_000
    )
    session = open_session(tmp_path / "ev", cchia.CchiaAssessor(config, schema=SCHEMA))
    kind, payload = cchia_events(tmp_path / "ev", session)[0]
    assert (kind, payload["reason"], payload["output_removed"]) == (
        "cchia_unavailable",
        "output_too_large",
        True,
    )
    folder = tmp_path / "ev" / session.info.session_id
    assert not (folder / "cchia" / "before").exists()
    close_and_verify(tmp_path / "ev", session)


def test_an_output_past_the_store_limit_is_too_large_too(tmp_path: Path) -> None:
    """The store checks the size again when it hashes the output: what the runner saw last is
    not trusted."""
    store = _store(tmp_path / "ev")
    output = store.cchia_output("before")
    output.mkdir()
    (output / "a.bin").write_bytes(b"x" * 2048)
    with pytest.raises(evidence.CchiaOutputTooLarge):
        store.add_cchia("before", max_bytes=1024)
    assert store.add_cchia("before", max_bytes=4096) == {
        "cchia/before/a.bin": __import__("hashlib").sha256(b"x" * 2048).hexdigest()
    }


# --- Fix round 2 (Le-A re-reviews R-I1, R-I2, N-1, R-m1): the pass, the close and the steps ---


def _held(root: Path, gate: threading.Event, reached: threading.Event) -> Any:
    """An evidence store that holds every observation in its redaction until ``gate`` is set."""

    class Held(EvidenceStore):
        def redact_observation(self, payload: object, stop: Any = None) -> object:
            reached.set()
            gate.wait(10)
            return super().redact_observation(payload, stop=stop)

    return lambda info: Held(root, info)


def _observing_session(root: Path, assessor: Any, store: Any = None, **options: Any) -> HuntSession:
    session = HuntSession(
        SCOPE,
        timedelta(hours=1),
        opened_by="ana",
        open_recorder=store or (lambda info: EvidenceStore(root, info)),
        policy=TEST_POLICY,
        assessor=assessor,
        **options,
    )
    if options.get("assess_before", True):
        session.apply(Event.PREPARE, actor="ana")
        session.apply(Event.SENSORS_READY, actor="ana")
    return session


def _in_thread(name: str, call: Any, into: dict[str, object]) -> threading.Thread:
    def run() -> None:
        began = time.monotonic()
        into["result"] = _raised(call)
        into["ended"] = time.monotonic()
        into["took"] = into["ended"] - began  # type: ignore[operator]

    thread = threading.Thread(target=run, name=name, daemon=True)
    thread.start()
    return thread


def test_a_close_behind_an_observation_answers_after_its_after_pass_and_seal(
    tmp_path: Path,
) -> None:
    """R-I1: the close waits, without the lock, for the observation in progress; then its own
    thread runs the after-pass and seals, and only then answers. The record never runs it."""
    gate, reached = threading.Event(), threading.Event()
    ran_in: list[str] = []

    def assessor(phase: str, info: Any, recorder: Any, **_: Any) -> tuple[str, dict[str, Any]]:
        if phase == "after":
            ran_in.append(threading.current_thread().name)
            time.sleep(0.6)
        return "cchia_unavailable", {"status": "no_evidence", "reason": "spy"}

    session = _observing_session(tmp_path, assessor, _held(tmp_path, gate, reached))
    recorded: dict[str, object] = {}
    observer = _in_thread("sensor-record", lambda: session.record("process", "log", {}), recorded)
    assert reached.wait(5)
    answered: dict[str, object] = {}
    closer = _in_thread(
        "closer",
        lambda: (session.close(actor="ana"), session.manifest_sha256 is not None),
        answered,
    )
    time.sleep(0.3)
    assert closer.is_alive()  # it waits for the observation, and answers nothing yet
    released = time.monotonic()
    gate.set()
    observer.join(5)
    closer.join(5)
    assert not closer.is_alive()
    from tests.test_hunt_session import State

    assert answered["result"] == (State.CLOSED, True)  # answered once sealed
    assert ran_in == ["closer"]
    assert isinstance(recorded["result"], str)
    assert recorded["ended"] - released < 0.5  # type: ignore[operator]
    folder = tmp_path / session.info.session_id
    assert verify_evidence(folder, expected_manifest_sha256=session.manifest_sha256) == []


def test_a_close_whose_observations_do_not_end_in_time_answers_close_deadline(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """R-I1: past its wait the close aborts (``close_deadline``, on the record), the pass is
    cancelled, and the session seals as soon as the observation ends."""
    from bladerunner.hunt import assessment
    from bladerunner.hunt.session import CloseDeadline

    monkeypatch.setattr(assessment, "CLOSE_WAIT_S", 0.3)
    gate, reached = threading.Event(), threading.Event()

    def assessor(phase: str, info: Any, recorder: Any, **limits: Any) -> tuple[str, dict[str, Any]]:
        cancelled = phase == "after" and limits["cancel"].is_set()
        return "cchia_unavailable", {
            "status": "no_evidence",
            "reason": "cancelled" if cancelled else "spy",
        }

    session = _observing_session(tmp_path, assessor, _held(tmp_path, gate, reached))
    recorded: dict[str, object] = {}
    observer = _in_thread("sensor-record", lambda: session.record("process", "log", {}), recorded)
    assert reached.wait(5)
    began = time.monotonic()
    with pytest.raises(CloseDeadline):
        session.close(actor="ana")
    assert time.monotonic() - began < 2
    gate.set()
    observer.join(5)
    assert session.manifest_sha256 is not None
    folder = tmp_path / session.info.session_id
    assert verify_evidence(folder, expected_manifest_sha256=session.manifest_sha256) == []
    events = timeline(folder, source="session")
    closing = [e["payload"] for e in events if e["type"] == "transition"][-1]
    assert closing["event"] == "close"
    assert closing["also_requested"] == [
        {"event": "abort", "actor": "session", "detail": "close_deadline"}
    ]
    after = [e["payload"] for e in events if e["type"] == "cchia_unavailable"][-1]
    assert (after["phase"], after["reason"]) == ("after", "cancelled")


@pytest.mark.parametrize("step", ["record_contain_grant", "record_contain_regrant"])
def test_the_granters_answer_during_a_pass_is_recorded_before_the_seal(
    tmp_path: Path, step: str
) -> None:
    """R-I2: a step of an operation already accepted waits for the pass, never refused, and is
    written before the pass's event and the closing transition."""
    started, release = threading.Event(), threading.Event()

    def assessor(phase: str, info: Any, recorder: Any, **_: Any) -> tuple[str, dict[str, Any]]:
        if phase == "after":
            started.set()
            release.wait(10)
        return "cchia_unavailable", {"status": "no_evidence", "reason": "spy"}

    session = _observing_session(tmp_path, assessor)
    session._promoted = True  # type: ignore[attr-defined] # promote() succeeded; the granter answers late
    closed: dict[str, object] = {}
    closer = _in_thread("closer", lambda: session.close(actor="ana"), closed)
    assert started.wait(5)
    answer: dict[str, object] = {}
    writer = _in_thread(
        "granter-answer",
        lambda: getattr(session, step)("granted", "ok", 2_000_000_000),
        answer,
    )
    time.sleep(0.3)
    assert writer.is_alive()  # it waits for the pass: it is not refused
    release.set()
    writer.join(5)
    closer.join(5)
    assert isinstance(answer["result"], str), answer
    folder = tmp_path / session.info.session_id
    assert verify_evidence(folder, expected_manifest_sha256=session.manifest_sha256) == []
    types = [e["type"] for e in timeline(folder, source="session")]
    written = step.removeprefix("record_")
    after = len(types) - 1 - types[::-1].index("cchia_unavailable")
    assert types.index(written) < after < len(types) - 1 - types[::-1].index("transition")


def test_an_observation_accepted_before_the_before_pass_is_stored_during_it(
    tmp_path: Path,
) -> None:
    """N-1: its later steps wait for the pass; the ticket never stays, and the session seals."""
    gate, reached = threading.Event(), threading.Event()
    started, release = threading.Event(), threading.Event()

    def assessor(phase: str, info: Any, recorder: Any, **_: Any) -> tuple[str, dict[str, Any]]:
        if phase == "before":
            started.set()
            release.wait(10)
        return "cchia_unavailable", {"status": "no_evidence", "reason": "spy"}

    session = _observing_session(
        tmp_path, assessor, _held(tmp_path, gate, reached), assess_before=False
    )
    recorded: dict[str, object] = {}
    observer = _in_thread("sensor-record", lambda: session.record("process", "log", {}), recorded)
    assert reached.wait(5)
    passed: dict[str, object] = {}
    passing = _in_thread("before-pass", session.assess_before, passed)
    assert started.wait(5)
    gate.set()
    time.sleep(0.3)
    assert observer.is_alive()  # its store waits for the pass: it is not refused
    release.set()
    observer.join(5)
    passing.join(5)
    assert isinstance(recorded["result"], str), recorded
    assert not session._observing
    from tests.test_hunt_session import State

    assert session.apply(Event.ABORT, actor="bob") is State.CLOSED
    assert session.manifest_sha256 is not None
    folder = tmp_path / session.info.session_id
    assert verify_evidence(folder, expected_manifest_sha256=session.manifest_sha256) == []
    types = [e["type"] for e in timeline(folder)]
    assert types.index("log") < types.index("cchia_unavailable")


def test_reading_the_state_never_raises_session_busy() -> None:
    """R-m1: a read that meets a pass beginning says what it knows."""
    from tests.test_hunt_session import Hunt, Mode, State

    hunt = Hunt(State.OBSERVING, assessor=SpyAssessor(), mode=Mode.OBSERVE)
    session = hunt.session
    session._lock.acquire()  # a close's thread, between its operation and its pass
    session._closing.append((Event.CLOSE, "ana", ""))
    read: dict[str, object] = {}
    reader = _in_thread("registry", lambda: session.state, read)
    time.sleep(0.05)
    session._begin_pass("after")
    reader.join(2)
    session._end_pass()
    session._closing.clear()
    session._lock.release()
    assert read["result"] is State.CLOSED


def test_a_refused_output_is_removed_within_a_deadline_and_what_is_left_is_declared(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """N-2: the removal of a refused output has a deadline; past it, what is left is declared
    (``output_removed: false``), never hidden."""
    real_rmtree, release = shutil.rmtree, threading.Event()

    def slow(path: Any, *args: Any, **kwargs: Any) -> None:
        release.wait(10)
        real_rmtree(path, *args, **kwargs)

    monkeypatch.setattr(shutil, "rmtree", slow)  # N-5: the removal is shutil.rmtree, in a thread
    monkeypatch.setattr(cchia, "DISCARD_S", 0.2)
    store = _store(tmp_path / "ev")
    output = store.cchia_output("before")
    output.mkdir()
    for n in range(20):
        (output / f"e{n}").touch()
    began = time.monotonic()
    refusal = cchia._account(store, "before", output, 1 << 20, too_large=True)
    assert time.monotonic() - began < 1
    assert refusal is not None
    assert refusal[1]["reason"] == "output_too_large"
    assert refusal[1]["output_removed"] is False
    release.set()
    monkeypatch.setattr(cchia, "DISCARD_S", 5.0)
    assert cchia._discard(output) is True
    assert not output.exists()


@pytest.mark.skipif(
    not shutil.rmtree.avoids_symlink_attacks,
    reason="only a removal by descriptors (Linux) resists a folder swapped for a link",
)
def test_a_link_made_during_the_removal_is_never_followed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """N-5: a folder of the output swapped for a link to another session's evidence, between the
    look at it and its removal, never takes that evidence with it."""
    victim = tmp_path / "hs-other" / "events"
    victim.mkdir(parents=True)
    for n in range(5):
        (victim / f"{n:06d}").write_text("another session's evidence", encoding="utf-8")
    output = tmp_path / "hs-me" / "cchia" / "after"
    (output / "d").mkdir(parents=True)
    (output / "d" / "f").write_text("x", encoding="utf-8")
    swapped: list[bool] = []
    real_open, real_scandir = os.open, os.scandir

    def swap(path: Any) -> None:
        name = os.fspath(path) if isinstance(path, (str, os.PathLike)) else ""
        if not swapped and (name == "d" or name.endswith(os.sep + "d")):
            swapped.append(True)
            os.rename(output / "d", output / "d_moved")
            os.symlink(victim, output / "d", target_is_directory=True)

    def hooked_open(path: Any, *args: Any, **kwargs: Any) -> int:
        swap(path)
        return real_open(path, *args, **kwargs)

    def hooked_scandir(path: Any = ".") -> Any:
        swap(path)
        return real_scandir(path)

    monkeypatch.setattr(os, "open", hooked_open)
    monkeypatch.setattr(os, "scandir", hooked_scandir)
    try:
        cchia._discard(output)
    finally:
        monkeypatch.undo()
    assert swapped
    assert len(list(victim.iterdir())) == 5


# --- Fix round 3 (Le-A re-reviews 3: R3-I1, N-4, the abort during a close's wait) ---


@pytest.mark.parametrize("step", ["record_contain_grant", "record_contain_regrant"])
def test_the_granters_answer_during_the_after_pass_of_a_queued_close_is_recorded(
    tmp_path: Path, step: str
) -> None:
    """R3-I1: a close queued behind an observation keeps the session open until its after-pass
    and seal; the granter's answer that arrives during that pass is recorded before the seal."""
    gate, reached = threading.Event(), threading.Event()
    started, release = threading.Event(), threading.Event()

    def assessor(phase: str, info: Any, recorder: Any, **_: Any) -> tuple[str, dict[str, Any]]:
        if phase == "after":
            started.set()
            release.wait(10)
        return "cchia_unavailable", {"status": "no_evidence", "reason": "spy"}

    session = _observing_session(tmp_path, assessor, _held(tmp_path, gate, reached))
    session._promoted = True  # type: ignore[attr-defined] # promote() succeeded; the granter answers late
    recorded: dict[str, object] = {}
    observer = _in_thread("sensor-record", lambda: session.record("process", "log", {}), recorded)
    assert reached.wait(5)
    closed: dict[str, object] = {}
    closer = _in_thread("closer", lambda: session.close(actor="ana"), closed)
    time.sleep(0.2)
    gate.set()
    assert started.wait(5)
    answer: dict[str, object] = {}
    writer = _in_thread(
        "granter-answer",
        lambda: getattr(session, step)("granted", "ok", 2_000_000_000),
        answer,
    )
    time.sleep(0.3)
    assert writer.is_alive()  # it waits for the pass
    release.set()
    for thread in (writer, closer, observer):
        thread.join(5)
    assert isinstance(answer["result"], str), answer
    folder = tmp_path / session.info.session_id
    assert verify_evidence(folder, expected_manifest_sha256=session.manifest_sha256) == []
    types = [e["type"] for e in timeline(folder, source="session")]
    written = step.removeprefix("record_")
    after = len(types) - 1 - types[::-1].index("cchia_unavailable")
    assert types.index(written) < after < len(types) - 1 - types[::-1].index("transition")


def test_the_engine_counts_a_session_stopped_from_its_close_through_its_after_pass(
    tmp_path: Path,
) -> None:
    """N-4: once a close begins its after-pass, no regrant may leave for the session: the
    sender's ``closed`` look (``engine_stopped``) says it is stopped."""
    seen: list[bool] = []

    def assessor(phase: str, info: Any, recorder: Any, **_: Any) -> tuple[str, dict[str, Any]]:
        if phase == "after":
            seen.append(session.engine_stopped())
        return "cchia_unavailable", {"status": "no_evidence", "reason": "spy"}

    session = _observing_session(tmp_path, assessor)
    assert session.engine_stopped() is False
    session.close(actor="ana")
    assert seen == [True]
    assert session.engine_stopped() is True


def test_an_abort_during_the_wait_of_a_close_answers_the_close_at_once(tmp_path: Path) -> None:
    """A close that waits for an observation answers as soon as an abort comes, without waiting
    out ``CLOSE_WAIT_S``; the session seals once the observation ends, with both on the record."""
    gate, reached = threading.Event(), threading.Event()

    def assessor(phase: str, info: Any, recorder: Any, **limits: Any) -> tuple[str, dict[str, Any]]:
        cancelled = phase == "after" and limits["cancel"].is_set()
        return "cchia_unavailable", {
            "status": "no_evidence",
            "reason": "cancelled" if cancelled else "spy",
        }

    session = _observing_session(tmp_path, assessor, _held(tmp_path, gate, reached))
    recorded: dict[str, object] = {}
    observer = _in_thread("sensor-record", lambda: session.record("process", "log", {}), recorded)
    assert reached.wait(5)
    closed: dict[str, object] = {}
    closer = _in_thread("closer", lambda: session.close(actor="ana"), closed)
    time.sleep(0.2)
    assert closer.is_alive()
    session.apply(Event.ABORT, actor="bob")
    aborted = time.monotonic()
    closer.join(3)
    assert not closer.is_alive()
    assert closed["ended"] - aborted < 1  # type: ignore[operator]
    from tests.test_hunt_session import State

    assert closed["result"] is State.CLOSED
    gate.set()
    observer.join(5)
    assert session.manifest_sha256 is not None
    folder = tmp_path / session.info.session_id
    assert verify_evidence(folder, expected_manifest_sha256=session.manifest_sha256) == []
    events = timeline(folder, source="session")
    closing = [e["payload"] for e in events if e["type"] == "transition"][-1]
    assert closing["event"] == "close"
    assert closing["also_requested"] == [{"event": "abort", "actor": "bob", "detail": ""}]
    after = [e["payload"] for e in events if e["type"] == "cchia_unavailable"][-1]
    assert (after["phase"], after["reason"]) == ("after", "cancelled")
