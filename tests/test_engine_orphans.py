# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""An engine that starts with unsealed sessions on disk (D26): the engine that ran them died, so
nobody holds their rights nor watches what they contained. It asks for the revoke of each one and
says so, in the session's own evidence and in ``status``. It releases no containment, and it never
takes a session it cannot read for one with nothing to revoke."""

from __future__ import annotations

import json
from collections.abc import Callable, Iterator
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest

from bladerunner.engine.engine_process import EngineRuntime, build_engine
from bladerunner.hunt import evidence
from bladerunner.hunt.clock import ManualClock
from bladerunner.hunt.evidence import declare_restart, verify_evidence, verify_prefix
from bladerunner.hunt.lifecycle import Event
from bladerunner.policy.grants import GrantSender
from tests.operator_rig import K_GRANT, OperatorRig
from tests.test_engine_process import _forget_the_signer  # noqa: F401 - autouse
from tests.test_policy_grants import NOW as GRANTER_NOW
from tests.test_policy_grants import URL, Granter, _sender

NOW = datetime(2026, 12, 20, 12, 0, tzinfo=timezone.utc)
RigMaker = Callable[..., OperatorRig]


@pytest.fixture
def make(tmp_path: Path) -> Iterator[RigMaker]:
    made: list[OperatorRig] = []

    def build() -> OperatorRig:
        rig = OperatorRig(tmp_path)
        made.append(rig)
        return rig

    yield build
    for rig in made:
        rig.close()


def _restarted(make: RigMaker) -> tuple[OperatorRig, Granter]:
    """Another engine on the same evidence, and the granter it asks: the test sends the orders."""
    rig, granter = make(), Granter()
    rig.sessions._grants = _sender(granter)
    return rig, granter


def _orders(rig: OperatorRig, granter: Granter) -> list[tuple[str, str]]:
    rig.sessions._grants.send_pending()
    assert rig.sessions.pending_revokes() == []
    return [(order.session_id, order.action) for order in granter.orders]


def _last(root: Path, session_id: str) -> dict[str, Any]:
    name = max((root / session_id / "events").iterdir())
    found: dict[str, Any] = json.loads(name.read_bytes())
    return found


def test_an_engine_started_with_unsealed_sessions_on_disk_revokes_them(make: RigMaker) -> None:
    died = make()
    contained, observed = died.start("enforce"), died.start("observe")
    sealed = died.start("observe")
    died.call("session.abort", session_id=sealed, actor="alice")
    assert (died.root / sealed / "manifest.json").is_file()

    rig, granter = _restarted(make)
    assert rig.sessions.revoke_orphans() == sorted([contained, observed])
    assert _orders(rig, granter) == [(i, "revoke") for i in sorted([contained, observed])]
    rig.sessions.declare_orphans()
    status = rig.call("status")
    assert status["orphans_total"] == 2 and status["sessions"] == []
    assert [o["session_id"] for o in status["orphans"]] == sorted([contained, observed])
    for orphan in status["orphans"]:
        session_id = orphan["session_id"]
        assert (orphan["namespace"], orphan["name"], orphan["revoke"]) == (
            "agents",
            "suspect-0",
            "asked",
        )
        event = _last(rig.root, session_id)
        assert (event["source"], event["type"]) == ("session", "engine_restarted")
        assert event["payload"] == {"revoke": "asked", "containment": "not_watched"}
        assert orphan["event"] == f"events/{event['seq']:06d}"
        assert verify_prefix(rig.root / session_id, event["seq"]) is not None
        # Never sealed: what died is not told apart as a session that closed in order.
        assert not (rig.root / session_id / "manifest.json").exists()
        assert verify_evidence(rig.root / session_id) != []
    assert all(not spy.calls for spy in rig.spies.values())  # no containment is released


def test_the_revoke_of_an_orphan_reaches_the_granter_though_its_pod_is_gone(
    make: RigMaker,
) -> None:
    """A revoke needs only the namespace: no resolver is asked, so a pod that no longer exists
    does not leave the session's rights behind."""
    session_id = make().start("observe")
    rig, granter = _restarted(make)
    rig.resolver._uids.clear()
    rig.sessions.revoke_orphans()
    rig.sessions._grants.send_pending()
    (order,) = granter.orders
    assert (order.session_id, order.action) == (session_id, "revoke")
    assert (order.target.namespace, order.target.name) == ("agents", "suspect-0")


@pytest.mark.parametrize(
    "spoil",
    [
        lambda f: (f / "session.json").unlink(),
        lambda f: (f / "session.json").write_bytes(b"{"),
        lambda f: _edit(f, lambda s: s.update(session_id="hs-ffffffffffffffff")),
        lambda f: _edit(f, lambda s: s.update(scope="x")),
        lambda f: _edit(f, lambda s: s["scope"].update(namespace="../x")),
        lambda f: _edit(f, lambda s: s["scope"].update(namespace=7)),
        lambda f: _edit(f, lambda s: s["scope"].update(cluster="another")),
    ],
)
def test_an_orphan_whose_scope_cannot_be_read_is_declared_not_passed_over(
    make: RigMaker, spoil: Callable[[Path], object]
) -> None:
    session_id = make().start("observe")
    rig, granter = _restarted(make)
    spoil(rig.root / session_id)
    assert rig.sessions.revoke_orphans() == [session_id]
    assert _orders(rig, granter) == []
    rig.sessions.declare_orphans()
    (orphan,) = rig.call("status")["orphans"]
    assert orphan["revoke"] == "scope_unreadable"  # its rights end with the granter's reaper
    assert orphan["namespace"] is None


def test_an_orphan_whose_opening_time_cannot_be_read_is_revoked_until_acknowledged(
    make: RigMaker,
) -> None:
    """Without the time its rights end, nothing but the granter's answer ends the asking."""
    session_id = make().start("observe")
    rig, granter = _restarted(make)
    _edit(rig.root / session_id, lambda s: s.update(created_at="yesterday"))
    rig.sessions.revoke_orphans()
    assert session_id not in rig.sessions._grants._expiry
    assert _orders(rig, granter) == [(session_id, "revoke")]


def _edit(folder: Path, change: Callable[[dict[str, Any]], object]) -> None:
    path = folder / "session.json"
    content = json.loads(path.read_bytes())
    change(content)
    path.write_text(json.dumps(content), encoding="ascii")


def test_an_orphan_whose_evidence_is_not_intact_gets_no_event(make: RigMaker) -> None:
    """The engine died in the middle of a write, or somebody changed it: nothing is chained to
    it, and ``status`` says that its evidence does not say it."""
    session_id = make().start("observe")
    rig = make()
    last = max((rig.root / session_id / "events").iterdir())
    last.write_bytes(last.read_bytes()[:20])
    before = sorted(p.name for p in last.parent.iterdir())
    rig.sessions.revoke_orphans()
    rig.sessions.declare_orphans()
    assert sorted(p.name for p in last.parent.iterdir()) == before
    (orphan,) = rig.call("status")["orphans"]
    assert (orphan["revoke"], orphan["event"]) == ("asked", "not_recorded")


def test_an_orphan_not_yet_declared_says_so(make: RigMaker) -> None:
    make().start("observe")
    rig = make()
    rig.sessions.revoke_orphans()
    assert rig.call("status")["orphans"][0]["event"] == "pending"


def test_only_session_folders_are_orphans_and_the_engines_own_are_not(make: RigMaker) -> None:
    rig = make()
    assert rig.sessions.revoke_orphans() == []  # no evidence folder yet
    mine = rig.start("observe")
    for name in ("nonces", "hs-XYZ", "hs-0123456789abcdef-1"):
        (rig.root / name).mkdir()
    (rig.root / "hs-0123456789abcdef").write_bytes(b"not a folder")
    assert rig.sessions.revoke_orphans() == []
    assert rig.sessions.session(mine) is not None
    assert rig.call("status")["orphans_total"] == 0


def test_a_half_written_seal_is_not_a_seal(make: RigMaker) -> None:
    session_id = make().start("observe")
    rig = make()
    (rig.root / session_id / "manifest.partial").write_bytes(b"{}")
    assert rig.sessions.revoke_orphans() == [session_id]


def test_an_evidence_folder_that_cannot_be_listed_stops_the_engine(
    make: RigMaker, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Not knowing whether there are orphans is never "none"."""
    rig = make()
    monkeypatch.setattr(
        "bladerunner.engine.sessions.os.scandir", lambda p: (_ for _ in ()).throw(OSError(5, "io"))
    )
    with pytest.raises(OSError, match="io"):
        rig.sessions.revoke_orphans()


def test_the_orphans_shown_are_bounded_and_counted_whole(
    make: RigMaker, monkeypatch: pytest.MonkeyPatch
) -> None:
    died = make()
    ids = sorted(died.start("observe") for _ in range(3))
    monkeypatch.setattr("bladerunner.engine.sessions.MAX_ORPHANS_SHOWN", 2)
    rig, granter = _restarted(make)
    assert rig.sessions.revoke_orphans() == ids
    status = rig.call("status")
    assert (len(status["orphans"]), status["orphans_total"]) == (2, 3)
    assert len(_orders(rig, granter)) == 3  # every one is revoked, shown or not


def test_a_second_restart_revokes_again_and_writes_no_second_event(make: RigMaker) -> None:
    session_id = make().start("observe")
    for _ in range(2):
        rig, granter = _restarted(make)
        rig.sessions.revoke_orphans()
        rig.sessions.declare_orphans()
        assert _orders(rig, granter) == [(session_id, "revoke")]
    events = [p for p in (rig.root / session_id / "events").iterdir()]
    kinds = [json.loads(p.read_bytes())["type"] for p in events]
    assert kinds.count("engine_restarted") == 1


def test_the_declaration_is_charged_to_the_evidence_quota(make: RigMaker) -> None:
    make().start("observe")
    rig = make()
    before = rig.sessions._quota.used
    rig.sessions.revoke_orphans()
    rig.sessions.declare_orphans()
    assert rig.sessions._quota.used == before + 4096


def test_the_process_revokes_before_it_answers_and_declares_by_itself(
    make: RigMaker, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from tests.test_controller_processes import _engine_settings, _keys

    session_id = make().start("observe")
    settings = _engine_settings(tmp_path, cluster="local")  # its evidence is the rig's
    root = Path(settings.evidence_dir)
    runtime: EngineRuntime = build_engine(settings, load_key=_keys)
    order: list[str] = []

    class Socket:
        def __init__(self, *args: object) -> None:
            pass

        def start(self) -> None:
            order.append("socket")

        def stop(self) -> None:
            pass

    asked = runtime.sessions._grants.revoke_orphan

    def revoke(*args: Any, **kwargs: Any) -> None:
        order.append("revoke")
        asked(*args, **kwargs)

    monkeypatch.setattr("bladerunner.engine.engine_process.SocketService", Socket)
    monkeypatch.setattr(runtime.sessions._grants, "revoke_orphan", revoke)
    monkeypatch.setattr(runtime.grant_sender, "close", lambda: None)
    monkeypatch.setattr(runtime.grant_sender, "start", lambda: None)
    runtime.start()
    try:
        assert order == ["revoke", "socket"]
        thread = runtime.sessions._orphan_thread
        assert thread is not None
        thread.join(10)
        assert _last(root, session_id)["type"] == "engine_restarted"
    finally:
        runtime.stop()


# --- the sender and the evidence -------------------------------------------------------------------


def test_an_orphans_revoke_is_tried_until_its_rights_have_ended() -> None:
    from bladerunner.policy.capability import OrderTarget

    granter = Granter(answer=(False, "api_error"))
    now = [float(GRANTER_NOW)]
    sender = GrantSender(K_GRANT, URL, post=granter, clock=lambda: now[0], monotonic=lambda: now[0])
    target = OrderTarget(kind="Pod", namespace="agents", name="agent-0", uid="0")
    sender.revoke_orphan("hs-0123456789abcdef", target, GRANTER_NOW + 5)
    sender.send_pending()
    assert sender.pending_revokes() == ["hs-0123456789abcdef"]
    now[0] += 6
    sender.send_pending()
    assert sender.pending_revokes() == []
    assert sender.outcomes()[-1][2] == "binding_expired"


def test_a_sealed_session_is_never_written_to(make: RigMaker) -> None:
    rig = make()
    session_id = rig.start("observe")
    session = rig.sessions.session(session_id)
    assert session is not None
    session.apply(Event.ABORT, actor="alice")
    path = rig.root / session_id
    assert declare_restart(path, {"revoke": "asked"}) is None
    assert verify_evidence(path) == []


def test_a_declaration_that_cannot_be_written_is_not_recorded(
    make: RigMaker, monkeypatch: pytest.MonkeyPatch
) -> None:
    rig = make()
    path, session_id = rig.root, rig.start("observe")

    def full(*args: object, **kwargs: object) -> None:
        raise OSError(28, "no space left")

    monkeypatch.setattr(evidence, "_write_new", full)
    assert declare_restart(path / session_id, {}) is None


def test_a_declaration_carries_the_time_it_was_made(make: RigMaker) -> None:
    rig = make()
    session_id = rig.start("observe")
    clock = ManualClock(NOW + timedelta(hours=1), 1.0)
    assert declare_restart(rig.root / session_id, {}, clock=clock) is not None
    assert _last(rig.root, session_id)["recorded_at"] == (NOW + timedelta(hours=1)).isoformat()
