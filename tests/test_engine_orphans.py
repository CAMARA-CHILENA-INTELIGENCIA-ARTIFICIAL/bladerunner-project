# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""An engine that starts with unsealed sessions on disk (D26): the engine that ran them died, so
nobody holds their rights nor watches what they contained. It asks for the revoke of each one and
says so, in the session's own evidence and in ``status``. It releases no containment, and it never
takes a session it cannot read for one with nothing to revoke."""

from __future__ import annotations

import json
import os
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
            "revoked",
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


class _Died(BaseException):
    """The process ends here: nothing after it runs, no cleanup either."""


def _cut_write(error: BaseException) -> Callable[[Path, bytes], None]:
    def write(path: Path, data: bytes) -> None:
        with open(path, "xb") as file:
            file.write(data[:40])
        raise error

    return write


def _fails(error: BaseException) -> Callable[..., None]:
    def fail(*args: object, **kwargs: object) -> None:
        raise error

    return fail


def _files(root: Path) -> dict[str, bytes]:
    return {p.relative_to(root).as_posix(): p.read_bytes() for p in root.rglob("*") if p.is_file()}


@pytest.mark.parametrize(
    "step",
    [
        lambda m: m.setattr(evidence, "_write_new", _cut_write(OSError(28, "no space left"))),
        lambda m: m.setattr(evidence.os, "fsync", _fails(OSError(5, "io"))),
        lambda m: m.setattr(evidence.os, "link", _fails(OSError(5, "io"))),
    ],
    ids=["write cut", "sync", "placing"],
)
def test_a_declaration_that_fails_leaves_the_evidence_as_it_was(
    make: RigMaker, step: Callable[[Any], None]
) -> None:
    """C I-1: a disk that fills up never turns the orphan's whole evidence into a damaged one, and
    ``status`` says that it could not be said."""
    session_id = make().start("observe")
    before = _files(make().root)
    rig = make()
    rig.sessions.revoke_orphans()
    with pytest.MonkeyPatch.context() as patched:
        step(patched)
        rig.sessions.declare_orphans()
    assert _files(rig.root) == before
    assert rig.call("status")["orphans"][0]["event"] == "not_recorded"
    rig.sessions.declare_orphans()  # the next start can say it
    assert _last(rig.root, session_id)["type"] == "engine_restarted"


@pytest.mark.parametrize("step", ["write", "link", "unlink"])
def test_a_process_that_dies_while_it_declares_leaves_a_whole_chain(
    make: RigMaker, step: str
) -> None:
    session_id = make().start("observe")
    rig = make()
    whole = verify_evidence(rig.root / session_id)
    with pytest.MonkeyPatch.context() as patched:
        if step == "write":
            patched.setattr(evidence, "_write_new", _cut_write(_Died()))
        if step == "link":
            patched.setattr(evidence.os, "link", _fails(_Died()))
        unlinks = [FileNotFoundError(), _Died()]  # the one before the write, the one after
        patched.setattr(evidence.os, "unlink", lambda *a: (_ for _ in ()).throw(unlinks.pop(0)))
        with pytest.raises(_Died):
            declare_restart(rig.root / session_id, {})
    assert verify_evidence(rig.root / session_id) == whole  # only that it is not sealed
    (left,) = [p for p in rig.root.iterdir() if p.is_file()]  # beside the evidence, not in it
    written = declare_restart(rig.root / session_id, {})
    assert written is not None and (written[1] == 0) is (step == "unlink")
    assert not left.exists()
    assert verify_evidence(rig.root / session_id) == whole
    assert _last(rig.root, session_id)["type"] == "engine_restarted"


def test_a_declaration_never_replaces_a_file(
    make: RigMaker, monkeypatch: pytest.MonkeyPatch
) -> None:
    session_id = make().start("observe")
    rig = make()
    events = rig.root / session_id / "events"
    wrote = evidence._write_new

    def raced(path: Path, data: bytes) -> None:
        wrote(path, data)
        (events / f"{len(list(events.iterdir())) + 1:06d}.json").write_bytes(b"first")

    monkeypatch.setattr(evidence, "_write_new", raced)
    assert declare_restart(rig.root / session_id, {}) is None
    assert max(events.iterdir()).read_bytes() == b"first"


def test_a_declaration_that_breaks_is_said_and_the_others_are_made(
    make: RigMaker, monkeypatch: pytest.MonkeyPatch
) -> None:
    died = make()
    first, second = sorted(died.start("observe") for _ in range(2))
    rig = make()
    made = evidence.declare_restart

    def declare(path: Path, *args: Any, **kwargs: Any) -> Any:
        if path.name == first:
            raise MemoryError
        return made(path, *args, **kwargs)

    monkeypatch.setattr("bladerunner.engine.sessions.declare_restart", declare)
    rig.sessions.revoke_orphans()
    rig.sessions.declare_orphans()
    said = {o["session_id"]: o["event"] for o in rig.call("status")["orphans"]}
    assert said[first] == "not_recorded"
    assert said[second].startswith("events/")


def test_a_linked_folder_is_not_followed_and_is_said(make: RigMaker, tmp_path: Path) -> None:
    """S C-m5: nothing under a link is read as a session, revoked or written to."""
    session_id = make().start("observe")
    rig, granter = _restarted(make)
    elsewhere = tmp_path / "elsewhere"
    (rig.root / session_id).rename(elsewhere)
    try:
        os.symlink(elsewhere, rig.root / session_id, target_is_directory=True)
    except OSError:  # Windows without the right: a junction needs none
        import _winapi

        _winapi.CreateJunction(str(elsewhere), str(rig.root / session_id))
    before = _files(elsewhere)
    assert rig.sessions.revoke_orphans() == [session_id]
    rig.sessions.declare_orphans()
    assert _orders(rig, granter) == []
    (orphan,) = rig.call("status")["orphans"]
    assert (orphan["revoke"], orphan["event"]) == ("scope_unreadable", "not_recorded")
    assert _files(elsewhere) == before


def test_an_orphans_rights_end_eight_hours_after_it_opened_and_not_before(
    make: RigMaker,
) -> None:
    """An extended session can hold rights for ``MAX_LIFETIME``: until then the granter is asked
    again, and only then are they taken as ended."""
    session_id = make().start("observe")
    rig = make()
    opened = json.loads((rig.root / session_id / "session.json").read_bytes())["created_at"]
    ends = datetime.fromisoformat(opened).timestamp() + 8 * 3600
    now = [ends - 3600]
    sender = GrantSender(
        K_GRANT,
        URL,
        post=Granter(answer=(False, "api_error")),
        clock=lambda: now[0],
        monotonic=lambda: now[0],
    )
    rig.sessions._grants = sender
    rig.sessions.revoke_orphans()
    sender.send_pending()
    assert rig.sessions.pending_revokes() == [session_id]
    assert rig.call("status")["orphans"][0]["revoke"] == "asked"
    now[0] = ends - 1
    sender.send_pending()
    assert rig.sessions.pending_revokes() == [session_id]
    assert rig.call("status")["orphans"][0]["revoke"] == "asked"
    now[0] = ends + 2
    sender.send_pending()
    assert rig.sessions.pending_revokes() == []
    assert rig.call("status")["orphans"][0]["revoke"] == "binding_expired"


def test_the_newest_orphans_are_shown_first(
    make: RigMaker, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Orphans stay until their evidence goes: the old ones never hide the last restart's. One
    whose opening time nobody can read may be the newest."""
    died = make()
    ids = [died.start("observe") for _ in range(4)]
    rig = make()
    for hour, session_id in enumerate(ids[:3]):
        opened = (NOW + timedelta(hours=hour)).isoformat()
        _edit(rig.root / session_id, lambda s, at=opened: s.update(created_at=at))  # type: ignore[misc]
    (rig.root / ids[3] / "session.json").unlink()
    monkeypatch.setattr("bladerunner.engine.sessions.MAX_ORPHANS_SHOWN", 3)
    rig.sessions.revoke_orphans()
    shown = [orphan["session_id"] for orphan in rig.call("status")["orphans"]]
    assert shown == [ids[3], ids[2], ids[1]]


def test_a_declaration_carries_the_time_it_was_made(make: RigMaker) -> None:
    rig = make()
    session_id = rig.start("observe")
    clock = ManualClock(NOW + timedelta(hours=1), 1.0)
    assert declare_restart(rig.root / session_id, {}, clock=clock) is not None
    assert _last(rig.root, session_id)["recorded_at"] == (NOW + timedelta(hours=1)).isoformat()
