# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""A revoke that meets a grant of its session, and CCHIA's part of a grant (TASK-034, review of e4
part 1: I-1, M-1, M-2, M-5).

The engine gives each order 2 s and goes on; the granter may still be creating. A revoke that lists
meanwhile must not leave what is created after it. And CCHIA's Role and binding are evidence's, not
the session's: nothing that happens to them takes or delays the observe and contain rights."""

from __future__ import annotations

import http.client
import inspect
import json
import threading
import time
from typing import Any

import pytest

from bladerunner.k8s import granter as module
from bladerunner.k8s.client import Conflict, Forbidden, NotFound, TransportError
from bladerunner.k8s.granter import Granter, GrantOutcome, make_server
from bladerunner.k8s.session_rbac import stamp
from bladerunner.policy.capability import (
    KIND_GRANT,
    OrderIsolation,
    OrderKey,
    OrderTarget,
    new_order,
    sign_order,
)
from bladerunner.policy.grants import GrantSender

KEY = OrderKey(b"g" * 32)
NOW = 1_800_000_000.0
UNTIL = int(NOW) + 1800
UID = "0b5e7f9a-1111-4222-8333-944455556666"
SESSION = "hs-0123456789abcdef"
OTHER = "hs-ffffffffffffffff"
POD = OrderTarget(kind="Pod", namespace="agents", name="agent-0", uid=UID)
RBAC = "/apis/rbac.authorization.k8s.io/v1/namespaces/agents"
POD_PATH = "/api/v1/namespaces/agents/pods/agent-0"


class Api:
    """The Roles and bindings of ``agents`` in memory, listed by name as etcd lists them. One
    create, the ``hold``-th from ``arm`` on, waits for ``gate``; ``failing`` says what a create
    raises, after storing the object if ``stored``."""

    def __init__(self) -> None:
        self.objects: dict[str, dict[str, Any]] = {
            POD_PATH: {"metadata": {"name": "agent-0", "namespace": "agents", "uid": UID}}
        }
        self.lock = threading.Lock()
        self.uids = 0
        self.writes: list[tuple[str, str]] = []
        self.hold = 0
        self.creates = 0
        self.held, self.gate = threading.Event(), threading.Event()
        self.failing: dict[str, Exception] = {}
        self.stored = False
        self.delete_error: Exception | None = None

    def arm(self, hold: int) -> None:
        self.hold, self.creates = hold, 0

    def create(self, path: str, obj: Any) -> dict[str, Any]:
        name = obj["metadata"]["name"]
        with self.lock:
            self.creates += 1
            waits = self.creates == self.hold
        if waits:
            self.held.set()
            assert self.gate.wait(10)
        error = next((e for part, e in self.failing.items() if name.endswith(part)), None)
        if error is not None and not self.stored:
            raise error
        with self.lock:
            self.writes.append(("POST", f"{path}/{name}"))
            if f"{path}/{name}" in self.objects:
                raise Conflict(409, "POST")
            self.uids += 1
            made = json.loads(json.dumps(obj))
            made["metadata"].update(uid=f"{self.uids:08d}", creationTimestamp=stamp(int(NOW)))
            self.objects[f"{path}/{name}"] = made
        if error is not None:
            raise error
        return dict(made)

    def get(self, path: str, query: Any = None) -> dict[str, Any]:
        with self.lock:
            if path in self.objects:
                return self.objects[path]
            if query is None:
                raise NotFound(404, "GET")
            key, _, value = query["labelSelector"].partition("=")
            return {
                "items": [
                    found
                    for name, found in sorted(self.objects.items())
                    if name.rpartition("/")[0] == path
                    and found["metadata"].get("labels", {}).get(key) == value
                ]
            }

    def delete(self, path: str, *, uid: Any = None, propagation: Any = None) -> dict[str, Any]:
        with self.lock:
            self.writes.append(("DELETE", path))
            if self.delete_error is not None:
                raise self.delete_error
            if path not in self.objects:
                raise NotFound(404, "DELETE")
            if self.objects[path]["metadata"]["uid"] != uid:
                raise Conflict(409, "DELETE")
            del self.objects[path]
            return {}

    def names(self) -> set[str]:
        return {n.removeprefix(f"{RBAC}/") for n in self.objects if n != POD_PATH}

    def expiries(self) -> dict[str, str]:
        return {
            n.removeprefix(f"{RBAC}/"): o["metadata"]["annotations"]["bladerunner.io/expires-at"]
            for n, o in self.objects.items()
            if n != POD_PATH
        }


class Clock:
    def __init__(self) -> None:
        self.now = NOW

    def __call__(self) -> float:
        return self.now


def _envelope(
    action: str, expires_at: int | None = None, session: str = SESSION, now: float = NOW
) -> bytes:
    granting = action in ("grant_observe", "grant_contain", "regrant")
    order = new_order(
        kind=KIND_GRANT,
        session_id=session,
        decision_id=None,
        action=action,
        target=POD,
        now=now,
        expires_at=(expires_at or UNTIL) if granting else None,
        promoted=True if action in ("grant_contain", "regrant") else None,
        isolation=OrderIsolation("narrow") if action == "check_containment" else None,
    )
    return sign_order(KEY, order)


def _granter(api: Api, clock: Any = None, **options: Any) -> Granter:
    options.setdefault("cchia_wait_s", 10.0)
    return Granter(
        api, KEY, namespaces=frozenset({"agents"}), clock=clock or (lambda: NOW), **options
    )


def _of(*modes: str, session: str = SESSION) -> set[str]:
    return {f"{kind}/br-{session}-{mode}" for kind in ("roles", "rolebindings") for mode in modes}


def _in_thread(granter: Granter, envelope: bytes) -> tuple[threading.Thread, list[GrantOutcome]]:
    answers: list[GrantOutcome] = []
    thread = threading.Thread(target=lambda: answers.append(granter.perform(envelope)))
    thread.start()
    return thread, answers


# --- I-1: a revoke during a grant -------------------------------------------------------------------

EVERY_CREATION = [
    *(("grant_observe", number) for number in range(1, 5)),  # observe's two, cchia's two
    *(("grant_contain", number) for number in range(1, 3)),
    *(("regrant", number) for number in range(1, 7)),  # observe's, contain's and cchia's
]


@pytest.mark.parametrize(("action", "number"), EVERY_CREATION)
def test_a_revoke_during_any_creation_leaves_nothing(action: str, number: int) -> None:
    api = Api()
    granter = _granter(api)
    if action == "regrant":
        assert granter.perform(_envelope("grant_observe")).ok
        assert granter.perform(_envelope("grant_contain")).ok
    api.arm(number)
    grant, answers = _in_thread(granter, _envelope(action, UNTIL + 600))
    assert api.held.wait(10), "the order makes that creation"
    revoked = granter.perform(_envelope("revoke"))
    assert revoked == GrantOutcome(True, "revoked")  # at once: it waits for no grant
    api.gate.set()
    grant.join(10)
    assert api.names() == set()
    assert (answers[0].ok, answers[0].detail) == (False, "session_revoked")


@pytest.mark.parametrize("action", ["grant_observe", "grant_contain", "regrant"])
def test_a_grant_that_arrives_after_the_revoke_makes_nothing(action: str) -> None:
    api = Api()
    granter = _granter(api)
    late = _envelope(action)  # signed before the revoke, still valid
    assert granter.perform(_envelope("revoke")).ok
    assert granter.perform(late) == GrantOutcome(False, "session_revoked")
    assert api.writes == []
    assert granter.perform(_envelope("grant_observe", session=OTHER)).ok  # only that session


def test_a_creation_of_unknown_outcome_is_undone_too() -> None:
    """The API stored the Role but its answer was lost: the granter has no uid of it."""
    api = Api()
    api.failing, api.stored = {"-observe": TransportError("x")}, True
    granter = _granter(api)
    api.arm(1)
    grant, answers = _in_thread(granter, _envelope("grant_observe"))
    assert api.held.wait(10)
    assert granter.perform(_envelope("revoke")).ok
    api.gate.set()
    grant.join(10)
    assert api.names() == set()
    assert not answers[0].ok


def test_an_undo_that_fails_is_a_failure_and_is_logged(caplog: pytest.LogCaptureFixture) -> None:
    api = Api()
    granter = _granter(api)
    api.arm(2)
    grant, answers = _in_thread(granter, _envelope("grant_observe"))
    assert api.held.wait(10)
    assert granter.perform(_envelope("revoke")).ok
    api.delete_error = Forbidden(403, "DELETE")
    api.gate.set()
    grant.join(10)
    assert (answers[0].ok, answers[0].detail) == (False, "undo_failed")
    assert SESSION in caplog.text and "reaper" in caplog.text
    assert api.names() == {f"rolebindings/br-{SESSION}-observe"}  # the reaper's, at its expiry


def test_a_mark_outlives_every_order_signed_before_it() -> None:
    """Orders live 60 s at most: until then the mark stays; after it, nothing is remembered."""
    api, clock = Api(), Clock()
    granter = _granter(api, clock)
    assert granter.perform(_envelope("revoke")).ok
    clock.now = NOW + 59
    late = _envelope("grant_observe", now=clock.now)
    assert granter.perform(late).detail == "session_revoked"
    clock.now = NOW + 61
    assert granter.perform(_envelope("revoke", session=OTHER, now=clock.now)).ok
    assert set(granter._revoked) == {OTHER}


def test_a_mark_stays_while_a_grant_of_its_session_is_in_progress() -> None:
    api, clock = Api(), Clock()
    granter = _granter(api, clock)
    api.arm(1)
    grant, answers = _in_thread(granter, _envelope("grant_observe"))
    assert api.held.wait(10)
    assert granter.perform(_envelope("revoke")).ok
    clock.now = NOW + 500  # far past every order's life: the API is that slow
    assert granter.perform(_envelope("revoke", session=OTHER, now=clock.now)).ok
    api.gate.set()
    grant.join(10)
    assert api.names() == set()
    assert answers[0].detail == "session_revoked"


def test_a_full_memory_forgets_no_mark_and_acknowledges_no_revoke() -> None:
    """Past the bound a revoke still deletes, but is not acknowledged: the engine sends it again
    until it fits. No mark is dropped for it."""
    api, clock = Api(), Clock()
    granter = _granter(api, clock, max_marks=1)
    assert granter.perform(_envelope("grant_observe", session=OTHER)).ok
    assert granter.perform(_envelope("revoke")).ok
    refused = granter.perform(_envelope("revoke", session=OTHER))
    assert refused == GrantOutcome(False, "busy")
    assert api.names() == set()  # its rights went all the same
    assert granter.perform(_envelope("grant_observe")).detail == "session_revoked"
    assert granter.perform(_envelope("revoke")).ok  # marked already: it takes no more room
    clock.now = NOW + 61
    assert granter.perform(_envelope("revoke", session=OTHER, now=clock.now)).ok


def test_an_order_that_expired_before_it_began_makes_nothing() -> None:
    """Between its check and its start: from then on the mark may be gone."""
    api = Api()
    times = iter([NOW, NOW, NOW])  # its start, the check and its time
    granter = _granter(api, lambda: next(times, NOW + 60))
    assert granter.perform(_envelope("grant_observe")) == GrantOutcome(False, "expired")
    assert api.writes == []


# --- M-1, M-2, M-5: CCHIA's rights are secondary --------------------------------------------------------


@pytest.mark.parametrize("error", [Forbidden(403, "POST"), TransportError("x")])
def test_a_grant_whose_cchia_part_fails_is_granted_and_says_so(error: Exception) -> None:
    api = Api()
    api.failing = {"-cchia": error}
    outcome = _granter(api).perform(_envelope("grant_observe"))
    code = "api_error_403" if isinstance(error, Forbidden) else "api_unreachable"
    assert outcome == GrantOutcome(True, "granted", cchia=code)
    assert api.names() == _of("observe")


def test_a_failed_observe_grant_says_nothing_of_cchia_and_makes_none_of_it() -> None:
    api = Api()
    api.failing = {"-observe": Forbidden(403, "POST")}
    outcome = _granter(api).perform(_envelope("grant_observe"))
    assert outcome == GrantOutcome(False, "api_error_403")
    assert api.names() == set()


def test_a_regrant_whose_cchia_part_fails_extends_observe_and_contain() -> None:
    """The API lists by name, cchia first: it must not go first (M-1)."""
    api = Api()
    granter = _granter(api)
    assert granter.perform(_envelope("grant_observe")).ok
    assert granter.perform(_envelope("grant_contain")).ok
    api.failing = {"-cchia": Forbidden(403, "POST")}
    outcome = granter.perform(_envelope("regrant", UNTIL + 600))
    assert (outcome.ok, outcome.detail, outcome.cchia) == (True, "regranted", "api_error_403")
    assert outcome.scope is not None
    ends = api.expiries()
    assert {ends[name] for name in _of("observe", "contain")} == {stamp(UNTIL + 600)}


def test_a_regrant_does_the_sessions_rights_before_cchias() -> None:
    api = Api()
    granter = _granter(api)
    assert granter.perform(_envelope("grant_observe")).ok
    assert granter.perform(_envelope("grant_contain")).ok
    api.writes.clear()
    assert granter.perform(_envelope("regrant", UNTIL + 600)).cchia == "regranted"
    cchia = [path.endswith("-cchia") for _, path in api.writes]
    assert cchia == sorted(cchia) and cchia.count(True) == 4
    assert api.writes[0][1].endswith("-observe")  # and observe before contain


def test_an_extension_after_a_failed_cchia_grant_says_there_is_no_cchia_binding() -> None:
    api = Api()
    api.failing = {"-cchia": Forbidden(403, "POST")}
    granter = _granter(api)
    assert granter.perform(_envelope("grant_observe")).ok
    api.failing = {}
    outcome = granter.perform(_envelope("regrant", UNTIL + 600))
    assert (outcome.detail, outcome.cchia) == ("scope_changed", "no_cchia_binding")  # no contain
    assert api.names() == _of("observe")
    token = granter.perform(_envelope("cchia_token"))
    assert token == GrantOutcome(False, "no_cchia_binding")


def test_a_slow_cchia_part_does_not_delay_the_answer() -> None:
    """The engine waits 2 s: an answer that comes later is a lost one, and a lost answer to a
    contain regrant ends contain at its old expiry."""
    api = Api()
    granter = _granter(api, cchia_wait_s=0.2)
    assert granter.perform(_envelope("grant_observe")).ok
    assert granter.perform(_envelope("grant_contain")).ok
    api.arm(5)  # cchia's Role
    started = time.monotonic()
    outcome = granter.perform(_envelope("regrant", UNTIL + 600))
    assert time.monotonic() - started < 1.5
    assert (outcome.ok, outcome.detail, outcome.cchia) == (True, "regranted", "unanswered")
    assert granter.perform(_envelope("revoke")).ok  # and what is left of it is undone
    api.gate.set()
    deadline = time.monotonic() + 10
    while granter._making and time.monotonic() < deadline:
        time.sleep(0.01)
    assert api.names() == set()


def test_the_cchia_parts_left_behind_are_bounded() -> None:
    api = Api()
    granter = _granter(api, cchia_wait_s=0.0, max_cchia_parts=1)
    api.arm(3)  # the first session's cchia Role
    assert granter.perform(_envelope("grant_observe")).cchia == "unanswered"
    assert api.held.wait(10)
    second = granter.perform(_envelope("grant_observe", session=OTHER))
    assert second == GrantOutcome(True, "granted", cchia="busy")
    api.gate.set()


def test_without_a_thread_for_cchias_part_the_session_has_its_rights(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def no_thread(self: threading.Thread) -> None:
        raise RuntimeError("can't start new thread")

    api = Api()
    granter = _granter(api, max_cchia_parts=1)
    with monkeypatch.context() as patch:
        patch.setattr(threading.Thread, "start", no_thread)
        outcome = granter.perform(_envelope("grant_observe"))
    assert outcome == GrantOutcome(True, "granted", cchia="busy")
    assert api.names() == _of("observe")
    assert granter._making == {}  # nothing counted for good, and its place is free again
    assert granter.perform(_envelope("grant_observe")).cchia == "granted"


def test_the_answer_leaves_before_the_engine_stops_waiting() -> None:
    timeout = inspect.signature(GrantSender.__init__).parameters["timeout_s"].default
    assert 0 < module.CCHIA_ANSWER_S <= timeout - 0.5


def test_the_receiver_answers_cchias_state_apart() -> None:
    api = Api()
    api.failing = {"-cchia": Forbidden(403, "POST")}
    server = make_server(_granter(api), ("127.0.0.1", 0))
    threading.Thread(
        target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True
    ).start()
    try:
        connection = http.client.HTTPConnection("127.0.0.1", server.server_address[1], timeout=5)
        connection.request("POST", "/v1/orders", body=_envelope("grant_observe"))
        answer = json.loads(connection.getresponse().read())
        connection.close()
    finally:
        server.shutdown()
        server.server_close()
    assert answer == {"ok": True, "detail": "granted", "cchia": "api_error_403"}


def test_cchias_state_is_a_code() -> None:
    with pytest.raises(ValueError):
        GrantOutcome(True, "granted", cchia="Free text")


# --- re-review 1: the undo, two orders that cross, and the order of the mark --------------------------


class Flaky(Api):
    """``faults`` are raised, one per call, by the first lists of bindings once ``armed``."""

    def __init__(self, *faults: Exception) -> None:
        super().__init__()
        self.faults = list(faults)
        self.armed = False
        self.lists = 0

    def get(self, path: str, query: Any = None) -> dict[str, Any]:
        if self.armed and path.endswith("/rolebindings") and query is not None:
            self.lists += 1
            if self.faults:
                raise self.faults.pop(0)
        return super().get(path, query)


def _revoked_meanwhile(api: Flaky, granter: Granter) -> GrantOutcome:
    """The answer of a grant whose second creation a revoke met; the faults hit its undo only."""
    api.arm(2)
    grant, answers = _in_thread(granter, _envelope("grant_observe"))
    assert api.held.wait(10)
    assert granter.perform(_envelope("revoke")).ok
    api.armed = True
    api.gate.set()
    grant.join(20)
    return answers[0]


def test_an_undo_survives_two_failures_of_the_api() -> None:
    api = Flaky(TransportError("x"), Forbidden(403, "GET"))
    assert _revoked_meanwhile(api, _granter(api)).detail == "session_revoked"
    assert api.names() == set()
    assert api.lists == 3


def test_an_undo_is_tried_three_times_and_no_more() -> None:
    api = Flaky(*[TransportError("x")] * 10)
    assert _revoked_meanwhile(api, _granter(api)).detail == "undo_failed"
    assert api.lists == module.UNDO_TRIES == 3
    assert module.UNDO_TRIES * module.UNDO_PAUSE_S <= 1


@pytest.mark.parametrize("error", [Conflict(409, "DELETE"), NotFound(404, "DELETE")])
def test_a_deletion_refused_with_the_object_still_there_is_a_failure(error: Exception) -> None:
    api = Api()
    granter = _granter(api)
    assert granter.perform(_envelope("grant_observe")).ok
    api.delete_error = error
    assert not granter.perform(_envelope("revoke")).ok
    assert api.names() == _of("observe", "cchia")


@pytest.mark.parametrize("left", [None, "another-uid"])
def test_a_deletion_that_lost_its_object_to_another_order_is_done(left: str | None) -> None:
    """Between the list and the deletion the object went, or is another one by now."""

    class Crossed(Api):
        def delete(self, path: str, *, uid: Any = None, propagation: Any = None) -> dict[str, Any]:
            with self.lock:
                if left is None:
                    self.objects.pop(path, None)
                elif path in self.objects:
                    self.objects[path]["metadata"]["uid"] = left
            if left is None:
                raise NotFound(404, "DELETE")
            raise Conflict(409, "DELETE")

    api = Crossed()
    granter = _granter(api)
    assert granter.perform(_envelope("grant_observe")).ok
    assert granter.perform(_envelope("revoke")) == GrantOutcome(True, "revoked")


@pytest.mark.parametrize(
    "held", range(1, 5)
)  # observe's Role and binding, cchia's Role and binding
def test_two_extensions_that_cross_leave_one_expiry(held: int) -> None:
    """The engine stopped waiting for the first and sent the second while the first still ran."""
    api = Api()
    granter = _granter(api, cchia_wait_s=0.0)
    assert granter.perform(_envelope("grant_observe")).ok
    _idle(granter)
    api.arm(held)
    plain = [
        sign_order(
            KEY,
            new_order(
                kind=KIND_GRANT,
                session_id=SESSION,
                decision_id=None,
                action="regrant",
                target=POD,
                now=NOW,
                expires_at=UNTIL + more,
            ),
        )
        for more in (600, 1200)
    ]
    first, _ = _in_thread(granter, plain[0])
    assert api.held.wait(10)
    second, answers = _in_thread(granter, plain[1])
    time.sleep(0.2)  # it would cross the first here
    api.gate.set()
    first.join(10)
    second.join(10)
    _idle(granter)
    assert answers[0].ok
    assert set(api.expiries().values()) == {stamp(UNTIL + 1200)}
    assert api.names() == _of("observe", "cchia")
    assert granter.perform(_envelope("revoke")).ok and granter._turns == {}


def test_a_revoke_waits_for_no_turn() -> None:
    api = Api()
    granter = _granter(api)
    api.arm(1)
    grant, _ = _in_thread(granter, _envelope("grant_observe"))
    assert api.held.wait(10)
    other, answers = _in_thread(granter, _envelope("grant_observe"))
    assert granter.perform(_envelope("revoke")) == GrantOutcome(True, "revoked")
    api.gate.set()
    grant.join(10)
    other.join(10)
    assert api.names() == set() and answers[0].detail == "session_revoked"


def test_a_whole_grant_while_the_revoke_lists_is_undone() -> None:
    """The mark goes before the deletions: a grant between the revoke's lists sees it."""

    class Slow(Api):
        def get(self, path: str, query: Any = None) -> dict[str, Any]:
            found = super().get(path, query)
            if path.endswith("/roles") and query is not None and not listed.is_set():
                listed.set()
                assert go.wait(10)
            return found

    listed, go = threading.Event(), threading.Event()
    api = Slow()
    granter = _granter(api)
    revoke, _ = _in_thread(granter, _envelope("revoke"))
    assert listed.wait(10)
    assert granter.perform(_envelope("grant_observe")).detail == "session_revoked"
    go.set()
    revoke.join(10)
    assert api.names() == set()


def _idle(granter: Granter) -> None:
    deadline = time.monotonic() + 10
    while granter._making and time.monotonic() < deadline:
        time.sleep(0.005)
    assert not granter._making
