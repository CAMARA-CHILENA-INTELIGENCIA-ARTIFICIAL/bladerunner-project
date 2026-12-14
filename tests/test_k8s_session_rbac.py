# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The session RoleBinding (C17): its shape, which the admission policy
``bladerunner-session-rolebinding`` checks, and the granter's reaper, which deletes every session
binding past its ``expires-at`` or older than ``MAX_LIFETIME``, with its uid as a precondition,
whether or not the controller is alive."""

from __future__ import annotations

import logging
import threading
from datetime import timedelta
from typing import Any

import pytest

from bladerunner.hunt import session as hunt_session
from bladerunner.k8s.client import Conflict, NotFound, TransportError
from bladerunner.k8s.reaper import MAX_LIFETIME, REAPER_PERIOD_S, Reaper
from bladerunner.k8s.session_rbac import (
    CONTAIN,
    EXPIRES_AT_ANNOTATION,
    MODE_LABEL,
    OBSERVE,
    SESSION_LABEL,
    TARGET_POD_ANNOTATION,
    ListedBinding,
    binding_name,
    bindings_path,
    mode_of,
    parse_stamp,
    read_binding,
    session_binding,
    stamp,
)
from tests.k8s_fakes import SpyClient

SESSION = "hs-0123456789abcdef"
NOW = 1_800_000_000  # 2027-01-15T08:00:00Z
BINDINGS = "/apis/rbac.authorization.k8s.io/v1/namespaces/agents/rolebindings"
OTHERS = "/apis/rbac.authorization.k8s.io/v1/namespaces/others/rolebindings"


# --- the shape ------------------------------------------------------------------------------


def test_the_observe_binding_binds_the_controller_in_the_target_namespace() -> None:
    body = session_binding(
        session_id=SESSION, mode=OBSERVE, namespace="agents", target_pod="agent-0", expires_at=NOW
    )
    assert body == {
        "apiVersion": "rbac.authorization.k8s.io/v1",
        "kind": "RoleBinding",
        "metadata": {
            "name": f"br-{SESSION}-observe",
            "namespace": "agents",
            "labels": {
                "app.kubernetes.io/part-of": "bladerunner",
                "bladerunner.io/session": SESSION,
                "bladerunner.io/mode": "observe",
            },
            "annotations": {
                "bladerunner.io/target-pod": "agent-0",
                "bladerunner.io/expires-at": "2027-01-15T08:00:00Z",
            },
        },
        "roleRef": {
            "apiGroup": "rbac.authorization.k8s.io",
            "kind": "Role",
            "name": "br-hs-0123456789abcdef-observe",
        },
        "subjects": [
            {
                "kind": "ServiceAccount",
                "name": "bladerunner-controller",
                "namespace": "bladerunner-system",
            }
        ],
    }


def test_the_contain_binding_binds_the_actuator() -> None:
    body = session_binding(
        session_id=SESSION, mode=CONTAIN, namespace="agents", target_pod="agent-0", expires_at=NOW
    )
    assert body["metadata"]["name"] == f"br-{SESSION}-contain"
    assert body["metadata"]["labels"][MODE_LABEL] == "contain"
    assert body["roleRef"] == {
        "apiGroup": "rbac.authorization.k8s.io",
        "kind": "Role",
        "name": f"br-{SESSION}-contain",
    }  # ADR-015: the session's own contain Role
    assert body["subjects"][0]["name"] == "bladerunner-actuator"


def test_the_keys_are_the_admission_policys() -> None:
    assert (SESSION_LABEL, MODE_LABEL) == ("bladerunner.io/session", "bladerunner.io/mode")
    assert (TARGET_POD_ANNOTATION, EXPIRES_AT_ANNOTATION) == (
        "bladerunner.io/target-pod",
        "bladerunner.io/expires-at",
    )
    assert binding_name(SESSION, OBSERVE) == f"br-{SESSION}-observe"
    assert bindings_path("agents") == BINDINGS


@pytest.mark.parametrize(
    "changes",
    [
        {"mode": "admin"},
        {"session_id": "hs-x"},
        {"namespace": "Not_A_Label"},
        {"target_pod": "Bad Pod"},
        {"expires_at": 0},
        {"expires_at": True},
    ],
)
def test_a_binding_is_never_built_from_bad_parts(changes: dict[str, Any]) -> None:
    parts: dict[str, Any] = {
        "session_id": SESSION,
        "mode": OBSERVE,
        "namespace": "agents",
        "target_pod": "agent-0",
        "expires_at": NOW,
    }
    parts.update(changes)
    with pytest.raises(ValueError):
        session_binding(**parts)


def test_the_mode_of_a_role() -> None:
    assert mode_of("bladerunner-session-observe") == OBSERVE
    assert mode_of("bladerunner-session-contain") == CONTAIN
    assert mode_of("bladerunner-session-other") is None
    assert mode_of("admin") is None


def test_a_stamp_is_rfc3339_utc_to_the_second() -> None:
    assert stamp(NOW) == "2027-01-15T08:00:00Z"
    assert parse_stamp("2027-01-15T08:00:00Z") == NOW


@pytest.mark.parametrize(
    "text",
    [None, 7, "", "2027-01-15 08:00:00", "2027-01-15T08:00:00+00:00", "2027-13-45T08:00:00Z"],
)
def test_anything_else_is_not_a_stamp(text: object) -> None:
    assert parse_stamp(text) is None


def _item(
    name: str = f"br-{SESSION}-observe",
    uid: str = "1111-0001",
    role: str = "bladerunner-session-observe",
    *,
    created: str | None = "2027-01-15T07:00:00Z",
    expires: str | None = "2027-01-15T09:00:00Z",
) -> dict[str, Any]:
    metadata: dict[str, Any] = {"name": name, "uid": uid, "labels": {SESSION_LABEL: SESSION}}
    if created is not None:
        metadata["creationTimestamp"] = created
    if expires is not None:
        metadata["annotations"] = {EXPIRES_AT_ANNOTATION: expires}
    return {"metadata": metadata, "roleRef": {"kind": "ClusterRole", "name": role}}


def test_a_listed_binding_is_read() -> None:
    assert read_binding(_item()) == ListedBinding(
        name=f"br-{SESSION}-observe",
        uid="1111-0001",
        role="bladerunner-session-observe",
        created_at=NOW - 3600,
        expires_at=NOW + 3600,
    )
    bare = read_binding(_item(created=None, expires=None))
    assert (bare.created_at, bare.expires_at) == (None, None)


@pytest.mark.parametrize(
    "item",
    [
        "x",
        {"metadata": "x", "roleRef": {}},
        {"metadata": {"name": "Bad Name", "uid": "1111"}, "roleRef": {"name": "r"}},
        {"metadata": {"name": "b", "uid": "NOT"}, "roleRef": {"name": "r"}},
        {"metadata": {"name": "b", "uid": "1111"}, "roleRef": {"name": 3}},
        {"metadata": {"name": "b", "uid": "1111", "annotations": "x"}, "roleRef": {"name": "r"}},
    ],
)
def test_a_malformed_listed_binding_is_refused(item: object) -> None:
    with pytest.raises(ValueError):
        read_binding(item)


# --- the reaper -----------------------------------------------------------------------------


def _reaper(spy: SpyClient, now: float = NOW, **options: Any) -> Reaper:
    return Reaper(spy, frozenset({"agents"}), clock=lambda: now, **options)


def _deleted(spy: SpyClient) -> list[tuple[str, Any]]:
    return [(path, body["uid"]) for method, path, body in spy.calls if method == "DELETE"]


def test_the_reaper_runs_every_fifteen_seconds_with_the_sessions_lifetime() -> None:
    assert REAPER_PERIOD_S == 15
    assert MAX_LIFETIME == hunt_session.MAX_LIFETIME == timedelta(hours=8)


def test_the_reaper_deletes_a_binding_past_its_expiry_with_its_uid() -> None:
    spy = SpyClient(
        {
            BINDINGS: {
                "items": [
                    _item("br-a-observe", "1111-0001", expires="2027-01-15T07:59:59Z"),
                    _item("br-b-observe", "1111-0002", expires="2027-01-15T08:00:00Z"),
                    _item("br-c-observe", "1111-0003", expires="2027-01-15T08:00:01Z"),
                ]
            }
        }
    )
    assert _reaper(spy).sweep() == ["agents/br-a-observe", "agents/br-b-observe"]
    # every binding, not only the labelled ones, in pages
    assert spy.calls[0] == ("GET", BINDINGS, {"limit": "100"})
    assert _deleted(spy) == [
        (f"{BINDINGS}/br-a-observe", "1111-0001"),
        (f"{BINDINGS}/br-b-observe", "1111-0002"),
    ]


def test_a_binding_older_than_eight_hours_goes_whatever_its_expiry_says() -> None:
    created = stamp(NOW - 8 * 3600)
    spy = SpyClient(
        {
            BINDINGS: {
                "items": [
                    _item(
                        "br-old-observe",
                        "1111-0001",
                        created=created,
                        expires="2099-01-01T00:00:00Z",
                    ),
                    _item(
                        "br-new-observe",
                        "1111-0002",
                        created=stamp(NOW - 8 * 3600 + 1),
                        expires="2099-01-01T00:00:00Z",
                    ),
                ]
            }
        }
    )
    assert _reaper(spy).sweep() == ["agents/br-old-observe"]


def test_the_lifetime_can_be_lowered_for_a_test_never_raised() -> None:
    spy = SpyClient(
        {BINDINGS: {"items": [_item(created=stamp(NOW - 5), expires="2099-01-01T00:00:00Z")]}}
    )
    assert _reaper(spy, max_lifetime=timedelta(seconds=5)).sweep() == [
        f"agents/br-{SESSION}-observe"
    ]
    for wrong in (timedelta(0), timedelta(hours=8, seconds=1), 30):
        with pytest.raises(ValueError):
            _reaper(spy, max_lifetime=wrong)


def test_a_session_binding_without_a_readable_expiry_or_creation_goes() -> None:
    spy = SpyClient(
        {
            BINDINGS: {
                "items": [
                    _item("br-a-observe", "1111-0001", expires=None),
                    _item("br-b-observe", "1111-0002", expires="tomorrow"),
                    _item("br-c-observe", "1111-0003", created=None),
                ]
            }
        }
    )
    assert _reaper(spy).sweep() == [
        "agents/br-a-observe",
        "agents/br-b-observe",
        "agents/br-c-observe",
    ]


def test_the_reaper_leaves_what_is_not_a_session_binding() -> None:
    spy = SpyClient(
        {BINDINGS: {"items": [_item("granter", "1111-0001", "bladerunner-granter", expires=None)]}}
    )
    assert _reaper(spy).sweep() == []
    assert _deleted(spy) == []


def test_a_malformed_item_is_skipped_and_the_rest_reaped(caplog: pytest.LogCaptureFixture) -> None:
    spy = SpyClient({BINDINGS: {"items": ["x", _item(expires=None)]}})
    with caplog.at_level(logging.WARNING):
        assert _reaper(spy).sweep() == [f"agents/br-{SESSION}-observe"]
    assert "malformed" in caplog.text


@pytest.mark.parametrize("answer", [TransportError("x"), {"items": "nope"}, {}])
def test_a_namespace_that_cannot_be_listed_does_not_stop_the_others(answer: object) -> None:
    spy = SpyClient({BINDINGS: answer, OTHERS: {"items": [_item(expires=None)]}})
    reaper = Reaper(spy, frozenset({"agents", "others"}), clock=lambda: NOW)
    assert reaper.sweep() == [f"others/br-{SESSION}-observe"]


@pytest.mark.parametrize(
    "error", [NotFound(404, "DELETE"), Conflict(409, "DELETE"), TransportError("x")]
)
def test_a_delete_that_fails_is_logged_and_the_sweep_goes_on(
    error: Exception, caplog: pytest.LogCaptureFixture
) -> None:
    class Failing(SpyClient):
        def delete(
            self, path: str, *, uid: str | None = None, propagation: str | None = None
        ) -> dict[str, Any]:
            super().delete(path, uid=uid, propagation=propagation)
            if path.endswith("br-a-observe"):
                raise error
            return {}

    spy = Failing(
        {
            BINDINGS: {
                "items": [_item("br-a-observe", expires=None), _item("br-b-observe", expires=None)]
            }
        }
    )
    with caplog.at_level(logging.WARNING):
        assert _reaper(spy).sweep() == ["agents/br-b-observe"]
    assert "br-a-observe" in caplog.text


def test_the_reaper_checks_what_it_is_given() -> None:
    with pytest.raises(ValueError):
        Reaper(SpyClient(), frozenset())
    with pytest.raises(ValueError):
        Reaper(SpyClient(), frozenset({"Not_A_Label"}))


def test_the_reaper_loop_sweeps_until_closed() -> None:
    swept = threading.Event()
    sweeps: list[float] = []

    class Counting(Reaper):
        def sweep(self) -> list[str]:
            sweeps.append(1.0)
            if len(sweeps) >= 3:
                swept.set()
            return super().sweep()

    reaper = Counting(
        SpyClient({BINDINGS: {"items": []}}), frozenset({"agents"}), clock=lambda: NOW
    )
    reaper.start(period_s=0.01)
    try:
        assert swept.wait(5)
        with pytest.raises(RuntimeError):
            reaper.start(period_s=0.01)
    finally:
        reaper.close()
    count = len(sweeps)
    threading.Event().wait(0.05)
    assert len(sweeps) == count


def test_a_sweep_that_raises_does_not_stop_the_loop(caplog: pytest.LogCaptureFixture) -> None:
    calls: list[int] = []
    done = threading.Event()

    class Raising(Reaper):
        def sweep(self) -> list[str]:
            calls.append(1)
            if len(calls) >= 2:
                done.set()
            raise RuntimeError("boom")

    reaper = Raising(SpyClient(), frozenset({"agents"}), clock=lambda: NOW)
    with caplog.at_level(logging.ERROR):
        reaper.start(period_s=0.01)
        try:
            assert done.wait(5)
        finally:
            reaper.close()
    assert "RuntimeError" in caplog.text
    with pytest.raises(ValueError):
        Reaper(SpyClient(), frozenset({"agents"})).start(period_s=0)


def test_a_reaper_never_started_closes() -> None:
    Reaper(SpyClient(), frozenset({"agents"})).close()


# --- the reaper reads the list in pages (final review SR M2) ---------------------------------


class _Pages(SpyClient):
    """Answers the rolebinding list of ``agents`` page by page, by the ``continue`` token asked.

    ``pages`` maps a token ("" for the first page) to its answer; an answer that is a list of
    answers is given in turn, one per request, the last one repeated."""

    def __init__(self, pages: dict[str, Any]) -> None:
        super().__init__()
        self.pages = pages
        self.queries: list[dict[str, str]] = []

    def get(self, path: str, query: Any = None) -> dict[str, Any]:
        self.calls.append(("GET", path, query))
        if path.endswith("/roles"):  # the session Roles (E5): none here
            return {"items": []}
        assert path == BINDINGS
        self.queries.append(dict(query or {}))
        answer = self.pages[(query or {}).get("continue", "")]
        if isinstance(answer, list):
            answer = answer.pop(0) if len(answer) > 1 else answer[0]
        if isinstance(answer, BaseException):
            raise answer
        return answer  # type: ignore[no-any-return]


def _page(*items: dict[str, Any], token: object = None) -> dict[str, Any]:
    page: dict[str, Any] = {"items": list(items)}
    if token is not None:
        page["metadata"] = {"continue": token}
    return page


def test_the_reaper_reads_every_page_of_the_list() -> None:
    from bladerunner.k8s import reaper as reaper_module

    spy = _Pages(
        {
            "": _page(_item("br-a-observe", expires=None), token="t1"),
            "t1": _page(_item("br-b-observe", expires=None), token=""),
        }
    )
    assert _reaper(spy).sweep() == ["agents/br-a-observe", "agents/br-b-observe"]
    limit = str(reaper_module.PAGE_SIZE)
    assert spy.queries == [{"limit": limit}, {"limit": limit, "continue": "t1"}]
    assert 0 < reaper_module.PAGE_SIZE <= 500


def test_a_page_that_fails_once_is_retried_in_the_same_sweep() -> None:
    spy = _Pages(
        {
            "": _page(_item("br-a-observe", expires=None), token="t1"),
            "t1": [TransportError("x"), _page(_item("br-b-observe", expires=None))],
        }
    )
    reaper = _reaper(spy)
    assert sorted(reaper.sweep()) == ["agents/br-a-observe", "agents/br-b-observe"]
    assert reaper.failed_lists == {}


@pytest.mark.parametrize(
    "bad",
    [TransportError("x"), {"items": "nope"}, _page(token=7), {"metadata": {"continue": "t2"}}],
    ids=["error", "items", "token", "no_items"],
)
def test_a_list_that_cannot_be_read_whole_is_logged_as_an_error_and_counted(
    bad: object, caplog: pytest.LogCaptureFixture
) -> None:
    """Never silently skipped: the namespace is logged at ERROR, its consecutive failed lists are
    counted, and what the pages read did hold is still reaped."""
    spy = _Pages({"": _page(_item("br-a-observe", expires=None), token="t1"), "t1": bad})
    reaper = _reaper(spy)
    with caplog.at_level(logging.ERROR):
        assert reaper.sweep() == ["agents/br-a-observe"]
        assert reaper.failed_lists == {"agents": 1}
        reaper.sweep()
    assert reaper.failed_lists == {"agents": 2}
    assert any(r.levelno == logging.ERROR and "agents" in r.getMessage() for r in caplog.records)


def test_a_list_that_never_ends_is_cut_and_counted() -> None:
    from bladerunner.k8s import reaper as reaper_module

    spy = _Pages({"": _page(token="t"), "t": _page(token="t")})
    reaper = _reaper(spy)
    assert reaper.sweep() == []
    assert reaper.failed_lists == {"agents": 1}
    assert len(spy.queries) <= reaper_module.LIST_ATTEMPTS * reaper_module.MAX_PAGES


def test_a_list_read_whole_again_clears_the_count() -> None:
    spy = _Pages({"": [TransportError("x")] * 3 + [_page()]})
    reaper = _reaper(spy)
    reaper.sweep()
    assert reaper.failed_lists == {"agents": 1}
    reaper.sweep()
    assert reaper.failed_lists == {}
