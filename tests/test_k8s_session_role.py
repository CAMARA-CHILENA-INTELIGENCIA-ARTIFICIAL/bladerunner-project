# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The per-session observe Role (TASK-014, E5; diseño D6 restored by the block e ruling 3).

The observe binding no longer refers to a ClusterRole that names no object: the granter creates,
for each session, a Role ``br-<session>-observe`` in the target's namespace whose two rules name
the target pod only (``pods/ephemeralcontainers`` patch and ``pods/log`` get), and the observe
binding refers to it. Revoke, regrant and the reaper handle the Role as they handle the binding."""

from __future__ import annotations

from typing import Any

import pytest

from bladerunner.k8s.granter import Granter, GrantOutcome
from bladerunner.k8s.reaper import Reaper
from bladerunner.k8s.session_rbac import (
    EXPIRES_AT_ANNOTATION,
    SESSION_LABEL,
    TARGET_POD_ANNOTATION,
    cchia_role,
    is_session_role,
    mode_of,
    read_role,
    role_name,
    roles_path,
    session_binding,
    session_role,
    stamp,
)
from bladerunner.policy.capability import KIND_GRANT, OrderKey, OrderTarget, new_order, sign_order
from tests.k8s_fakes import SpyClient

K_GRANT = OrderKey(b"g" * 32)
NOW = 1_800_000_000.0
UNTIL = int(NOW) + 1800
SESSION = "hs-0123456789abcdef"
POD = OrderTarget(kind="Pod", namespace="agents", name="agent-0", uid="0b5e7f9a-1111")
BINDINGS = "/apis/rbac.authorization.k8s.io/v1/namespaces/agents/rolebindings"
ROLES = "/apis/rbac.authorization.k8s.io/v1/namespaces/agents/roles"


def _envelope(action: str, expires_at: int | None = None) -> bytes:
    order = new_order(
        kind=KIND_GRANT,
        session_id=SESSION,
        decision_id=None,
        action=action,
        target=POD,
        now=NOW,
        expires_at=expires_at,
        promoted=True if action in ("grant_contain", "regrant") else None,
    )
    return sign_order(K_GRANT, order)


def _granter(spy: SpyClient) -> Granter:
    return Granter(spy, K_GRANT, namespaces=frozenset({"agents"}), clock=lambda: NOW)


def _role() -> dict[str, Any]:
    return session_role(
        session_id=SESSION, namespace="agents", target_pod="agent-0", expires_at=UNTIL
    )


def _listed_role(name: str, uid: str, *, expires: int | None, created: int | None) -> dict:
    annotations = {} if expires is None else {EXPIRES_AT_ANNOTATION: stamp(expires)}
    metadata: dict[str, Any] = {"name": name, "uid": uid, "annotations": annotations}
    if created is not None:
        metadata["creationTimestamp"] = stamp(created)
    return {"metadata": metadata, "rules": []}


# --- the Role ------------------------------------------------------------------------------------


def test_the_session_role_names_the_target_pod_only() -> None:
    role = _role()
    assert role["apiVersion"] == "rbac.authorization.k8s.io/v1"
    assert role["kind"] == "Role"
    assert role["metadata"]["name"] == role_name(SESSION) == f"br-{SESSION}-observe"
    assert role["metadata"]["namespace"] == "agents"
    assert role["metadata"]["labels"] == {
        "app.kubernetes.io/part-of": "bladerunner",
        SESSION_LABEL: SESSION,
        "bladerunner.io/mode": "observe",
    }
    assert role["metadata"]["annotations"] == {
        TARGET_POD_ANNOTATION: "agent-0",
        EXPIRES_AT_ANNOTATION: stamp(UNTIL),
    }
    assert role["rules"] == [
        {
            "apiGroups": [""],
            "resources": ["pods/ephemeralcontainers"],
            "verbs": ["patch"],
            "resourceNames": ["agent-0"],
        },
        {
            "apiGroups": [""],
            "resources": ["pods/log"],
            "verbs": ["get"],
            "resourceNames": ["agent-0"],
        },
    ]


def test_every_rule_of_the_session_role_names_one_object_and_one_verb() -> None:
    for rule in _role()["rules"]:
        assert rule["resourceNames"] == ["agent-0"]
        assert len(rule["verbs"]) == 1 and rule["verbs"][0] in ("patch", "get")


@pytest.mark.parametrize(
    "change",
    [
        {"session_id": "hs-XYZ"},
        {"namespace": "Agents"},
        {"target_pod": ""},
        {"target_pod": "a/b"},
        {"expires_at": 0},
        {"expires_at": True},
    ],
)
def test_a_session_role_with_a_bad_part_is_refused(change: dict[str, object]) -> None:
    parts: dict[str, Any] = {
        "session_id": SESSION,
        "namespace": "agents",
        "target_pod": "agent-0",
        "expires_at": UNTIL,
        **change,
    }
    with pytest.raises(ValueError):
        session_role(**parts)


def test_the_observe_binding_refers_to_the_session_role() -> None:
    binding = session_binding(
        session_id=SESSION, mode="observe", namespace="agents", target_pod="p", expires_at=UNTIL
    )
    assert binding["roleRef"] == {
        "apiGroup": "rbac.authorization.k8s.io",
        "kind": "Role",
        "name": f"br-{SESSION}-observe",
    }
    contain = session_binding(
        session_id=SESSION, mode="contain", namespace="agents", target_pod="p", expires_at=UNTIL
    )
    assert contain["roleRef"]["kind"] == "Role"  # ADR-015: its own Role, not a cluster role
    assert contain["roleRef"]["name"] == f"br-{SESSION}-contain"


def test_a_session_role_is_told_by_its_name() -> None:
    assert is_session_role(f"br-{SESSION}-observe")
    assert mode_of(f"br-{SESSION}-observe") == "observe"
    assert is_session_role(f"br-{SESSION}-contain")  # ADR-015: the contain Role too
    for other in ("br-hs-1-observe", f"br-{SESSION}-isolate", "bladerunner-granter", "view"):
        assert not is_session_role(other)
    assert roles_path("agents") == ROLES


def test_a_listed_role_is_read_or_refused() -> None:
    listed = read_role(_listed_role(role_name(SESSION), "1111-0001", expires=UNTIL, created=10))
    assert (listed.name, listed.uid, listed.expires_at, listed.created_at) == (
        role_name(SESSION),
        "1111-0001",
        UNTIL,
        10,
    )
    for bad in ([], {"metadata": []}, {"metadata": {"name": "x"}}, {"metadata": {"uid": "1"}}):
        with pytest.raises(ValueError):
            read_role(bad)


# --- the granter ---------------------------------------------------------------------------------


def test_grant_observe_creates_the_role_then_the_binding() -> None:
    """Each Role before its binding: observe's, then CCHIA's (ADR-017 item 2)."""
    spy = SpyClient()
    assert _granter(spy).perform(_envelope("grant_observe", UNTIL)) == GrantOutcome(
        True, "granted", cchia="granted"
    )
    parts: dict[str, Any] = {
        "session_id": SESSION,
        "namespace": "agents",
        "target_pod": "agent-0",
        "expires_at": UNTIL,
    }
    assert spy.calls == [
        ("POST", ROLES, _role()),
        ("POST", BINDINGS, session_binding(mode="observe", **parts)),
        ("POST", ROLES, cchia_role(**parts)),
        ("POST", BINDINGS, session_binding(mode="cchia", **parts)),
    ]


# --- the cchia Role (TASK-034, ADR-017 item 2) ----------------------------------------------------


def _cchia_role(**changes: Any) -> dict[str, Any]:
    parts: dict[str, Any] = {
        "session_id": SESSION,
        "namespace": "agents",
        "target_pod": "agent-0",
        "expires_at": UNTIL,
        **changes,
    }
    return cchia_role(**parts)


def test_the_cchia_role_only_gets_and_lists_what_the_collectors_read() -> None:
    role = _cchia_role()
    assert role["kind"] == "Role"
    assert role["metadata"]["name"] == role_name(SESSION, "cchia") == f"br-{SESSION}-cchia"
    assert role["metadata"]["labels"]["bladerunner.io/mode"] == "cchia"
    assert role["metadata"]["labels"][SESSION_LABEL] == SESSION
    assert role["metadata"]["annotations"][EXPIRES_AT_ANNOTATION] == stamp(UNTIL)
    read = {(r["apiGroups"][0], resource) for r in role["rules"] for resource in r["resources"]}
    assert read == {
        ("", "pods"),
        *(("apps", r) for r in ("deployments", "statefulsets", "daemonsets", "replicasets")),
        ("batch", "cronjobs"),
        ("batch", "jobs"),
        ("rbac.authorization.k8s.io", "roles"),
        ("rbac.authorization.k8s.io", "rolebindings"),
    }
    for rule in role["rules"]:
        assert set(rule) == {"apiGroups", "resources", "verbs"}  # no resourceNames on a list
        assert len(rule["apiGroups"]) == 1
        assert rule["verbs"] == ["get", "list"]


@pytest.mark.parametrize(
    "change",
    [{"session_id": "hs-XYZ"}, {"namespace": "A"}, {"target_pod": "a/b"}, {"expires_at": 0}],
)
def test_a_cchia_role_with_a_bad_part_is_refused(change: dict[str, object]) -> None:
    with pytest.raises(ValueError):
        _cchia_role(**change)


def test_a_cchia_role_is_never_shared_between_two_makers() -> None:
    _cchia_role()["rules"][0]["verbs"].append("delete")
    assert _cchia_role()["rules"][0]["verbs"] == ["get", "list"]


def test_there_was_never_a_cchia_cluster_role() -> None:
    assert mode_of(f"br-{SESSION}-cchia") == "cchia"
    assert mode_of("bladerunner-session-cchia") is None
    for other in ("br-hs-1-cchia", f"br-{SESSION}-cchia-read", "bladerunner-cchia-read"):
        assert not is_session_role(other)


def test_the_reaper_deletes_the_cchia_role_and_binding_that_are_due() -> None:
    due, live = "br-hs-00000000000000aa-cchia", "br-hs-00000000000000cc-cchia"
    items = [
        _listed_role(due, "3333-0001", expires=int(NOW) - 1, created=int(NOW) - 60),
        _listed_role(live, "3333-0003", expires=UNTIL, created=int(NOW) - 60),
        _listed_role("bladerunner-cchia-x", "3333-0004", expires=1, created=1),
    ]
    bindings = [{**i, "roleRef": {"kind": "Role", "name": i["metadata"]["name"]}} for i in items]
    spy = SpyClient({BINDINGS: {"items": bindings}, ROLES: {"items": items}})
    deleted = Reaper(spy, frozenset({"agents"}), clock=lambda: NOW).sweep()
    assert deleted == [f"agents/{due}", f"agents/roles/{due}"]


def test_grant_contain_creates_the_contain_role_then_its_binding() -> None:
    """ADR-015 item 5: the contain Role is the session's own, like the observe Role."""
    pod = "/api/v1/namespaces/agents/pods/agent-0"
    spy = SpyClient({pod: {"metadata": {"name": "agent-0", "uid": POD.uid}}})
    assert _granter(spy).perform(_envelope("grant_contain", UNTIL)).ok
    assert [(method, path) for method, path, _ in spy.calls] == [
        ("GET", ROLES),  # no contain Role of another session in the namespace
        ("GET", pod),
        ("POST", ROLES),
        ("POST", BINDINGS),
    ]
    assert spy.calls[2][2]["metadata"]["name"] == role_name(SESSION, "contain")


def test_revoke_deletes_the_session_roles_after_the_bindings() -> None:
    spy = SpyClient(
        {
            BINDINGS: {"items": []},
            ROLES: {
                "items": [
                    _listed_role(role_name(SESSION), "2222-0001", expires=UNTIL, created=1),
                    _listed_role("br-other", "2222-0002", expires=UNTIL, created=1),
                ]
            },
        }
    )
    assert _granter(spy).perform(_envelope("revoke")) == GrantOutcome(True, "revoked")
    assert spy.calls == [
        ("GET", BINDINGS, {"labelSelector": f"{SESSION_LABEL}={SESSION}"}),
        ("GET", ROLES, {"labelSelector": f"{SESSION_LABEL}={SESSION}"}),
        (
            "DELETE",
            f"{ROLES}/{role_name(SESSION)}",
            {"uid": "2222-0001", "propagation": None},
        ),
    ]


def test_a_malformed_role_list_is_coded() -> None:
    spy = SpyClient({BINDINGS: {"items": []}, ROLES: {"items": [{"metadata": 1}]}})
    assert _granter(spy).perform(_envelope("revoke")) == GrantOutcome(False, "malformed_answer")
    spy = SpyClient({BINDINGS: {"items": []}, ROLES: {"items": "x"}})
    assert _granter(spy).perform(_envelope("revoke")) == GrantOutcome(False, "malformed_answer")


def test_regrant_creates_the_session_role_again_with_the_new_expiry() -> None:
    old = UNTIL - 600
    spy = SpyClient(
        {
            BINDINGS: {
                "items": [
                    {
                        "metadata": {"name": role_name(SESSION), "uid": "1111-0001"},
                        "roleRef": {"kind": "Role", "name": role_name(SESSION)},
                    }
                ]
            },
            ROLES: {
                "items": [_listed_role(role_name(SESSION), "2222-0001", expires=old, created=1)]
            },
        }
    )
    # An observe-only session's regrant is not marked promoted (only a contained one's is).
    observe_only = new_order(
        kind=KIND_GRANT,
        session_id=SESSION,
        decision_id=None,
        action="regrant",
        target=POD,
        now=NOW,
        expires_at=UNTIL,
    )
    outcome = _granter(spy).perform(sign_order(K_GRANT, observe_only))
    assert outcome == GrantOutcome(True, "regranted", cchia="no_cchia_binding")
    writes = [(m, p, b) for m, p, b in spy.calls if m != "GET"]
    assert writes == [
        ("DELETE", f"{ROLES}/{role_name(SESSION)}", {"uid": "2222-0001", "propagation": None}),
        ("POST", ROLES, _role()),
        ("DELETE", f"{BINDINGS}/{role_name(SESSION)}", {"uid": "1111-0001", "propagation": None}),
        (
            "POST",
            BINDINGS,
            session_binding(
                session_id=SESSION,
                mode="observe",
                namespace="agents",
                target_pod="agent-0",
                expires_at=UNTIL,
            ),
        ),
    ]


# --- the reaper ----------------------------------------------------------------------------------


def test_the_reaper_deletes_the_session_roles_that_are_due() -> None:
    due = role_name("hs-00000000000000aa")
    old = role_name("hs-00000000000000bb")
    live = role_name("hs-00000000000000cc")
    spy = SpyClient(
        {
            BINDINGS: {"items": []},
            ROLES: {
                "items": [
                    _listed_role(due, "3333-0001", expires=int(NOW) - 1, created=int(NOW) - 60),
                    _listed_role(old, "3333-0002", expires=UNTIL, created=int(NOW) - 8 * 3600),
                    _listed_role(live, "3333-0003", expires=UNTIL, created=int(NOW) - 60),
                    _listed_role("bladerunner-granter", "3333-0004", expires=None, created=None),
                    {"metadata": "malformed"},
                ]
            },
        }
    )
    deleted = Reaper(spy, frozenset({"agents"}), clock=lambda: NOW).sweep()
    assert deleted == [f"agents/roles/{due}", f"agents/roles/{old}"]
    assert ("GET", ROLES, {"limit": "100"}) in spy.calls
    deletes = [(p, b["uid"]) for m, p, b in spy.calls if m == "DELETE"]
    assert deletes == [(f"{ROLES}/{due}", "3333-0001"), (f"{ROLES}/{old}", "3333-0002")]


def test_a_role_list_the_reaper_cannot_read_is_counted() -> None:
    spy = SpyClient({BINDINGS: {"items": []}, ROLES: {"items": None}})
    reaper = Reaper(spy, frozenset({"agents"}), clock=lambda: NOW)
    assert reaper.sweep() == []
    assert reaper.failed_lists == {"agents/roles": 1}


def test_regrant_without_a_binding_leaves_the_session_role_alone() -> None:
    """Fix round 1, M6: no Role is made fresh for a session that has no binding to regrant."""
    spy = SpyClient(
        {
            BINDINGS: {"items": []},
            ROLES: {
                "items": [_listed_role(role_name(SESSION), "2222-0001", expires=UNTIL, created=1)]
            },
        }
    )
    outcome = _granter(spy).perform(_envelope("regrant", UNTIL))
    assert outcome == GrantOutcome(False, "nothing_to_regrant")
    assert [m for m, _, _ in spy.calls] == ["GET"]  # the bindings only; no Role is touched


def test_regrant_with_only_the_contain_binding_left_leaves_the_observe_role_alone() -> None:
    """The observe Role is made fresh only for an observe binding that uses it. With only the
    contain binding left and no contain Role to read the granted scope from, the regrant cannot
    check that scope: contain is left to expire (``scope_changed``) and nothing is touched."""
    from bladerunner.k8s.session_rbac import binding_name

    contain = binding_name(SESSION, "contain")
    spy = SpyClient(
        {
            "/api/v1/namespaces/agents/pods/agent-0": {
                "metadata": {"name": "agent-0", "uid": POD.uid}
            },
            BINDINGS: {
                "items": [
                    {
                        "metadata": {"name": contain, "uid": "1111-0002"},
                        "roleRef": {"kind": "Role", "name": role_name(SESSION, "contain")},
                    }
                ]
            },
            ROLES: {
                "items": [_listed_role(role_name(SESSION), "2222-0001", expires=UNTIL, created=1)]
            },
        }
    )
    assert _granter(spy).perform(_envelope("regrant", UNTIL)) == GrantOutcome(
        False, "scope_changed"
    )
    assert [(m, p) for m, p, _ in spy.calls if m != "GET"] == []
