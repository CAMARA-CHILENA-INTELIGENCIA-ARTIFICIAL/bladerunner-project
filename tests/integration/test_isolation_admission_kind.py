# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""ADR-016 item 3 on kind-bladerunner, as amended on 2026-12-18: the two admission policies of a
session's isolation, and the session-role policy that guards their parameter.

* ``bladerunner-isolation-policy`` takes the namespace's contain Role as its parameter and checks
  the CREATE of every Calico policy labelled with a session, an administrator's included: the label
  names the Role's session and the selector is the narrow form, or the wide one with the Role's hash.
  With no contain Role, or with two, it refuses. An unlabelled policy never meets it, and the
  DELETE of a session's policy after its Role is gone is admitted.
* ``bladerunner-isolation-shape`` holds the actuator alone, with no parameter: the session label, the
  name of that session, the Deny shape; a DELETE only of a labelled policy.
* ``bladerunner-session-role`` refuses a Role with only the contain mode label made by anyone but the
  granter, and a hash annotation of another shape.

The Roles and bindings are made as the granter (impersonated), as the real granter would make them;
every refusal is checked to come from the policy named, and every admitted request that is not a
real create is a server dry-run, so the cluster is left as it was."""

from __future__ import annotations

import json
import secrets
import time
from collections.abc import Iterator
from typing import Any

import pytest

from bladerunner.k8s.session_rbac import (
    CONTAIN,
    MODE_LABEL,
    SESSION_LABEL,
    TARGET_POD_ANNOTATION,
    ContainScope,
    Owner,
    contain_role,
    isolation_name,
    session_binding,
)
from tests.integration.cluster import AGENTS, Cluster
from tests.integration.contain import (
    ACTUATOR,
    CALICO_POLICIES,
    GRANTER,
    MASTERS,
    can_i,
    create_as_actuator,
    isolation_policy,
    present,
    remove_session,
    until,
)

pytestmark = pytest.mark.integration

POLICY_VAP = "bladerunner-isolation-policy"
SHAPE_VAP = "bladerunner-isolation-shape"
ROLE_VAP = "bladerunner-session-role"
HASH = "5f8c5f8c"


def _session() -> str:
    return f"hs-{secrets.token_hex(8)}"


def _role(session_id: str, template_hash: str | None = None) -> dict[str, Any]:
    owners: dict[str, Owner] = {}
    if template_hash is not None:  # the wide form needs a Deployment (contain_role)
        owners = {
            "replicaset": Owner(f"it-adm-{secrets.token_hex(3)}-{template_hash}", "1111-aaaa"),
            "deployment": Owner(f"it-adm-{secrets.token_hex(3)}", "2222-bbbb"),
        }
    scope = ContainScope(pod=Owner(f"it-adm-{secrets.token_hex(4)}", "3333-cccc"), **owners)
    return contain_role(
        session_id=session_id,
        namespace=AGENTS,
        scope=scope,
        expires_at=int(time.time()) + 3600,
        template_hash=template_hash,
    )


def _wide(session_id: str, template_hash: str) -> str:
    return f"bladerunner.io/quarantine == '{session_id}' || pod-template-hash == '{template_hash}'"


def _create(cluster: Cluster, obj: dict[str, Any], *args: str) -> tuple[bool, str]:
    done = cluster.kubectl(
        "create", *args, "-o", "json", "-f", "-", input=json.dumps(obj), check=False
    )
    return done.returncode == 0, done.stderr


def _as_admin(cluster: Cluster, obj: dict[str, Any], *, dry_run: bool = True) -> tuple[bool, str]:
    return _create(cluster, obj, *MASTERS, *(["--dry-run=server"] if dry_run else []))


def _granted(cluster: Cluster, role: dict[str, Any], *, bind: bool = False) -> None:
    """``role`` made as the granter, with the actuator's binding if ``bind``."""
    made = cluster.create(role, as_user=GRANTER)
    assert made.returncode == 0, made.stderr
    if not bind:
        return
    metadata = role["metadata"]
    binding = session_binding(
        session_id=metadata["labels"][SESSION_LABEL],
        mode=CONTAIN,
        namespace=AGENTS,
        target_pod=metadata["annotations"][TARGET_POD_ANNOTATION],
        expires_at=int(time.time()) + 3600,
    )
    made = cluster.create(binding, as_user=GRANTER)
    assert made.returncode == 0, made.stderr
    name = isolation_name(metadata["labels"][SESSION_LABEL])
    until(
        lambda: can_i(cluster, ACTUATOR, "delete", f"{CALICO_POLICIES}/{name}"),
        30,
        "the authorizer to see the contain binding",
    )


@pytest.fixture
def sessions(cluster: Cluster) -> Iterator[list[str]]:
    made: list[str] = []
    try:
        yield made
    finally:
        for session_id in made:
            remove_session(cluster, session_id)


def _new(sessions: list[str]) -> str:
    session_id = _session()
    sessions.append(session_id)
    return session_id


def test_with_no_contain_role_a_labelled_policy_is_refused_and_an_unlabelled_one_admitted(
    cluster: Cluster, sessions: list[str]
) -> None:
    """The amendment's measurement, again on this deployment: as the administrator."""
    session_id = _new(sessions)
    admitted, error = _as_admin(cluster, isolation_policy(session_id))
    assert not admitted
    assert POLICY_VAP in error, error
    unlabelled = isolation_policy(session_id)
    del unlabelled["metadata"]["labels"]
    unlabelled["metadata"]["name"] = f"it-adm-{secrets.token_hex(4)}"
    admitted, error = _as_admin(cluster, unlabelled)
    assert admitted, error


def test_the_selector_is_checked_against_the_contain_roles_session_and_hash(
    cluster: Cluster, sessions: list[str]
) -> None:
    session_id = _new(sessions)
    _granted(cluster, _role(session_id, HASH))
    other = _session()
    for selector in (
        f"bladerunner.io/quarantine == '{session_id}'",  # narrow
        _wide(session_id, HASH),  # wide, with the Role's hash
    ):
        admitted, error = _as_admin(cluster, isolation_policy(session_id, selector=selector))
        assert admitted, (selector, error)
    for selector in (
        _wide(session_id, "aaaa1111"),  # another hash
        _wide(session_id, HASH[:-1]),  # a prefix of it
        f"pod-template-hash == '{HASH}'",  # the hash without the label
        f"pod-template-hash == '{HASH}' || bladerunner.io/quarantine == '{session_id}'",
        _wide(session_id, HASH) + " || all()",
        "all()",
        f"bladerunner.io/quarantine == '{other}'",
    ):
        admitted, error = _as_admin(cluster, isolation_policy(session_id, selector=selector))
        assert not admitted, selector
        assert POLICY_VAP in error, error
    # Another session's label, though the name is this session's: the Role is not its.
    labelled = isolation_policy(session_id)
    labelled["metadata"]["labels"] = {SESSION_LABEL: other}
    admitted, error = _as_admin(cluster, labelled)
    assert not admitted
    assert POLICY_VAP in error, error


def test_a_contain_role_without_a_hash_admits_the_narrow_form_only(
    cluster: Cluster, sessions: list[str]
) -> None:
    session_id = _new(sessions)
    _granted(cluster, _role(session_id))
    admitted, error = _as_admin(cluster, isolation_policy(session_id))
    assert admitted, error
    admitted, error = _as_admin(
        cluster, isolation_policy(session_id, selector=_wide(session_id, HASH))
    )
    assert not admitted
    assert POLICY_VAP in error, error


def test_two_contain_roles_in_the_namespace_refuse_both_sessions(
    cluster: Cluster, sessions: list[str]
) -> None:
    """Measured here for the first time (the amendment left it to this test): each request is
    checked against both Roles, and the other session's refuses it."""
    first, second = _new(sessions), _new(sessions)
    for session_id in (first, second):
        _granted(cluster, _role(session_id))
    for session_id in (first, second):
        admitted, error = _as_admin(cluster, isolation_policy(session_id))
        assert not admitted, session_id
        assert POLICY_VAP in error, error
    remove_session(cluster, second)
    until(
        lambda: _as_admin(cluster, isolation_policy(first))[0],
        30,
        "the first session's policy to be admitted with its Role alone",
    )


def test_a_session_policy_can_be_deleted_once_its_contain_role_is_gone(
    cluster: Cluster, sessions: list[str]
) -> None:
    """The runbook's case: the Role is revoked, the administrator deletes the isolation."""
    session_id = _new(sessions)
    role = _role(session_id)
    _granted(cluster, role)
    admitted, error = _as_admin(cluster, isolation_policy(session_id), dry_run=False)
    assert admitted, error
    cluster.kubectl("delete", "role", role["metadata"]["name"], "-n", AGENTS)
    until(lambda: not present(cluster, "role", role["metadata"]["name"]), 30, "the Role to be gone")
    deleted = cluster.kubectl(
        "delete", CALICO_POLICIES, isolation_name(session_id), "-n", AGENTS, check=False
    )
    assert deleted.returncode == 0, deleted.stderr
    assert not present(cluster, CALICO_POLICIES, isolation_name(session_id))


def test_the_shape_policy_holds_the_actuator(cluster: Cluster, sessions: list[str]) -> None:
    """The companion, as a whole: the actuator with a session's contain binding cannot leave the
    label off, take another session's name or label, or write another shape; the session's own
    policy is admitted (dry run); a policy of that name without the label cannot be deleted."""
    session_id = _new(sessions)
    _granted(cluster, _role(session_id, HASH), bind=True)
    other = _session()
    unlabelled = isolation_policy(session_id)
    del unlabelled["metadata"]["labels"]
    mislabelled = isolation_policy(session_id)
    mislabelled["metadata"]["labels"] = {SESSION_LABEL: other}
    allow = [{"action": "Allow"}]
    renamed = isolation_policy(session_id)
    renamed["metadata"]["name"] = f"it-isolate-{secrets.token_hex(4)}"
    for shape, by in (
        (unlabelled, SHAPE_VAP),  # would escape the first policy
        (mislabelled, (SHAPE_VAP, POLICY_VAP)),  # both refuse it: the API names one
        (isolation_policy(other), (SHAPE_VAP, POLICY_VAP)),  # another session's name and label
        (renamed, SHAPE_VAP),
        (isolation_policy(session_id, ingress=allow, egress=allow), SHAPE_VAP),
        (isolation_policy(session_id, egress=[{"action": "Pass"}]), SHAPE_VAP),
        (isolation_policy(session_id, order=1000), SHAPE_VAP),
        (isolation_policy(session_id, tier="security"), SHAPE_VAP),
        (isolation_policy(session_id, selector="all()"), POLICY_VAP),
    ):
        admitted, error = create_as_actuator(cluster, shape, dry_run=True)
        assert not admitted, json.dumps(shape)
        assert any(name in error for name in ((by,) if isinstance(by, str) else by)), error
    for selector in (f"bladerunner.io/quarantine == '{session_id}'", _wide(session_id, HASH)):
        admitted, error = create_as_actuator(
            cluster, isolation_policy(session_id, selector=selector), dry_run=True
        )
        assert admitted, error
    # An unlabelled br-<session>-isolate made by someone else: the actuator may delete that name
    # (RBAC), but the companion refuses it.
    admitted, error = _as_admin(cluster, unlabelled, dry_run=False)
    assert admitted, error
    done = cluster.kubectl(
        "delete", CALICO_POLICIES, isolation_name(session_id), "-n", AGENTS,
        f"--as={ACTUATOR}", check=False,
    )  # fmt: skip
    assert done.returncode != 0
    assert SHAPE_VAP in done.stderr, done.stderr
    assert present(cluster, CALICO_POLICIES, isolation_name(session_id))
    # RBAC refuses the actuator's UPDATE before admission sees it: the companion's refusal of an
    # UPDATE is a second check, which this cluster cannot reach.
    assert not can_i(cluster, ACTUATOR, "update", f"{CALICO_POLICIES}/{isolation_name(session_id)}")
    assert not can_i(cluster, ACTUATOR, "patch", f"{CALICO_POLICIES}/{isolation_name(session_id)}")


def test_a_role_with_only_the_contain_mode_label_is_refused(cluster: Cluster) -> None:
    """Closes the block of every contain grant by a planted parameter: as the administrator, a Role
    named anything that carries only ``bladerunner.io/mode=contain`` is not admitted."""
    planted: dict[str, Any] = {
        "apiVersion": "rbac.authorization.k8s.io/v1",
        "kind": "Role",
        "metadata": {
            "name": f"it-ci-helper-{secrets.token_hex(3)}",
            "namespace": AGENTS,
            "labels": {MODE_LABEL: CONTAIN},
        },
        "rules": [{"apiGroups": [""], "resources": ["configmaps"], "verbs": ["get"]}],
    }
    admitted, error = _as_admin(cluster, planted)
    assert not admitted
    assert ROLE_VAP in error, error
    unlabelled = {**planted, "metadata": {**planted["metadata"], "labels": {"team": "ci"}}}
    admitted, error = _as_admin(cluster, unlabelled)
    assert admitted, error


def test_a_contain_role_with_a_hash_of_another_shape_is_refused(
    cluster: Cluster, sessions: list[str]
) -> None:
    session_id = _new(sessions)
    role = _role(session_id, HASH)
    admitted, error = _create(cluster, role, f"--as={GRANTER}", "--dry-run=server")
    assert admitted, error
    for bad in ("5F8C", "a b", "x" * 64, "", "5f8c'||all()"):
        changed = json.loads(json.dumps(role))
        changed["metadata"]["annotations"]["bladerunner.io/pod-template-hash"] = bad
        admitted, error = _create(cluster, changed, f"--as={GRANTER}", "--dry-run=server")
        assert not admitted, bad
        assert ROLE_VAP in error, error
    narrow = _role(session_id)  # no Deployment: no hash may be held
    narrow["metadata"]["annotations"]["bladerunner.io/pod-template-hash"] = HASH
    admitted, error = _create(cluster, narrow, f"--as={GRANTER}", "--dry-run=server")
    assert not admitted
    assert ROLE_VAP in error, error
