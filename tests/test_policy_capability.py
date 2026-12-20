# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""Orders signed with HMAC-SHA256 across processes (C15, ADR-014): the receiver checks the MAC,
the expiry, the single use of the nonce and that it executes that kind of order and action."""

from __future__ import annotations

import copy
import dataclasses
import json
import logging
import pickle
from pathlib import Path

import pytest

from bladerunner.policy.capability import (
    KIND_ACT,
    KIND_GRANT,
    MAX_ENVELOPE_BYTES,
    MAX_ORDER_TTL_S,
    MIN_KEY_BYTES,
    Order,
    OrderIsolation,
    OrderKey,
    OrderObject,
    OrderRefused,
    OrderRelease,
    OrderScope,
    OrderTarget,
    OrderVerifier,
    new_order,
    sign_order,
)

K_ACT = OrderKey(b"a" * 32)
K_GRANT = OrderKey(b"g" * 32)
NOW = 1_800_000_000.0
UID = "0b5e7f9a-1111-4222-8333-944455556666"
TARGET = OrderTarget(kind="Pod", namespace="agents", name="agent-0", uid=UID)
SCOPE = OrderScope(
    pod=OrderObject("agent-0", UID),
    replicaset=OrderObject("agent-7d9f", "1111-aaaa"),
    deployment=OrderObject("agent", "2222-bbbb"),
    hpa=OrderObject("agent-hpa", "3333-cccc"),
)
NARROW = OrderIsolation("narrow")
WIDE = OrderIsolation("wide", "7d9f8c6b5")


class Clock:
    def __init__(self) -> None:
        self.t = NOW

    def __call__(self) -> float:
        return self.t


def _order(**changes: object) -> Order:
    fields: dict[str, object] = {
        "kind": KIND_ACT,
        "session_id": "hs-0123456789abcdef",
        "decision_id": "dc-1",
        "action": "quarantine_label_test",
        "target": TARGET,
        "now": NOW,
    }
    if changes.get("kind", KIND_ACT) == KIND_ACT and changes.get("action") != "cancel":
        fields.update(scope=SCOPE, isolation=NARROW)
    fields.update(changes)
    return new_order(**fields)  # type: ignore[arg-type]


def _verifier(clock: Clock | None = None, **options: object) -> OrderVerifier:
    return OrderVerifier(
        K_ACT,
        kind=KIND_ACT,
        actions=frozenset({"quarantine_label_test", "cancel"}),
        clock=clock or Clock(),
        **options,  # type: ignore[arg-type]
    )


def _tamper(envelope: bytes, change: dict[str, object]) -> bytes:
    data = json.loads(envelope)
    data["order"].update(change)
    return json.dumps(data).encode()


def _refused(verifier: OrderVerifier, envelope: bytes) -> str:
    with pytest.raises(OrderRefused) as caught:
        verifier.verify(envelope)
    return caught.value.reason


# --- a valid order --------------------------------------------------------------------------


def test_a_signed_order_verifies_once() -> None:
    order = _order()
    verifier = _verifier()
    assert verifier.verify(sign_order(K_ACT, order)) == order
    assert order.exp == int(NOW) + 30
    assert order.exp - NOW <= MAX_ORDER_TTL_S == 60
    assert order.nonce != _order().nonce
    assert order.order_id != _order().order_id


def test_the_mac_covers_the_canonical_order() -> None:
    envelope = json.loads(sign_order(K_ACT, _order()))
    assert set(envelope) == {"order", "mac"}
    assert set(envelope["order"]) == {
        "order_id",
        "kind",
        "session_id",
        "decision_id",
        "action",
        "target",
        "exp",
        "nonce",
        "scope",
        "isolation",
        "issued_at",
    }
    assert set(envelope["order"]["target"]) == {"kind", "namespace", "name", "uid"}
    assert len(envelope["mac"]) == 64


# --- refusals -------------------------------------------------------------------------------


def test_an_altered_mac_is_refused() -> None:
    envelope = json.loads(sign_order(K_ACT, _order()))
    assert len(envelope["mac"]) == 64
    envelope["mac"] = ("0" if envelope["mac"][0] != "0" else "1") + envelope["mac"][1:]
    assert _refused(_verifier(), json.dumps(envelope).encode()) == "bad_mac"


@pytest.mark.parametrize(
    "change",
    [
        {"target": {"kind": "Pod", "namespace": "agents", "name": "agent-0", "uid": "f" * 36}},
        {"target": {"kind": "Pod", "namespace": "agents", "name": "agent-1", "uid": UID}},
        {"action": "cancel"},
        {"decision_id": "dc-2"},
        {"session_id": "hs-ffffffffffffffff"},
        {"exp": int(NOW) + 59},
        {"nonce": "0" * 32},
        {"scope": None},
        {"isolation": {"form": "wide", "hash": "7d9f"}},
        {"issued_at": int(NOW) + 1},
    ],
)
def test_any_field_changed_after_signing_is_refused(change: dict[str, object]) -> None:
    assert _refused(_verifier(), _tamper(sign_order(K_ACT, _order()), change)) == "bad_mac"


def test_an_order_signed_with_the_other_key_is_refused() -> None:
    assert _refused(_verifier(), sign_order(K_GRANT, _order())) == "bad_mac"


def test_an_order_of_another_kind_is_refused() -> None:
    grant = OrderVerifier(K_ACT, kind=KIND_GRANT, actions=frozenset({"quarantine_label_test"}))
    assert _refused(grant, sign_order(K_ACT, _order())) == "wrong_kind"


def test_an_action_the_receiver_does_not_execute_is_refused() -> None:
    envelope = sign_order(K_ACT, _order(action="terminate_pod"))
    assert _refused(_verifier(), envelope) == "unknown_action"


def test_an_expired_order_is_refused() -> None:
    clock = Clock()
    envelope = sign_order(K_ACT, _order())
    clock.t = NOW + 30
    assert _refused(_verifier(clock), envelope) == "expired"


def test_an_order_that_lives_longer_than_sixty_seconds_is_refused() -> None:
    order = _order()
    far = Order(**{**order.__dict__, "exp": int(NOW) + 61, "issued_at": int(NOW) + 1})
    assert _refused(_verifier(), sign_order(K_ACT, far)) == "too_long"


def test_new_order_refuses_a_ttl_over_sixty_seconds() -> None:
    with pytest.raises(ValueError):
        _order(ttl_s=61)
    with pytest.raises(ValueError):
        _order(ttl_s=0)


def test_a_reused_nonce_is_refused() -> None:
    verifier = _verifier()
    envelope = sign_order(K_ACT, _order())
    verifier.verify(envelope)
    assert _refused(verifier, envelope) == "replayed"


def test_the_nonce_table_is_bounded_and_fails_closed() -> None:
    clock = Clock()
    verifier = _verifier(clock, max_nonces=2)
    verifier.verify(sign_order(K_ACT, _order()))
    verifier.verify(sign_order(K_ACT, _order()))
    assert _refused(verifier, sign_order(K_ACT, _order())) == "busy"
    clock.t = NOW + 31  # both have expired: their nonces are forgotten
    verifier.verify(sign_order(K_ACT, _order(now=clock.t)))


@pytest.mark.parametrize(
    "envelope",
    [
        b"",
        b"not json",
        b"[]",
        b'{"order": {}}',
        b'{"order": {}, "mac": "x"}',
        b'{"order": {}, "mac": "' + b"0" * 64 + b'", "extra": 1}',
        b"{" + b" " * MAX_ENVELOPE_BYTES + b"}",
    ],
)
def test_a_malformed_envelope_is_refused(envelope: bytes) -> None:
    assert _refused(_verifier(), envelope) == "malformed"


@pytest.mark.parametrize(
    "envelope",
    [
        b"[" * 3000,
        b'{"order": {"a": ' + b"[" * 3000 + b"]" * 3000 + b'}, "mac": "' + b"0" * 64 + b'"}',
    ],
    ids=["nested_brackets", "nested_order"],
)
def test_a_deeply_nested_envelope_under_the_cap_is_malformed_never_an_error(
    envelope: bytes,
) -> None:
    """c3 M1: deep JSON under the 16 KiB cap raised RecursionError out of ``verify``."""
    assert len(envelope) <= MAX_ENVELOPE_BYTES
    assert _refused(_verifier(), envelope) == "malformed"


@pytest.mark.parametrize(
    "change",
    [
        {"kind": "other"},
        {"decision_id": "dc-x"},
        {"session_id": "nope"},
        {"action": "Bad Action"},
        {"exp": "soon"},
        {"exp": True},
        {"nonce": "short"},
        {"order_id": 7},
        {"target": {"kind": "Pod"}},
        {"target": {"kind": "Pod", "namespace": "a", "name": "b", "uid": "NOT A UID"}},
        {"extra": 1},
    ],
)
def test_a_well_signed_but_malformed_order_is_refused(change: dict[str, object]) -> None:
    # Signed over the malformed fields, so only the shape check can refuse it.
    fields = json.loads(sign_order(K_ACT, _order()))["order"]
    fields.update(change)
    from bladerunner.hunt.canonical import canonical

    mac = K_ACT._mac(canonical(fields))
    envelope = json.dumps({"order": fields, "mac": mac}).encode()
    assert _refused(_verifier(), envelope) == "malformed"


def test_a_grant_order_has_no_decision() -> None:
    order = _order(kind=KIND_GRANT, decision_id=None, action="grant_observe")
    grant = OrderVerifier(K_GRANT, kind=KIND_GRANT, actions=frozenset({"grant_observe"}))
    grant._clock = Clock()  # type: ignore[assignment]
    assert grant.verify(sign_order(K_GRANT, order)).decision_id is None
    with pytest.raises(ValueError):
        _order(decision_id=None)  # an actuator order always names its decision


# --- the keys -------------------------------------------------------------------------------


def test_a_short_key_is_refused() -> None:
    assert MIN_KEY_BYTES == 32
    with pytest.raises(ValueError):
        OrderKey(b"k" * 31)
    with pytest.raises(TypeError):
        OrderKey("a" * 32)  # type: ignore[arg-type]


def test_a_key_is_never_shown_copied_or_pickled(caplog: pytest.LogCaptureFixture) -> None:
    key = OrderKey(b"s3cr3t-material-" * 4)
    assert "s3cr3t" not in repr(key) and "s3cr3t" not in str(key)
    with pytest.raises(TypeError):
        copy.copy(key)
    with pytest.raises(TypeError):
        copy.deepcopy(key)
    with pytest.raises(TypeError):
        pickle.dumps(key)
    with caplog.at_level(logging.DEBUG):
        verifier = OrderVerifier(key, kind=KIND_ACT, actions=frozenset({"x_y"}))
        with pytest.raises(OrderRefused) as caught:
            verifier.verify(b"{}")
    assert "s3cr3t" not in caplog.text and "s3cr3t" not in str(caught.value)


def test_a_key_is_read_from_a_mounted_file(tmp_path: Path) -> None:
    path = tmp_path / "k_act"
    path.write_bytes(b"m" * 40 + b"\n")
    key = OrderKey.from_file(path)
    assert key._mac(b"x") == OrderKey(b"m" * 40)._mac(b"x")
    path.write_bytes(b"m" * 5000)
    with pytest.raises(ValueError):
        OrderKey.from_file(path)
    with pytest.raises(ValueError):
        OrderKey.from_file(tmp_path / "missing")


def test_a_float_in_the_order_is_malformed() -> None:
    fields = json.loads(sign_order(K_ACT, _order()))["order"]
    fields["exp"] = 1.5
    envelope = json.dumps({"order": fields, "mac": "0" * 64}).encode()
    assert _refused(_verifier(), envelope) == "malformed"


@pytest.mark.parametrize(
    "options",
    [
        {"key": b"a" * 32},
        {"kind": "other"},
        {"actions": {"x"}},
        {"actions": frozenset({"Bad"})},
        {"max_nonces": 0},
    ],
)
def test_the_verifier_configuration_is_checked(options: dict[str, object]) -> None:
    arguments: dict[str, object] = {"kind": KIND_ACT, "actions": frozenset({"x"})}
    key = options.pop("key", K_ACT)
    arguments.update(options)
    with pytest.raises((TypeError, ValueError)):
        OrderVerifier(key, **arguments)  # type: ignore[arg-type]


def test_a_malformed_target_is_refused_at_construction() -> None:
    with pytest.raises(ValueError):
        OrderTarget(kind="Pod", namespace="Agents", name="a", uid=UID)


# --- the expiry a grant order carries (C17) ---------------------------------------------------


def _grant_verifier(clock: Clock | None = None) -> OrderVerifier:
    return OrderVerifier(
        K_GRANT,
        kind=KIND_GRANT,
        actions=frozenset({"grant_observe", "revoke"}),
        clock=clock or Clock(),
    )


def test_a_grant_order_carries_the_expiry_of_its_binding() -> None:
    until = int(NOW) + 3600
    order = _order(kind=KIND_GRANT, decision_id=None, action="grant_observe", expires_at=until)
    envelope = sign_order(K_GRANT, order)
    assert json.loads(envelope)["order"]["expires_at"] == until
    assert _grant_verifier().verify(envelope).expires_at == until


def test_a_revoke_carries_no_expiry_and_its_key_is_still_signed() -> None:
    order = _order(kind=KIND_GRANT, decision_id=None, action="revoke")
    envelope = sign_order(K_GRANT, order)
    assert json.loads(envelope)["order"]["expires_at"] is None
    assert _grant_verifier().verify(envelope).expires_at is None
    assert _refused(_grant_verifier(), _tamper(envelope, {"expires_at": 1})) == "bad_mac"


def test_an_actuator_order_has_no_expiry_field() -> None:
    envelope = sign_order(K_ACT, _order())
    assert "expires_at" not in json.loads(envelope)["order"]
    with pytest.raises(ValueError):
        _order(expires_at=int(NOW) + 60)


@pytest.mark.parametrize(
    ("kind", "change"),
    [
        (KIND_GRANT, {"expires_at": "later"}),
        (KIND_GRANT, {"expires_at": True}),
        (KIND_GRANT, {"expires_at": 0}),
        (KIND_GRANT, {"expires_at": -5}),
        (KIND_GRANT, "drop"),
        (KIND_ACT, {"expires_at": None}),
        (KIND_ACT, {"expires_at": 1}),
    ],
)
def test_a_well_signed_order_with_a_wrong_expiry_field_is_refused(
    kind: str, change: object
) -> None:
    from bladerunner.hunt.canonical import canonical

    if kind == KIND_GRANT:
        key = K_GRANT
        order = _order(kind=KIND_GRANT, decision_id=None, action="grant_observe", expires_at=1)
        verifier = _grant_verifier()
    else:
        key, order, verifier = K_ACT, _order(), _verifier()
    fields = json.loads(sign_order(key, order))["order"]
    if change == "drop":
        del fields["expires_at"]
    else:
        fields.update(change)  # type: ignore[call-overload]
    envelope = json.dumps({"order": fields, "mac": key._mac(canonical(fields))}).encode()
    assert _refused(verifier, envelope) == "malformed"


# --- what an actuator order may touch, how it isolates and when it was issued ---------------


def _resigned(order: Order, change: object) -> bytes:
    """``order`` with its fields changed, under a MAC that is right for them."""
    from bladerunner.hunt.canonical import canonical

    key = K_ACT if order.kind == KIND_ACT else K_GRANT
    fields = json.loads(sign_order(key, order))["order"]
    if callable(change):
        change(fields)
    else:
        fields.update(change)  # type: ignore[call-overload]
    return json.dumps({"order": fields, "mac": key._mac(canonical(fields))}).encode()


@pytest.mark.parametrize("isolation", [NARROW, WIDE])
def test_an_act_order_carries_its_scope_its_isolation_and_when_it_was_issued(
    isolation: OrderIsolation,
) -> None:
    order = _order(isolation=isolation, now=NOW + 0.9)
    fields = order.fields()
    assert fields["issued_at"] == int(NOW)
    assert fields["scope"] == {
        "pod": {"name": "agent-0", "uid": UID},
        "replicaset": {"name": "agent-7d9f", "uid": "1111-aaaa"},
        "deployment": {"name": "agent", "uid": "2222-bbbb"},
        "hpa": {"name": "agent-hpa", "uid": "3333-cccc"},
        "gitops": [],
    }
    assert fields["isolation"] == {"form": isolation.form, "hash": isolation.hash}
    assert _verifier().verify(sign_order(K_ACT, order)) == order


def test_an_owner_that_does_not_exist_is_named_as_null() -> None:
    order = _order(scope=OrderScope(pod=SCOPE.pod))
    assert order.fields()["scope"] == {
        "pod": {"name": "agent-0", "uid": UID},
        "replicaset": None,
        "deployment": None,
        "hpa": None,
        "gitops": [],
    }
    assert _verifier().verify(sign_order(K_ACT, order)) == order


def test_a_cancel_names_no_scope_and_no_isolation() -> None:
    order = _order(action="cancel")
    assert order.fields()["scope"] is None and order.fields()["isolation"] is None
    assert _verifier().verify(sign_order(K_ACT, order)) == order
    with pytest.raises(ValueError):
        _order(action="cancel", scope=SCOPE, isolation=NARROW)


@pytest.mark.parametrize(
    "change",
    [
        {"surprise": 1},
        {"promoted": True},
        lambda f: f["scope"].update(service={"name": "x", "uid": "1"}),
        lambda f: f["scope"]["pod"].update(namespace="kube-system"),
        lambda f: f["isolation"].update(selector="all()"),
        lambda f: f["target"].update(labels={}),
    ],
)
def test_an_order_with_an_unknown_field_is_refused(change: object) -> None:
    assert _refused(_verifier(), _resigned(_order(), change)) == "malformed"


@pytest.mark.parametrize(
    "change",
    [
        lambda f: f.pop("scope"),
        lambda f: f.pop("isolation"),
        lambda f: f.pop("issued_at"),
        lambda f: f["scope"].pop("hpa"),
        lambda f: f["scope"].pop("pod"),
        lambda f: f["scope"]["deployment"].pop("uid"),
        lambda f: f["isolation"].pop("hash"),
        {"scope": None},
        {"isolation": None},
        {"issued_at": None},
    ],
)
def test_an_order_with_a_missing_field_is_refused(change: object) -> None:
    assert _refused(_verifier(), _resigned(_order(), change)) == "malformed"


@pytest.mark.parametrize(
    "change",
    [
        lambda f: f["scope"].update(pod=None),
        lambda f: f["scope"]["pod"].update(uid="f" * 36),  # not the target
        lambda f: f["scope"]["pod"].update(name="agent-1"),
        lambda f: f["scope"].update(deployment=None),  # an HPA without its Deployment
        lambda f: f["scope"].update(replicaset=None),
        lambda f: f["scope"]["deployment"].update(name="../secrets"),
        lambda f: f["scope"].update(hpa=[]),
        lambda f: f["target"].update(kind="Deployment"),  # only a pod is contained
        lambda f: f["isolation"].update(form="open"),
        lambda f: f["isolation"].update(form="wide"),  # wide without its hash
        lambda f: f["isolation"].update(hash="7d9f"),  # narrow with one
        lambda f: f["isolation"].update(form="wide", hash="a' || all()"),
        {"issued_at": True},
        {"issued_at": 0},
        {"issued_at": int(NOW) + 30},  # not before its own expiry
        {"issued_at": int(NOW) - 31},  # valid for over 60 s
    ],
)
def test_an_order_with_a_wrong_scope_isolation_or_issue_time_is_refused(change: object) -> None:
    assert _refused(_verifier(), _resigned(_order(), change)) == "malformed"


def test_the_wide_form_needs_a_deployment() -> None:
    with pytest.raises(ValueError):
        _order(scope=OrderScope(pod=SCOPE.pod, replicaset=SCOPE.replicaset), isolation=WIDE)


def test_a_grant_order_carries_its_time_and_neither_scope_nor_isolation() -> None:
    order = _order(kind=KIND_GRANT, decision_id=None, action="revoke")
    assert not {"scope", "isolation"} & set(order.fields())
    assert order.fields()["issued_at"] == int(NOW)
    for extra in ({"scope": SCOPE}, {"isolation": NARROW}):
        with pytest.raises(ValueError):
            _order(kind=KIND_GRANT, decision_id=None, action="revoke", **extra)
    untimed = _resigned(order, lambda fields: fields.pop("issued_at"))
    assert _refused(_grant_verifier(), untimed) == "malformed"
    for wrong in (None, True, 0, int(NOW) + 30, int(NOW) - 31):
        assert _refused(_grant_verifier(), _resigned(order, {"issued_at": wrong})) == "malformed"


def test_an_order_issued_before_the_receiver_started_is_refused() -> None:
    """A captured order is not replayed after a restart that emptied the table of nonces."""
    envelope = sign_order(K_ACT, _order())
    assert _refused(_verifier(not_before=NOW + 0.5), envelope) == "issued_before_start"
    assert _refused(_verifier(not_before=NOW + 5), envelope) == "issued_before_start"
    assert _verifier(not_before=NOW).verify(envelope).issued_at == int(NOW)


def test_only_a_grant_contain_order_carries_promoted() -> None:
    # ADR-015 item 4: the contain order marks the session promoted; the granter will require it.
    from bladerunner.policy.capability import KIND_ACT, KIND_GRANT, OrderTarget, new_order

    target = OrderTarget(kind="Pod", namespace="agents", name="a", uid="0f6c2b1e")
    grant = {"kind": KIND_GRANT, "session_id": "hs-0123456789abcdef", "decision_id": None}
    order = new_order(**grant, action="grant_contain", target=target, now=1000, promoted=True)
    assert order.fields()["promoted"] is True
    plain = new_order(**grant, action="grant_observe", target=target, now=1000)
    assert "promoted" not in plain.fields()
    for wrong in (
        {**grant, "action": "grant_observe", "promoted": True},
        {**grant, "action": "grant_contain", "promoted": "yes"},
        {
            "kind": KIND_ACT,
            "session_id": "hs-0123456789abcdef",
            "decision_id": "dc-1",
            "action": "suspend",
            "promoted": True,
        },
    ):
        with pytest.raises(ValueError):
            new_order(target=target, now=1000, **wrong)


def test_a_regrant_of_a_contained_session_carries_promoted() -> None:
    """The extension of a session that holds contain: the granter regrants contain only for an
    order marked promoted, as it grants it."""
    from bladerunner.policy.capability import KIND_GRANT, OrderTarget, new_order

    target = OrderTarget(kind="Pod", namespace="agents", name="a", uid="0f6c2b1e")
    grant = {"kind": KIND_GRANT, "session_id": "hs-0123456789abcdef", "decision_id": None}
    order = new_order(**grant, action="regrant", target=target, now=1000, promoted=True)
    assert order.fields()["promoted"] is True
    for action in ("grant_observe", "revoke"):
        with pytest.raises(ValueError):
            new_order(**grant, action=action, target=target, now=1000, promoted=True)


# --- the release (ADR-016 item 9) -------------------------------------------------------------

RELEASE = OrderRelease(True, "deployment_prior_unpaused", "hpa_prior_up_max_down_min")


def _releasing() -> OrderVerifier:
    return OrderVerifier(
        K_ACT,
        kind=KIND_ACT,
        actions=frozenset({"release_containment", "suspend", "cancel"}),
        clock=Clock(),
    )


def test_a_release_order_carries_what_the_evidence_says_was_applied() -> None:
    order = _order(action="release_containment", release=RELEASE)
    envelope = sign_order(K_ACT, order)
    assert json.loads(envelope)["order"]["release"] == {
        "signal": True,
        "deployment": "deployment_prior_unpaused",
        "hpa": "hpa_prior_up_max_down_min",
        "uncertain": [],
        "gitops": [],
        "gitops_uncertain": [],
    }
    unsure = _order(action="release_containment", release=OrderRelease(True, uncertain=("hpa",)))
    assert _releasing().verify(sign_order(K_ACT, unsure)) == unsure
    flux = OrderRelease(True, gitops=("deployment", "hpa"))
    held = _order(action="release_containment", release=flux)
    assert _releasing().verify(sign_order(K_ACT, held)) == held
    assert _releasing().verify(envelope) == order


@pytest.mark.parametrize(
    "flux", [["hpa"], ("deployment", "hpa"), ("deployment", "deployment"), ("pod",)]
)
def test_only_the_pinned_owners_of_the_scope_are_said_to_be_flux_s(flux: object) -> None:
    owners = dataclasses.replace(SCOPE, hpa=None)
    with pytest.raises(ValueError):
        dataclasses.replace(owners, gitops=flux)
    order = _order(scope=dataclasses.replace(SCOPE, gitops=("deployment", "hpa")))
    assert order.fields()["scope"]["gitops"] == ["deployment", "hpa"]  # type: ignore[index]
    assert _verifier().verify(sign_order(K_ACT, order)) == order


@pytest.mark.parametrize(
    "value", [None, "hpa", ["pod"], ["hpa", "deployment"], ["hpa", "hpa"], [["hpa"]]]
)
@pytest.mark.parametrize("field", ["uncertain", "gitops", "gitops_uncertain"])
def test_a_release_order_with_another_list_of_pins_is_refused(field: str, value: object) -> None:
    from bladerunner.hunt.canonical import canonical

    fields = json.loads(sign_order(K_ACT, _order(action="release_containment", release=RELEASE)))
    fields["order"]["release"][field] = value
    fields["mac"] = K_ACT._mac(canonical(fields["order"]))
    assert _refused(_releasing(), json.dumps(fields).encode()) == "malformed"


def test_only_a_release_carries_one_and_it_always_does() -> None:
    with pytest.raises(ValueError, match="malformed order"):
        _order(action="release_containment")
    with pytest.raises(ValueError, match="malformed order"):
        _order(action="suspend", release=RELEASE)
    with pytest.raises(ValueError, match="malformed order"):
        _order(action="cancel", release=RELEASE)


@pytest.mark.parametrize(
    "parts",
    [
        (1, None, None),
        (True, "hpa_prior_no_behavior", None),
        (True, None, "deployment_prior_paused"),
        (True, "deployment_prior_Paused", None),
        (True, False, None),
        (True, None, "hpa_prior_" + "x" * 64),
    ],
)
def test_a_malformed_release_is_refused(parts: tuple[object, ...]) -> None:
    with pytest.raises(ValueError, match="malformed release"):
        OrderRelease(*parts)  # type: ignore[arg-type]


@pytest.mark.parametrize("value", [None, {}, {"signal": True}, "release", {"signal": True, "x": 1}])
def test_a_release_order_of_another_shape_is_refused(value: object) -> None:
    from bladerunner.hunt.canonical import canonical

    fields = json.loads(sign_order(K_ACT, _order(action="release_containment", release=RELEASE)))
    fields["order"]["release"] = value
    fields["mac"] = K_ACT._mac(canonical(fields["order"]))
    assert _refused(_releasing(), json.dumps(fields).encode()) == "malformed"


def test_a_release_has_the_time_of_a_suspend() -> None:
    """Its resume waits for a container as long as the stop does."""
    from bladerunner.policy import capability as c

    assert c.action_deadline_s("release_containment") == c.SUSPEND_DEADLINE_S
    assert c.order_ttl_s("release_containment") == c.SUSPEND_ORDER_TTL_S
