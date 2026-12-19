# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The ``bladerunner-stopper-attach`` admission policy (TASK-016, ADR-016 item 6).

The contain Role lets the actuator patch the target pod's ``pods/ephemeralcontainers`` only
together with this policy, which pins the suspend container's shape: one container per patch,
named ``br-stop-<session>-<n>`` or ``br-cont-<session>-<n>`` for the session whose quarantine label
the pod carries, ``n`` from 1 to ``MAX_ATTEMPTS``, the stopper image by digest, its own entrypoint
with exactly ``["stop"]`` or ``["cont"]``, no environment, mount or terminal, the target container's
uid and gid (never 0 or 61000), restricted, in a pod with ``shareProcessNamespace: true`` in a
namespace that enforces the restricted Pod Security Standard, and one live at a time (a resume
is never blocked by a stop container that did not end).

It has no parameter: a parameter is resolved before the match conditions, so with no contain
grant it would refuse the controller's sensor too (ADR-016, first amendment, item 3). The
contain Role's ``resourceNames`` bounds the pod; this policy, the container."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import yaml

from bladerunner.k8s import suspend

ROOT = Path(__file__).resolve().parents[1]
SYSTEM = ROOT / "deploy" / "k8s" / "bladerunner-system"
FILE = SYSTEM / "vap-stopper-attach.yaml"
NAME = "bladerunner-stopper-attach"
ACTUATOR = "system:serviceaccount:bladerunner-system:bladerunner-actuator"
IMAGE = re.compile(r"^bladerunner-pod-stopper@sha256:[0-9a-f]{64}$")


def _documents() -> list[dict[str, Any]]:
    return [d for d in yaml.safe_load_all(FILE.read_text(encoding="utf-8")) if d]


def _policy() -> dict[str, Any]:
    (policy,) = [d for d in _documents() if d["kind"] == "ValidatingAdmissionPolicy"]
    return policy


def _flat(text: object) -> str:
    return " ".join(str(text).split())


def _rules() -> dict[str, str]:
    """Each validation's expression, by its message."""
    return {_flat(v["message"]): _flat(v["expression"]) for v in _policy()["spec"]["validations"]}


def _variables() -> dict[str, str]:
    return {v["name"]: _flat(v["expression"]) for v in _policy()["spec"]["variables"]}


def test_the_policy_and_its_binding_deny_and_fail_closed() -> None:
    policy = _policy()
    (binding,) = [d for d in _documents() if d["kind"] == "ValidatingAdmissionPolicyBinding"]
    assert policy["metadata"]["name"] == NAME == binding["metadata"]["name"]
    assert binding["spec"] == {"policyName": NAME, "validationActions": ["Deny"]}
    spec = policy["spec"]
    assert spec["failurePolicy"] == "Fail"
    assert "paramKind" not in spec  # resolved before the match conditions: see the module
    assert spec["matchConstraints"] == {
        "resourceRules": [
            {
                "apiGroups": [""],
                "apiVersions": ["v1"],
                "operations": ["UPDATE"],
                "resources": ["pods/ephemeralcontainers"],
            }
        ]
    }
    (condition,) = spec["matchConditions"]
    assert _flat(condition["expression"]) == f"request.userInfo.username == '{ACTUATOR}'"


def test_the_stopper_image_is_pinned_by_digest() -> None:
    literal = _variables()["stopperImage"].strip("'\"")
    assert IMAGE.fullmatch(literal), literal  # written by scripts/build_images.py


def test_the_stopper_attach_policy_pins_each_field() -> None:
    """Every field of the suspend container is pinned by one validation (ADR-016 item 6)."""
    rules = _rules()
    attempts = f"[1-{suspend.MAX_ATTEMPTS}]"
    expected = {
        "a patch adds one stopper": ["size(variables.added) == 1"],
        "a stopper goes to a pod in quarantine of a session": [
            "variables.session.matches('^hs-[0-9a-f]{16}$')"
        ],
        "a stopper is named br-stop-<session>-<n> or br-cont-<session>-<n>": [
            "c.name.matches('^br-(stop|cont)-' + variables.session + '-" + attempts + "$')"
        ],
        "a stopper runs the stopper image by digest": ["c.image == variables.stopperImage"],
        "a stopper runs the image's own entrypoint with stop or cont": [
            "!has(c.command)",
            "c.name.startsWith('br-stop-') ? c.args == ['stop'] : c.args == ['cont']",
        ],
        "a stopper runs in the image's own folder": ["!has(c.workingDir)"],
        "a stopper takes no environment": ["!has(c.env) && !has(c.envFrom)"],
        "a stopper mounts no volume": ["!has(c.volumeMounts) && !has(c.volumeDevices)"],
        "a stopper has no terminal": [
            "(!has(c.stdin) || c.stdin == false)",
            "(!has(c.stdinOnce) || c.stdinOnce == false)",
            "(!has(c.tty) || c.tty == false)",
        ],
        "a stopper keeps the default termination message and the deployed pull policy": [
            "(!has(c.terminationMessagePolicy) || c.terminationMessagePolicy == 'File')",
            (
                "(!has(c.terminationMessagePath) || "
                "c.terminationMessagePath == '/dev/termination-log')"
            ),
            "c.imagePullPolicy == 'Never'",
        ],
        "a stopper targets a container of the pod": [
            "has(c.targetContainerName)",
            "size(variables.target) == 1",
        ],
        "a stopper runs as the target container's uid and gid, never 0 or 61000": [
            "variables.uid > 0",
            "variables.uid != variables.sensorUid",
            "variables.gid > 0",
            "variables.gid != variables.sensorGid",
            "c.securityContext.runAsUser == variables.uid",
            "c.securityContext.runAsGroup == variables.gid",
            "c.securityContext.runAsNonRoot == true",
        ],
        "a stopper runs restricted": [
            "c.securityContext.allowPrivilegeEscalation == false",
            "c.securityContext.readOnlyRootFilesystem == true",
            "(!has(c.securityContext.privileged) || c.securityContext.privileged == false)",
            "c.securityContext.capabilities.drop == ['ALL']",
            "!has(c.securityContext.capabilities.add)",
            "c.securityContext.seccompProfile.type == 'RuntimeDefault'",
            "(!has(c.securityContext.procMount) || c.securityContext.procMount == 'Default')",
            "!has(c.securityContext.seLinuxOptions)",
            "!has(c.securityContext.windowsOptions)",
        ],
        "a stopper goes to a pod that shares its process namespace": [
            "has(object.spec.shareProcessNamespace) && object.spec.shareProcessNamespace == true"
        ],
        "a stopper goes to a namespace that enforces the restricted Pod Security Standard": [
            "namespaceObject.metadata.labels['pod-security.kubernetes.io/enforce'] == 'restricted'"
        ],
        "one stopper at a time: an earlier one has not ended": [
            (
                "c.name.startsWith('br-stop-') ? "
                "size(variables.liveStop) == 0 && size(variables.liveCont) == 0 : "
                "size(variables.liveCont) == 0"
            )
        ],
    }
    assert sorted(rules) == sorted(expected)
    for message, needles in expected.items():
        for needle in needles:
            assert needle in rules[message], (message, needle)
    for message in expected:
        if message.startswith(("a patch", "a stopper goes to a pod in", "a stopper goes to a")):
            continue
        assert rules[message].startswith("variables.added.all(c,"), message


def test_the_uid_and_gid_are_the_target_containers_own_or_the_pods() -> None:
    variables = _variables()
    target = variables["target"]
    assert "object.spec.containers.filter(t," in target
    assert "t.name == variables.added[0].targetContainerName" in target
    for name, field in (("uid", "runAsUser"), ("gid", "runAsGroup")):
        text = variables[name]
        own = f"has(variables.target[0].securityContext.{field})"
        pod = f"has(object.spec.securityContext.{field})"
        assert own in text and pod in text, name
        assert text.index(own) < text.index(pod), name  # the container's own context first
        assert text.endswith("-1"), name  # neither declares one: no stopper
    assert variables["sensorUid"] == "61000" and variables["sensorGid"] == "61000"


def test_the_session_is_the_quarantine_label_before_the_patch() -> None:
    assert "oldObject.metadata.labels['bladerunner.io/quarantine']" in _variables()["session"]


def test_a_live_stopper_is_one_whose_status_has_not_terminated() -> None:
    variables = _variables()
    assert "has(s.state.terminated)" in variables["ended"]
    assert "oldObject.status.ephemeralContainerStatuses" in variables["ended"]
    assert "n.startsWith('br-stop-') && !(n in variables.ended)" in variables["liveStop"]
    assert "n.startsWith('br-cont-') && !(n in variables.ended)" in variables["liveCont"]


def test_the_policy_is_applied_and_checked_by_up_sh() -> None:
    kustomization = yaml.safe_load((SYSTEM / "kustomization.yaml").read_text(encoding="utf-8"))
    assert "vap-stopper-attach.yaml" in kustomization["resources"]
    up = (ROOT / "deploy" / "kind" / "up.sh").read_text(encoding="utf-8")
    loops = [line for line in up.splitlines() if line.lstrip().startswith("for vapb in")]
    lines = up.splitlines()
    denied = next(line for line in loops if "bladerunner-session-rolebinding" in line)
    block = "\n".join(lines[lines.index(denied) : lines.index(denied) + 3])
    assert NAME in block
    scoped = next(line for line in loops if "actuator-writes" in line)
    assert NAME in scoped
    assert "--stopper --kind-load" in up
