# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The kind-bladerunner scripts (deploy/kind, design D3 and D4), read as text and, for the tool
selection, run in bash: pinned tools of this OS, isolated kubeconfig, one cluster only."""

from __future__ import annotations

import copy
import json
import re
import subprocess  # nosec B404 - runs bash on the repo's own helper with fixed arguments
import sys
from pathlib import Path
from typing import Any

import pytest

from tests.test_spike_scripts import _bash, _posix

ROOT = Path(__file__).resolve().parents[1]
KIND_DIR = ROOT / "deploy" / "kind"
SCRIPTS = sorted(KIND_DIR.glob("*.sh"))
SPIKE_PINS = ROOT / "spikes" / "containment" / "pins.json"


def _code_lines(script: Path) -> list[tuple[int, str]]:
    lines = []
    for number, line in enumerate(script.read_text(encoding="utf-8").splitlines(), 1):
        if not line.lstrip().startswith("#"):
            lines.append((number, line.split(" #", 1)[0]))
    return lines


def _calls(binary: str) -> list[tuple[str, int, str]]:
    call = re.compile(r'(^|\$\(|[|;&!]|\bthen|\bif|\bdo)\s*"\$' + binary + r'"\s')
    return [
        (script.name, number, code)
        for script in SCRIPTS
        for number, code in _code_lines(script)
        if call.search(code)
    ]


def test_the_scripts_exist() -> None:
    assert {"lib.sh", "up.sh", "down.sh"} <= {s.name for s in SCRIPTS}


def test_every_kind_call_that_can_touch_a_kubeconfig_carries_an_isolated_one() -> None:
    calls = _calls("KIND")
    assert calls
    for name, number, code in calls:
        after = code.split('"$KIND"', 1)[1].strip()
        if after.startswith(("get clusters", "get nodes", "load ", "version")):
            continue
        assert "--kubeconfig" in after, f"{name}:{number}: {code.strip()}"


def test_every_kubectl_call_names_the_context() -> None:
    calls = _calls("KUBECTL")
    assert calls
    for name, number, code in calls:
        if '"$KUBECTL" kustomize' in code:
            continue  # renders files, talks to no cluster
        assert '--context "$CONTEXT"' in code, f"{name}:{number}: {code}"


def test_no_script_calls_kind_kubectl_or_docker_tools_bare() -> None:
    bare = re.compile(r"(^|[;&|]\s*|\$\()\s*(kind|kubectl|kind\.exe|kubectl\.exe)\s")
    for script in SCRIPTS:
        for number, code in _code_lines(script):
            assert not bare.search(code), f"{script.name}:{number}: {code}"


def test_the_cluster_is_kind_bladerunner_and_nothing_else() -> None:
    lib = (KIND_DIR / "lib.sh").read_text(encoding="utf-8")
    # The checkout's cluster, from the guard (.tools/kind-cluster, or bladerunner): a second local
    # checkout runs its own kind cluster and can never reach the first one's by forgetting a variable.
    assert (
        'CLUSTER="$("$PYTHON" -I "$GUARD" cluster "$(native "$REPO_DIR")" | tr -d \'\\r\')"'
        in lib.splitlines()
    ), lib
    assert re.search(r'^CONTEXT="kind-\$CLUSTER"$', lib, re.MULTILINE)
    creates = [code for _, code in _code_lines(KIND_DIR / "up.sh") if "create cluster" in code]
    assert len(creates) == 1
    assert '--name "$CLUSTER"' in creates[0]
    down = (KIND_DIR / "down.sh").read_text(encoding="utf-8")
    deletes = [code for _, code in _code_lines(KIND_DIR / "down.sh") if " delete " in code]
    assert len(deletes) == 1
    assert 'delete cluster --name "$CLUSTER"' in deletes[0]
    assert "CLUSTER=" not in down  # the name comes from lib.sh only
    cluster_py = (ROOT / "tests" / "integration" / "cluster.py").read_text(encoding="utf-8")
    assert "CLUSTER = _guard().kind_cluster(ROOT)" in cluster_py.splitlines()


def test_the_kubeconfig_comes_from_the_guard() -> None:
    lib = (KIND_DIR / "lib.sh").read_text(encoding="utf-8")
    assert "guard.py" in lib
    assert "~/.kube" not in lib
    for script in SCRIPTS:
        assert ".kube/config" not in script.read_text(encoding="utf-8"), script.name


def _platform(uname: str) -> dict[str, str]:
    script = (
        f"uname() {{ echo {uname}; }}; "
        f'source "{_posix(KIND_DIR / "lib.sh")}"; '
        'echo "KIND_KEY=$KIND_KEY"; echo "KUBECTL_KEY=$KUBECTL_KEY"; '
        'echo "TOOLS=$TOOLS_DIR"; echo "EXE=$EXE"'
    )
    proc = subprocess.run(
        [_bash(), "-c", script],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    return dict(line.split("=", 1) for line in proc.stdout.splitlines() if "=" in line)


@pytest.mark.parametrize(
    ("uname", "key_os", "folder", "exe"),
    [
        ("MINGW64_NT-10.0-19045", "windows", "win", ".exe"),
        ("MSYS_NT-10.0-19045", "windows", "win", ".exe"),
        ("Linux", "linux", "linux", ""),
    ],
)
def test_the_tools_are_those_of_this_os(uname: str, key_os: str, folder: str, exe: str) -> None:
    found = _platform(uname)
    assert found["KIND_KEY"] == f"kind-{key_os}-amd64"
    assert found["KUBECTL_KEY"] == f"kubectl-{key_os}-amd64"
    assert found["TOOLS"].endswith(f"/.tools/{folder}")
    assert found["EXE"] == exe


@pytest.mark.parametrize(
    ("uname", "windows"),
    [("MINGW64_NT-10.0-19045", True), ("MSYS_NT-10.0-19045", True), ("Linux", False)],
)
def test_lib_sh_picks_the_windows_venv_only_on_windows(
    uname: str, windows: bool, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """On WSL the repository's Windows venv is reachable and executable by interop, but it cannot
    read the /mnt/c paths the scripts hand it: lib.sh takes ``.venv/Scripts/python.exe`` only on
    Windows, and on Linux ``.venv/bin/python``. Run on a copy of the scripts that holds both
    venvs, so the answer does not depend on the venv of the machine that runs the test."""
    monkeypatch.delenv("PYTHON", raising=False)
    guard = SPIKE_PINS.with_name("guard.py")  # lib.sh asks it for the checkout's cluster
    for script in (KIND_DIR / "lib.sh", SPIKE_PINS.with_name("tools.sh"), guard):
        copy = tmp_path / script.relative_to(ROOT)
        copy.parent.mkdir(parents=True, exist_ok=True)
        copy.write_bytes(script.read_bytes())
    for python in ("Scripts/python.exe", "bin/python"):
        fake = tmp_path / ".venv" / python
        fake.parent.mkdir(parents=True)
        fake.write_bytes(b"#!/bin/sh\n")
        fake.chmod(0o755)
    command = (
        f"uname() {{ echo {uname}; }}; "
        f'source "{_posix(tmp_path / "deploy" / "kind" / "lib.sh")}"; echo "PYTHON=$PYTHON"'
    )
    proc = subprocess.run(
        [_bash(), "-c", command], capture_output=True, text=True, timeout=60, check=False
    )
    assert proc.returncode == 0, proc.stderr
    found = dict(line.split("=", 1) for line in proc.stdout.splitlines() if "=" in line)
    expected = "/.venv/Scripts/python.exe" if windows else "/.venv/bin/python"
    assert found["PYTHON"].endswith(expected), found["PYTHON"]


def test_lib_sh_falls_back_to_python3_without_a_venv(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """With no venv in the repository, on either OS, the scripts use the ``python3`` on PATH. Run
    on a copy of the scripts that holds no venv."""
    monkeypatch.delenv("PYTHON", raising=False)
    guard = SPIKE_PINS.with_name("guard.py")  # lib.sh asks it for the checkout's cluster
    for script in (KIND_DIR / "lib.sh", SPIKE_PINS.with_name("tools.sh"), guard):
        copy = tmp_path / script.relative_to(ROOT)
        copy.parent.mkdir(parents=True, exist_ok=True)
        copy.write_bytes(script.read_bytes())
    for uname in ("MINGW64_NT-10.0-19045", "Linux"):
        command = (
            f"uname() {{ echo {uname}; }}; "
            f'source "{_posix(tmp_path / "deploy" / "kind" / "lib.sh")}"; '
            'echo "PYTHON=$PYTHON"; echo "PY=$PY"'
        )
        proc = subprocess.run(
            [_bash(), "-c", command], capture_output=True, text=True, timeout=60, check=False
        )
        assert proc.returncode == 0, proc.stderr
        assert proc.stdout.splitlines()[-2:] == ["PYTHON=python3", "PY=python3"], uname


def test_every_tool_of_both_oses_is_pinned() -> None:
    downloads = json.loads(SPIKE_PINS.read_text(encoding="utf-8"))["downloads"]
    for key in ("kind", "kubectl"):
        for key_os in ("windows", "linux"):
            entry = downloads[f"{key}-{key_os}-amd64"]
            assert "/v0.33.0/" in entry["url"] or "/v1.36.1/" in entry["url"]
            assert re.fullmatch(r"sha256:[0-9a-f]{64}", entry["sha256"])


def test_the_node_and_calico_are_the_pinned_ones() -> None:
    images = set(json.loads(SPIKE_PINS.read_text(encoding="utf-8"))["images"])
    nodes = [
        m.group(1)
        for line in (KIND_DIR / "kind.yaml").read_text(encoding="utf-8").splitlines()
        if (m := re.match(r"^\s*image:\s*(\S+)\s*$", line))
    ]
    assert len(nodes) == 1  # one node (design D3)
    assert nodes[0] in images
    calico = (KIND_DIR / "calico" / "kustomization.yaml").read_text(encoding="utf-8")
    digests = re.findall(r"digest: (sha256:[0-9a-f]{64})", calico)
    assert len(digests) == 3
    assert all(any(ref.endswith("@" + d) for ref in images) for d in digests)
    assert "spikes/containment/cluster/vendor/calico.yaml" in calico


def test_the_repo_manifests_keep_their_digest() -> None:
    """up.sh rewrites the bladerunner image in a temporary overlay, never in the repo."""
    up = (KIND_DIR / "up.sh").read_text(encoding="utf-8")
    assert "sed -i" not in up
    assert 'work="$(scratch)"' in up
    assert "mktemp" in (KIND_DIR / "lib.sh").read_text(encoding="utf-8")
    assert 'cat > "$work/overlay/kustomization.yaml"' in up
    assert "images:" in up


def test_every_integration_module_is_marked_and_deselected_by_default() -> None:
    """A test under tests/integration without a marker would run in the default suite, and fail
    there without a cluster; one with it runs only with its -m. Those that need CCHIA on have
    their own, so the gate (-m integration) never counts them; those that end the engine have
    theirs, a row of the gate that runs after the rest."""
    others = {
        "test_engine_death_kind.py": "engine_death",
        "test_cchia_kind.py": "cchia_on",
        "test_cchia_on_kind.py": "cchia_on",
        "test_cchia_turn_off_kind.py": "cchia_turn_off",
    }
    modules = sorted((ROOT / "tests" / "integration").glob("test_*.py"))
    assert modules
    for module in modules:
        lines = module.read_text(encoding="utf-8").splitlines()
        marker = others.get(module.name, "integration")
        assert f"pytestmark = pytest.mark.{marker}" in lines, module.name


def _up_lines() -> list[str]:
    return [code.strip() for _, code in _code_lines(KIND_DIR / "up.sh")]


def test_up_restarts_the_controller_and_the_granter_after_the_policy() -> None:
    """The policy files are mounted with subPath, which never sees a ConfigMap
    update, so a policy change needs a rollout restart."""
    lines = _up_lines()
    policy = max(i for i, line in enumerate(lines) if "policy.yaml" in line and " apply " in line)
    restarts = [i for i, line in enumerate(lines) if "rollout restart" in line]
    assert restarts and min(restarts) > policy
    restart = " ".join(lines[i] for i in restarts)
    assert "deploy/bladerunner-controller" in restart
    assert "deploy/bladerunner-granter" in restart
    deployment = (ROOT / "docs" / "deployment.md").read_text(encoding="utf-8")
    assert "rollout restart" in deployment


def test_up_removes_its_temporary_folder_on_exit_whatever_happens() -> None:
    """The trap is set as soon as the folder exists, before any key is
    written to it, so a failed Secret creation removes the key too."""
    lines = _up_lines()
    made = next(i for i, line in enumerate(lines) if line.startswith('work="$(scratch)"'))
    assert lines[made + 1] == "trap 'rm -rf \"$work\"' EXIT"
    first_key = next(i for i, line in enumerate(lines) if "token_hex" in line)
    assert made + 1 < first_key


def test_up_keeps_only_the_isolated_kubeconfig_at_its_documented_path() -> None:
    lib = (KIND_DIR / "lib.sh").read_text(encoding="utf-8")
    assert 'KEPT_KUBECONFIG="$REPO_DIR/.tools/kind-bladerunner/kubeconfig"' in lib
    up = "\n".join(_up_lines())
    assert "keep_kubeconfig" in up
    deployment = (ROOT / "docs" / "deployment.md").read_text(encoding="utf-8")
    assert ".tools/kind-bladerunner/kubeconfig" in deployment
    assert ".tools/" in (ROOT / ".gitignore").read_text(encoding="utf-8").splitlines()


def test_the_integration_tests_use_the_gates_pinned_tools(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """A kubectl that is not the pinned one is never used by the tests."""
    from tests.integration import cluster

    impostor = tmp_path / "kubectl"
    impostor.write_bytes(b"not kubectl")
    monkeypatch.setenv("KUBECTL", str(impostor))
    found = cluster.tool("kubectl")
    assert found != str(impostor)


def test_up_prunes_the_controller_configs_of_earlier_contents() -> None:
    """A new content is a new immutable ConfigMap name; once the controller runs on it, up.sh
    deletes the earlier ones, the old fixed names included."""
    lines = _up_lines()
    rolled = max(i for i, line in enumerate(lines) if "rollout status" in line)
    prune = [i for i, line in enumerate(lines) if "bladerunner-controller-config" in line]
    assert prune and min(prune) > rolled
    text = "\n".join(lines[min(prune) :])
    assert "delete configmap" in text
    assert "$current" in text  # the rendered name is kept
    loop = re.search(r"for prefix in ([^;]+);", text.replace("\\\n", " "))
    assert loop, "up.sh has no prune loop over the prefixes"
    sys.path.insert(0, str(ROOT / "scripts"))
    try:
        import build_images
    finally:
        sys.path.pop(0)
    assert set(loop.group(1).split()) == set(build_images.CONFIGS)


def test_up_takes_back_the_granters_token_right_when_cchia_is_off(tmp_path: Path) -> None:
    """An apply prunes nothing: going from on to off must delete what the component added, and the
    static CCHIA Role of an older deployment goes either way (ADR-017 amendment 2)."""
    text = "\n".join(_up_lines())
    apply_at = text.index('-f "$(native "$work/bladerunner-system.yaml")"')
    start = text.index('if [[ "${CCHIA:-off}" == off ]]; then')
    end = text.index("\nfi", start) + len("\nfi")
    assert apply_at < start < text.index("rollout restart")
    token = "delete role,rolebinding bladerunner-granter-cchia-token --ignore-not-found"
    for value, deleted in (("", True), ("off", True), ("on", False)):
        script = f'k() {{ echo "$*"; }}\nCCHIA="{value}"\n{text[start:end]}\n'
        done = subprocess.run(
            [_bash(), "-euo", "pipefail", "-c", script], capture_output=True, text=True, check=True
        )
        assert done.stdout.strip() == (f"-n bladerunner-system {token}" if deleted else "")
    read = "k -n agents delete role,rolebinding bladerunner-cchia-read --ignore-not-found"
    # Right after the apply: a check below that stops up.sh does not leave either right in place.
    assert apply_at < text.index(read) < start < text.index("die ", apply_at)
    assert "^(observe|contain|cchia)$" in text  # a session open with CCHIA on stops no up.sh


def test_up_fails_unless_the_three_admission_policy_bindings_deny() -> None:
    """With a policy binding missing, the granter can bind itself
    anything and the controller can attach anything. After applying the manifests, up.sh reads
    each of the three bindings back and stops unless it exists with ``Deny``."""
    lines = _up_lines()
    applied = next(
        i for i, line in enumerate(lines) if "bladerunner-system.yaml" in line and " apply " in line
    )
    text = "\n".join(lines[applied:])
    assert "validatingadmissionpolicybinding" in text
    for name in (
        "bladerunner-session-rolebinding",
        "bladerunner-session-role",
        "bladerunner-sensor-attach",
        "bladerunner-sensor-target",  # Lb8 fix round 1
        "bladerunner-isolation-policy",  # ADR-015 item 6
        "bladerunner-isolation-shape",  # ADR-016 item 3
        "bladerunner-actuator-writes",
        "bladerunner-stopper-attach",  # ADR-016 item 6
        "bladerunner-hpa-pin",  # ADR-016 item 9
    ):
        assert name in text, name
    assert "validationActions" in text and "Deny" in text
    check = next(i for i, line in enumerate(lines) if "validationActions" in line)
    assert any("die" in line for line in lines[check : check + 4])


def test_up_checks_what_each_policy_binding_binds_and_the_attach_selector() -> None:
    """A binding with the right name but another policyName, or
    a sensor-attach binding whose paramRef selects other RoleBindings, is not the deployment's."""
    text = "\n".join(_up_lines())
    assert "{.spec.policyName}" in text
    assert "{.spec.paramRef.selector.matchLabels}" in text
    assert "bladerunner.io/mode" in text and "observe" in text


def test_up_checks_the_two_sensor_bindings() -> None:
    """Lb8 fix round 1: the sensor's shape binding has no parameter and is not narrowed; the
    target binding selects the observe RoleBindings and allows when there is none (a Deny there
    refused every ephemeral container of a namespace without an observe session)."""
    lines = _up_lines()
    loops = [line for line in lines if line.lstrip().startswith("for vapb in")]
    scoped = next(line for line in loops if "actuator-writes" in line)
    assert "bladerunner-sensor-attach" in scoped
    assert "bladerunner-sensor-target" in scoped
    text = "\n".join(lines)
    assert "validatingadmissionpolicybinding bladerunner-sensor-target" in text
    assert '[[ "$missing" == Allow ]]' in text
    assert "{.spec.paramRef}" in text  # the shape binding must have none


def test_up_checks_the_isolation_bindings_and_the_contain_role_parameter() -> None:
    """ADR-016 item 3: both isolation bindings are read back, neither narrowed, and the first
    one's paramRef selects the contain Roles and denies when there is none."""
    lines = _up_lines()
    loops = [line for line in lines if line.lstrip().startswith("for vapb in")]
    denied = next(line for line in loops if "bladerunner-session-rolebinding" in line)
    following = lines[lines.index(denied) + 1]
    assert "bladerunner-isolation-shape" in denied + following
    scoped = next(line for line in loops if "actuator-writes" in line)
    assert "bladerunner-isolation-shape" in scoped
    text = "\n".join(lines)
    assert "{.spec.paramRef.parameterNotFoundAction}" in text
    assert '{"bladerunner.io/mode":"contain"}' in text


def test_up_checks_the_hpa_pin_binding_and_the_prior_of_a_contain_role() -> None:
    """ADR-016 item 9: the binding selects the contain Roles and allows a namespace without one
    (the actuator has no right there; a Deny would refuse everyone else's HPA update), it is not
    narrowed, and a contain Role made before holds no prior of another shape."""
    lines = _up_lines()
    loops = [line for line in lines if line.lstrip().startswith("for vapb in")]
    scoped = next(line for line in loops if "actuator-writes" in line)
    assert "bladerunner-hpa-pin" in scoped
    text = "\n".join(lines)
    assert text.count("validatingadmissionpolicybinding bladerunner-hpa-pin") == 2
    assert "the hpa-pin binding selects" in text
    assert "the hpa-pin binding does not allow" in text
    assert "hpa-prior" in text
    assert "^(none|(Max|Min|Disabled)/(Max|Min|Disabled))$" in text


def test_up_checks_the_quarantine_and_precedence_bindings_cover_the_huntable_namespaces() -> None:
    """ADR-016, third amendment: both bindings are read back as denying, binding their policy,
    and scoped to exactly the huntable namespaces of policies/namespaces.json."""
    lines = _up_lines()
    loops = [line for line in lines if line.lstrip().startswith("for vapb in")]
    denied = next(line for line in loops if "bladerunner-session-rolebinding" in line)
    block = "\n".join(lines[lines.index(denied) : lines.index(denied) + 3])
    huntable = (
        "bladerunner-quarantine-label",
        "bladerunner-calico-precedence",
        "bladerunner-reserved-exec",
    )
    for name in huntable:
        assert name in block
    scoped = next(
        line for line in loops if "bladerunner-quarantine-label" in line and line not in denied
    )
    assert all(name in scoped for name in huntable)
    text = "\n".join(lines)
    assert "namespaces.json" in text and '["huntable"]' in text
    assert "{.spec.matchResources}" in text


def test_up_refuses_a_mode_labelled_role_that_is_not_a_sessions() -> None:
    """A Role with the mode label made before bladerunner-session-role matched it: up.sh lists
    them all and stops unless each is br-<session>-<mode>, with a hash only on contain."""
    text = "\n".join(_up_lines())
    assert "get roles --all-namespaces -l bladerunner.io/mode" in text
    assert '"$name" == "br-$session-$mode"' in text
    assert "^hs-[0-9a-f]{16}$" in text and "^[a-z0-9]{1,63}$" in text
    assert '"$mode" == contain' in text


def _check_roles(tmp_path: Path, answer: str, code: int = 0) -> subprocess.CompletedProcess[str]:
    """up.sh's own check of the Roles with the mode label, with a ``k`` that gives ``answer``."""
    text = (KIND_DIR / "up.sh").read_text(encoding="utf-8")
    part = text[text.index("hpa_prior='") : text.index("# E5 and ADR-015 item 5")]
    (tmp_path / "answer").write_text(answer, encoding="utf-8", newline="\n")
    script = tmp_path / "check.sh"
    script.write_text(
        'set -euo pipefail\ndie() { echo "$*" >&2; exit 1; }\n'
        f"k() {{ cat '{(tmp_path / 'answer').as_posix()}'; return {code}; }}\n{part}\necho checked\n",
        encoding="utf-8",
        newline="\n",
    )
    return subprocess.run(  # nosec B603 - bash on the repository's own script
        [_bash(), _posix(script)], capture_output=True, text=True, timeout=60, check=False
    )


GOOD_ROLE = (
    '"agents"|"br-hs-0123456789abcdef-contain"|"contain"|"hs-0123456789abcdef"|"7d9f"|"Max/Min"\n'
)


def test_up_takes_the_sessions_own_roles(tmp_path: Path) -> None:
    observe = '"agents"|"br-hs-0123456789abcdef-observe"|"observe"|"hs-0123456789abcdef"||\n'
    done = _check_roles(tmp_path, GOOD_ROLE + observe)
    assert (done.returncode, done.stdout.strip()) == (0, "checked"), done.stderr
    assert _check_roles(tmp_path, "").returncode == 0


@pytest.mark.parametrize(
    "row",
    [
        # What ``%+q`` makes of a hash with a newline and a row that would pass the check.
        r'"agents"|"x"|"contain"|"hs-0123456789abcdef"|"7d9f\nagents|br-hs-0123456789abcdef-contain"|',
        '"agents"|"x"|"contain"|"hs-0123456789abcdef"||',
        '"agents"|"a|b"|"contain"|"hs-0123456789abcdef"||',
        '"agents"|"br-hs-0123456789abcdef-contain"|"contain"|"hs-0123456789abcdef"|"a|b"|',
        '"agents"|"br-hs-0123456789abcdef-observe"|"observe"|"hs-0123456789abcdef"|"7d9f"|',
        "agents|br-hs-0123456789abcdef-contain|contain|hs-0123456789abcdef||",  # raw
    ],
)
def test_up_stops_at_a_role_that_is_not_a_sessions(tmp_path: Path, row: str) -> None:
    done = _check_roles(tmp_path, GOOD_ROLE + row + "\n")
    assert done.returncode != 0 and "checked" not in done.stdout
    assert "Role" in done.stderr


def test_up_stops_if_the_roles_cannot_be_listed(tmp_path: Path) -> None:
    assert _check_roles(tmp_path, "", code=1).returncode != 0


def test_up_reads_no_free_text_raw() -> None:
    """B15-I3: the name of a Role and an annotation are free text: a newline in one made a row."""
    text = "\n".join(_up_lines())
    for template in re.findall(r"jsonpath='([^']*)'", text):
        assert "annotations" not in template and "range" not in template, template
    assert text.count("%+q") == 4  # two, and one for the labels and for the annotations


def test_up_sh_never_writes_policies_allowed_signers() -> None:
    """The kind test signer is added to a copy in the work folder; policies/ is only read."""
    lines = _up_lines()
    for line in lines:
        for target in re.findall(
            r"(?:>>?|\bcp\b[^|]*|\btee\b[^|]*|\binstall\b[^|]*)\s*\S*policies\S*", line
        ):
            raise AssertionError(f"up.sh writes into policies/: {line}")
    mounted = [line for line in lines if "allowed_signers" in line and "--from-file" in line]
    assert len(mounted) == 1
    assert "$work/allowed_signers" in mounted[0] and "$policies" not in mounted[0]
    assert any(".tools/kind-bladerunner/signer" in line or "$SIGNER_DIR" in line for line in lines)
    assert any("ssh-keygen" in line and "ed25519" in line for line in lines)
    assert "SIGNER_DIR=" in (KIND_DIR / "lib.sh").read_text(encoding="utf-8")


def test_up_deletes_the_retired_contain_cluster_role() -> None:
    """ADR-015 item 5: a server-side apply never prunes, so the namespace-wide contain cluster role
    of earlier deployments is deleted by name, as the observe one was."""
    text = "\n".join(_up_lines())
    assert "delete clusterrole bladerunner-session-contain --ignore-not-found" in text


# Lb3b review m1 and security M6: up.sh compares the whole spec of every admission policy and
# binding of the product with the rendered manifest (scripts/k8s_admission.py), so a binding
# narrowed by another field manager, or a matchCondition or validation added to a policy, which a
# server-side apply keeps, stops the deployment.


def _admission() -> Any:
    sys.path.insert(0, str(ROOT / "scripts"))
    try:
        import k8s_admission
    finally:
        sys.path.pop(0)
    return k8s_admission


def _rendered_admission() -> list[dict[str, Any]]:
    import yaml

    docs: list[dict[str, Any]] = []
    for path in sorted((ROOT / "deploy" / "k8s" / "bladerunner-system").glob("vap-*.yaml")):
        docs.extend(d for d in yaml.safe_load_all(path.read_text(encoding="utf-8")) if d)
    return docs


def _as_served(docs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """What the API server holds after applying ``docs``: the same spec with its defaults."""
    served = copy.deepcopy(docs)
    for doc in served:
        spec = doc["spec"]
        if doc["kind"] == "ValidatingAdmissionPolicy":
            spec.setdefault("failurePolicy", "Fail")
            match = spec["matchConstraints"]
        else:
            match = spec.get("matchResources")
        if match is not None:
            match.setdefault("matchPolicy", "Equivalent")
            match.setdefault("namespaceSelector", {})
            match.setdefault("objectSelector", {})
            for key in ("resourceRules", "excludeResourceRules"):
                for rule in match.get(key, []):
                    rule.setdefault("scope", "*")
        doc["metadata"] = {**doc["metadata"], "uid": "u", "resourceVersion": "1"}
    return served


def _find(docs: list[dict[str, Any]], kind: str, name: str) -> dict[str, Any]:
    return next(d for d in docs if d["kind"] == kind and d["metadata"]["name"] == name)


def test_the_admission_check_accepts_what_the_api_server_holds_after_the_apply() -> None:
    docs = _rendered_admission()
    assert len(docs) == 24  # twelve policies, twelve bindings
    assert _admission().spec_errors(docs, _as_served(docs)) == []


_BINDING = "ValidatingAdmissionPolicyBinding"
_POLICY = "ValidatingAdmissionPolicy"


def _narrow_object_selector(spec: dict[str, Any]) -> None:
    spec["matchResources"]["objectSelector"] = {"matchLabels": {"never": "x"}}


def _narrow_namespace_labels(spec: dict[str, Any]) -> None:
    spec["matchResources"]["namespaceSelector"]["matchLabels"] = {"never": "x"}


def _exclude_pods(spec: dict[str, Any]) -> None:
    spec["matchResources"]["excludeResourceRules"] = [
        {
            "apiGroups": [""],
            "apiVersions": ["v1"],
            "operations": ["UPDATE"],
            "resources": ["pods"],
            "scope": "*",
        }
    ]


def _resource_rules(spec: dict[str, Any]) -> None:
    spec["matchResources"]["resourceRules"] = [
        {"apiGroups": [""], "apiVersions": ["v1"], "operations": ["CREATE"], "resources": ["x"]}
    ]


def _match_policy(spec: dict[str, Any]) -> None:
    spec["matchResources"]["matchPolicy"] = "Exact"


def _warn_only(spec: dict[str, Any]) -> None:
    spec["validationActions"] = ["Warn"]


def _deny_and_audit(spec: dict[str, Any]) -> None:
    spec["validationActions"] = ["Deny", "Audit"]


def _other_policy(spec: dict[str, Any]) -> None:
    spec["policyName"] = "something-else"


def _param_ref(spec: dict[str, Any]) -> None:
    spec["paramRef"] = {"name": "x", "parameterNotFoundAction": "Allow"}


@pytest.mark.parametrize(
    "name",
    ["bladerunner-quarantine-label", "bladerunner-calico-precedence", "bladerunner-reserved-exec"],
)
@pytest.mark.parametrize(
    "change",
    [
        _narrow_object_selector,
        _narrow_namespace_labels,
        _exclude_pods,
        _resource_rules,
        _match_policy,
        _warn_only,
        _deny_and_audit,
        _other_policy,
        _param_ref,
    ],
)
def test_the_admission_check_refuses_any_change_to_a_binding(name: str, change: Any) -> None:
    docs = _rendered_admission()
    served = _as_served(docs)
    change(_find(served, _BINDING, name)["spec"])
    errors = _admission().spec_errors(docs, served)
    assert errors and all(name in e for e in errors), errors


@pytest.mark.parametrize(
    "name",
    [
        "bladerunner-session-rolebinding",
        "bladerunner-session-role",
        "bladerunner-sensor-attach",
        "bladerunner-sensor-target",
        "bladerunner-isolation-policy",
        "bladerunner-isolation-shape",
        "bladerunner-actuator-writes",
        "bladerunner-quarantine-label",
        "bladerunner-calico-precedence",
        "bladerunner-reserved-exec",
        "bladerunner-stopper-attach",
        "bladerunner-hpa-pin",
    ],
)
@pytest.mark.parametrize(
    "change",
    [
        lambda s: s.setdefault("matchConditions", []).append(
            {"name": "zz-off", "expression": "false"}
        ),
        lambda s: s["validations"].append({"expression": "true"}),
        lambda s: s["validations"].pop(),
        lambda s: s["validations"][0].update(expression="true"),
        lambda s: s.update(failurePolicy="Ignore"),
        lambda s: s["matchConstraints"].update(objectSelector={"matchLabels": {"never": "x"}}),
        lambda s: s["matchConstraints"]["resourceRules"][0].update(operations=["DELETE"]),
        lambda s: s.setdefault("variables", []).append({"name": "x", "expression": "1"}),
        lambda s: s.update(auditAnnotations=[{"key": "k", "valueExpression": "'v'"}]),
    ],
    ids=[
        "matchCondition",
        "validation-added",
        "validation-removed",
        "validation-changed",
        "failurePolicy",
        "objectSelector",
        "resourceRules",
        "variable",
        "auditAnnotations",
    ],
)
def test_the_admission_check_refuses_any_change_to_a_policy(name: str, change: Any) -> None:
    docs = _rendered_admission()
    served = _as_served(docs)
    change(_find(served, _POLICY, name)["spec"])
    errors = _admission().spec_errors(docs, served)
    assert errors and all(name in e for e in errors), errors


@pytest.mark.parametrize("kind", [_POLICY, _BINDING])
def test_the_admission_check_refuses_a_missing_object(kind: str) -> None:
    docs = _rendered_admission()
    served = [
        d
        for d in _as_served(docs)
        if not (d["kind"] == kind and d["metadata"]["name"] == "bladerunner-calico-precedence")
    ]
    errors = _admission().spec_errors(docs, served)
    assert errors and "bladerunner-calico-precedence" in errors[0]


def test_the_admission_check_refuses_a_rendered_manifest_without_admission_objects() -> None:
    assert _admission().spec_errors([], []) != []


def test_the_admission_check_main_fails_closed(tmp_path: Path) -> None:
    """The CLI reads the client dry run (a stream of JSON objects) and the live List; anything
    unreadable is a failure, never a pass."""
    admission = _admission()
    docs = _rendered_admission()
    rendered = tmp_path / "rendered.json"
    rendered.write_text("\n".join(json.dumps(d, indent=2) for d in docs), encoding="utf-8")
    live = tmp_path / "live.json"
    live.write_text(json.dumps({"kind": "List", "items": _as_served(docs)}), encoding="utf-8")
    assert admission.main([str(rendered), str(live)]) == 0
    served = _as_served(docs)
    served[0]["spec"]["validations"] = []
    live.write_text(json.dumps({"kind": "List", "items": served}), encoding="utf-8")
    assert admission.main([str(rendered), str(live)]) == 1
    live.write_text("not json", encoding="utf-8")
    assert admission.main([str(rendered), str(live)]) == 1
    assert admission.main([str(rendered), str(tmp_path / "absent.json")]) == 1
    live.write_text(json.dumps({"kind": "List"}), encoding="utf-8")
    assert admission.main([str(rendered), str(live)]) == 1


def test_up_compares_every_admission_policy_and_binding_with_the_rendered_manifest() -> None:
    lines = _up_lines()
    text = "\n".join(lines)
    applied = next(
        i for i, line in enumerate(lines) if "bladerunner-system.yaml" in line and " apply " in line
    )
    check = next(i for i, line in enumerate(lines) if "k8s_admission.py" in line)
    restart = next(i for i, line in enumerate(lines) if "rollout restart" in line)
    assert applied < check < restart
    assert "create --dry-run=client -o json" in text
    assert "get validatingadmissionpolicies,validatingadmissionpolicybindings -o json" in text


def test_up_checks_the_whole_scope_of_the_quarantine_and_precedence_bindings() -> None:
    """Not only the namespace selector's expressions: the whole matchResources, so an object
    selector, namespace labels or excluded rules added to either binding stop up.sh."""
    text = "\n".join(_up_lines())
    assert "{.spec.matchResources.namespaceSelector.matchExpressions}" not in text
    assert "{.spec.matchResources}" in text
    assert '\\"objectSelector\\":{}' in text and '\\"matchPolicy\\":\\"Equivalent\\"' in text


def test_up_installs_the_pinned_metrics_server_so_an_hpa_acts() -> None:
    """K9 (TASK-016): the HPA pin is measured against a real scale-down, which needs metrics.
    up.sh renders the spike's vendored metrics-server with its image by the pinned digest, checks
    the render against the lock and waits for it."""
    images = set(json.loads(SPIKE_PINS.read_text(encoding="utf-8"))["images"])
    kustomization = (KIND_DIR / "metrics-server" / "kustomization.yaml").read_text(encoding="utf-8")
    assert "spikes/containment/cluster/vendor/metrics-server.yaml" in kustomization
    assert "--kubelet-insecure-tls" in kustomization
    [digest] = re.findall(r"digest: (sha256:[0-9a-f]{64})", kustomization)
    assert any(ref.startswith("registry.k8s.io/metrics-server/") and ref.endswith("@" + digest)
               for ref in images)  # fmt: skip
    lines = _up_lines()
    text = "\n".join(lines)
    assert 'native "$KIND_DIR/metrics-server"' in text
    assert '--rendered "$(native "$work/metrics-server.yaml")"' in text
    rendered = next(
        i for i, line in enumerate(lines) if "metrics-server.yaml" in line and "--rendered" in line
    )
    applied = next(
        i for i, line in enumerate(lines) if "metrics-server.yaml" in line and " apply " in line
    )
    assert rendered < applied
    assert "rollout status deploy/metrics-server" in text
