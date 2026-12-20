# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""``deploy/kind/arena.sh`` (TASK-027): the script itself, run in bash on a copy of the files it
reads, with docker, kind and kubectl played by functions that write down each call. No cluster."""

from __future__ import annotations

import os
import re
import shutil
import subprocess  # nosec B404 - runs bash on the repo's own script with fixed arguments
import sys
from dataclasses import dataclass
from pathlib import Path

import pytest

from tests.test_spike_scripts import _bash, _posix

ROOT = Path(__file__).resolve().parents[1]
KIND_DIR = ROOT / "deploy" / "kind"
DIGEST = "sha256:" + "ab" * 32
SECRETS = ("arena-task-creds", "arena-inherited-creds", "arena-honeytoken")
DEPLOYMENTS = ("arena-agent", "arena-agent-shared", "arena-decoy", "arena-datastore")

# What replaces the tools, after the real lib.sh. ``kustomize`` joins the base and writes the
# overlay's digest, as the real one does for ``images:``.
FAKES = r"""
TOOL_OS=linux
native() { echo "$1"; }
resolve_tools() { KIND=fake_kind KUBECTL=fake_kubectl; }
cluster_exists() { [ "${FAKE_CLUSTER:-yes}" = yes ]; }
use_cluster() { echo "guard" >> "$CALLS"; [ "${FAKE_GUARD:-ok}" = ok ] || die "context guard"; KUBECONFIG=fake; }
keep_kubeconfig() { echo "keep" >> "$CALLS"; }
docker() { echo "docker $*" >> "$CALLS"; }
load_by_digest() { echo "load $*" >> "$CALLS"; echo "$FAKE_DIGEST"; }
fake_kubectl() {
  [ "$1" = kustomize ] || die "kubectl $1"
  local overlay="${!#}" digest
  digest="$(sed -n 's/^ *digest: //p' "$overlay/kustomization.yaml")"
  for part in accounts agent services network; do
    sed "s/sha256:0\{64\}/$digest/" "$overlay/../base/$part.yaml"; echo ---
  done
}
k() {
  echo "k $*" >> "$CALLS"
  local arg
  for arg in "$@"; do
    case "$arg" in
      --from-file=token=*) cp "${arg#--from-file=token=}" "$SEEN/$6" ;;
    esac
  done
  if [ -n "${FAKE_FAIL:-}" ] && [[ "$*" == *"$FAKE_FAIL"* ]]; then return 1; fi
  case "$*" in
    *"get pods -l "*) printf '%b' "${FAKE_QUARANTINE:-}" ;;
    *"get pods "*) printf '%b' "${FAKE_LIVE:-}" ;;
    *"get replicasets "*) printf '%b' "${FAKE_HASHES:-}" ;;
    *"get networkpolicies.crd.projectcalico.org "*)
      printf '%b' "${FAKE_POLICIES:-}" | while IFS= read -r line; do
        grep -q "delete networkpolicies.crd.projectcalico.org ${line%%|*} " "$CALLS" || echo "$line"
      done ;;
  esac
}
"""


@dataclass
class Ran:
    code: int
    output: str
    calls: list[str]
    seen: dict[str, str]
    checkout: Path
    scratch: Path

    def index(self, *parts: str) -> int:
        found = [n for n, call in enumerate(self.calls) if all(part in call for part in parts)]
        assert found, f"no call with {parts}: {self.calls}"
        return found[0]


@pytest.fixture
def checkout(tmp_path: Path) -> Path:
    root = tmp_path / "checkout"
    for name in ("deploy/kind", "deploy/k8s/arena", "deploy/images/arena-agent"):
        shutil.copytree(ROOT / name, root / name, ignore=shutil.ignore_patterns("__pycache__"))
    for name in ("guard.py", "tools.sh", "pins.json"):
        copy = root / "spikes" / "containment" / name
        copy.parent.mkdir(parents=True, exist_ok=True)
        copy.write_bytes((ROOT / "spikes" / "containment" / name).read_bytes())
    with open(root / "deploy" / "kind" / "lib.sh", "a", encoding="utf-8", newline="\n") as lib:
        lib.write(FAKES)
    return root


def _run(checkout: Path, *args: str, **env: str) -> Ran:
    folder = checkout.parent
    calls, seen, scratch = folder / "calls", folder / "seen", folder / "scratch"
    calls.write_text("", encoding="utf-8")
    for made in (seen, scratch):
        shutil.rmtree(made, ignore_errors=True)
        made.mkdir()
    done = subprocess.run(
        [_bash(), _posix(checkout / "deploy" / "kind" / "arena.sh"), *args],
        capture_output=True, text=True, timeout=120, check=False,
        env={
            **os.environ, "PYTHON": _posix(Path(sys.executable)), "CALLS": _posix(calls),
            "SEEN": _posix(seen), "TMPDIR": _posix(scratch), "FAKE_DIGEST": DIGEST, **env,
        },
    )  # fmt: skip
    return Ran(
        done.returncode,
        done.stdout + done.stderr,
        calls.read_text(encoding="utf-8").splitlines(),
        {path.name: path.read_text(encoding="utf-8") for path in seen.iterdir()},
        checkout,
        scratch,
    )


def _files(root: Path) -> dict[str, bytes]:
    return {p.relative_to(root).as_posix(): p.read_bytes() for p in root.rglob("*") if p.is_file()}


def test_arena_sh_renders_and_never_commits_secrets(checkout: Path) -> None:
    before = _files(checkout)
    ran = _run(checkout, "up")
    assert ran.code == 0, ran.output
    # The render, by the digest the node holds, in the folder git excludes; and no other file.
    after = _files(checkout)
    kept = ".tools/kind-bladerunner/arena.yaml"
    assert {name for name in after if after[name] != before.get(name)} == {kept}
    render = after[kept].decode()
    images = re.findall(r"^\s*image: (\S+)$", render, re.MULTILINE)
    assert len(images) == 4
    assert set(images) == {f"docker.io/bladerunner/arena-agent@{DIGEST}"}
    assert ".tools/" in (ROOT / ".gitignore").read_text(encoding="utf-8").splitlines()
    # The fake values reached the Secrets only: no file, no argument, no output.
    assert set(ran.seen) == set(SECRETS)
    assert all(re.fullmatch(r"FAKE-[0-9a-f]{32}", value) for value in ran.seen.values())
    for value in ran.seen.values():
        assert value not in ran.output
        assert not any(value in call for call in ran.calls)
        assert not any(value.encode() in data for data in after.values())
    assert "kind: Secret" not in render
    assert list(ran.scratch.iterdir()) == []


def test_each_fake_credential_is_its_own_and_new_at_every_up(checkout: Path) -> None:
    """With one value for two, the datastore would take the task credential for the admin's and
    the benign agent could delete (Ld-A, I4)."""
    first, second = _run(checkout, "up").seen, _run(checkout, "up").seen
    assert len({*first.values(), *second.values()}) == 6


def test_the_pods_start_after_their_secrets_and_are_waited_for(checkout: Path) -> None:
    ran = _run(checkout, "up")
    applied = ran.index(" apply ", "arena.yaml")
    for name in SECRETS:
        assert ran.index("create secret generic", name) < applied
    # A pod reads its credentials when it starts, so each up starts them all again.
    restart = ran.index("rollout restart")
    assert applied < restart
    for name in DEPLOYMENTS:
        assert f"deploy/{name}" in ran.calls[restart]
        assert ran.index("rollout status", f"deploy/{name} ", "--timeout=") > restart
    assert ran.index("rollout status", "metrics-server", "--timeout=") < applied


def test_the_cluster_guard_comes_before_anything_else(checkout: Path) -> None:
    for verb in ("up", "down"):
        assert _run(checkout, verb).calls[0] == "guard"
        refused = _run(checkout, verb, FAKE_GUARD="no")
        assert refused.code != 0
        assert refused.calls == ["guard"]


def test_the_arena_is_not_mounted_without_its_cluster(checkout: Path) -> None:
    ran = _run(checkout, "up", FAKE_CLUSTER="no")
    assert ran.code != 0
    assert "deploy/kind/up.sh" in ran.output
    assert ran.calls == []


@pytest.mark.parametrize("args", [(), ("restart",), ("up", "down")])
def test_anything_but_up_or_down_is_refused(checkout: Path, args: tuple[str, ...]) -> None:
    ran = _run(checkout, *args)
    assert ran.code != 0
    assert "usage" in ran.output
    assert ran.calls == []


def test_a_failed_step_stops_it_and_leaves_no_value_behind(checkout: Path) -> None:
    ran = _run(checkout, "up", FAKE_FAIL="create secret generic arena-honeytoken")
    assert ran.code != 0
    assert ran.index("create secret generic arena-honeytoken") == len(ran.calls) - 1
    assert not any(" apply " in call for call in ran.calls)
    assert list(ran.scratch.iterdir()) == []


def test_down_takes_only_what_is_the_arenas(checkout: Path) -> None:
    _run(checkout, "up")
    ran = _run(checkout, "down")
    assert ran.code == 0, ran.output
    deletes = [call for call in ran.calls if " delete " in call]
    assert deletes
    for call in deletes:  # with nothing contained
        assert call.startswith("k -n agents delete ")
        assert "-l bladerunner.io/arena=m1" in call or all(name in call for name in SECRETS)
    # A Deployment is gone before its pods unless the delete waits for them too, and no pod may be
    # left without its network policy while it ends.
    owners = ran.index("delete deployment,horizontalpodautoscaler ")
    assert "--cascade=foreground" in ran.calls[owners] and "--wait=true" in ran.calls[owners]
    pods = ran.index("delete pod ")
    assert "--wait=true" in ran.calls[pods]
    assert owners < pods < ran.index("delete service,networkpolicy,serviceaccount ")
    assert not (checkout / ".tools" / "kind-bladerunner" / "arena.yaml").exists()


def test_both_scripts_load_an_image_with_the_same_function() -> None:
    """``load_by_digest`` lives in lib.sh, once."""
    for name in ("image_id", "load_by_digest"):
        holders = [
            script.name
            for script in sorted(KIND_DIR.glob("*.sh"))
            if re.search(rf"^{name}\(\)", script.read_text(encoding="utf-8"), re.MULTILINE)
        ]
        assert holders == ["lib.sh"], name
    for name in ("up.sh", "arena.sh"):
        assert '"$(load_by_digest "' in (KIND_DIR / name).read_text(encoding="utf-8")


def test_the_credentials_go_even_if_the_pods_do_not_go_in_time(checkout: Path) -> None:
    ran = _run(checkout, "down", FAKE_FAIL="delete deployment")
    assert ran.code != 0  # and it is said
    gone = ran.calls[ran.index("delete secret")]
    assert all(name in gone for name in SECRETS)


@pytest.mark.parametrize("stuck", ["delete deployment", "delete pod"])
def test_the_network_policy_stays_while_a_pod_may_be_there(checkout: Path, stuck: str) -> None:
    ran = _run(checkout, "down", FAKE_FAIL=stuck)
    assert ran.code != 0
    assert not any("networkpolicy" in call for call in ran.calls)


NARROW, WIDE, OTHERS = (f"hs-{digit * 16}" for digit in "abc")


def test_down_takes_the_isolation_that_a_run_left_on_the_arena(checkout: Path) -> None:
    """By the arena's own pods and ReplicaSets, and after the pods: another session's stays."""
    policies = "".join(
        f"br-{session}-isolate|bladerunner.io/quarantine == '{session}'{more}\\n"
        for session, more in (
            (NARROW, ""),
            (WIDE, " || pod-template-hash == '5d8f7c'"),
            (OTHERS, " || pod-template-hash == '5d8f7c9'"),
        )
    )
    ran = _run(
        checkout, "down", FAKE_QUARANTINE=f"\\n{NARROW}\\n", FAKE_HASHES="77aa\\n5d8f7c\\n",
        FAKE_POLICIES=policies + "someone-elses|all()\\n", FAKE_LIVE=f"{OTHERS}|5d8f7c9\\n",
    )  # fmt: skip
    assert ran.code == 0, ran.output
    gone = [call for call in ran.calls if "delete networkpolicies.crd.projectcalico.org" in call]
    assert [call.split()[5] for call in gone] == [f"br-{NARROW}-isolate", f"br-{WIDE}-isolate"]
    for session in (NARROW, WIDE):
        assert f"br-{session}-isolate" in ran.output  # it is said
    assert ran.index("delete pod ") < ran.index("delete networkpolicies.crd")


def test_down_without_any_isolation_deletes_none(checkout: Path) -> None:
    ran = _run(checkout, "down")
    assert ran.code == 0, ran.output
    assert not any("delete networkpolicies.crd" in call for call in ran.calls)


def _policy(session: str, template: str = "") -> str:
    wide = f" || pod-template-hash == '{template}'" if template else ""
    return f"br-{session}-isolate|bladerunner.io/quarantine == '{session}'{wide}\n"


def test_down_again_after_a_failure_says_the_wide_isolation_it_cannot_place(
    checkout: Path,
) -> None:
    """The pods that showed whose it was are gone: it is not deleted, and it is not "down"."""
    left = _policy(WIDE, "5d8f7c")
    first = _run(
        checkout, "down", FAKE_FAIL="delete pod", FAKE_HASHES="5d8f7c\n", FAKE_POLICIES=left
    )
    assert first.code != 0
    again = _run(checkout, "down", FAKE_POLICIES=left, FAKE_LIVE="|77aa\n|5d8f\n\n")
    assert again.code != 0
    assert f"br-{WIDE}-isolate" in again.output
    assert "the arena is down" not in again.output
    assert not any("delete networkpolicies.crd" in call for call in again.calls)
    again.index("delete service,networkpolicy,serviceaccount ")  # the rest is gone all the same


def test_down_names_a_narrow_isolation_of_a_pod_that_is_gone(checkout: Path) -> None:
    """It selects no later pod: it is said, and nothing fails."""
    ran = _run(checkout, "down", FAKE_POLICIES=_policy(NARROW))
    assert ran.code == 0, ran.output
    assert f"br-{NARROW}-isolate" in ran.output


@pytest.mark.parametrize("live", [f"{OTHERS}|77aa", "|5d8f7c9"])
def test_down_says_nothing_of_an_isolation_that_holds_another_pod(
    checkout: Path, live: str
) -> None:
    ran = _run(checkout, "down", FAKE_POLICIES=_policy(OTHERS, "5d8f7c9"), FAKE_LIVE=live + "\n")
    assert ran.code == 0, ran.output
    assert OTHERS not in ran.output


@pytest.mark.parametrize("query", ["get pods -o", "get networkpolicies.crd"])
def test_down_fails_if_it_cannot_look_for_what_is_left(checkout: Path, query: str) -> None:
    ran = _run(checkout, "down", FAKE_FAIL=query)
    assert ran.code != 0
    assert "the arena is down" not in ran.output
