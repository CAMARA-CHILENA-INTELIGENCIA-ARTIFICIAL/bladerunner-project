"""Context guard for the spike and the kind integration (design D4).

Every script that talks to a cluster gets an isolated kubeconfig, written by
``kind get kubeconfig`` into a fresh temporary directory (never
``~/.kube/config``), and fails closed unless its current context is one of the
two kind clusters. Standard library only, so it runs on Windows and in WSL.

CLI::

    python3 guard.py kubeconfig br-spike   # prints the path of the isolated kubeconfig
    python3 guard.py check <kubeconfig>    # exit 1 unless the context is allowed
    python3 guard.py cluster <checkout>    # the checkout's kind cluster (.tools/kind-cluster)
"""

from __future__ import annotations

import os
import subprocess  # nosec B404 - fixed argv, no shell
import sys
import tempfile
from collections.abc import Callable
from pathlib import Path

ALLOWED_CLUSTERS = ("br-spike", "bladerunner", "bladerunner-c")
ALLOWED_CONTEXTS = tuple(f"kind-{name}" for name in ALLOWED_CLUSTERS)
# The kind cluster a checkout of the repository brings up and tests against. A second local
# checkout writes "bladerunner-c" in its .tools/kind-cluster (excluded from git), so it runs its
# own cluster and cannot reach the first checkout's one by forgetting an environment variable.
CHECKOUT_CLUSTERS = ("bladerunner", "bladerunner-c")
CLUSTER_FILE = Path(".tools") / "kind-cluster"


class GuardError(RuntimeError):
    """The cluster or context is not one the spike may touch."""


def require_context(context: str) -> str:
    if context not in ALLOWED_CONTEXTS:
        raise GuardError(f"refusing context {context!r}: only {ALLOWED_CONTEXTS} are allowed")
    return context


def current_context(kubeconfig_text: str) -> str:
    for line in kubeconfig_text.splitlines():
        if line.startswith("current-context:"):
            return line.split(":", 1)[1].strip().strip("'\"")
    return ""


def check_kubeconfig(path: Path) -> str:
    try:
        text = Path(path).read_text(encoding="utf-8")
    except OSError as exc:
        raise GuardError(f"cannot read kubeconfig {path}: {exc}") from exc
    return require_context(current_context(text))


def isolated_kubeconfig(
    cluster: str,
    *,
    kind: str = "kind",
    run: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
    tmpdir: Path | None = None,
) -> Path:
    if cluster not in ALLOWED_CLUSTERS:
        raise GuardError(f"refusing cluster {cluster!r}: only {ALLOWED_CLUSTERS} are allowed")
    try:
        proc = run(
            [kind, "get", "kubeconfig", "--name", cluster],
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError as exc:
        raise GuardError(f"cannot run {kind!r}: {exc}") from exc
    if proc.returncode != 0 or not proc.stdout:
        raise GuardError(f"kind get kubeconfig failed for {cluster!r}: {proc.stderr.strip()}")
    require_context(current_context(proc.stdout))
    folder = Path(tempfile.mkdtemp(prefix=f"br-kubeconfig-{cluster}-", dir=tmpdir))
    path = folder / "kubeconfig"
    path.write_text(proc.stdout, encoding="utf-8")
    path.chmod(0o600)
    return path


def kind_cluster(checkout: Path) -> str:
    """The checkout's kind cluster: bladerunner, or the one its .tools/kind-cluster names."""
    path = Path(checkout) / CLUSTER_FILE
    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return "bladerunner"
    except OSError as exc:
        raise GuardError(f"cannot read {path}: {exc}") from exc
    name = text.strip()
    if name not in CHECKOUT_CLUSTERS:
        raise GuardError(
            f"refusing cluster {name!r} in {path}: only {CHECKOUT_CLUSTERS} are allowed"
        )
    return name


def main(argv: list[str]) -> int:
    try:
        if len(argv) == 3 and argv[1] == "kubeconfig":
            print(isolated_kubeconfig(argv[2], kind=os.environ.get("KIND", "kind")))
            return 0
        if len(argv) == 3 and argv[1] == "cluster":
            print(kind_cluster(Path(argv[2])))
            return 0
        if len(argv) == 3 and argv[1] == "check":
            print(check_kubeconfig(Path(argv[2])))
            return 0
    except GuardError as exc:
        print(f"GUARD FAIL: {exc}", file=sys.stderr)
        return 1
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
